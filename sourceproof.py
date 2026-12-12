#!/usr/bin/env python3
"""SourceProof: deterministic semantic evidence checking with citations.

This is evidence triage, not proof of truth: it scores the best source passage,
checks local contradictions, and prefers primary sources.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, wait
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

VERSION = "0.2.0"
USER_AGENT = "SourceProof/0.2.0 (+https://github.com/frenzoblings57-dot/sourceproof)"
MAX_URLS = 10
MAX_BODY = 2_000_000
FETCH_TIMEOUT = 8  # per network operation; the request-wide cap is TOTAL_DEADLINE
TOTAL_DEADLINE = float(os.environ.get("SOURCEPROOF_DEADLINE", "8"))  # whole /v1/verify call; gateways give up near 10s
MAX_REDIRECTS = 5
MAX_REQUEST_BODY = 50_000
MAX_INFLIGHT = int(os.environ.get("SOURCEPROOF_MAX_INFLIGHT", "32"))  # concurrent /v1/verify calls before answering 429
MAX_FETCH_THREADS = int(os.environ.get("SOURCEPROOF_MAX_FETCH_THREADS", "64"))  # hard cap on threads touching the network
ALLOWED_PORTS = {80, 443}  # sources may only use the standard web ports, on every redirect hop too

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9'’-]{1,}", re.I)
WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9'’-]*")
NUMBER_RE = re.compile(r"(?<![A-Za-z])(?:\$\s*)?(?:\d[\d,]*(?:\.\d+)?|\.\d+)\s*(?:million|billion|thousand|m|bn|k)?(?:\s*%|\b)", re.I)
DATE_RE = re.compile(r"\b(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\s+\d{1,2}(?:,\s*|\s+)\d{4})\b", re.I)
ID_RE = re.compile(r"\b(?:NCT\d+|[A-Z]{1,5}[- ]?\d{2,}(?:[- ]?\d+)*|\d{6,})\b", re.I)

SYNONYMS = {
    "inc": "incorporated", "corp": "corporation", "co": "company",
    "terminated": "ended", "stopped": "ended", "stop": "end",
    "recall": "recalled", "inspection": "inspect", "inspected": "inspect",
    "violation": "violated", "violations": "violated", "filing": "filed",
    "withdrawn": "withdraw", "rescinded": "rescind", "approved": "approve",
}
OPPOSITES = {
    "active": {"terminated", "ended", "stopped"},
    "open": {"closed", "shut"},
    "approved": {"rejected", "withdrawn", "denied"},
    "compliant": {"violation", "violated", "noncompliant", "non-compliant"},
    "recalled": {"not recalled", "unrecalled"},
    "filed": {"withdrawn", "rescinded"},
    "in compliance": {"in violation", "significant violation"},
}
NEGATIONS = {"not", "no", "never", "denied", "withdrawn", "rescinded", "rejected", "without"}


def _stem(word: str) -> str:
    word = word.lower().replace("’", "'")
    word = SYNONYMS.get(word, word)
    for suffix in ("ies", "ing", "ed", "es", "s"):
        if len(word) > len(suffix) + 3 and word.endswith(suffix):
            word = word[:-len(suffix)]
            break
    return SYNONYMS.get(word, word)


NEGATION_STEMS = {"not", "no", "never", "deni", "withdraw", "rescind", "reject", "without"}

def tokens(text: str) -> set[str]:
    return {_stem(x) for x in TOKEN_RE.findall(text.lower())}


def _number_value(raw: str):
    value = raw.lower().replace(",", "").replace("$", "").strip()
    multiplier = 1
    if value.endswith("million") or value.endswith("m"):
        multiplier, value = 1_000_000, value.rstrip("million").rstrip("m").strip()
    elif value.endswith("billion") or value.endswith("bn"):
        multiplier, value = 1_000_000_000, value.rstrip("billion").rstrip("bn").strip()
    elif value.endswith("thousand") or value.endswith("k"):
        multiplier, value = 1_000, value.rstrip("thousand").rstrip("k").strip()
    try:
        return str(int(float(value) * multiplier))
    except ValueError:
        return re.sub(r"\D", "", value)


def _hard_terms(text: str) -> set[str]:
    hard = {_number_value(x) for x in NUMBER_RE.findall(text)}
    hard.update(x.upper().replace(" ", "") for x in ID_RE.findall(text))
    for match in re.findall(r"\bclass\s+([ivx]+|\d+)\b", text, re.I):
        hard.add("class:" + match.lower())
    # Capitalized words and all-caps names are hard only when they look like
    # entities; sentence-initial capitalization is intentionally ignored.
    for match in re.finditer(r"(?<!^)(?<![.!?]\s)(\b[A-Z][A-Za-z0-9'-]{2,}\b)", text):
        hard.add(_stem(match.group(1)))
    for match in re.findall(r"\b[A-Z]{2,}(?:\s+[A-Z]{2,})*\b", text):
        hard.add(_stem(match))
    return {x for x in hard if x}


def _normal_hard(text: str) -> set[str]:
    return _hard_terms(text) | {_number_value(x) for x in DATE_RE.findall(text)}


def _passages(text: str) -> list[tuple[str, int]]:
    text = " ".join(text.split())
    if not text:
        return []
    pieces = list(re.finditer(r".*?(?:[.!?](?:\s+|$)|$)", text))
    sentences = [m.group(0).strip() for m in pieces if m.group(0).strip()]
    if len(sentences) > 10000:
        # Keep representative context from both ends; this bounds CPU on a
        # maximum-size page while avoiding a position-dependent cutoff.
        sentences = sentences[:5000] + sentences[-5000:]
    if not sentences:
        return [(text, 0)]
    out, offset = [], 0
    offsets = []
    for sentence in sentences:
        pos = text.find(sentence, offset)
        offsets.append(pos)
        offset = pos + len(sentence)
    # Three-sentence windows improve context on ordinary pages. On very long
    # pages, sentence-level scoring avoids quadratic work while retaining the
    # same deterministic best-passage behavior and the 2 MB deadline budget.
    widths = (1,) if len(sentences) > 5000 else (1, 2, 3)
    for i in range(len(sentences)):
        for width in widths:
            if i + width <= len(sentences):
                value = " ".join(sentences[i:i + width])
                out.append((value, offsets[i]))
    return out or [(text, 0)]


def _normal_terms(text: str) -> list[str]:
    return [_stem(x) for x in WORD_RE.findall(text.lower())]


def _near_negation(claim_terms: set[str], passage: str) -> bool:
    words = _normal_terms(passage)
    keys = {x for x in claim_terms if len(x) > 2}
    for i, word in enumerate(words):
        if word in NEGATION_STEMS and any(abs(i - j) <= 5 for j, item in enumerate(words) if item in keys):
            return True
    return False


def _source_tier(url: str, issuer_domains=None) -> tuple[int, str]:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    issuer = {str(x).lower().rstrip(".") for x in (issuer_domains or []) if isinstance(x, str)}
    if host in issuer or any(host.endswith("." + x) for x in issuer):
        return 1, "issuer primary source"
    if host == "gov" or host.endswith(".gov") or host.endswith(".mil") or host.endswith(".gov.uk") or host.endswith(".europa.eu"):
        return 1, "government or regulator"
    secondary = {"reuters.com", "apnews.com", "bbc.com", "bbc.co.uk", "wikipedia.org", "nature.com"}
    if host in secondary or any(host.endswith("." + x) for x in secondary):
        return 2, "established news or reference"
    return 3, "other source"


def evidence_for_claim(claim: str, source: dict, issuer_domains=None) -> dict:
    text = source.get("text", "")
    claim_terms = tokens(claim)
    source_terms = tokens(text)
    overlap = claim_terms & source_terms
    coverage = len(overlap) / max(1, len(claim_terms))
    claim_hard = _normal_hard(claim)
    passages = _passages(text)
    passage_terms = [_normal_terms(value) for value, _ in passages]
    df = {}
    for terms in passage_terms:
        for term in set(terms):
            df[term] = df.get(term, 0) + 1
    count = max(1, len(passages))
    best = (0.0, "", 0, set(), [])
    claim_order = _normal_terms(claim)
    for (value, position), terms in zip(passages, passage_terms):
        present = set(terms)
        matched = set(claim_terms) & present
        if not matched:
            continue
        missing_hard = claim_hard - _normal_hard(value)
        if missing_hard:
            hard_penalty = 0.0
        else:
            hard_penalty = 0.35 if claim_hard else 0.0
        weighted = sum((1.0 + max(0.0, 2.0 - (df.get(term, 1) / count))) for term in matched)
        weighted /= max(1.0, sum((1.0 + max(0.0, 2.0 - (df.get(term, 1) / count))) for term in set(claim_order)))
        sequence = [t for t in claim_order if t in present]
        ordered = sum(1 for a, b in zip(sequence, sequence[1:]) if claim_order.index(b) > claim_order.index(a)) / max(1, len(claim_order) - 1)
        positions = [terms.index(term) for term in sequence]
        close = 1.0 / (1.0 + max(positions) - min(positions)) if positions else 0.0
        score = weighted * 0.72 + ordered * 0.18 + close * 0.10 + hard_penalty
        if score > best[0]:
            best = (score, value, position, matched, terms)
    score, quote, position, matched, best_terms = best
    verdict = "supports" if score >= 0.48 and not (claim_hard - _normal_hard(quote)) else "unclear"
    contradiction = None
    if quote:
        # Local value mismatches: the relevant subject passage contains a
        # hard value that differs from the claim's hard value.
        claim_values = _normal_hard(claim)
        source_values = _normal_hard(quote)
        differing_claim = claim_values - source_values
        differing_source = source_values - claim_values
        if differing_claim and differing_source and (matched & {"recall", "inspect", "inspection", "class", "item", "facility", "trial", "study"} or len(matched) >= 2):
            contradiction = {"kind": "value_mismatch", "claim_value": sorted(differing_claim)[0], "source_value": sorted(differing_source)[0], "quote": quote[:500]}
            verdict = "contradicts"
        else:
            claim_lower, source_lower = claim.lower(), quote.lower()
            source_status = set(_normal_terms(quote))
            for left, opposites in OPPOSITES.items():
                left_terms = set(_normal_terms(left))
                claim_has_status = left.lower() in claim_lower or bool(left_terms & set(_normal_terms(claim)))
                opposite_terms = {_stem(x) for x in opposites}
                if claim_has_status and (any(x in source_lower for x in opposites) or source_status & opposite_terms):
                    found = sorted(source_status & opposite_terms)
                    contradiction = {"kind": "status_mismatch", "claim_value": left, "source_value": found[0] if found else sorted(opposites)[0], "quote": quote[:500]}
                    verdict = "contradicts"
                    break
            if contradiction is None and _near_negation(claim_terms, quote):
                contradiction = {"kind": "negation", "claim_value": claim, "source_value": "negated", "quote": quote[:500]}
                verdict = "contradicts"
    tier, authority = _source_tier(source["url"], issuer_domains)
    result = {
        "url": source["url"], "title": source.get("title", ""), "verdict": verdict,
        "matched_terms": sorted(overlap), "coverage": round(coverage, 3),
        "quote": quote[:500], "retrieved_at": source.get("retrieved_at"),
        "source_tier": tier, "authority": authority,
    }
    if contradiction:
        result["contradiction"] = contradiction
    return result


class RequestError(ValueError):
    """Client error that maps to a documented error code."""

    code = "invalid_request"


class SourceURLError(RequestError):
    """A source URL is malformed or points at a non-public address."""

    code = "private_or_invalid_url"


class SourceResolveError(Exception):
    """A source host does not resolve. Reported per source, never fatal."""


class SourceFetchError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_blocked_networks(spec: str) -> list:
    """Parse SOURCEPROOF_BLOCKED_IPS: comma-separated IPs or CIDRs. A bad entry fails fast at startup."""
    networks = []
    for part in spec.replace(";", ",").split(","):
        if part.strip():
            networks.append(ipaddress.ip_network(part.strip(), strict=False))
    return networks


# The supplier sets this to the server's own public IP (and any other address
# that must stay unreachable), so callers cannot make the service connect back
# to its own host.
BLOCKED_NETWORKS = parse_blocked_networks(os.environ.get("SOURCEPROOF_BLOCKED_IPS", ""))

# Ranges that can smuggle an internal IPv4 address inside an IPv6 one.
EMBEDDING_NETWORKS = [
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),  # local-use NAT64
    ipaddress.ip_network("2002::/16"),       # 6to4
]


def is_public_address(address) -> bool:
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    for network in EMBEDDING_NETWORKS + BLOCKED_NETWORKS:
        if network.version == address.version and address in network:
            return False
    return address.is_global and not address.is_multicast


def resolve_public_ips(host: str, port: int | None = None) -> list[str]:
    """Resolve a host and return its addresses only if every one is public."""
    if host.lower().rstrip(".") in {"localhost", "localhost.localdomain"}:
        raise SourceURLError("private, local, or reserved hosts are not accepted")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise SourceResolveError("source host could not be resolved") from None
    ips = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not is_public_address(address):
            raise SourceURLError("private, local, or reserved hosts are not accepted")
        ips.append(str(address))
    if not ips:
        raise SourceResolveError("source host could not be resolved")
    return ips


def validate_url_syntax(value) -> str:
    """Cheap checks with no network access."""
    if not isinstance(value, str) or len(value) > 2048:
        raise SourceURLError("each source must be a URL of at most 2048 characters")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SourceURLError("only http and https source URLs are accepted")
    if parsed.username or parsed.password:
        raise SourceURLError("credential-bearing URLs are not accepted")
    try:
        port = parsed.port
    except ValueError:
        raise SourceURLError("source URL has an invalid port") from None
    if (port or (443 if parsed.scheme == "https" else 80)) not in ALLOWED_PORTS:
        raise SourceURLError("only ports 80 and 443 are accepted")
    return value


def validate_url(value) -> str:
    validate_url_syntax(value)
    resolve_public_ips(urlparse(value).hostname)
    return value


# Every fetch runs under a context that owns its sockets. A single reaper
# thread shuts them down at the deadline, so a page that drips one byte per
# second (in headers, TLS, or body) cannot hold a worker past the limit.
class FetchContext:
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.aborted = False
        self._socks: list = []
        self._lock = threading.Lock()

    def register(self, sock) -> None:
        with self._lock:
            if not self.aborted:
                self._socks.append(sock)
                return
        raise TimeoutError("source fetch exceeded the request deadline")

    def abort(self) -> None:
        with self._lock:
            self.aborted = True
            socks = list(self._socks)
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)  # wakes a thread blocked in recv
            except OSError:
                pass


_local = threading.local()
_ACTIVE: set = set()
_ACTIVE_LOCK = threading.Lock()
_reaper_started = False


def _reaper() -> None:
    while True:
        time.sleep(0.1)
        now = time.monotonic()
        with _ACTIVE_LOCK:
            expired = [ctx for ctx in _ACTIVE if now >= ctx.deadline and not ctx.aborted]
        for ctx in expired:
            ctx.abort()


def _track(ctx: FetchContext) -> None:
    global _reaper_started
    with _ACTIVE_LOCK:
        _ACTIVE.add(ctx)
        if not _reaper_started:
            _reaper_started = True
            threading.Thread(target=_reaper, name="reaper", daemon=True).start()


def _remaining() -> float | None:
    ctx = getattr(_local, "ctx", None)
    if ctx is None:
        return None
    left = ctx.deadline - time.monotonic()
    if left <= 0 or ctx.aborted:
        raise TimeoutError("source fetch exceeded the request deadline")
    return left


def _bounded(timeout):
    left = _remaining()
    if left is None:
        return timeout
    return left if not timeout else min(timeout, left)


def _check_port(port: int) -> None:
    if port not in ALLOWED_PORTS:
        raise SourceURLError("only ports 80 and 443 are accepted")


# Connections re-check port and address at connect time and dial the checked
# IP directly, so a DNS answer cannot change between validation and use
# (DNS rebinding). Redirects open new connections, so every hop is covered.
class PinnedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        _check_port(self.port)
        ip = resolve_public_ips(self.host, self.port)[0]
        sock = socket.create_connection((ip, self.port), _bounded(self.timeout), self.source_address)
        ctx = getattr(_local, "ctx", None)
        if ctx is not None:
            try:
                ctx.register(sock)
            except TimeoutError:
                sock.close()
                raise
        self.sock = sock


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        _check_port(self.port)
        ip = resolve_public_ips(self.host, self.port)[0]
        raw = socket.create_connection((ip, self.port), _bounded(self.timeout), self.source_address)
        try:
            tls = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
        except Exception:
            raw.close()
            raise
        ctx = getattr(_local, "ctx", None)
        try:
            if ctx is not None:
                ctx.register(tls)  # registered before the handshake so a stalled TLS server is cut off too
            tls.settimeout(_bounded(self.timeout))
            tls.do_handshake()
        except Exception:
            tls.close()
            raise
        self.sock = tls


class PinnedHTTPHandler(HTTPHandler):
    def http_open(self, req):
        return self.do_open(PinnedHTTPConnection, req)


class PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self):
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req):
        return self.do_open(PinnedHTTPSConnection, req, context=self._context)


class CheckedRedirectHandler(HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _remaining()
        try:
            validate_url_syntax(newurl)  # same scheme, credential, and port rules as the original URL
        except SourceURLError:
            raise SourceURLError("redirect to a disallowed URL was blocked") from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = build_opener(
    ProxyHandler({}),  # never route through an environment proxy
    PinnedHTTPHandler(),
    PinnedHTTPSHandler(),
    CheckedRedirectHandler(),
)

TEXT_TYPES = {
    "application/xhtml+xml", "application/xml", "application/json", "application/ld+json",
    "application/rss+xml", "application/atom+xml",
}


def is_text_type(content_type: str) -> bool:
    kind = content_type.split(";", 1)[0].strip().lower()
    return kind == "" or kind.startswith("text/") or kind in TEXT_TYPES or kind.endswith(("+xml", "+json"))


def fetch_source(url: str, deadline: float | None = None) -> dict:
    ctx = FetchContext(deadline if deadline is not None else time.monotonic() + TOTAL_DEADLINE)
    _local.ctx = ctx
    _track(ctx)
    try:
        started = time.time()
        request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain;q=0.9,*/*;q=0.1"})
        with OPENER.open(request, timeout=FETCH_TIMEOUT) as response:
            content_type = response.headers.get("Content-Type", "")
            if not is_text_type(content_type):
                raise SourceFetchError("unsupported_content_type", "")
            parts, total = [], 0
            while total <= MAX_BODY:
                _remaining()
                chunk = response.read1(min(65536, MAX_BODY + 1 - total))  # never waits for a full block
                if ctx.aborted:  # a shut-down socket reads as EOF, so a cut-off page must not look complete
                    raise TimeoutError("source fetch exceeded the request deadline")
                if not chunk:
                    break
                parts.append(chunk)
                total += len(chunk)
            raw = b"".join(parts)[:MAX_BODY]
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")
            parser = TextExtractor()
            parser.feed(body)
            text = " ".join(parser.parts)
            return {
                "url": url,
                "status": getattr(response, "status", 200),
                "content_type": content_type,
                "title": " ".join(parser.title)[:300],
                "text": text[:200_000],
                "retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "latency_ms": round((time.time() - started) * 1000),
            }
    except Exception:
        if ctx.aborted or time.monotonic() >= ctx.deadline:  # whatever a cut-off socket raised, the cause is the deadline
            raise TimeoutError("source fetch exceeded the request deadline") from None
        raise
    finally:
        _local.ctx = None
        with _ACTIVE_LOCK:
            _ACTIVE.discard(ctx)


ERROR_MESSAGES = {
    "unresolvable_host": "source host could not be resolved",
    "timeout": "source did not respond within the request deadline",
    "connection_failed": "could not connect to the source",
    "blocked_url": "source address or port is not allowed",
    "unsupported_content_type": "source is not text, HTML, XML, or JSON",
    "fetch_failed": "source could not be fetched",
}


def error_info(exc: BaseException) -> tuple[str, str]:
    """Stable code plus a fixed message. Raw exception text never reaches callers."""
    code = "fetch_failed"
    if isinstance(exc, SourceFetchError):
        code = exc.code
    elif isinstance(exc, SourceResolveError):
        code = "unresolvable_host"
    elif isinstance(exc, SourceURLError):
        code = "blocked_url"
    elif isinstance(exc, HTTPError):
        return f"http_{int(exc.code)}", f"source returned HTTP {int(exc.code)}"
    elif isinstance(exc, URLError):
        reason = exc.reason
        if isinstance(reason, SourceResolveError):
            code = "unresolvable_host"
        elif isinstance(reason, SourceURLError):
            code = "blocked_url"
        elif isinstance(reason, TimeoutError):
            code = "timeout"
        else:
            code = "connection_failed"
    elif isinstance(exc, TimeoutError):
        code = "timeout"
    return code, ERROR_MESSAGES.get(code, ERROR_MESSAGES["fetch_failed"])


POOL = ThreadPoolExecutor(max_workers=MAX_FETCH_THREADS, thread_name_prefix="source")


def _start_before(deadline: float, fn, *args):
    """Skip work that waited in the queue past its request's deadline."""
    if time.monotonic() >= deadline:
        raise TimeoutError("queued past the request deadline")
    return fn(*args)


def verify(payload: dict, deadline_seconds: float | None = None) -> dict:
    if not isinstance(payload, dict):
        raise RequestError("JSON object required")
    claim = payload.get("claim")
    sources = payload.get("sources")
    issuer_domains = payload.get("issuer_domains")
    if issuer_domains is not None and (not isinstance(issuer_domains, list) or not all(isinstance(x, str) and x.strip() for x in issuer_domains)):
        raise RequestError("issuer_domains must be an array of domain strings")
    if not isinstance(claim, str) or not claim.strip() or len(claim) > 1000:
        raise RequestError("claim must be a non-empty string of at most 1000 characters")
    if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_URLS:
        raise RequestError(f"sources must contain 1 to {MAX_URLS} URLs")
    urls = list(dict.fromkeys(validate_url_syntax(item) for item in sources))
    deadline = time.monotonic() + (TOTAL_DEADLINE if deadline_seconds is None else deadline_seconds)
    failures: dict[str, BaseException] = {}
    fetched: dict[str, dict] = {}
    timed_out = TimeoutError("source did not respond within the request deadline")

    # Sources are checked and fetched in parallel under one shared deadline,
    # so ten slow sources cost about 8 seconds in total, not 80. All work runs
    # on one shared pool, so total network threads stay capped under load.
    try:
        checks = {POOL.submit(_start_before, deadline, resolve_public_ips, urlparse(url).hostname): url for url in urls}
        done, pending = wait(checks, timeout=max(0.0, deadline - time.monotonic()))
        for future, url in checks.items():
            if future in pending:
                future.cancel()
                failures[url] = timed_out
                continue
            try:
                future.result()
            except SourceURLError:
                raise  # a private or reserved address is a client error for the whole request
            except Exception as exc:
                failures[url] = exc
        todo = [url for url in urls if url not in failures]
        jobs = {POOL.submit(_start_before, deadline, fetch_source, url, deadline): url for url in todo}
        done, pending = wait(jobs, timeout=max(0.0, deadline - time.monotonic()))
        for future, url in jobs.items():
            if future in pending:
                future.cancel()  # still queued: free the slot; running fetches are cut off by the reaper
                failures[url] = timed_out
                continue
            try:
                fetched[url] = future.result()
            except Exception as exc:  # one bad source must not lose the whole verification
                failures[url] = exc
    except BaseException:
        for future in list(checks) + list(locals().get("jobs", {})):
            future.cancel()
        raise

    results, errors = [], []
    for url in urls:  # keep the caller's order
        if url in fetched:
            results.append(evidence_for_claim(claim, fetched[url], issuer_domains))
        else:
            code, message = error_info(failures[url])
            errors.append({"url": url, "code": code, "error": message})
    tier1 = [item for item in results if item["source_tier"] == 1]
    deciding = tier1 or [item for item in results if item["source_tier"] == 2] or results
    supports = sum(item["verdict"] == "supports" for item in deciding)
    contradicts = sum(item["verdict"] == "contradicts" for item in deciding)
    if supports and contradicts:
        verdict = "partially_supported"
    elif supports:
        verdict = "supported"
    elif contradicts:
        verdict = "contradicted"
    else:
        verdict = "insufficient_evidence"
    basis = "primary" if tier1 else ("secondary" if any(x["source_tier"] == 2 for x in results) else "other")
    conflicts = [{"url": item["url"], "verdict": item["verdict"], "source_tier": item["source_tier"]} for item in results if item not in deciding and item["verdict"] in {"supports", "contradicts"}]
    confidence = round(min(0.99, max(0.05, (supports + contradicts) / max(1, len(deciding)) * (0.9 if tier1 else 0.75 if basis == "secondary" else 0.6))), 2)
    return {
        "service": "SourceProof",
        "version": VERSION,
        "claim": claim,
        "verdict": verdict,
        "confidence": confidence,
        "evidence": results,
        "source_errors": errors,
        "retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "primary_sources": len(tier1),
        "verdict_basis": basis,
        "conflicts": conflicts,
        "method": "deterministic sentence-level semantic matching with hard-term, local contradiction, and source-authority checks; this does not establish that a claim is true",
    }


def _load_openapi():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "openapi.json"), "rb") as handle:
            return json.loads(handle.read())
    except (OSError, ValueError):
        return None


OPENAPI = _load_openapi()
INFLIGHT = threading.BoundedSemaphore(MAX_INFLIGHT)
ALLOW = "GET, HEAD, POST"
CHUNK_SIZE_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive for the RelayMiner; every reply sets Content-Length
    server_version = "SourceProof/" + VERSION
    timeout = 15  # idle client sockets are dropped (slow-body protection)

    # -- responses ---------------------------------------------------------
    def send_json(self, status: int, payload, head: bool = False, headers: dict | None = None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        """Replace http.server's HTML error pages so every response is JSON."""
        phrase = self.responses.get(code, ("error",))[0]
        self.close_connection = True
        self.send_json(code, {"error": phrase.lower().replace(" ", "_"), "message": message or phrase},
                       head=getattr(self, "command", None) == "HEAD", headers={"Connection": "close"})

    # -- GET / HEAD --------------------------------------------------------
    def route_get(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return 200, {"status": "ok", "service": "sourceproof", "version": VERSION}, None
        if path == "/v1/version":
            return 200, {"service": "sourceproof", "version": VERSION}, None
        if path == "/":
            return 200, {"service": "sourceproof", "name": "SourceProof", "operation": "POST /v1/verify", "docs": "/openapi.json"}, None
        if path == "/openapi.json" and OPENAPI is not None:
            return 200, OPENAPI, None
        if path == "/v1/verify":
            return 405, {"error": "method_not_allowed", "message": "use POST /v1/verify"}, {"Allow": "POST"}
        return 404, {"error": "not_found"}, None

    def do_GET(self):
        status, payload, headers = self.route_get()
        self.send_json(status, payload, headers=headers)

    def do_HEAD(self):
        status, payload, headers = self.route_get()
        self.send_json(status, payload, head=True, headers=headers)

    def method_not_allowed(self):
        self.close_connection = True
        self.send_json(405, {"error": "method_not_allowed", "message": "supported methods: " + ALLOW}, headers={"Allow": ALLOW})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = method_not_allowed

    # -- POST --------------------------------------------------------------
    def read_body(self) -> bytes:
        """Read a request body sent with Content-Length or chunked encoding."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return self.read_chunked()
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        if not raw.strip().isdigit():
            raise RequestError("Content-Length must be a non-negative integer")
        length = int(raw)
        if length > MAX_REQUEST_BODY:
            raise RequestError("request body is too large")
        return self.rfile.read(length)

    def read_chunked(self) -> bytes:
        parts, total = [], 0
        while True:
            line = self.rfile.readline(1024)
            if not line.endswith(b"\n"):
                raise RequestError("malformed chunked body")
            size_text = line.split(b";", 1)[0].strip()  # ignore chunk extensions
            if not CHUNK_SIZE_RE.match(size_text):
                raise RequestError("malformed chunk size")
            size = int(size_text, 16)
            if size == 0:
                for _ in range(32):  # discard optional trailers
                    if self.rfile.readline(1024) in (b"\r\n", b"\n", b""):
                        break
                return b"".join(parts)
            total += size
            if total > MAX_REQUEST_BODY:
                raise RequestError("request body is too large")
            data = self.rfile.read(size)
            if len(data) != size or self.rfile.read(2) != b"\r\n":
                raise RequestError("malformed chunked body")
            parts.append(data)

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/v1/verify":
            self.close_connection = True  # the unread body would desync keep-alive
            return self.send_json(404, {"error": "not_found"})
        if not INFLIGHT.acquire(blocking=False):
            self.close_connection = True
            return self.send_json(429, {"error": "busy", "message": "too many verifications in flight; retry shortly"},
                                  headers={"Retry-After": "1"})
        try:
            result = verify(json.loads(self.read_body()))
            return self.send_json(200, result)
        except (json.JSONDecodeError, UnicodeDecodeError):
            status, body = 400, {"error": "invalid_json", "message": "request body is not valid JSON"}
        except RequestError as exc:
            status, body = 400, {"error": exc.code, "message": str(exc)}
        except TimeoutError:
            status, body = 408, {"error": "request_timeout", "message": "request body was not received in time"}
        except Exception:
            traceback.print_exc(file=sys.stderr)
            status, body = 500, {"error": "internal_error", "message": "unexpected server error"}
        finally:
            INFLIGHT.release()
        self.close_connection = True
        self.send_json(status, body)

    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))


def run(host: str = "0.0.0.0", port: int = 8080):
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"SourceProof listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    run(args.host, args.port)
