import time
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0, '/home/ubuntu/sourceproof')
import sourceproof


class SemanticV020Tests(unittest.TestCase):
    def evidence(self, claim, text, url='https://example.com/'):
        return sourceproof.evidence_for_claim(claim, {
            'url': url, 'title': 'fixture', 'text': text, 'retrieved_at': 'now'
        })

    def test_paraphrase_supports(self):
        self.assertEqual(self.evidence('Pfizer stopped the trial NCT05689164',
                                       'Study NCT05689164 was terminated by the sponsor')['verdict'], 'supports')

    def test_scattered_words_are_unclear(self):
        item = self.evidence('Pfizer stopped the trial NCT05689164',
                             'Pfizer published a brochure. The trial had a new office. NCT05689164 appeared in a registry.')
        self.assertEqual(item['verdict'], 'unclear')

    def test_hard_term_must_match(self):
        self.assertNotEqual(self.evidence('Inspection 1234567 ACME CORP',
                                          'Inspection 7654321 at ACME CORP')['verdict'], 'supports')
        self.assertEqual(self.evidence('Inspection 1234567 ACME CORP',
                                       'Inspection 1234567 at ACME CORP')['verdict'], 'supports')

    def test_value_mismatch(self):
        item = self.evidence('recall D-0052-2027 is Class II',
                             'D-0052-2027 recall is Class I')
        self.assertEqual(item['verdict'], 'contradicts')
        self.assertEqual(item['contradiction']['kind'], 'value_mismatch')

    def test_status_mismatch(self):
        item = self.evidence('the facility is in compliance',
                             'the facility is in significant violation')
        self.assertEqual(item['verdict'], 'contradicts')
        self.assertEqual(item['contradiction']['kind'], 'status_mismatch')

    def test_local_negation_only(self):
        item = self.evidence('the company filed Item 2.05',
                             'the company denied that it filed Item 2.05')
        self.assertEqual(item['contradiction']['kind'], 'negation')
        unrelated = self.evidence('the company filed Item 2.05',
                                  'The unrelated lawsuit was denied. The company filed Item 2.05.')
        self.assertNotEqual(unrelated['verdict'], 'contradicts')

    @patch('sourceproof.fetch_source')
    def test_primary_beats_secondary(self, fetch):
        def pages(url, deadline=None):
            return {'url': url, 'title': '', 'retrieved_at': 'now',
                    'text': 'The facility is compliant.' if '.gov' in url else 'The facility is in violation.'}
        fetch.side_effect = pages
        with patch('sourceproof.resolve_public_ips', return_value=['93.184.216.34']):
            result = sourceproof.verify({'claim': 'the facility is compliant',
                'sources': ['https://agency.gov/report', 'https://blog.example/report']})
        self.assertEqual(result['verdict'], 'supported')
        self.assertEqual(result['verdict_basis'], 'primary')
        self.assertEqual(len(result['conflicts']), 1)

    @patch('sourceproof.fetch_source')
    def test_tier_three_confidence_is_lower(self, fetch):
        fetch.return_value = {'url': 'https://example.com', 'title': '', 'retrieved_at': 'now', 'text': 'Pocket Network is an open network.'}
        with patch('sourceproof.resolve_public_ips', return_value=['93.184.216.34']):
            other = sourceproof.verify({'claim': 'Pocket Network is an open network', 'sources': ['https://example.com']})
        fetch.return_value = {'url': 'https://agency.gov', 'title': '', 'retrieved_at': 'now', 'text': 'Pocket Network is an open network.'}
        with patch('sourceproof.resolve_public_ips', return_value=['93.184.216.34']):
            primary = sourceproof.verify({'claim': 'Pocket Network is an open network', 'sources': ['https://agency.gov']})
        self.assertLess(other['confidence'], primary['confidence'])

    def test_card_probe_fixture(self):
        item = self.evidence('Pocket Network', 'Pocket Network documentation for data services', 'https://docs.pokt.network/')
        self.assertEqual(item['verdict'], 'supports')

    @patch('sourceproof.fetch_source')
    def test_response_contract_and_speed(self, fetch):
        fetch.return_value = {'url': 'https://example.com', 'title': '', 'retrieved_at': 'now',
                              'text': ('A harmless passage about unrelated material. ' * 50000)}
        started = time.monotonic()
        with patch('sourceproof.resolve_public_ips', return_value=['93.184.216.34']):
            result = sourceproof.verify({'claim': 'Pocket Network is an open network', 'sources': ['https://example.com']})
        self.assertLess(time.monotonic() - started, 1.0)
        for key in ('service', 'version', 'claim', 'verdict', 'confidence', 'evidence',
                    'source_errors', 'retrieved_at', 'method', 'primary_sources', 'verdict_basis'):
            self.assertIn(key, result)
        for key in ('url', 'title', 'verdict', 'matched_terms', 'coverage', 'quote', 'retrieved_at', 'source_tier', 'authority'):
            self.assertIn(key, result['evidence'][0])


if __name__ == '__main__':
    unittest.main()
