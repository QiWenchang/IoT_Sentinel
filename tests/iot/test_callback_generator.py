"""Generated callback mode remains optional, bounded, and composable."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import mock_response
from iot.query_generator import generate


class CallbackGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.candidates = {'iot_get_request_param': {0}, 'fopen': {0, 1}, 'demo_format': {0, 1, 2, 3}}
        self.specs = json.loads(mock_response(self.candidates, 'CWE-22'))

    def test_opt_in_copies_versioned_evidence_and_changes_rule(self):
        with tempfile.TemporaryDirectory() as d:
            default = Path(d) / 'plain'
            enhanced = Path(d) / 'enhanced'
            plain = generate(self.specs, self.candidates, 'CWE-22', default).read_text()
            changed = generate(self.specs, self.candidates, 'CWE-22', enhanced, callback_evidence=True).read_text()
            self.assertNotIn('import CallbackEvidenceExtended', plain)
            self.assertFalse((default / 'callback-model.json').exists())
            self.assertIn('import CallbackEvidenceExtended', changed)
            self.assertIn('iot/cpp-seed-path-traversal-callback-evidence', changed)
            self.assertIn('@precision low', changed)
            self.assertNotIn('@security-severity', changed)
            meta = json.loads((enhanced / 'callback-model.json').read_text())
            self.assertEqual(meta['mode'], 'extended_may_flow')
            self.assertEqual(meta['library_sha256'], hashlib.sha256((enhanced / 'CallbackEvidenceExtended.qll').read_bytes()).hexdigest())

    def test_callback_and_formatter_steps_share_one_predicate(self):
        formatter = {'schema_version': 1, 'formatters': [{'function': 'demo_format', 'output_index': 0,
            'format_index': 2, 'first_variadic_index': 3, 'origin': 'manual',
            'definition_file': 'main.c', 'formats': {'%s': [3]}}]}
        with tempfile.TemporaryDirectory() as d:
            query = generate(self.specs, self.candidates, 'CWE-22', d, format_models=formatter,
                             callback_evidence=True).read_text()
            self.assertEqual(query.count('predicate isAdditionalFlowStep('), 1)
            self.assertIn('evidencedCallbackStep(input, output)', query)
            self.assertIn('hasGlobalName("demo_format")', query)
            self.assertIn('assumed-format-callback-evidence', query)
            self.assertTrue((Path(d) / 'format-models.json').exists())
            self.assertTrue((Path(d) / 'callback-model.json').exists())

    def test_rejects_unvalidated_modes(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-22', d, callback_evidence='yes')
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-78', d, callback_evidence=True)
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-22', d, callback_expanded=True)
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-22', d, callback_evidence=True, callback_expanded='yes')
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-22', d, callback_evidence=True, callback_correlated=True)
            with self.assertRaises(ValueError):
                generate(self.specs, self.candidates, 'CWE-22', d, callback_evidence=True,
                         callback_expanded=True, callback_correlated='yes')

    def test_expanded_mode_is_separately_labeled_and_versioned(self):
        with tempfile.TemporaryDirectory() as d:
            query = generate(self.specs, self.candidates, 'CWE-22', d,
                             callback_evidence=True, callback_expanded=True).read_text()
            self.assertIn('callback-evidence-expanded-targets', query)
            model = json.loads((Path(d) / 'callback-model.json').read_text())
            self.assertEqual(model['mode'], 'expanded_may_flow_v1')
            self.assertEqual(model['library_sha256'], hashlib.sha256(
                (ROOT / 'src/cwe-queries-cpp/cwe-022/CallbackEvidenceExpanded.qll').read_bytes()).hexdigest())

    def test_correlation_uses_selected_sources_and_composes_with_formatters(self):
        formatter = {'schema_version': 1, 'formatters': [{'function': 'demo_format', 'output_index': 0,
            'format_index': 2, 'first_variadic_index': 3, 'origin': 'manual',
            'definition_file': 'main.c', 'formats': {'%s': [3]}}]}
        with tempfile.TemporaryDirectory() as d:
            query = generate(self.specs, self.candidates, 'CWE-22', d, format_models=formatter,
                             callback_evidence=True, callback_expanded=True, callback_correlated=True).read_text()
            self.assertEqual(query.count('predicate isAdditionalFlowStep('), 1)
            self.assertIn('CallbackSourceFlow::flow(source, relay)', query)
            self.assertIn('CallbackRelayFlow::flow(relay, input)', query)
            self.assertIn('possibleRegisteredTargetAt(call, target, registration, objectArg)', query)
            self.assertIn('hasGlobalName("demo_format")', query)
            self.assertIn('registration-correlated', query)
            model = json.loads((Path(d) / 'callback-model.json').read_text())
            self.assertEqual(model['mode'], 'registration_correlated_may_flow_v1')
            self.assertEqual(model['library_sha256'], hashlib.sha256(
                (ROOT / 'src/cwe-queries-cpp/cwe-022/CallbackEvidenceCorrelated.qll').read_bytes()).hexdigest())

if __name__ == '__main__':
    unittest.main()
