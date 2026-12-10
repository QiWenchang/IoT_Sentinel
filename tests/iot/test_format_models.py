import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.format_models import prepare_models, render_predicate, string_argument_offsets
from iot.query_generator import generate


class FormatModelsTests(unittest.TestCase):
    def test_printf_offsets_and_unknown_formats(self):
        cases = {'%s': [0], '%.*s%s': [1, 2], '%%-%d-%*.*s': [3],
                 'fixed': [], '%p': [], '%ls': [], '%1$s': None,
                 '%m %s': None, '%s %Z': None, '%': None, '中文%s': None}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(string_argument_offsets(value), expected)

    def make_input(self, directory):
        document = {'schema_version': 1, 'formatters': [{'function': 'demo_format',
            'output_index': 0, 'format_index': 2, 'first_variadic_index': 3,
            'origin': 'manual', 'evidence': ['Manually reviewed fixture implementation.']}]}
        file = Path(directory) / 'calls.csv'
        with file.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=['function', 'fixed_parameters', 'literal_index',
                                    'literal_value', 'definition_file', 'definition_line'])
            writer.writeheader()
            for literal in ('%s', '%.*s%s', '%1$s', 'fixed'):
                writer.writerow(dict(function='demo_format', fixed_parameters=3, literal_index=2,
                                     literal_value=literal, definition_file='main.c', definition_line=5))
        return document, file, {'demo_format': {0, 1, 2, 3, 4, 5}}

    def test_only_observed_supported_formats_become_exact_steps(self):
        with tempfile.TemporaryDirectory() as directory:
            document, file, candidates = self.make_input(directory)
            model = prepare_models(document, file, candidates)
            self.assertEqual(model['formatters'][0]['formats'], {'%s': [3], '%.*s%s': [4, 5]})
            self.assertEqual(model['formatters'][0]['unsupported_format_count'], 1)
            query = render_predicate(model, candidates)
            self.assertIn('"%.*s%s" and arg = 4', query)
            self.assertIn('"%.*s%s" and arg = 5', query)
            self.assertNotIn('%1$s', query)
            self.assertIn('asDefiningArgument(1)', query)
            self.assertIn('getRelativePath() = "main.c"', query)

    def test_evidence_and_injection_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            doc, file, candidates = self.make_input(directory)
            doc['formatters'][0]['origin'] = 'llm'
            with self.assertRaisesRegex(ValueError, 'manual origin'):
                prepare_models(doc, file, candidates)
            doc['formatters'][0]['origin'] = 'manual'
            model = prepare_models(doc, file, candidates)
            model['formatters'][0]['formats']['%s'] = [5]
            with self.assertRaisesRegex(ValueError, 'mapping is invalid'):
                render_predicate(model, candidates)
            model = prepare_models(doc, file, candidates)
            model['formatters'][0]['definition_file'] = '../escape.c'
            with self.assertRaisesRegex(ValueError, 'definition path'):
                render_predicate(model, candidates)


    def test_assumed_model_produces_distinct_low_precision_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            doc, file, candidates = self.make_input(directory)
            candidates.update({'fixture_source': {0}, 'fopen': {0, 1}})
            model = prepare_models(doc, file, candidates)
            specs = [
                {'id': 'source', 'function': 'fixture_source', 'role': 'source',
                 'cwe_ids': ['CWE-22'], 'access': {'kind': 'return', 'direction': 'output', 'indirection': 1},
                 'origin': 'manual', 'evidence': ['fixture'], 'confidence': 1, 'trust_boundary': 'fixture'},
                {'id': 'sink', 'function': 'fopen', 'role': 'sink',
                 'cwe_ids': ['CWE-22'], 'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1},
                 'origin': 'manual', 'evidence': ['path'], 'confidence': 1, 'trust_boundary': 'not_applicable'},
            ]
            query = generate(specs, candidates, 'CWE-22', Path(directory) / 'query', format_models=model).read_text()
            self.assertIn('@precision low', query)
            self.assertIn('@id iot/cpp-seed-path-traversal-assumed-format', query)
            self.assertNotIn('@security-severity', query)
            self.assertTrue((Path(directory) / 'query' / 'format-models.json').is_file())

    def test_ambiguous_definition_does_not_generate_model(self):
        with tempfile.TemporaryDirectory() as directory:
            doc, file, candidates = self.make_input(directory)
            with file.open('a') as stream:
                stream.write('demo_format,3,2,%s,other.c,4\n')
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                prepare_models(doc, file, candidates)

    def test_main_requires_existing_specs_for_manual_mode(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            completed = subprocess.run([sys.executable, str(ROOT / 'src/iris_iot.py'),
                '--source-root', directory, '--database', str(Path(directory) / 'db'),
                '--output', str(output), '--spec-mode', 'manual'], capture_output=True, text=True)
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn('--specifications is required', completed.stderr)
            self.assertFalse(output.exists())
