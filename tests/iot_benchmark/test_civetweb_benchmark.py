"""Verify recorded CivetWeb analysis artifacts; results are not a blind benchmark."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import add_direct_callee_context, add_second_hop_callee_context, collect_paths, validate_review, verify_database_snapshot


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


class CivetwebBenchmarkTests(unittest.TestCase):
    def test_source_revisions_and_query_counts(self):
        metadata = read_json(ROOT / 'benchmarks/civetweb-cve-2020-27304.json')
        base = ROOT / '.cache/civetweb-analysis'
        for version, role in [('1.14', 'vulnerable'), ('1.15', 'fixed_release')]:
            source = ROOT / f'.cache/benchmarks/civetweb-{version}'
            commit = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
            self.assertEqual(commit, metadata['versions'][role]['commit'])
            plain = read_json(base / f'{version}-unmodeled.sarif')['runs'][0]['results']
            modeled = read_json(base / f'{version}-modeled-final.sarif')['runs'][0]['results']
            self.assertEqual(len(plain), 0)
            self.assertEqual(len(modeled), 3)
            self.assertEqual(sum(len(f['threadFlows']) for result in modeled for f in result['codeFlows']), 6)

    def test_sample_is_an_exact_recorded_path_from_full_sarif(self):
        base = ROOT / '.cache/civetweb-analysis'
        for version in ('1.14', '1.15'):
            original = base / f'{version}-modeled-final.sarif'
            source = read_json(original)
            sample = read_json(base / f'{version}-multipart-one-path.sarif')
            selection = sample['properties']['iot_selection']
            self.assertEqual(selection['source_sha256'], sha256(original.read_bytes()).hexdigest())
            result = deepcopy(source['runs'][0]['results'][2])
            flow = result['codeFlows'][0]
            flow['threadFlows'] = [flow['threadFlows'][0]]
            result['codeFlows'] = [flow]
            self.assertEqual(sample['runs'][0]['results'], [result])
            self.assertEqual({k: selection[k] for k in ('run', 'result', 'flow', 'thread')},
                             {'run': 0, 'result': 2, 'flow': 0, 'thread': 0})

    def test_sample_selection_script_reconstructs_recorded_files(self):
        spec = importlib.util.spec_from_file_location('select_civetweb_sample', ROOT / 'benchmarks/select_civetweb_sample.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        recorded = ROOT / '.cache/civetweb-analysis'
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for version in ('1.14', '1.15'):
                shutil.copyfile(recorded / f'{version}-modeled-final.sarif', base / f'{version}-modeled-final.sarif')
            with patch.object(module, 'BASE', base):
                module.main()
            for version in ('1.14', '1.15'):
                self.assertEqual(read_json(base / f'{version}-multipart-one-path.sarif'),
                                 read_json(recorded / f'{version}-multipart-one-path.sarif'))

    def test_review_uses_real_inl_and_keeps_assumptions_explicit(self):
        base = ROOT / '.cache/civetweb-analysis'
        for version in ('1.14', '1.15'):
            sarif = base / f'{version}-multipart-one-path.sarif'
            preview = read_json(base / f'{version}-one-preview.json')
            report = read_json(base / f'{version}-one-review.json')
            _, entries = collect_paths(sarif, ROOT / f'.cache/benchmarks/civetweb-{version}')
            snapshot = verify_database_snapshot(entries, ROOT / f'.cache/benchmarks/civetweb-{version}', ROOT / f'.cache/codeql/civetweb-{version}')
            self.assertEqual(entries, preview['entries'])
            self.assertEqual(snapshot, report['database_source_archive_sha256'])
            self.assertEqual({c['file'] for c in entries[0]['context']}, {'src/handle_form.inl'})
            payload = json.loads(preview['requests'][0]['body']['messages'][1]['content'])
            self.assertIn('manually assumes', payload['analysis_note_untrusted'])
            result = report['reviews'][0]
            self.assertEqual(result['review_status'], 'complete')
            self.assertEqual(result['review']['verdict'], 'uncertain')
            self.assertEqual(result['policy_result']['effective_verdict'], 'uncertain')
            self.assertEqual(validate_review(result['review'], entries[0]), result['review'])

    def test_automatic_context_misses_indirect_callback_and_distant_check(self):
        preview = read_json(ROOT / '.cache/civetweb-analysis/1.15-auto-preview.json')
        callees = {c['callee'] for c in preview['entries'][0]['context'] if c.get('origin') == 'nearby_direct_callee'}
        self.assertTrue({'mg_url_decode', 'mg_fopen'}.issubset(callees))
        self.assertNotIn('remove_dot_segments', callees)
        self.assertNotIn('field_found', callees)

    def test_expanded_context_finds_possible_callbacks_and_real_check(self):
        base = ROOT / '.cache/civetweb-analysis'
        for version in ('1.14', '1.15'):
            root = ROOT / f'.cache/benchmarks/civetweb-{version}'
            database = ROOT / f'.cache/codeql/civetweb-{version}'
            preview = read_json(base / f'{version}-expanded20-preview.json')
            report = read_json(base / f'{version}-expanded20-review.json')
            _, entries = collect_paths(base / f'{version}-multipart-one-path.sarif', root)
            add_direct_callee_context(entries, root, base / f'{version}-callees.csv', distance=12,
                                      max_function_lines=200, max_chars=20000)
            add_direct_callee_context(entries, root, base / f'{version}-field-callbacks.csv', distance=12,
                                      max_function_lines=200, max_chars=20000,
                                      origin='field_assignment_candidate', require_assignment=True)
            snapshot = verify_database_snapshot(entries, root, database)
            self.assertEqual(entries, preview['entries'])
            self.assertEqual(snapshot, report['database_source_archive_sha256'])
            contexts = entries[0]['context']
            targets = {c['callee'] for c in contexts if c.get('origin') == 'field_assignment_candidate'}
            registrations = {c['callee'] for c in contexts if c.get('origin') == 'possible_callback_assignment'}
            self.assertTrue({'field_found', 'field_disp_read_on_the_fly'}.issubset(targets & registrations))
            if version == '1.15':
                function = next(c for c in contexts if c.get('callee') == 'remove_dot_segments')
                self.assertEqual((function['lines'][0]['line'], function['lines'][-1]['line']), (7871, 8020))
            review = report['reviews'][0]
            self.assertEqual(review['review_status'], 'complete')
            self.assertEqual(review['policy_result']['effective_verdict'], 'uncertain')
            self.assertEqual(validate_review(review['review'], entries[0]), review['review'])

    def test_callback_object_flow_fixture_excludes_unrelated_registration(self):
        import csv
        with (ROOT / '.cache/civetweb-analysis/fixture-callback-object.csv').open(newline='') as file:
            rows = list(csv.DictReader(file))
        self.assertEqual({r['callee'] for r in rows}, {'connected_callback'})
        self.assertEqual((rows[0]['assignment_line'], rows[0]['registration_line'], rows[0]['call_line']),
                         ('14', '15', '8'))

    def test_object_flow_and_second_hop_review(self):
        import csv
        base = ROOT / '.cache/civetweb-analysis'
        for version, call_line in [('1.14', '63'), ('1.15', '65')]:
            with (base / f'{version}-callback-object.csv').open(newline='') as file:
                rows = list(csv.DictReader(file))
            candidates = [r for r in rows if r['call_file'] == 'src/handle_form.inl' and r['call_line'] == call_line]
            self.assertEqual({r['callee'] for r in candidates}, {'field_found', 'field_disp_read_on_the_fly'})
            self.assertTrue(all(r['registration_file'] == 'examples/embedded_c/embedded_c.c' for r in candidates))
            report = read_json(base / f'{version}-object-second-review.json')
            preview = read_json(base / f'{version}-object-second-preview.json')
            root = ROOT / f'.cache/benchmarks/civetweb-{version}'
            _, entries = collect_paths(base / f'{version}-multipart-one-path.sarif', root)
            kwargs = {'max_function_lines': 200, 'max_chars': 20000}
            direct = base / f'{version}-callees.csv'
            add_direct_callee_context(entries, root, direct, distance=12, **kwargs)
            add_direct_callee_context(entries, root, base / f'{version}-callback-object.csv', distance=12,
                                      origin='callback_object_flow_candidate', require_assignment=True,
                                      require_registration=True, **kwargs)
            add_second_hop_callee_context(entries, root, direct, **kwargs)
            snapshot = verify_database_snapshot(entries, root, ROOT / f'.cache/codeql/civetweb-{version}')
            self.assertEqual(entries, preview['entries'])
            self.assertEqual(snapshot, report['database_source_archive_sha256'])
            second_hop = [c for c in entries[0]['context'] if c.get('origin') == 'second_hop_direct_callee']
            guard = next(c for c in second_hop if c['callee'] == 'mg_path_suspicious')
            self.assertTrue(any(c['callee'] == 'mg_fopen' for c in guard['possible_callers']))
            self.assertTrue(any(c.get('origin') == 'possible_callback_object_flow_source' for c in entries[0]['context']))
            result = report['reviews'][0]
            self.assertEqual(result['review_status'], 'complete')
            self.assertEqual(result['policy_result']['effective_verdict'], 'uncertain')
            self.assertEqual(validate_review(result['review'], entries[0]), result['review'])

    def test_evidenced_callback_paths_match_manual_candidate_endpoints(self):
        import csv
        evidence = ROOT / '.cache/callback-taint-eval-v1'
        original = ROOT / '.cache/civetweb-analysis'
        for version, line in [('1.14', '63'), ('1.15', '65')]:
            with (evidence / f'civet-{version}-summaries.csv').open(newline='') as file:
                summaries = list(csv.DictReader(file))
            self.assertTrue(any(r['callback'] == 'field_found' and r['input_index'] == '1' and r['output_index'] == '2' for r in summaries))
            with (evidence / f'civet-{version}-edges.csv').open(newline='') as file:
                edges = list(csv.DictReader(file))
            self.assertTrue(any(r['call_file'] == 'src/handle_form.inl' and r['call_line'] == line and
                                r['callback'] == 'field_found' and r['input_index'] == '1' and r['output_index'] == '2'
                                for r in edges))
            manual = read_json(original / f'{version}-modeled-final.sarif')['runs'][0]['results']
            inferred = read_json(evidence / f'civet-{version}-evidenced.sarif')['runs'][0]['results']
            def endpoints(results):
                return sorted((r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                               r['locations'][0]['physicalLocation']['region']['startLine']) for r in results)
            self.assertEqual(endpoints(inferred), endpoints(manual))
            self.assertEqual(len(inferred), 3)
            self.assertEqual(sum(len(f['threadFlows']) for result in inferred for f in result['codeFlows']), 6)
