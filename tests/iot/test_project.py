"""Fetching a repository and creating its CodeQL database: address parsing, the order of build attempts, the fall-back. No network, no CodeQL."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import project
import iot_sentinel


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'fw'
        (self.source / 'src').mkdir(parents=True)
        (self.source / 'src/main.c').write_text('int main(void) { return 0; }\n')

    def test_repository_addresses(self):
        self.assertEqual(project.parse_remote('https://github.com/eclipse/paho.mqtt.embedded-c'),
                         ('https://github.com/eclipse/paho.mqtt.embedded-c.git', '', 'paho.mqtt.embedded-c'))
        self.assertEqual(project.parse_remote('https://github.com/o/r/tree/v1.2/')[:2], ('https://github.com/o/r.git', 'v1.2'))
        self.assertEqual(project.parse_remote('https://github.com/o/r.git@abc123')[:2], ('https://github.com/o/r.git', 'abc123'))
        self.assertEqual(project.parse_remote('o/r'), ('https://github.com/o/r.git', '', 'r'))
        self.assertEqual(project.parse_remote('git@example.org:team/fw.git')[2], 'fw')
        for bad in ('ftp://x/y', '--upload-pack=x', 'https://github.com/o/r@--x'):
            with self.assertRaises(project.ProjectError):
                project.parse_remote(bad)
        self.assertTrue(project.is_remote('https://github.com/o/r'))
        self.assertTrue(project.is_remote('o/r', self.root))
        self.assertFalse(project.is_remote('fw/src', self.root))          # an existing local directory wins over the short form
        self.assertFalse(project.is_remote(str(self.source)))

    def build(self, succeed, **options):
        calls = []

        def run(command, timeout):
            how = 'none' if '--build-mode=none' in command else 'command' if '--command' in command else 'autobuild'
            calls.append(how)
            if how in succeed:
                db = Path(command[3])
                db.mkdir(parents=True, exist_ok=True)
                (db / 'codeql-database.yml').write_text('x')
                return 0
            return 1
        return project.build_database('codeql', self.source, self.root / 'db', run=run, **options), calls

    def test_a_real_build_is_tried_first_and_no_build_is_the_fall_back(self):
        self.assertEqual(self.build({'autobuild', 'none'}), ('autobuild', ['autobuild']))
        self.assertEqual(self.build({'none'}), ('none', ['autobuild', 'none']))
        self.assertEqual(self.build({'none'}, command='make'), ('none', ['command', 'none']))
        self.assertEqual(self.build({'command'}, command='make'), ('command', ['command']))
        self.assertEqual(self.build({'none', 'autobuild'}, mode='none'), ('none', ['none']))
        with self.assertRaises(project.ProjectError):
            self.build({'none'}, mode='build')
        with self.assertRaises(project.ProjectError):
            self.build(set())

    def test_a_tree_without_c_sources_is_refused_before_codeql_runs(self):
        (self.source / 'src/main.c').unlink()
        (self.source / 'README.md').write_text('x')
        with self.assertRaises(project.ProjectError):
            self.build({'none'})

    def test_fetch_builds_a_shallow_clone_command_and_refuses_an_existing_directory(self):
        seen = []
        project.fetch('https://github.com/o/r/tree/main', self.root / 'repos/r', lambda command, timeout: seen.append(command) or 0)
        self.assertEqual(seen[0][:2], ['git', 'clone'])
        self.assertIn('--depth', seen[0])
        self.assertEqual(seen[0][seen[0].index('--branch') + 1], 'main')
        self.assertEqual(seen[0][-2:], ['https://github.com/o/r.git', str(self.root / 'repos/r')])
        with self.assertRaises(project.ProjectError):
            project.fetch('https://github.com/o/r', self.source, lambda command, timeout: 0)

    def test_the_analysis_command_switches_the_device_parts_on(self):
        command = iot_sentinel.analysis_command('CWE-122', self.source, self.root / 'db', self.root / 'out', 'm', api_base='http://localhost:1/v1')
        for flag in ('--iot-models', '--model-entries', '--model-fields', '--model-transports', '--barriers', '--memory-sinks'):
            self.assertIn(flag, command)
        constant = iot_sentinel.analysis_command('CWE-798', self.source, self.root / 'db', self.root / 'out', 'm')
        self.assertNotIn('--iot-models', constant)
        self.assertEqual(iot_sentinel.unused_name('my fw!', self.root), 'my-fw')


if __name__ == '__main__':
    unittest.main()
