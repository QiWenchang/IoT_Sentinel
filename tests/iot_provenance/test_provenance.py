import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.provenance import verify_source_snapshot


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'source'
        self.root.mkdir()
        self.db = Path(self.temp.name) / 'db'
        self.db.mkdir()
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        (self.root / 'main.c').write_text('int main(void) { return 0; }\n')
        subprocess.run(['git', '-C', str(self.root), 'add', 'main.c'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                        'commit', '-q', '-m', 'fixture'], check=True)
        self.commit = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()
        self.make_archive()

    def make_archive(self, *, content=None, extra=None):
        name = (self.root / 'main.c').as_posix().lstrip('/')
        with ZipFile(self.db / 'src.zip', 'w') as archive:
            archive.writestr(name, content if content is not None else (self.root / 'main.c').read_bytes())
            if extra:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    archive.writestr(*extra)

    def verify(self):
        return verify_source_snapshot(self.root, self.db, self.commit)

    def test_matches_commit_worktree_and_archive(self):
        report = self.verify()
        self.assertEqual(report['status'], 'verified')
        self.assertEqual(report['files_checked'], 1)
        self.assertEqual(len(report['archive_sha256']), 64)
        self.assertIn('coverage are not established', report['coverage'])

    def test_wrong_revision_or_modified_worktree_is_unverified(self):
        self.assertEqual(verify_source_snapshot(self.root, self.db, '0' * 40)['status'], 'unverified')
        (self.root / 'main.c').write_text('changed\n')
        report = self.verify()
        self.assertEqual(report['status'], 'unverified')
        self.assertIn('differs from the database', report['errors'][0])

    def test_matching_modified_archive_and_worktree_still_rejects_wrong_git_blob(self):
        (self.root / 'main.c').write_text('changed\n')
        self.make_archive()
        self.assertIn('differs from the Git commit', self.verify()['errors'][0])

    def test_untracked_archived_file_and_duplicate_are_rejected(self):
        generated = self.root / 'generated.h'
        generated.write_text('generated\n')
        name = generated.as_posix().lstrip('/')
        self.make_archive(extra=(name, generated.read_bytes()))
        self.assertIn('not a tracked Git blob', self.verify()['errors'][0])
        name = (self.root / 'main.c').as_posix().lstrip('/')
        self.make_archive(extra=(name, b'duplicate'))
        self.assertIn('duplicate', self.verify()['errors'][0])

    def test_bad_or_relocated_archive_fails_closed(self):
        with ZipFile(self.db / 'src.zip', 'w') as archive:
            archive.writestr('different/root/main.c', 'int main(void) {}\n')
        self.assertIn('relocated', self.verify()['errors'][0])
        (self.db / 'src.zip').write_bytes(b'not a zip')
        self.assertEqual(self.verify()['status'], 'unverified')


if __name__ == '__main__':
    unittest.main()
