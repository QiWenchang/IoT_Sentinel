"""Verify tracked project files in a CodeQL database source archive."""
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import subprocess
from zipfile import BadZipFile, ZipFile

MAX_FILE = 2_000_000
MAX_TOTAL = 100_000_000
MAX_FILES = 5000
COMMIT = re.compile(r'^[0-9a-f]{40}$')


def _git(root, *arguments):
    return subprocess.run(['git', '-C', str(root), *arguments], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30).stdout


def verify_source_snapshot(source_root, database, expected_commit):
    """Verify Git commit, archived bytes, worktree bytes and tracked blobs.

    Only files under the exact source root present in src.zip are checked. A
    match does not establish build coverage, compiler flags or SARIF origin.
    Generated or untracked archived project files fail closed.
    """
    report = {'status': 'unverified', 'expected_commit': expected_commit,
              'actual_commit': None, 'archive_sha256': None, 'files_checked': 0,
              'untracked_archived_files': [],
              'coverage': 'Only archived project files are checked; source and build coverage are not established.',
              'errors': []}
    if not isinstance(expected_commit, str) or not COMMIT.fullmatch(expected_commit):
        report['errors'].append('A full 40-character lowercase Git commit is required.')
        return report
    try:
        root = Path(source_root).resolve(strict=True)
        db = Path(database).resolve(strict=True)
        if not root.is_dir() or not db.is_dir():
            raise ValueError('Source root and database must be directories.')
        top = Path(_git(root, 'rev-parse', '--show-toplevel').decode('utf-8').strip()).resolve(strict=True)
        if top != root:
            raise ValueError('Source root must be the Git checkout root.')
        actual = _git(root, 'rev-parse', 'HEAD').decode('ascii').strip()
        report['actual_commit'] = actual
        if actual != expected_commit:
            raise ValueError('Current checkout commit does not match the expected commit.')
        archive = db / 'src.zip'
        digest = sha256()
        with archive.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        report['archive_sha256'] = digest.hexdigest()
        prefix = root.as_posix().lstrip('/') + '/'
        with ZipFile(archive) as zipped:
            infos = [info for info in zipped.infolist() if info.filename.startswith(prefix) and not info.is_dir()]
            if not infos:
                raise ValueError('Archive has no files under this exact source root; a relocated database is unverified.')
            if len(infos) > MAX_FILES or sum(info.file_size for info in infos) > MAX_TOTAL:
                raise ValueError('Archived source exceeds verification limits.')
            names = set()
            for info in infos:
                rel = info.filename[len(prefix):]
                pure = PurePosixPath(rel)
                if (not rel or pure.is_absolute() or any(part in ('', '.', '..') for part in rel.split('/'))
                        or rel in names or info.file_size > MAX_FILE):
                    raise ValueError('Archive has unsafe, duplicate or oversized source entries.')
                names.add(rel)
                local = (root / rel).resolve(strict=True)
                if not local.is_relative_to(root) or not local.is_file() or local.stat().st_size > MAX_FILE:
                    raise ValueError('Archived source escapes the checkout or is not a bounded file.')
                archived = zipped.read(info)
                if local.read_bytes() != archived:
                    raise ValueError(f'Worktree source differs from the database snapshot: {rel}')
                try:
                    blob_size = int(_git(root, 'cat-file', '-s', f'{expected_commit}:{rel}').decode('ascii').strip())
                    if blob_size != len(archived) or blob_size > MAX_FILE:
                        raise ValueError(f'Database source differs from the Git commit: {rel}')
                    blob = _git(root, 'cat-file', 'blob', f'{expected_commit}:{rel}')
                except subprocess.CalledProcessError:
                    report['untracked_archived_files'].append(rel)
                    continue
                if blob != archived:
                    raise ValueError(f'Database source differs from the Git commit: {rel}')
                report['files_checked'] += 1
        if report['untracked_archived_files']:
            report['errors'].append('Archived source is not a tracked Git blob at the expected commit: ' + ', '.join(report['untracked_archived_files'][:10]))
        else:
            report['status'] = 'verified'
    except (OSError, ValueError, subprocess.SubprocessError, UnicodeError, BadZipFile) as exc:
        report['status'] = 'unverified'
        report['errors'].append(str(exc))
    return report
