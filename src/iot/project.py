"""From "a repository" to a CodeQL database: fetch a remote repository, then build the database with as little help as possible.

The order of attempts for the database:
  1. the build command the user gave, when there is one;
  2. CodeQL's own build detection (CMake, configure, make, ...);
  3. no build at all (CodeQL reads the sources directly). This always works for C and C++ sources, also for firmware
     that only cross-compiles, at the price of a less exact database (macros and include paths are guessed).
The mode that produced the database is returned and should be shown with the results."""
import re
import subprocess
from pathlib import Path

REMOTE = re.compile(r'(?:https?://|ssh://|git@)[^\s]+')
GITHUB_PAGE = re.compile(r'(https?://github\.com/[\w.-]+/[\w.-]+?)(?:\.git)?(?:/tree/([^\s?#]+?))?/?(?:[?#].*)?')
SHORTHAND = re.compile(r'[\w.-]+/[\w.-]+')
BUILD_MODES = ('auto', 'build', 'none')
C_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.c++', '.h', '.hh', '.hpp', '.hxx', '.ino'}


class ProjectError(Exception):
    pass


def is_remote(target, base=None):
    """A URL, or the GitHub short form owner/repository when no such local directory exists."""
    target = str(target).strip()
    if re.match(r'(?:https?://|ssh://|git@)', target):
        return True
    return bool(SHORTHAND.fullmatch(target)) and not (Path(base) / target if base else Path(target)).expanduser().exists()


def parse_remote(target):
    """(clone URL, ref or '', directory name). Accepts a GitHub page address (also .../tree/<ref>), URL@ref, a git URL and owner/repository."""
    target = str(target).strip()
    ref = ''
    if SHORTHAND.fullmatch(target):
        target = f'https://github.com/{target}'
    if target.startswith('http') and '@' in target.rsplit('/', 1)[-1]:
        target, ref = target.rsplit('@', 1)
    page = GITHUB_PAGE.fullmatch(target)
    if page:
        url, ref = page.group(1) + '.git', ref or (page.group(2) or '')
    else:
        url = target
    if not REMOTE.fullmatch(url) or (ref and not re.fullmatch(r'[\w./+-]{1,200}', ref)) or ref.startswith('-'):
        raise ProjectError(f'not a repository address: {target}')
    name = re.sub(r'[^A-Za-z0-9._+-]+', '-', url.rstrip('/').rsplit('/', 1)[-1].removesuffix('.git')).strip('-.') or 'repository'
    return url, ref, name


def fetch(target, directory, run=None, timeout=1800):
    """Clone a remote repository into `directory` (shallow, with submodules) and return the path; `directory` must not exist yet."""
    url, ref, _ = parse_remote(target)
    directory = Path(directory)
    if directory.exists():
        raise ProjectError(f'{directory} already exists')
    directory.parent.mkdir(parents=True, exist_ok=True)
    command = ['git', 'clone', '--depth', '1', '--recurse-submodules', '--shallow-submodules']
    if ref:
        command += ['--branch', ref]
    command += ['--', url, str(directory)]
    code = (run or _run)(command, timeout)
    if code != 0 and ref:                      # a commit id is not a branch: fetch that commit alone
        _remove(directory)
        directory.mkdir(parents=True)
        steps = (['git', 'init', '-q', str(directory)], ['git', '-C', str(directory), 'fetch', '--depth', '1', '--', url, ref],
                 ['git', '-C', str(directory), 'checkout', '-q', 'FETCH_HEAD'],
                 ['git', '-C', str(directory), 'submodule', 'update', '--init', '--recursive', '--depth', '1'])
        code = next((c for c in ((run or _run)(step, timeout) for step in steps) if c != 0), 0)
    if code != 0:
        raise ProjectError(f'could not fetch {url}' + (f' at {ref}' if ref else '') + '; see the log')
    return directory


def has_c_sources(source, limit=20000):
    """Whether the tree holds any C or C++ file (looks at no more than `limit` files)."""
    seen = 0
    for path in Path(source).rglob('*'):
        if '.git' in path.parts:
            continue
        if path.suffix.lower() in C_SUFFIXES and path.is_file():
            return True
        seen += 1
        if seen > limit:
            break
    return False


def database_ready(database):
    return (Path(database) / 'codeql-database.yml').is_file()


def build_database(codeql, source, database, mode='auto', command='', threads=4, ram=6144, run=None, timeout=3600, note=None):
    """Create the CodeQL database of `source`; returns how: 'command', 'autobuild' or 'none'.

    mode 'auto' tries a real build first and falls back to reading the sources without building;
    'build' never falls back; 'none' never builds. `run(command, timeout)` returns an exit code; `note(text)` reports progress."""
    if mode not in BUILD_MODES:
        raise ProjectError(f'unknown build mode: {mode}')
    source, database = Path(source), Path(database)
    if not source.is_dir():
        raise ProjectError(f'the source directory does not exist: {source}')
    if not has_c_sources(source):
        raise ProjectError('no C or C++ source files found in the repository')
    run, note = run or _run, note or (lambda text: None)
    database.parent.mkdir(parents=True, exist_ok=True)
    base = [str(codeql), 'database', 'create', str(database), '--language=cpp', '--source-root', str(source), '--overwrite',
            '--threads', str(threads), '--ram', str(ram)]
    attempts = []
    if mode != 'none':
        attempts.append(('command', base + ['--command', command]) if command else ('autobuild', base))
    if mode != 'build':
        attempts.append(('none', base + ['--build-mode=none']))
    for how, full in attempts:
        note({'command': 'building the database with the given build command', 'autobuild': 'building the database (CodeQL detects the build)',
              'none': 'creating the database without building (sources are read directly)'}[how])
        if run(full, timeout) == 0 and database_ready(database):
            return how
        _remove(database)
    raise ProjectError('the CodeQL database could not be created; see the log')


def _run(command, timeout):
    try:
        return subprocess.run([str(c) for c in command], timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        return 124
    except OSError:
        return 127


def _remove(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)
