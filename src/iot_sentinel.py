#!/usr/bin/env python3
"""IoT_Sentinel: one command from a repository to reviewed vulnerability candidates.

    iot_sentinel.py analyze https://github.com/owner/project --model <name> --api-base https://host/v1
    iot_sentinel.py analyze /path/to/firmware --build-command "make -j4"
    iot_sentinel.py compare <earlier analysis> <later analysis>
    iot_sentinel.py gui

`analyze` takes a GitHub address (or any git URL, or owner/repository) or a local directory with C or C++ sources. It fetches
the repository when needed, creates the CodeQL database (a real build when one works, otherwise without building), runs the
analysis for each weakness class and prints where the results are. The same results open in the web interface."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from iot import project  # noqa: E402

CLASSES = {'CWE-122': 'out-of-bounds write', 'CWE-125': 'out-of-bounds read', 'CWE-78': 'command injection', 'CWE-22': 'path traversal',
           'CWE-134': 'format string', 'CWE-798': 'hard-coded credential', 'CWE-321': 'hard-coded key', 'CWE-295': 'certificate check disabled'}
CONSTANT = ('CWE-798', 'CWE-321', 'CWE-295')
DEFAULT_CLASSES = ('CWE-122', 'CWE-78')
NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$')
WORKSPACE = ROOT / '.cache/gui'            # the web interface lists what is stored here under "My analyses"


def find_codeql(given=None):
    for candidate in (given, os.environ.get('CODEQL_PATH'), 'codeql'):
        found = shutil.which(str(Path(candidate).expanduser())) if candidate else None
        if found:
            return found
    return ''


def analysis_command(cwe, source, database, output, model, api_base='', api_extra='', api_key_file=None, threads=4, ram=6144):
    """The detector's command line for one weakness class, with every device-specific part switched on."""
    command = [sys.executable, str(ROOT / 'src/iris_iot.py'), '--cwe', cwe, '--overwrite', '--threads', str(threads), '--ram', str(ram),
               '--timeout', '3000', '--source-root', str(source), '--database', str(database), '--output', str(output),
               '--spec-mode', 'llm', '--model', model]
    if api_base:
        command += ['--api-base', api_base]
    if api_extra:
        command += ['--api-extra', api_extra]
    if api_key_file:
        command += ['--api-key-file', str(api_key_file)]
    if cwe not in CONSTANT:
        command += ['--model-entries', '--model-fields', '--model-transports', '--iot-models', '--barriers']
        if cwe in ('CWE-122', 'CWE-125'):
            command.append('--memory-sinks')
    return command


def count_alerts(sarif):
    try:
        return sum(len(run.get('results', [])) for run in json.loads(Path(sarif).read_text(encoding='utf-8')).get('runs', []))
    except (OSError, ValueError):
        return None


def unused_name(base, workspace):
    base = re.sub(r'[^A-Za-z0-9._+-]+', '-', base).strip('-.')[:80] or 'analysis'
    name, n = base, 1
    while (workspace / 'analyses' / name).exists():
        n += 1
        name = f'{base}-{n}'
    return name


def analyze(args):
    codeql = find_codeql(args.codeql_path)
    if not codeql:
        return fail('CodeQL not found: pass --codeql-path, set CODEQL_PATH, or put codeql on PATH')
    classes = list(CLASSES) if 'all' in args.cwe else list(dict.fromkeys(args.cwe))
    workspace = args.workspace.resolve()
    remote = project.is_remote(args.target)
    try:
        base = project.parse_remote(args.target)[2] if remote else Path(args.target).expanduser().resolve().name
    except project.ProjectError as error:
        return fail(error)
    name = args.name or unused_name(base, workspace)
    if not NAME.fullmatch(name):
        return fail('--name may hold letters, digits and . _ + - only')
    out = workspace / 'analyses' / name
    if out.exists():
        return fail(f'{out} already exists; choose another --name')
    log_path = workspace / 'logs' / f'{name}.log'
    log_path.parent.mkdir(parents=True, exist_ok=True)

    def run(command, timeout):
        with open(log_path, 'a', encoding='utf-8') as log:
            log.write('\n$ ' + ' '.join(str(c) for c in command) + '\n')
            log.flush()
            try:
                return subprocess.run([str(c) for c in command], stdout=log, stderr=subprocess.STDOUT, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                log.write('\n[timed out]\n')
                return 124
            except OSError as error:
                log.write(f'\n[{error}]\n')
                return 127

    def say(text):
        print(f'[{time.strftime("%H:%M:%S")}] {text}', flush=True)

    say(f'analysis "{name}"; log: {log_path}')
    try:
        if remote:
            source = workspace / 'repos' / name
            say(f'fetching {args.target}')
            project.fetch(args.target, source, run)
        else:
            source = Path(args.target).expanduser().resolve()
        if args.database:
            database, how = args.database.expanduser().resolve(), 'given'
            if not project.database_ready(database):
                return fail(f'{database} is not a CodeQL database')
        else:
            database = workspace / 'databases' / name
            how = project.build_database(codeql, source, database, args.build_mode, args.build_command or '', args.threads, args.ram, run,
                                         args.build_timeout, say)
    except project.ProjectError as error:
        return fail(error)
    say({'command': 'database built with the given command', 'autobuild': 'database built (build detected by CodeQL)', 'given': 'using the given database',
         'none': 'database created without building: results are less exact than with a real build'}[how])
    environment = dict(os.environ, CODEQL_PATH=codeql)
    summary = []
    for cwe in classes:
        target = out / cwe / 'barrier/before'
        target.mkdir(parents=True, exist_ok=True)
        say(f'analysing {cwe} ({CLASSES[cwe]})')
        command = analysis_command(cwe, source, database, target, args.model, args.api_base, args.api_extra, args.api_key_file, args.threads, args.ram)
        with open(log_path, 'a', encoding='utf-8') as log:
            log.write(f'\n=== {cwe}\n')
            log.flush()
            code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, env=environment).returncode
        alerts = count_alerts(target / 'results.sarif') if code == 0 else None
        summary.append({'cwe': cwe, 'ok': code == 0, 'alerts': alerts, 'sarif': str(target / 'results.sarif') if alerts is not None else None})
        say(f'  {cwe}: ' + (f'{alerts} alert(s)' if alerts is not None else 'failed, see the log'))
    (out / 'analysis.json').write_text(json.dumps({'name': name, 'target': str(args.target), 'source': str(source), 'database': str(database),
                                                   'database_mode': how, 'model': args.model, 'classes': summary}, indent=2) + '\n', encoding='utf-8')
    print()
    print(f'Results: {out}')
    for row in summary:
        print(f'  {row["cwe"]:8} {CLASSES[row["cwe"]]:28} ' + (f'{row["alerts"]} alert(s)  {row["sarif"]}' if row['ok'] else 'failed'))
    print(f'Read the paths in the web interface: python3 {Path(__file__).name} gui   (then open "{name}" under My analyses)')
    print('Every alert is a candidate: whether the input is attacker-controlled and the bound is really missing needs review.')
    return 0 if any(row['ok'] for row in summary) else 1


def alert_list(directory):
    """The alerts of one results directory as (key, where): the key names an alert by the text of its sink and source lines,
    so that it stays the same when lines move between two versions."""
    directory = Path(directory)
    sarif = directory if directory.is_file() else directory / 'results.sarif'
    directory = sarif.parent
    try:
        runs = json.loads(sarif.read_text(encoding='utf-8')).get('runs', [])
    except (OSError, ValueError):
        return None
    try:
        root = Path(json.loads((directory / 'results.json').read_text(encoding='utf-8')).get('source_root') or '')
    except (OSError, ValueError):
        root = Path('')
    cache = {}

    def text(location):
        physical = location.get('physicalLocation') or {}
        file = (physical.get('artifactLocation') or {}).get('uri', '')
        line = (physical.get('region') or {}).get('startLine', 0)
        if file not in cache:
            try:
                cache[file] = (root / file).read_text(encoding='utf-8', errors='replace').splitlines() if str(root) not in ('', '.') else None
            except OSError:
                cache[file] = None
        lines = cache[file]
        return file, line, (' '.join(lines[line - 1].split()) if lines and 0 < line <= len(lines) else None)
    alerts = []
    for run in runs:
        for result in run.get('results', []):
            sink = text(result['locations'][0])
            steps = [step['location'] for flow in result.get('codeFlows', [])[:1] for thread in flow['threadFlows'][:1] for step in thread['locations']]
            source = text(steps[0]) if steps else ('', 0, '')
            # Without the source tree: the hash CodeQL computes from the lines around the sink, and the expression of the source step.
            sink_key = sink[2] or (result.get('partialFingerprints') or {}).get('primaryLocationLineHash', f'line {sink[1]}').split(':')[0]
            source_key = source[2] if source[2] is not None else (steps[0].get('message') or {}).get('text', '')
            alerts.append(((sink[0], sink_key, source[0], source_key), f'{sink[0]}:{sink[1]}' + (f'  (source {source[0]}:{source[1]})' if steps else '')))
    return alerts


def result_directories(path):
    """{class: results directory} for an analysis directory, or {'': path} for one results directory."""
    path = Path(path)
    if path.is_file() or (path / 'results.sarif').is_file():
        return {'': path}
    return {child.name: child / 'barrier/before' for child in sorted(path.iterdir()) if (child / 'barrier/before/results.sarif').is_file()} if path.is_dir() else {}


def compare_results(old, new):
    """{class: counts and positions} for two {class: results directory} maps: which alerts the newer one removed, kept and added."""
    report = {}
    for name in sorted(set(old) & set(new)):
        before, after = alert_list(old[name]), alert_list(new[name])
        if before is None or after is None:
            continue
        left = list(after)
        gone, kept = [], []
        for key, where in before:
            match = next((i for i, (k, _) in enumerate(left) if k == key), None)
            if match is None:
                gone.append(where)
            else:
                kept.append(left.pop(match)[1])
        report[name or 'results'] = {'alerts_old': len(before), 'alerts_new': len(after), 'gone': gone, 'new': [where for _, where in left], 'kept': len(kept)}
    return report


def compare(args):
    """Which alerts a newer version of the code removed, kept and added."""
    def locate(given):
        path = Path(given).expanduser()
        return path if path.exists() else args.workspace.resolve() / 'analyses' / given
    old, new = result_directories(locate(args.old)), result_directories(locate(args.new))
    if not old or not new:
        return fail('each side must be an analysis (a name or its directory), a directory with results.sarif, or a SARIF file')
    report = compare_results(old, new)
    added = sum(len(entry['new']) for entry in report.values())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, entry in report.items():
            print(f'{name}: {entry["alerts_old"]} alert(s) before, {entry["alerts_new"]} after; {len(entry["gone"])} gone, {len(entry["new"])} new, {entry["kept"]} unchanged')
            for label in ('gone', 'new'):
                for where in entry[label]:
                    print(f'  {label:4} {where}')
    return 1 if args.fail_on_new and added else 0


def fail(message):
    print(f'error: {message}', file=sys.stderr)
    return 2


def main(argv=None):
    parser = argparse.ArgumentParser(prog='iot_sentinel.py', description='IoT_Sentinel: vulnerability candidates in C and C++ IoT device software')
    commands = parser.add_subparsers(dest='command', required=True)
    a = commands.add_parser('analyze', help='analyse a GitHub repository or a local directory')
    a.add_argument('target', help='https://github.com/owner/project (optionally .../tree/<ref> or URL@ref), owner/project, any git URL, or a local directory')
    a.add_argument('--cwe', nargs='+', default=list(DEFAULT_CLASSES), choices=[*CLASSES, 'all'], metavar='CWE',
                   help=f'weakness classes ({", ".join(CLASSES)}, or all); default: {" ".join(DEFAULT_CLASSES)}')
    a.add_argument('--model', default='deepseek-flash', help='model name as the API expects it')
    a.add_argument('--api-base', default='', help='base URL of any OpenAI-compatible API, for example https://host/v1 or http://localhost:11434/v1')
    a.add_argument('--api-key-file', type=Path, help='file with the API key; alternatively set IOT_LLM_API_KEY')
    a.add_argument('--api-extra', default='', help='JSON object merged into every model request (a provider-specific switch)')
    a.add_argument('--build-command', help='command that builds the project, for an exact database, for example "make -j4"')
    a.add_argument('--build-mode', choices=project.BUILD_MODES, default='auto',
                   help='auto: try a real build, fall back to no build (default); build: never fall back; none: read the sources without building')
    a.add_argument('--build-timeout', type=int, default=3600, help='maximum seconds for one attempt to create the database')
    a.add_argument('--database', type=Path, help='an existing CodeQL database of the repository; nothing is built')
    a.add_argument('--name', help='name of this analysis (default: the repository name)')
    a.add_argument('--workspace', type=Path, default=WORKSPACE, help='where repositories, databases and results are kept')
    a.add_argument('--codeql-path', help='the codeql executable (default: CODEQL_PATH, then PATH)')
    a.add_argument('--threads', type=int, default=4)
    a.add_argument('--ram', type=int, default=6144, help='CodeQL memory limit in MB')
    a.set_defaults(run=analyze)
    c = commands.add_parser('compare', help='alerts removed, kept and added between two analyses of the same project (two versions)')
    c.add_argument('old', help='the earlier analysis: its name, its directory, a directory with results.sarif, or a SARIF file')
    c.add_argument('new', help='the later analysis')
    c.add_argument('--workspace', type=Path, default=WORKSPACE)
    c.add_argument('--json', action='store_true')
    c.add_argument('--fail-on-new', action='store_true', help='exit with status 1 when the later version has an alert the earlier one did not (for CI)')
    c.set_defaults(run=compare)
    g = commands.add_parser('gui', help='start the local web interface', add_help=False)
    g.set_defaults(run=None)
    args, rest = parser.parse_known_args(argv)
    if args.command == 'gui':
        import iot_gui
        sys.argv = ['iot_sentinel.py gui', *rest]
        return iot_gui.main()
    if rest:
        parser.error('unrecognized arguments: ' + ' '.join(rest))
    return args.run(args)


if __name__ == '__main__':
    sys.exit(main())
