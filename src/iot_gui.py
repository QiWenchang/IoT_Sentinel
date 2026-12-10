#!/usr/bin/env python3
"""Local web interface for IoT_Sentinel: browse recorded runs, read attack paths, start an analysis.

    python3 src/iot_gui.py            # then open http://127.0.0.1:8765

Only the Python standard library is used. The server listens on the loopback interface. An API key typed
into the page is handed to the analysis process through its environment; it is never written to disk or
to a log. Requests that start work must carry the token the page was served with, so another web page
open in the same browser cannot start a build.
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from iot import project  # noqa: E402

NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$')
CLASSES = {'CWE-122': '内存越界写', 'CWE-125': '内存越界读', 'CWE-78': '命令注入', 'CWE-22': '路径遍历',
           'CWE-134': '格式化字符串', 'CWE-798': '硬编码凭据', 'CWE-321': '硬编码密钥', 'CWE-295': '证书校验被关闭'}
GROUP = {'CWE-120': '内存写', 'CWE-121': '内存写', 'CWE-122': '内存写', 'CWE-787': '内存写', 'CWE-125': '内存读',
         'CWE-78': '命令注入', 'CWE-22': '路径遍历', 'CWE-134': '格式化字符串',
         'CWE-295': '常量类', 'CWE-321': '常量类', 'CWE-798': '常量类'}
CONSTANT = ('CWE-798', 'CWE-321', 'CWE-295')
TOKEN = secrets.token_urlsafe(24)
settings = {}
jobs = {}
jobs_lock = threading.Lock()
_cache = {}


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


def run_roots():
    """Every directory that holds runs: recorded results first, then analyses started from this page."""
    return [('recorded', settings['results']), ('mine', settings['workspace'] / 'analyses')]


def run_dir(run):
    if not NAME.fullmatch(run):
        return None
    for _, root in run_roots():
        if (root / run).is_dir():
            return root / run
    return None


def sarif_of(run, case, version):
    directory = run_dir(run)
    if directory is None or not NAME.fullmatch(case) or version not in ('before', 'after'):
        return None
    return directory / case / 'barrier' / version


def sarif_file(snapshot):
    """The SARIF file of a snapshot: the file itself (CodeQL baseline) or results.sarif in the tool's results directory."""
    return snapshot if snapshot.suffix == '.sarif' else snapshot / 'results.sarif'


def load_results(directory):
    """Results of one snapshot, cached by file time. None when the snapshot was not analysed."""
    path = sarif_file(directory)
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        return None
    hit = _cache.get(str(path))
    if hit and hit[0] == stamp:
        return hit[1]
    data = read_json(path, {})
    results = [r for run in data.get('runs', []) for r in run.get('results', [])]
    if len(_cache) > 400:
        _cache.clear()
    _cache[str(path)] = (stamp, results)
    return results


def place(location):
    physical = (location or {}).get('physicalLocation') or {}
    region = physical.get('region') or {}
    return {'file': (physical.get('artifactLocation') or {}).get('uri', ''), 'line': region.get('startLine', 0),
            'column': region.get('startColumn', 0), 'end_column': region.get('endColumn', 0)}


def inside(spot, regions):
    return any(spot['file'].endswith(r['file']) and r['start_line'] <= spot['line'] <= r['end_line'] for r in regions or [])


def flows_of(result):
    flows = [[step['location'] for step in thread['locations']] for flow in result.get('codeFlows', [])
             for thread in flow.get('threadFlows', [])]
    return flows or [result.get('locations', [])]


def count(results, regions):
    paths = hit = found = 0
    for result in results or []:
        at = inside(place(result['locations'][0]), regions)
        found += at
        for flow in flows_of(result):
            paths += 1
            hit += at or any(inside(place(step), regions) for step in flow)
    return paths, hit, found


def benchmark_case(case):
    return read_json(settings['benchmark'] / case / 'case.json') if NAME.fullmatch(case) else None


def case_row(directory, case):
    meta = benchmark_case(case) or {}
    regions = (meta.get('label') or {}).get('regions') or {}
    before, after = load_results(directory / case / 'barrier/before'), load_results(directory / case / 'barrier/after')
    row = {'case': case, 'project': meta.get('project', ''), 'cwe': meta.get('cwe', ''), 'labelled': bool(regions),
           'advisory': (meta.get('advisory_ids') or [''])[0], 'ran': before is not None, 'ran_after': after is not None,
           'alerts': len(before or []), 'alerts_after': len(after or [])}
    if not row['cwe']:
        row['cwe'] = (read_json(directory / case / 'barrier/before/results.json') or {}).get('cwe', '')
    row['group'] = GROUP.get(row['cwe'], '')
    if regions:
        _, hit, found = count(before, regions.get('before'))
        _, hit_after, _ = count(after, regions.get('after') or regions.get('before'))
        row.update({'detected': hit > 0, 'in_function': found > 0, 'apart': hit > 0 and after is not None and hit_after == 0})
    return row


def list_runs():
    runs = []
    for kind, root in run_roots():
        if not root.is_dir():
            continue
        for directory in sorted(root.iterdir()):
            if not directory.is_dir() or not NAME.fullmatch(directory.name):
                continue
            cases = [c.name for c in directory.iterdir() if (c / 'barrier/before/results.sarif').is_file()]
            if not cases:
                continue
            records = [r for f in directory.glob('summary-*.json') for r in (read_json(f) or []) if isinstance(r, dict)]
            model = next((r['model'] for r in records if r.get('model')), '')
            if not model:
                labelling = read_json(directory / cases[0] / 'barrier/before/entry-labelling.json') or {}
                model = labelling.get('model', '')
            runs.append({'run': directory.name, 'kind': kind, 'cases': len(cases), 'model': model,
                         **{k: (read_json(directory / 'analysis.json') or {}).get(k, '') for k in ('source', 'database_mode')},
                         'tokens': sum(r.get('tokens') or 0 for r in records),
                         'cost': round(sum(r.get('spent_case') or 0 for r in records), 4),
                         'modified': int(directory.stat().st_mtime)})
    runs.sort(key=lambda r: (r['kind'] != 'mine', -r['modified']))
    return runs


def run_table(run):
    directory = run_dir(run)
    if directory is None:
        return None
    cases = sorted(c.name for c in directory.iterdir() if (c / 'barrier/before/results.sarif').is_file() and NAME.fullmatch(c.name))
    records = {r['case']: r for f in directory.glob('summary-*.json') for r in (read_json(f) or []) if isinstance(r, dict) and 'case' in r}
    rows = []
    for case in cases:
        row = case_row(directory, case)
        record = records.get(case, {})
        row.update({'tokens': record.get('tokens'), 'cost': record.get('spent_case'), 'seconds': record.get('seconds')})
        rows.append(row)
    return {'run': run, 'rows': rows}


# The methods of the recorded benchmark results: key in results.json, name, and the run directory that holds its paths when it is on this machine.
METHODS = (('codeql', 'CodeQL 自带安全规则', ''), ('deepseek', 'IoT_Sentinel + DeepSeek Flash', 'cmp-deepseek'),
           ('claude-haiku-5.5', 'IoT_Sentinel + Claude Haiku 5.5', 'cmp-haiku55'), ('gpt-6-luna', 'IoT_Sentinel + GPT-6 Luna', 'cmp-luna6'))


BASELINE = 'runs/native/sarif'       # where `iot_bench.py run --method native` writes the CodeQL baseline: <case>-<version>.sarif


def method_snapshot(key, case, version):
    """Where a benchmark method keeps its results of one version of a case. The place need not exist on this machine."""
    runs = {method: run for method, _, run in METHODS}
    if key not in runs or not NAME.fullmatch(case) or version not in ('before', 'after'):
        return None
    if not runs[key]:
        return settings['results'] / BASELINE / f'{case}-{version}.sarif'
    return settings['results'] / runs[key] / case / 'barrier' / version


def benchmark():
    """The recorded results on the benchmark cases, as they come with the repository, and the detailed runs this machine has."""
    recorded = read_json(settings['benchmark'].parent / 'results/results.json') or {}
    methods = [{'key': key, 'title': title, 'run': run if run and (settings['results'] / run).is_dir() else ''}
               for key, title, run in METHODS if any(key in entry for entry in recorded.values())]
    rows = []
    for case in sorted(recorded):
        entry, meta = recorded[case], benchmark_case(case) or {}
        row = {'case': case, 'project': meta.get('project') or entry.get('project', ''), 'cwe': entry.get('cwe', ''),
               'group': GROUP.get(entry.get('cwe', ''), ''), 'advisory': (meta.get('advisory_ids') or [''])[0], 'results': {}}
        for method in methods:
            result = entry.get(method['key']) or {}
            row['results'][method['key']] = {k: result.get(k) for k in ('detected', 'in_function', 'apart', 'alerts', 'alerts_after')}
            row['results'][method['key']]['paths'] = sarif_file(method_snapshot(method['key'], case, 'before')).is_file()
        rows.append(row)
    return {'methods': methods, 'rows': rows, 'runs': [run for run in list_runs() if run['kind'] == 'recorded']}


def selections(directory):
    """What the model selected for this snapshot, in the shape the page lists."""
    out = {}
    specs = read_json(directory / 'specifications.json') or []
    out['library'] = [{'role': s.get('role'), 'function': s.get('function'),
                       'argument': (s.get('access') or {}).get('index'), 'evidence': '; '.join(s.get('evidence') or [])[:300]}
                      for s in specs if isinstance(s, dict)]
    out['entries'] = [{'function': e.get('function'), 'file': e.get('file'), 'parameter': e.get('parameter'), 'role': e.get('role'),
                       'surface': e.get('surface'), 'evidence': (e.get('evidence') or '')[:300]}
                      for e in read_json(directory / 'entry-specifications.json') or [] if isinstance(e, dict)]
    out['fields'] = [{'struct': f.get('struct'), 'field': f.get('field'), 'surface': f.get('surface'), 'evidence': (f.get('evidence') or '')[:300]}
                     for f in read_json(directory / 'field-specifications.json') or [] if isinstance(f, dict)]
    out['transports'] = [{'struct': t.get('struct'), 'field': t.get('field'), 'surface': t.get('surface'), 'evidence': (t.get('evidence') or '')[:300]}
                         for t in read_json(directory / 'transport-specifications.json') or [] if isinstance(t, dict)]
    out['constants'] = [{'id': c.get('id'), 'category': c.get('category'), 'evidence': str(c.get('evidence') or '')[:300]}
                        for c in read_json(directory / 'constant-specifications.json') or [] if isinstance(c, dict)]
    return out


SURFACE = re.compile(r'Attack surface: ([^;\n]+);')


def other(version):
    return 'after' if version == 'before' else 'before'


def case_detail(run, case, version):
    directory = sarif_of(run, case, version)
    if directory is None:
        return None
    return {'run': run, **snapshot_detail(directory, case, version),
            'other_version': sarif_file(sarif_of(run, case, other(version))).is_file()}


def method_detail(key, case, version):
    """One benchmark case as one method reported it. Without that method's output on this machine, only the case description."""
    directory = method_snapshot(key, case, version)
    if directory is None or benchmark_case(case) is None:
        return None
    return {'method': key, **snapshot_detail(directory, case, version),
            'other_version': sarif_file(method_snapshot(key, case, other(version))).is_file()}


def snapshot_detail(directory, case, version):
    meta = benchmark_case(case) or {}
    regions = ((meta.get('label') or {}).get('regions') or {})
    region = regions.get(version) or (regions.get('before') if version == 'after' else None)
    results = load_results(directory)
    info = read_json(directory / 'results.json') or {}
    alerts = []
    for index, result in enumerate(results or []):
        spot = place(result['locations'][0])
        flows = flows_of(result)
        text = result.get('message', {}).get('text', '')
        surfaces = sorted({s.strip() for found in SURFACE.findall(text) for s in found.split(',')})
        first = place(flows[0][0]) if flows and flows[0] else spot
        alerts.append({'index': index, **spot, 'paths': len(flows), 'surfaces': surfaces, 'rule': result.get('ruleId', ''),
                       'message': text.split('\n')[0].split(' Attack surface:')[0][:300],
                       'source': first, 'in_label': inside(spot, region),
                       'through_label': inside(spot, region) or any(inside(place(s), region) for f in flows for s in f)})
    alerts.sort(key=lambda a: (not a['in_label'], not a['through_label'], a['file'], a['line']))
    surfaces = read_json(directory / 'attack-surface.json') or {}
    return {'case': case, 'version': version, 'analysed': results is not None,
            'meta': {k: meta.get(k) for k in ('project', 'cwe', 'advisory_ids', 'advisory_urls', 'repo_url', 'versions') if k in meta},
            'label': region or [], 'cwe': info.get('cwe') or meta.get('cwe', ''), 'status': info.get('status', ''),
            'alerts': alerts, 'selections': selections(directory),
            'surfaces': {k: {'position': v.get('position'), 'title': v.get('title'), 'sources': len(v.get('sources') or [])}
                         for k, v in surfaces.items() if isinstance(v, dict)}}


def source_root(directory):
    root = (read_json(directory / 'results.json') or {}).get('source_root')
    if not root and directory.suffix == '.sarif':       # the baseline records no source directory; the benchmark's sources lie at the default place
        case, _, version = directory.stem.rpartition('-')
        root = settings['results'] / 'src' / case / version
    return Path(root) if root and Path(root).is_dir() else None


def snippet(root, file, line, around=3):
    """Lines around ``line`` of a file below the source root; nothing outside the root is read."""
    if root is None:
        return None
    try:
        path = (root / file).resolve()
        path.relative_to(root.resolve())
        lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
    except (OSError, ValueError):
        return None
    start = max(1, line - around)
    return [{'n': n, 'text': lines[n - 1][:400]} for n in range(start, min(len(lines), line + around) + 1)]


def alert_paths(run, case, version, index):
    return paths_of(sarif_of(run, case, version), case, version, index)


def paths_of(directory, case, version, index):
    """The steps of every path of one alert, with the source lines when the source directory is still there."""
    results = load_results(directory) if directory else None
    if not results or not 0 <= index < len(results):
        return None
    meta = benchmark_case(case) or {}
    regions = ((meta.get('label') or {}).get('regions') or {})
    region = regions.get(version) or (regions.get('before') if version == 'after' else None)
    root = source_root(directory)
    result = results[index]
    paths = []
    for flow in flows_of(result)[:8]:
        steps, previous = [], None
        for step in flow:
            spot = place(step)
            key = (spot['file'], spot['line'])
            note = ((step.get('message') or {}).get('text') or '')[:120]
            if key == previous:            # several nodes on one line: keep the line once, collect the notes
                if note and note not in steps[-1]['notes']:
                    steps[-1]['notes'].append(note)
                continue
            previous = key
            steps.append({**spot, 'notes': [note] if note else [], 'in_label': inside(spot, region),
                          'code': snippet(root, spot['file'], spot['line'], 1)})
        paths.append(steps)
    sink = place(result['locations'][0])
    return {'sink': {**sink, 'code': snippet(root, sink['file'], sink['line'], 4)}, 'paths': paths,
            'message': result.get('message', {}).get('text', '').split('\n')[0], 'source_available': root is not None}


# ---- analyses started from the page -------------------------------------------------------------

def compare_runs(old, new):
    """What changed between two analyses started from this page: per weakness class, the alerts that are gone, new and unchanged."""
    import iot_sentinel
    mine = settings['workspace'] / 'analyses'
    if not NAME.fullmatch(old) or not NAME.fullmatch(new) or old == new or not (mine / old).is_dir() or not (mine / new).is_dir():
        return None
    report = iot_sentinel.compare_results(iot_sentinel.result_directories(mine / old), iot_sentinel.result_directories(mine / new))
    return {'old': old, 'new': new, 'classes': [{'cwe': name, 'title': CLASSES.get(name, ''), **entry} for name, entry in report.items()]}


def open_browser(url):
    """Open the page where a desktop browser can be expected; never a text browser in this terminal."""
    try:
        if hasattr(os, 'uname') and 'microsoft' in os.uname().release.lower():        # Windows Subsystem for Linux
            launcher = shutil.which('wslview') or shutil.which('explorer.exe') or '/mnt/c/Windows/explorer.exe'
            if Path(launcher).is_file():
                subprocess.Popen([launcher, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform in ('win32', 'darwin') or os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'):
            import webbrowser
            webbrowser.open(url)
    except Exception:        # the address is printed either way
        pass


def codeql(given=''):
    """The CodeQL executable: the one given, then --codeql-path, then CODEQL_PATH, then PATH; '' when none runs."""
    for candidate in (given, settings.get('codeql'), os.environ.get('CODEQL_PATH'), 'codeql'):
        found = shutil.which(str(Path(candidate).expanduser())) if candidate else None
        if found:
            return found
    return ''


def job_public(job):
    return {k: job[k] for k in ('id', 'name', 'state', 'stage', 'started', 'finished', 'classes', 'model', 'error', 'done', 'database_mode')}


def log_tail(job, size=6000):
    try:
        with open(job['log'], 'rb') as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - size))
            return stream.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def run_job(job, key, build_command):
    env = dict(os.environ)
    env['CODEQL_PATH'] = job['codeql']
    if key:
        env['IOT_LLM_API_KEY'] = key
    out = settings['workspace'] / 'analyses' / job['name']

    def step(stage, heading, command, cwd=None):
        job['stage'] = stage                  # shown on the page (translated there); the log keeps one language
        with open(job['log'], 'a', encoding='utf-8') as log:
            log.write(f'\n=== {heading}\n')
            log.flush()
            return subprocess.run([str(c) for c in command], stdout=log, stderr=subprocess.STDOUT, env=env, cwd=cwd).returncode
    def run(command, timeout):
        with open(job['log'], 'a', encoding='utf-8') as log:
            log.write('\n$ ' + ' '.join(str(c) for c in command) + '\n')
            log.flush()
            try:
                return subprocess.run([str(c) for c in command], stdout=log, stderr=subprocess.STDOUT, env=env, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                return 124
            except OSError:
                return 127

    def note(text):
        with open(job['log'], 'a', encoding='utf-8') as log:
            log.write(f'\n=== {text}\n')
    try:
        if job['remote']:
            job['stage'] = '获取仓库'
            note('fetching ' + job['source'])
            job['source'] = str(project.fetch(job['source'], settings['workspace'] / 'repos' / job['name'], run))
        database = Path(job['database']) if job['database'] else settings['workspace'] / 'databases' / job['name']
        if job['database']:
            job['database_mode'] = 'given'
        else:
            job['stage'] = '构建 CodeQL 数据库'
            job['database_mode'] = project.build_database(job['codeql'], job['source'], database, job['build_mode'], build_command, 4, 6144, run, 3600, note)
        out.mkdir(parents=True, exist_ok=True)
        (out / 'analysis.json').write_text(json.dumps({'name': job['name'], 'source': job['source'], 'database': str(database),
                                                       'database_mode': job['database_mode'], 'model': job['model']}, indent=2) + '\n', encoding='utf-8')
        for cwe in job['classes']:
            target = out / cwe / 'barrier/before'
            target.mkdir(parents=True, exist_ok=True)
            command = [sys.executable, ROOT / 'src/iris_iot.py', '--cwe', cwe, '--overwrite', '--threads', '4', '--ram', '6144',
                       '--timeout', '3000', '--source-root', job['source'], '--database', database, '--output', target,
                       '--spec-mode', 'llm', '--model', job['model']]
            if job['api_base']:
                command += ['--api-base', job['api_base']]
            if job['api_extra']:
                command += ['--api-extra', job['api_extra']]
            if cwe not in CONSTANT:
                command += ['--model-entries', '--model-fields', '--model-transports', '--iot-models', '--barriers']
                if cwe in ('CWE-122', 'CWE-125'):
                    command.append('--memory-sinks')
            code = step(f'分析 {cwe}（{CLASSES[cwe]}）', f'analysing {cwe}', command)
            job['done'].append({'cwe': cwe, 'ok': code == 0})
        job['state'] = 'finished' if any(d['ok'] for d in job['done']) else 'failed'
        if job['state'] == 'failed':
            job['error'] = '所有类别的分析都失败了，见日志'
    except project.ProjectError as exc:
        job['state'], job['error'] = 'failed', {'no C or C++ source files found in the repository': '仓库里没有 C 或 C++ 源文件'}.get(str(exc), '仓库获取或数据库构建失败，见日志')
    except Exception as exc:        # the page shows the reason; the log has the detail
        job['state'], job['error'] = 'failed', str(exc)[:500]
    job['finished'] = int(time.time())
    job['stage'] = ''


def start_job(body):
    name = str(body.get('name') or '').strip()
    target = str(body.get('source') or '').strip()
    remote = project.is_remote(target)
    source = Path(target).expanduser()
    build_mode = str(body.get('build_mode') or 'auto')
    database = str(body.get('database') or '').strip()
    classes = [c for c in body.get('classes') or [] if c in CLASSES]
    model = str(body.get('model') or '').strip()
    api_base = str(body.get('api_base') or '').strip()
    api_extra = str(body.get('api_extra') or '').strip()
    if not NAME.fullmatch(name):
        return None, '名称只能用字母、数字和 . _ + -，最长 100 个字符'
    if remote:
        try:
            project.parse_remote(target)
        except project.ProjectError:
            return None, '仓库地址不合法'
    elif not target or not source.is_dir():
        return None, '仓库目录不存在'
    if build_mode not in project.BUILD_MODES:
        return None, '构建方式不合法'
    if database and not (Path(database).expanduser() / 'codeql-database.yml').is_file():
        return None, '数据库目录里没有 codeql-database.yml'
    if not classes:
        return None, '至少选择一个弱点类别'
    if not model or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}', model):
        return None, '模型名不合法'
    if api_base and not re.fullmatch(r'https?://[^\s?#]+', api_base):
        return None, 'API 地址必须是 http(s) 地址'
    if api_extra:
        try:
            if not isinstance(json.loads(api_extra), dict):
                raise ValueError
        except ValueError:
            return None, '附加请求字段必须是一个 JSON 对象'
    tool = codeql(str(body.get('codeql_path') or '').strip())
    if not tool:
        return None, '找不到 CodeQL：在表单里填 codeql 可执行文件的路径，或启动本程序时加 --codeql-path'
    with jobs_lock:
        if any(j['state'] == 'running' for j in jobs.values()):
            return None, '已有一个分析在运行；这台机器一次只跑一个'
        if (settings['workspace'] / 'analyses' / name).exists() or name in jobs:
            return None, '这个名称已经用过，换一个'
        (settings['workspace'] / 'logs').mkdir(parents=True, exist_ok=True)
        job = {'id': name, 'name': name, 'state': 'running', 'stage': '排队', 'started': int(time.time()), 'finished': None,
               'classes': classes, 'model': model, 'api_base': api_base, 'api_extra': api_extra, 'source': target if remote else str(source.resolve()), 'remote': remote,
               'build_mode': build_mode, 'database_mode': '',
               'database': str(Path(database).expanduser().resolve()) if database else '', 'error': '', 'done': [], 'codeql': tool,
               'log': str(settings['workspace'] / 'logs' / f'{name}.log')}
        jobs[name] = job
    threading.Thread(target=run_job, args=(job, str(body.get('api_key') or '').strip(), str(body.get('build_command') or '').strip()),
                     daemon=True).start()
    return job, ''


class Handler(BaseHTTPRequestHandler):
    server_version = 'iot-iris-gui'

    def log_message(self, *args):
        pass

    def send(self, status, payload, kind='application/json; charset=utf-8'):
        data = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        host = (self.headers.get('Host') or '').rsplit(':', 1)[0].strip('[]')
        return host in ('127.0.0.1', 'localhost', '::1', settings['host'])

    def do_GET(self):
        if not self.local():
            return self.send(403, {'error': 'forbidden'})
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == '/':
            page = (Path(__file__).resolve().parent / 'iot/gui/index.html').read_text(encoding='utf-8')
            return self.send(200, page.replace('__TOKEN__', TOKEN).encode(), 'text/html; charset=utf-8')
        if url.path == '/api/runs':
            return self.send(200, {'runs': list_runs(), 'classes': CLASSES,
                                   'jobs': [job_public(j) for j in jobs.values()]})
        if url.path == '/api/benchmark':
            return self.send(200, benchmark())
        if url.path == '/api/run':
            table = run_table(query.get('run', ''))
            return self.send(200, table) if table else self.send(404, {'error': '没有这次运行'})
        if url.path == '/api/case':
            case, version = query.get('case', ''), query.get('version', 'before')
            detail = method_detail(query['method'], case, version) if 'method' in query else case_detail(query.get('run', ''), case, version)
            return self.send(200, detail) if detail else self.send(404, {'error': '没有这个案例'})
        if url.path == '/api/paths':
            try:
                index = int(query.get('index', '-1'))
            except ValueError:
                index = -1
            case, version = query.get('case', ''), query.get('version', 'before')
            directory = method_snapshot(query['method'], case, version) if 'method' in query else sarif_of(query.get('run', ''), case, version)
            paths = paths_of(directory, case, version, index)
            return self.send(200, paths) if paths else self.send(404, {'error': '没有这条告警'})
        if url.path == '/api/compare':
            report = compare_runs(query.get('old', ''), query.get('new', ''))
            return self.send(200, report) if report else self.send(404, {'error': '没有这两次分析'})
        if url.path == '/api/job':
            job = jobs.get(query.get('id', ''))
            return self.send(200, {**job_public(job), 'log': log_tail(job)}) if job else self.send(404, {'error': '没有这个任务'})
        return self.send(404, {'error': 'not found'})

    def do_POST(self):
        if not self.local() or not secrets.compare_digest(self.headers.get('X-IoT-Token') or '', TOKEN):
            return self.send(403, {'error': 'forbidden'})
        try:
            length = int(self.headers.get('Content-Length') or 0)
            body = json.loads(self.rfile.read(length)) if 0 < length <= 65536 else None
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self.send(400, {'error': '请求格式不对'})
        if urlsplit(self.path).path == '/api/analyze':
            job, error = start_job(body)
            return self.send(200, job_public(job)) if job else self.send(400, {'error': error})
        return self.send(404, {'error': 'not found'})


def main():
    parser = argparse.ArgumentParser(description='Local web interface for IoT_Sentinel results and analyses')
    parser.add_argument('--host', default='127.0.0.1', help='address to listen on (default: this machine only)')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--results', type=Path, default=ROOT / '.cache/v0', help='directory with recorded runs (<run>/<case>/barrier/{before,after})')
    parser.add_argument('--benchmark', type=Path, default=ROOT / 'benchmarks/v0/cases', help='benchmark case descriptions, for labels and advisories')
    parser.add_argument('--workspace', type=Path, default=ROOT / '.cache/gui', help='where analyses started from the page are kept')
    parser.add_argument('--codeql-path', help='the codeql executable (default: CODEQL_PATH, then PATH)')
    parser.add_argument('--no-browser', action='store_true', help='do not open the page in a browser')
    args = parser.parse_args()
    settings.update({'host': args.host, 'results': args.results.resolve(), 'benchmark': args.benchmark.resolve(),
                     'workspace': args.workspace.resolve(), 'codeql': args.codeql_path})
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f'http://{"localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host}:{args.port}'
    print(f'IoT_Sentinel: {url}  (Ctrl+C to stop)', flush=True)
    if not args.no_browser:
        threading.Thread(target=open_browser, args=(url,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
