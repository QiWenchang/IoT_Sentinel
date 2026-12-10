#!/usr/bin/env python3
"""Evaluation of IoT_Sentinel on benchmark v0: run a model on cases, and report detection the way the paper does.

    iot_eval.py run <run-name> --model <name> --api-base <url> [--case <id> ...]
    iot_eval.py report <run-name> ... [--baseline] [--cases] [--json]

`run` needs the sources and databases that `scripts/iot_bench.py build` creates (.cache/v0/src and .cache/v0/db). For each
case the model is called once, on the vulnerable version; the fixed version is analysed with the same selections, so that a
difference between the two comes from the code and not from the model. Results go to .cache/v0/<run-name>/<case>/barrier/{before,after}.
A case that already finished is skipped, so an interrupted run can be started again.

`report` counts, per run: detected (a reported path passes through a function the fix changed, the measure of the IRIS paper),
alert in the fixed function, fix told apart (detected before, no such path after), and alerts. `--baseline` adds CodeQL's own
security queries (`scripts/iot_bench.py run --method native`)."""
import argparse
import glob
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / 'benchmarks/v0/cases'
CONSTANT = ('CWE-798', 'CWE-321', 'CWE-295')
OWN_CLASS = ('CWE-78', 'CWE-22', 'CWE-125', 'CWE-134', *CONSTANT)
# The class a case is analysed as when it differs from its CWE: this fix guards a copy, the CVE is filed as a format string.
CLASS_OVERRIDE = {'dropbear-cve-2016-7406': 'CWE-122'}
GROUP = {'CWE-120': 'memory write', 'CWE-121': 'memory write', 'CWE-122': 'memory write', 'CWE-787': 'memory write', 'CWE-125': 'memory read',
         'CWE-78': 'command', 'CWE-22': 'path', 'CWE-134': 'format', 'CWE-295': 'constant', 'CWE-321': 'constant', 'CWE-798': 'constant'}
GROUPS = ('memory write', 'memory read', 'command', 'path', 'format', 'constant')


def load_case(case):
    return json.loads((CASES / case / 'case.json').read_text(encoding='utf-8'))


def all_cases():
    return sorted(p.name for p in CASES.iterdir() if (p / 'case.json').is_file())


def detector_class(case, cwe):
    return CLASS_OVERRIDE.get(case) or (cwe if cwe in OWN_CLASS else 'CWE-122')


def tokens_of(directory):
    """Tokens the model steps of one analysis recorded."""
    total = 0
    try:
        for attempt in json.loads((directory / 'model-attempts.json').read_text()):
            if isinstance(attempt, dict) and isinstance(attempt.get('usage'), dict):
                total += attempt['usage'].get('total_tokens') or 0
    except (OSError, ValueError):
        pass
    for name in ('entry-labelling.json', 'field-labelling.json', 'transport-labelling.json', 'sanitizer-labelling.json', 'constant-labelling.json'):
        try:
            total += json.loads((directory / name).read_text()).get('total_tokens', 0)
        except (OSError, ValueError, AttributeError):
            pass
    return total


def run(args):
    work = args.work_dir.resolve()
    out = work / args.name
    out.mkdir(parents=True, exist_ok=True)
    summary_file = out / 'summary-eval.json'
    summary = [r for r in (json.loads(summary_file.read_text()) if summary_file.is_file() else []) if r.get('model_exit') == 0]
    finished = {r['case'] for r in summary}
    api = ['--spec-mode', 'llm', '--model', args.model]
    for flag, value in (('--api-base', args.api_base), ('--api-key-file', args.api_key_file), ('--api-extra', args.api_extra)):
        if value:
            api += [flag, str(value)]
    common = [sys.executable, str(ROOT / 'src/iris_iot.py'), '--overwrite', '--threads', str(args.threads), '--ram', str(args.ram), '--timeout', '3000']
    for case in args.case or all_cases():
        if case in finished:
            continue
        info = load_case(case)
        where = {v: ['--source-root', str(work / 'src' / case / v), '--database', str(work / 'db' / case / v)] for v in ('before', 'after')}
        if not all((work / 'db' / case / v / 'codeql-database.yml').is_file() for v in ('before', 'after')):
            print(f'{case}: no database under {work / "db" / case} (build it with scripts/iot_bench.py build --case {case}); skipped', flush=True)
            continue
        before, after = out / case / 'barrier/before', out / case / 'barrier/after'
        before.mkdir(parents=True, exist_ok=True)
        after.mkdir(parents=True, exist_ok=True)
        cwe = detector_class(case, info['cwe'])
        if cwe in CONSTANT:
            base = [*common, '--cwe', cwe]
            reuse = ['--spec-mode', 'manual', '--reuse-specifications', '--specifications', str(before / 'constant-specifications.json')]
            ready = before / 'constant-specifications.json'
        else:
            base = [*common, '--cwe', cwe, '--model-entries', '--model-fields', '--model-transports', '--iot-models', '--barriers',
                    *(['--memory-sinks'] if cwe in ('CWE-122', 'CWE-125') else [])]
            reuse = ['--spec-mode', 'manual', '--reuse-specifications', '--specifications', str(before / 'specifications.json'),
                     '--entry-specifications', str(before / 'entry-specifications.json'), '--field-specifications', str(before / 'field-specifications.json'),
                     '--transport-specifications', str(before / 'transport-specifications.json')]
            ready = before / 'specifications.json'
        started = time.time()
        record = {'case': case, 'cwe_arg': cwe, 'model': args.model}
        record['model_exit'] = call([*base, *where['before'], '--output', str(before), *api], out / case / 'barrier-before.log')
        record['tokens'] = tokens_of(before)
        if record['model_exit'] == 0 and ready.is_file():
            record['after_exit'] = call([*base, *where['after'], '--output', str(after), *reuse], out / case / 'barrier-after.log')
        record['seconds'] = round(time.time() - started)
        summary.append(record)
        summary_file.write_text(json.dumps(summary, indent=1) + '\n')
        print(case, 'exit', record['model_exit'], record.get('after_exit'), 'seconds', record['seconds'], 'tokens', record['tokens'], flush=True)
    return 0


def call(command, log):
    with open(log, 'w', encoding='utf-8') as stream:
        try:
            return subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=7200, env=dict(os.environ)).returncode
        except subprocess.TimeoutExpired:
            return 124


def inside(location, regions):
    physical = location.get('physicalLocation') or {}
    file = (physical.get('artifactLocation') or {}).get('uri', '')
    line = (physical.get('region') or {}).get('startLine', -1)
    return any(file.endswith(r['file']) and r['start_line'] <= line <= r['end_line'] for r in regions)


def results_of(path):
    try:
        return [r for run_ in json.loads(Path(path).read_text(encoding='utf-8'))['runs'] for r in run_['results']]
    except (OSError, ValueError, KeyError):
        return None


def count(results, regions):
    """(alerts, alerts with a path through a labelled function, alerts located in one)."""
    hit = found = 0
    for result in results or []:
        at = inside(result['locations'][0], regions)
        found += at
        hit += at or any(inside(step['location'], regions) for flow in result.get('codeFlows', []) for thread in flow['threadFlows']
                         for step in thread['locations'])
    return len(results or []), hit, found


def row(before_sarif, after_sarif, case):
    regions = load_case(case)['label']['regions']
    before, after = results_of(before_sarif), results_of(after_sarif)
    alerts, hit, found = count(before, regions['before'])
    alerts_after, hit_after, _ = count(after, regions.get('after') or regions['before'])
    return {'ran': before is not None, 'ran_after': after is not None, 'alerts': alerts, 'alerts_after': alerts_after, 'detected': hit > 0,
            'in_function': found > 0, 'apart': hit > 0 and after is not None and hit_after == 0}


def report(args):
    work = args.work_dir.resolve()
    cases = all_cases()
    methods = {}
    if args.baseline:
        def native(case, version):       # the earlier held-out run kept its SARIF files in a directory of its own
            return next((p for p in (work / d / f'{case}-{version}.sarif' for d in ('runs/native/sarif', 'baselines/native-heldout-v2')) if p.is_file()),
                        work / f'runs/native/sarif/{case}-{version}.sarif')
        methods['CodeQL security queries'] = {c: row(native(c, 'before'), native(c, 'after'), c) for c in cases}
    for name in args.runs:
        table = {c: row(work / name / c / 'barrier/before/results.sarif', work / name / c / 'barrier/after/results.sarif', c) for c in cases}
        usage = {}
        for file in glob.glob(str(work / name / 'summary-*.json')):
            for record in json.loads(Path(file).read_text()):
                usage[record['case']] = record
        for c in cases:
            table[c]['tokens'] = usage.get(c, {}).get('tokens', 0)
            table[c]['seconds'] = usage.get(c, {}).get('seconds', 0)
        methods[name] = table
    if args.json:
        print(json.dumps(methods, indent=1))
        return 0
    print('| method | cases with a result | detected | alert in fixed function | fix told apart | alerts before | alerts after | tokens |')
    print('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for name, table in methods.items():
        rows = list(table.values())
        print(f"| {name} | {sum(r['ran'] for r in rows)}/{len(rows)} | {sum(r['detected'] for r in rows)} | {sum(r['in_function'] for r in rows)} | "
              f"{sum(r['apart'] for r in rows)} | {sum(r['alerts'] for r in rows)} | {sum(r['alerts_after'] for r in rows)} | {sum(r.get('tokens', 0) for r in rows)} |")
    group = {c: GROUP.get(load_case(c)['cwe'], 'other') for c in cases}
    print('\n| class | cases | ' + ' | '.join(f'{name}: detected' for name in methods) + ' |')
    print('| --- | --- | ' + ' | '.join('---' for _ in methods) + ' |')
    for g in GROUPS:
        ids = [c for c in cases if group[c] == g]
        print(f'| {g} | {len(ids)} | ' + ' | '.join(str(sum(table[c]['detected'] for c in ids)) for table in methods.values()) + ' |')
    if args.cases:
        print('\n| case | CWE | ' + ' | '.join(f'{name}: detected / in function / fix apart, alerts before→after' for name in methods) + ' |')
        print('| --- | --- | ' + ' | '.join('---' for _ in methods) + ' |')
        for c in cases:
            cells = []
            for table in methods.values():
                r = table[c]
                cells.append('not run' if not r['ran'] else ' / '.join('yes' if r[k] else 'no' for k in ('detected', 'in_function', 'apart'))
                             + f", {r['alerts']}→{r['alerts_after'] if r['ran_after'] else '?'}")
            print(f"| {c} | {load_case(c)['cwe']} | " + ' | '.join(cells) + ' |')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--work-dir', type=Path, default=ROOT / '.cache/v0', help='where iot_bench.py keeps sources, databases and runs')
    commands = parser.add_subparsers(dest='command', required=True)
    r = commands.add_parser('run', help='run the detector with a model on benchmark cases')
    r.add_argument('name', help='name of the run (a directory under the work directory)')
    r.add_argument('--case', action='append', help='a case id; repeat for several (default: every case)')
    r.add_argument('--model', required=True)
    r.add_argument('--api-base', help='base URL of an OpenAI-compatible API')
    r.add_argument('--api-key-file', type=Path, help='file with the API key; alternatively set IOT_LLM_API_KEY')
    r.add_argument('--api-extra', help='JSON object merged into every model request')
    r.add_argument('--threads', type=int, default=4)
    r.add_argument('--ram', type=int, default=6144)
    r.set_defaults(function=run)
    p = commands.add_parser('report', help='count detection for recorded runs')
    p.add_argument('runs', nargs='*', help='run names')
    p.add_argument('--baseline', action='store_true', help="add CodeQL's own security queries")
    p.add_argument('--cases', action='store_true', help='add the table of cases')
    p.add_argument('--json', action='store_true', help='print everything as JSON')
    p.set_defaults(function=report)
    args = parser.parse_args(argv)
    return args.function(args)


if __name__ == '__main__':
    sys.exit(main())
