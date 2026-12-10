#!/usr/bin/env python3
"""Run the fixture-seeded C/C++ candidate and command-flow analysis."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
from build_iot_codeql_db import find_codeql
from iot.api_classifier import NoUsableSelection, candidates_from_csv, classify
from iot.batched_classifier import classify_batches, plan_batches
from iot.query_generator import generate
from iot.format_models import prepare_models
from iot.type_evidence import TypeEvidence
from iot import domain, entry_labels, field_labels, sanitizer_labels, secure_constants, transport_labels
import re
from iot.taint_spec import validate_specs, MEMORY_CLASSES
from iot import llm
from iot.deepseek import DeepSeekClassifier, candidate_context, focused_context, read_api_key


def execute(args, timeout):
    print('+', ' '.join(map(str, args)), flush=True)
    subprocess.run([str(x) for x in args], check=True, timeout=timeout)


def run_constants(args, codeql, packs, db, out):
    """Hard-coded credentials and keys, and verification switched off: a constant reaching a security-relevant slot."""
    taint_only = ('model_entries', 'model_fields', 'model_transports', 'iot_models', 'memory_sinks', 'barriers', 'argv_source',
                  'public_api_size_source', 'callback_size_source', 'callback_buffer_source', 'public_api_buffer_source',
                  'callback_evidence', 'format_assumptions')
    used = [name for name in taint_only if getattr(args, name)]
    if used:
        raise ValueError(f'{args.cwe} follows constants, not external input; these options do not apply: ' + ', '.join(used))
    if args.spec_mode not in {'seed', 'deepseek', 'manual'}:
        raise ValueError(f'{args.cwe} supports the built-in catalogue (seed), deepseek, or provided selections (manual)')
    category = secure_constants.CATEGORIES[args.cwe]
    for name in ('constant-slots.bqrs', 'constant-slots.csv', 'constant-specifications.json', 'constant-labelling.json',
                 'results.sarif', 'results.json'):
        if (out / name).exists():
            if not args.overwrite:
                raise ValueError('output files already exist; use --overwrite')
            (out / name).unlink()
    selections, labelling = [], None
    if args.spec_mode != 'seed':
        execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram, '--database', db,
                 '--output', out / 'constant-slots.bqrs', ROOT / 'src/queries_cpp/fetch_constant_slots.ql'], args.timeout)
        execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'constant-slots.csv', out / 'constant-slots.bqrs'], args.timeout)
        slots = secure_constants.load_slots(out / 'constant-slots.csv')
        if args.spec_mode == 'manual':
            if args.specifications is None:
                raise ValueError('--specifications (slot selections) is required in manual mode')
            selections, absent = secure_constants.validate(json.loads(args.specifications.read_text()), slots, {category},
                                                           drop_unlisted=args.reuse_specifications)
            labelling = {'version': secure_constants.VERSION, 'mode': 'provided', 'not_in_snapshot': absent}
        else:
            hint = ''
            for name in ('README.md', 'README', 'README.rst', 'README.txt'):
                if (args.source_root / name).is_file():
                    hint = (args.source_root / name).read_text(encoding='utf-8', errors='replace')[:1500]
                    break
            selections, labelling = secure_constants.label(slots, {category}, out / 'constant-cache', read_api_key(args.api_key_file),
                                                           model=args.model, project_hint=hint)
        (out / 'constant-specifications.json').write_text(json.dumps(selections, indent=2) + '\n')
        (out / 'constant-labelling.json').write_text(json.dumps(labelling, indent=2) + '\n')
    query = secure_constants.generate(category, selections, out / 'generated')
    execute([codeql, 'database', 'analyze', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram, '--rerun',
             '--format=sarifv2.1.0', '--output', out / 'results.sarif', db, query], args.timeout)
    findings = []
    for run in json.loads((out / 'results.sarif').read_text()).get('runs', []):
        for result in run.get('results', []):
            place = (result.get('locations') or [{}])[0].get('physicalLocation', {})
            path = place.get('artifactLocation', {}).get('uri', '')
            findings.append({'rule_id': result.get('ruleId'), 'status': 'candidate', 'context': secure_constants.context_of(path),
                             'message': result.get('message', {}).get('text'), 'location': result.get('locations', []),
                             'related_locations': result.get('relatedLocations', [])})
    findings.sort(key=lambda f: f['context'] != 'product')
    (out / 'results.json').write_text(json.dumps({
        'cwe': args.cwe, 'spec_mode': args.spec_mode, 'status': 'candidate', 'analysis_kind': 'constant_reaches_slot',
        'constant_model': secure_constants.VERSION, 'category': category, 'selected_slots': len(selections),
        'query_sha256': hashlib.sha256(query.read_bytes()).hexdigest(), 'database': str(db),
        'source_root': str(args.source_root.resolve()), 'findings': findings}, indent=2) + '\n')
    print(f"Analysis complete: {len(findings)} candidate(s); results: {out}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cwe', choices=['CWE-78', 'CWE-22', 'CWE-122', 'CWE-125', 'CWE-134', 'CWE-798', 'CWE-321', 'CWE-295'], default='CWE-78')
    parser.add_argument('--spec-mode', choices=['seed', 'mock', 'llm', 'deepseek', 'manual', 'heap-narrowing'], default='seed', help='fixture seed, offline mock, a model (llm; deepseek is the older name of the same mode), provided specifications, or structural heap evidence')
    parser.add_argument('--specifications', type=Path, help='existing specifications JSON for --spec-mode manual')
    parser.add_argument('--codeql-path')
    parser.add_argument('--api-key-file', type=Path, help='file with the API key; alternatively set IOT_LLM_API_KEY (or DEEPSEEK_API_KEY)')
    parser.add_argument('--api-base', help='base URL of any OpenAI-compatible chat-completions API, for example https://host/v1 or http://localhost:11434/v1 (default: the DeepSeek API)')
    parser.add_argument('--api-extra', help='JSON object merged into every model request, for a provider-specific switch, for example \'{"enable_thinking": false}\'')
    parser.add_argument('--api-timeout', type=int, help='seconds to wait for one model answer (default 90)')
    parser.add_argument('--model', default='deepseek-flash', help='model name as the API expects it')
    parser.add_argument('--format-assumptions', type=Path, help='optional manually reviewed formatter assumptions; adds low-precision propagation')
    parser.add_argument('--callback-evidence', action='store_true', help='experimental CWE-22 callback may-flow evidence; no safety verdict')
    parser.add_argument('--callback-expanded', action='store_true', help='with --callback-evidence, include more possible targets at higher false-positive risk')
    parser.add_argument('--callback-correlated', action='store_true', help='require possible input flow through the associated registration call')
    parser.add_argument('--argv-source', action='store_true', help='include main argv strings as conditional input (CWE-22/78)')
    parser.add_argument('--public-api-size-source', action='store_true', help='include header-declared public API integer parameters as conditional inputs (CWE-122)')
    parser.add_argument('--callback-size-source', action='store_true', help='include address-taken function integer parameters as conditional inputs (CWE-122)')
    parser.add_argument('--callback-buffer-source', action='store_true', help='include address-taken function character buffers as conditional inputs (CWE-22/78)')
    parser.add_argument('--public-api-buffer-source', action='store_true', help='include header-declared API character buffers as conditional inputs (CWE-22/78)')
    parser.add_argument('--model-entries', action='store_true', help='let the model select which callback, API and main parameters carry external data, instead of a static source model')
    parser.add_argument('--entry-specifications', type=Path, help='reuse a previously selected entry list (required with --model-entries in manual mode)')
    parser.add_argument('--model-fields', action='store_true', help='let the model select struct fields that hold request or message data; every read of such a field becomes a source')
    parser.add_argument('--field-specifications', type=Path, help='reuse a previously selected field list (required with --model-fields in manual mode)')
    parser.add_argument('--reuse-specifications', action='store_true', help='manual mode: the provided specifications were selected on another snapshot of the same project; entries whose function is not called here are dropped and reported, and a snapshot that calls none of the sinks yields an empty result')
    parser.add_argument('--model-transports', action='store_true', help='let the model select transport receive callbacks (function-pointer fields through which a library reads its peer); the filled buffer becomes a source and, for CWE-122, its bound a sink')
    parser.add_argument('--transport-specifications', type=Path, help='reuse a previously selected transport callback list (required with --model-transports in manual mode)')
    parser.add_argument('--iot-models', action='store_true', help='add built-in IoT sources (RTOS and stack packet buffers, device-protocol messages, firmware management and bus interfaces), follow values through the configuration store, and label each result with its attack surface')
    parser.add_argument('--memory-sinks', action='store_true', help='CWE-122: also treat unbounded string copies, array-index writes and loop-bounded writes as sinks; CWE-125: read lengths, read indices, pointer offsets, loop-bounded reads and unlimited scans')
    parser.add_argument('--barriers', action='store_true', help='drop candidates behind an approximate barrier: a relational guard on the length, index or offset (CWE-122/125) or a model-designated in-place sanitizer (CWE-22/78)')
    parser.add_argument('--candidate-batch-size', type=int, help='classify at most this many call targets per model request (1–256)')
    parser.add_argument('--max-model-batches', type=int, default=32, help='preflight maximum number of candidate batches (1–128)')
    parser.add_argument('--batch-attempts', type=int, default=2, help='maximum attempts per candidate batch (1–3)')
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--timeout', type=int, default=600, help='maximum seconds per CodeQL command')
    parser.add_argument('--threads', type=int, default=2, help='CodeQL evaluator threads (1–8)')
    parser.add_argument('--ram', type=int, default=2048, help='CodeQL evaluator memory limit in MB (256–8192)')
    args = parser.parse_args()
    try:
        if args.spec_mode == 'llm':
            args.spec_mode = 'deepseek'     # one mode; the name predates support for other endpoints
        llm.check_model(args.model)
        llm.configure(args.api_base, args.api_timeout, args.api_extra)
        if not 1 <= args.threads <= 8 or not 256 <= args.ram <= 8192 or not 1 <= args.timeout <= 3600:
            raise ValueError('CodeQL threads, memory or timeout outside supported bounds')
        if not 1 <= args.max_model_batches <= 128 or not 1 <= args.batch_attempts <= 3 or (args.candidate_batch_size is not None and not 1 <= args.candidate_batch_size <= 256):
            raise ValueError('model batch limits outside supported bounds')
        if args.model_entries:
            if args.spec_mode not in {'deepseek', 'manual'} or args.candidate_batch_size is not None:
                raise ValueError('--model-entries requires deepseek or provided specifications and no candidate batching')
            if (args.spec_mode == 'manual') != (args.entry_specifications is not None):
                raise ValueError('--entry-specifications is required with --model-entries only in manual mode')
            if args.argv_source or args.public_api_size_source or args.callback_size_source or args.callback_buffer_source or args.public_api_buffer_source:
                raise ValueError('--model-entries replaces the static conditional source models')
        elif args.entry_specifications is not None:
            raise ValueError('--entry-specifications requires --model-entries')
        if args.model_fields:
            if args.spec_mode not in {'deepseek', 'manual'} or args.candidate_batch_size is not None:
                raise ValueError('--model-fields requires deepseek or provided specifications and no candidate batching')
            if (args.spec_mode == 'manual') != (args.field_specifications is not None):
                raise ValueError('--field-specifications is required with --model-fields only in manual mode')
        elif args.field_specifications is not None:
            raise ValueError('--field-specifications requires --model-fields')
        if args.model_transports:
            if args.spec_mode not in {'deepseek', 'manual'} or args.candidate_batch_size is not None:
                raise ValueError('--model-transports requires deepseek or provided specifications and no candidate batching')
            if (args.spec_mode == 'manual') != (args.transport_specifications is not None):
                raise ValueError('--transport-specifications is required with --model-transports only in manual mode')
        elif args.transport_specifications is not None:
            raise ValueError('--transport-specifications requires --model-transports')
        if args.iot_models and args.spec_mode not in {'mock', 'deepseek', 'manual'}:
            raise ValueError('--iot-models requires mock, deepseek or provided specifications')
        if args.memory_sinks and (args.cwe not in MEMORY_CLASSES or args.spec_mode not in {'mock', 'deepseek', 'manual'}):
            raise ValueError('--memory-sinks requires CWE-122 or CWE-125 and mock, deepseek or provided specifications')
        if args.barriers and (args.spec_mode not in {'mock', 'deepseek', 'manual'} or args.candidate_batch_size is not None):
            raise ValueError('--barriers requires mock, deepseek or provided specifications and no candidate batching')
        if args.candidate_batch_size is not None and args.spec_mode != 'deepseek':
            raise ValueError('candidate batching requires --spec-mode deepseek')
        if (args.spec_mode == 'manual') != (args.specifications is not None):
            raise ValueError('--specifications is required only for --spec-mode manual')
        provided_specs = args.specifications.read_bytes() if args.specifications else None
        generated_modes = {'mock', 'deepseek', 'manual'}
        if args.spec_mode == 'heap-narrowing' and args.cwe != 'CWE-122':
            raise ValueError('heap narrowing evidence requires CWE-122')
        if args.format_assumptions and args.spec_mode not in generated_modes:
            raise ValueError('formatter assumptions require mock, deepseek or provided specifications')
        if args.callback_evidence and (args.spec_mode not in generated_modes or args.cwe != 'CWE-22'):
            raise ValueError('callback evidence requires CWE-22 and mock, deepseek or provided specifications')
        if args.callback_expanded and not args.callback_evidence:
            raise ValueError('--callback-expanded requires --callback-evidence')
        if args.callback_correlated and not args.callback_expanded:
            raise ValueError('--callback-correlated requires --callback-expanded and --callback-evidence')
        if args.argv_source and (args.spec_mode not in generated_modes or args.cwe not in {'CWE-22', 'CWE-78'}):
            raise ValueError('argv source requires CWE-22/78 and mock, deepseek or provided specifications')
        if args.public_api_size_source and (args.spec_mode not in generated_modes or args.cwe != 'CWE-122'):
            raise ValueError('public API integer source requires CWE-122 and mock, deepseek or provided specifications')
        if args.callback_size_source and (args.spec_mode not in generated_modes or args.cwe != 'CWE-122'):
            raise ValueError('callback integer source requires CWE-122 and mock, deepseek or provided specifications')
        if args.callback_buffer_source and (args.spec_mode not in generated_modes or args.cwe not in {'CWE-22', 'CWE-78'}):
            raise ValueError('callback buffer source requires CWE-22/78 and mock, deepseek or provided specifications')
        if args.public_api_buffer_source and (args.spec_mode not in generated_modes or args.cwe not in {'CWE-22', 'CWE-78'}):
            raise ValueError('public API buffer source requires CWE-22/78 and mock, deepseek or provided specifications')
        if sum((args.argv_source, args.public_api_size_source, args.callback_size_source, args.callback_buffer_source, args.public_api_buffer_source)) > 1:
            raise ValueError('conditional source models must be selected individually')
        codeql = Path(find_codeql(args.codeql_path))
        packs = codeql.parent / 'qlpacks'
        if not packs.is_dir():
            raise ValueError(f'CodeQL bundle query packs not found: {packs}')
        if not args.source_root.is_dir():
            raise ValueError('source root does not exist')
        if not (args.database / 'codeql-database.yml').is_file():
            raise ValueError('CodeQL database not found or incomplete')
        out = args.output.resolve()
        names = ['functions.bqrs', 'functions.csv', 'calls.bqrs', 'calls.csv', 'argv-entries.bqrs', 'argv-entries.csv', 'public-api-entries.bqrs', 'public-api-entries.csv', 'public-api-buffer-entries.bqrs', 'public-api-buffer-entries.csv', 'callback-size-entries.bqrs', 'callback-size-entries.csv', 'callback-buffer-entries.bqrs', 'callback-buffer-entries.csv', 'results.sarif', 'results.json', 'specifications.json', 'classification.json', 'request-preview.json', 'model-attempts.json', 'batch-progress.json', 'format-calls.bqrs', 'format-calls.csv', 'entry-candidates.bqrs', 'entry-candidates.csv', 'entry-specifications.json', 'entry-labelling.json', 'sanitizer-candidates.bqrs', 'sanitizer-candidates.csv', 'sanitizer-labelling.json', 'field-candidates.bqrs', 'field-candidates.csv', 'field-specifications.json', 'field-labelling.json', 'attack-surface.json', 'transport-candidates.bqrs', 'transport-candidates.csv', 'transport-specifications.json', 'transport-labelling.json', 'specifications-not-in-snapshot.json']
        out.mkdir(parents=True, exist_ok=True)
        existing = [out / name for name in names if (out / name).exists()]
        if existing and not args.overwrite:
            raise ValueError('output files already exist; use --overwrite')
        for path in existing:
            path.unlink()
        db = args.database.resolve()
        if args.cwe in secure_constants.CATEGORIES:
            return run_constants(args, codeql, packs, db, out)
        if args.spec_mode != 'heap-narrowing':
            for name, query in [('functions', ROOT / 'src/queries_cpp/fetch_functions.ql'),
                                ('calls', ROOT / 'src/queries_cpp/fetch_call_sites.ql')]:
                execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram, '--database', db,
                         '--output', out / f'{name}.bqrs', query], args.timeout)
                execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / f'{name}.csv',
                         out / f'{name}.bqrs'], args.timeout)
        argv_entries = []
        if args.argv_source:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'argv-entries.bqrs',
                     ROOT / 'src/queries_cpp/fetch_argv_entries.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'argv-entries.csv',
                     out / 'argv-entries.bqrs'], args.timeout)
            with (out / 'argv-entries.csv').open(newline='', encoding='utf-8') as stream:
                argv_entries = list(csv.DictReader(stream))
            if not argv_entries:
                raise ValueError('argv source requires a compiled main with a two-level char pointer argument')
        public_api_entries = []
        if args.public_api_size_source:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'public-api-entries.bqrs',
                     ROOT / 'src/queries_cpp/fetch_public_api_sizes.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'public-api-entries.csv',
                     out / 'public-api-entries.bqrs'], args.timeout)
            with (out / 'public-api-entries.csv').open(newline='', encoding='utf-8') as stream:
                public_api_entries = list(csv.DictReader(stream))
            if not public_api_entries:
                raise ValueError('public API integer source requires a compiled matching header-declared function parameter')
        callback_size_entries = []
        if args.callback_size_source:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'callback-size-entries.bqrs',
                     ROOT / 'src/queries_cpp/fetch_callback_sizes.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'callback-size-entries.csv',
                     out / 'callback-size-entries.bqrs'], args.timeout)
            with (out / 'callback-size-entries.csv').open(newline='', encoding='utf-8') as stream:
                callback_size_entries = list(csv.DictReader(stream))
            if not callback_size_entries:
                raise ValueError('callback integer source requires a compiled address-taken function with an integer parameter')
        callback_buffer_entries = []
        if args.callback_buffer_source:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'callback-buffer-entries.bqrs',
                     ROOT / 'src/queries_cpp/fetch_callback_buffers.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'callback-buffer-entries.csv',
                     out / 'callback-buffer-entries.bqrs'], args.timeout)
            with (out / 'callback-buffer-entries.csv').open(newline='', encoding='utf-8') as stream:
                callback_buffer_entries = list(csv.DictReader(stream))
            if not callback_buffer_entries:
                raise ValueError('callback buffer source requires a compiled address-taken function with a character-buffer parameter')
        public_api_buffer_entries = []
        if args.public_api_buffer_source:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'public-api-buffer-entries.bqrs',
                     ROOT / 'src/queries_cpp/fetch_public_api_buffers.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'public-api-buffer-entries.csv',
                     out / 'public-api-buffer-entries.bqrs'], args.timeout)
            with (out / 'public-api-buffer-entries.csv').open(newline='', encoding='utf-8') as stream:
                public_api_buffer_entries = list(csv.DictReader(stream))
            if not public_api_buffer_entries:
                raise ValueError('public API buffer source requires a compiled matching header-declared character-buffer parameter')
        entry_sources = None
        if args.model_entries:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'entry-candidates.bqrs',
                     ROOT / 'src/queries_cpp/fetch_entry_candidates.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'entry-candidates.csv',
                     out / 'entry-candidates.bqrs'], args.timeout)
            entry_candidates = entry_labels.load_candidates(out / 'entry-candidates.csv')
            if args.spec_mode == 'manual':
                entry_sources, dropped = entry_labels.validate_entries(json.loads(args.entry_specifications.read_text()),
                                                                       entry_candidates, drop_missing=True)
                labelling = {'version': entry_labels.VERSION, 'reused_from_sha256': hashlib.sha256(args.entry_specifications.read_bytes()).hexdigest(),
                             'dropped': dropped}
            else:
                hint = ''
                for name in ('README.md', 'README', 'README.rst', 'README.txt'):
                    if (args.source_root / name).is_file():
                        hint = (args.source_root / name).read_text(encoding='utf-8', errors='replace')[:1500]
                        break
                entry_sources, labelling = entry_labels.label(entry_candidates, out / 'entry-cache', read_api_key(args.api_key_file),
                                                              model=args.model, project_hint=hint)
            (out / 'entry-specifications.json').write_text(json.dumps(entry_sources, indent=2) + '\n')
            (out / 'entry-labelling.json').write_text(json.dumps(labelling, indent=2) + '\n')
        field_sources = None
        if args.model_fields:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'field-candidates.bqrs',
                     ROOT / 'src/queries_cpp/fetch_field_candidates.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'field-candidates.csv',
                     out / 'field-candidates.bqrs'], args.timeout)
            field_candidates = field_labels.load_candidates(out / 'field-candidates.csv')
            if args.spec_mode == 'manual':
                field_sources, dropped = field_labels.validate_fields(json.loads(args.field_specifications.read_text()),
                                                                      field_candidates, drop_unlisted=True)
                field_labelling = {'version': field_labels.VERSION, 'dropped': dropped,
                                   'reused_from_sha256': hashlib.sha256(args.field_specifications.read_bytes()).hexdigest()}
            else:
                hint = ''
                for name in ('README.md', 'README', 'README.rst', 'README.txt'):
                    if (args.source_root / name).is_file():
                        hint = (args.source_root / name).read_text(encoding='utf-8', errors='replace')[:1500]
                        break
                field_sources, field_labelling = field_labels.label(field_candidates, out / 'field-cache',
                                                                    read_api_key(args.api_key_file), model=args.model, project_hint=hint)
            (out / 'field-specifications.json').write_text(json.dumps(field_sources, indent=2) + '\n')
            (out / 'field-labelling.json').write_text(json.dumps(field_labelling, indent=2) + '\n')
        transport_sources = None
        if args.model_transports:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                     '--database', db, '--output', out / 'transport-candidates.bqrs',
                     ROOT / 'src/queries_cpp/fetch_transport_candidates.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'transport-candidates.csv',
                     out / 'transport-candidates.bqrs'], args.timeout)
            transport_candidates = transport_labels.load_candidates(out / 'transport-candidates.csv')
            if args.spec_mode == 'manual':
                transport_sources, dropped = transport_labels.validate_callbacks(
                    json.loads(args.transport_specifications.read_text()), transport_candidates, drop_unlisted=True)
                transport_labelling = {'version': transport_labels.VERSION, 'dropped': dropped,
                                       'reused_from_sha256': hashlib.sha256(args.transport_specifications.read_bytes()).hexdigest()}
            else:
                hint = ''
                for name in ('README.md', 'README', 'README.rst', 'README.txt'):
                    if (args.source_root / name).is_file():
                        hint = (args.source_root / name).read_text(encoding='utf-8', errors='replace')[:1500]
                        break
                transport_sources, transport_labelling = transport_labels.label(
                    transport_candidates, out / 'transport-cache', read_api_key(args.api_key_file), model=args.model, project_hint=hint)
            (out / 'transport-specifications.json').write_text(json.dumps(transport_sources, indent=2) + '\n')
            (out / 'transport-labelling.json').write_text(json.dumps(transport_labelling, indent=2) + '\n')
        if args.format_assumptions:
            execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram, '--database', db,
                     '--output', out / 'format-calls.bqrs', ROOT / 'src/queries_cpp/fetch_format_calls.ql'], args.timeout)
            execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'format-calls.csv',
                     out / 'format-calls.bqrs'], args.timeout)
        if args.cwe in {'CWE-134', 'CWE-125'} and args.spec_mode not in {'mock', 'deepseek', 'manual'}:
            raise ValueError(f'{args.cwe} has no seed query; use mock, deepseek or provided specifications')
        query_dir = {'CWE-78': 'cwe-078', 'CWE-22': 'cwe-022', 'CWE-122': 'cwe-122', 'CWE-125': 'cwe-122', 'CWE-134': 'cwe-078'}[args.cwe]
        query = ROOT / 'src/cwe-queries-cpp' / query_dir / 'seed.ql'
        if args.spec_mode == 'heap-narrowing':
            query = ROOT / 'src/cwe-queries-cpp/cwe-122/heap_narrowed_length.ql'
        if args.spec_mode in {'mock', 'deepseek', 'manual'}:
            candidates = candidates_from_csv(out / 'calls.csv')
            allow_missing_source = args.argv_source or args.public_api_size_source or args.callback_size_source or args.callback_buffer_source or args.public_api_buffer_source or args.model_entries or args.model_fields or args.iot_models or args.model_transports
            # Sinks the generated query brings itself; with them the library selection may hold no sink.
            builtin_sinks = args.cwe == 'CWE-134' or args.memory_sinks or (args.iot_models and args.cwe in ('CWE-22', 'CWE-78'))
            if args.spec_mode == 'deepseek':
                type_evidence = TypeEvidence(out / 'calls.csv')
                provider_options = {'model': args.model, 'argv_source': args.argv_source,
                                    'public_api_source': args.public_api_size_source,
                                    'callback_size_source': args.callback_size_source,
                                    'callback_buffer_source': args.callback_buffer_source,
                                    'public_api_buffer_source': args.public_api_buffer_source,
                                    'sanitizers': False, 'model_entries': args.model_entries or args.model_fields or args.iot_models or args.model_transports}
                if args.candidate_batch_size is not None:
                    batches = plan_batches(candidates, args.candidate_batch_size, args.max_model_batches)
                    contexts = {}
                    previews = []
                    for index, batch in enumerate(batches, 1):
                        context = focused_context(args.source_root, out / 'calls.csv', out / 'functions.csv',
                                                  max_chars=8000, max_context_bytes=16000, max_priority_sites=32,
                                                  candidate_names=set(batch))
                        if not context['priority_calls'] and not context['general_context']:
                            raise ValueError(f'no source context available for candidate batch {index}')
                        contexts[tuple(batch)] = context
                        preview = DeepSeekClassifier('', context, partial_classification=True, **provider_options)
                        previews.append({'batch': index, 'candidate_count': len(batch),
                                         'request_body': preview.build_body(batch, args.cwe)})
                    (out / 'request-preview.json').write_text(json.dumps({'mode': 'candidate-batches-v1', 'attempt_limit': args.batch_attempts, 'batches': previews}, indent=2) + '\n')
                    key = read_api_key(args.api_key_file)
                    def make_provider(batch):
                        return DeepSeekClassifier(key, contexts[tuple(batch)], partial_classification=True, **provider_options)
                    def record_progress(records, attempts):
                        (out / 'batch-progress.json').write_text(json.dumps(records, indent=2) + '\n')
                        (out / 'model-attempts.json').write_text(json.dumps(attempts, indent=2) + '\n')
                    specs, classification = classify_batches(batches, args.cwe, out / 'spec-cache', make_provider,
                        post_validate=type_evidence.validate, validation_identity=type_evidence.identity,
                        allow_missing_source=allow_missing_source, attempts=args.batch_attempts, on_batch=record_progress)
                    classification.update({'batch_size': args.candidate_batch_size, 'batch_limit': args.max_model_batches,
                                           'attempt_limit': args.batch_attempts})
                else:
                    context = focused_context(args.source_root, out / 'calls.csv', out / 'functions.csv')
                    if not context['priority_calls'] and not context['general_context']:
                        raise ValueError('no source context available for DeepSeek classification')
                    provider = DeepSeekClassifier(read_api_key(args.api_key_file), context, **provider_options)
                    (out / 'request-preview.json').write_text(json.dumps(provider.build_body(candidates, args.cwe), indent=2) + '\n')
                    try:
                        specs, classification = classify(candidates, args.cwe, out / 'spec-cache', provider=provider,
                            post_validate=type_evidence.validate, validation_identity=type_evidence.identity,
                            post_prune=type_evidence.prune,
                            allow_missing_source=allow_missing_source, allow_sanitizer=args.barriers,
                            allow_missing_sink=builtin_sinks)
                    except NoUsableSelection as exc:
                        # The model answered, but none of its selections gives the query a usable source and
                        # sink. That is a result (nothing to analyse with this selection), not a failed run.
                        provider.attempt_records.append({'classification_error': str(exc)})
                        empty = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'iot-iris'}}, 'results': []}]}
                        (out / 'results.sarif').write_text(json.dumps(empty) + '\n')
                        (out / 'specifications.json').write_text('[]\n')
                        (out / 'classification.json').write_text(json.dumps({
                            'classifier': 'deepseek', 'model': args.model, 'status': 'no_usable_selection',
                            'reason': str(exc)[:1000], 'dropped_specifications': exc.dropped}, indent=2, sort_keys=True) + '\n')
                        (out / 'results.json').write_text(json.dumps({'cwe': args.cwe, 'spec_mode': args.spec_mode,
                            'status': 'no_usable_selection', 'reason': str(exc)[:1000], 'findings': []}, indent=2) + '\n')
                        print(f'Analysis complete: 0 candidate(s); the model selected no usable source and sink; results: {out}')
                        return 0
                    except ValueError as exc:
                        provider.attempt_records.append({'classification_error': str(exc)})
                        raise
                    finally:
                        (out / 'model-attempts.json').write_text(json.dumps(provider.attempt_records, indent=2) + '\n')
            elif args.spec_mode == 'manual':
                loaded_specs, absent_specs = json.loads(provided_specs), []
                if args.reuse_specifications and isinstance(loaded_specs, list):
                    def called_here(spec):
                        access = spec.get('access') if isinstance(spec, dict) else None
                        observed = candidates.get(spec.get('function')) if isinstance(spec, dict) else None
                        return observed is not None and (not isinstance(access, dict) or access.get('kind') != 'argument'
                                                         or access.get('index') in observed)
                    absent_specs = [{'id': s.get('id'), 'function': s.get('function'), 'role': s.get('role')}
                                    for s in loaded_specs if isinstance(s, dict) and not called_here(s)]
                    loaded_specs = [s for s in loaded_specs if not isinstance(s, dict) or called_here(s)]
                    (out / 'specifications-not-in-snapshot.json').write_text(json.dumps(absent_specs, indent=2) + '\n')
                    if not builtin_sinks and not any(isinstance(s, dict) and s.get('role') == 'sink' for s in loaded_specs):
                        # The snapshot no longer calls any sink the specifications name (for example the fix removed it).
                        empty = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'iot-iris'}}, 'results': []}]}
                        (out / 'results.sarif').write_text(json.dumps(empty) + '\n')
                        (out / 'results.json').write_text(json.dumps({'cwe': args.cwe, 'spec_mode': args.spec_mode,
                            'status': 'no_reused_sink_called_in_snapshot', 'specifications_not_in_snapshot': absent_specs,
                            'findings': []}, indent=2) + '\n')
                        print(f'Analysis complete: 0 candidate(s); no sink of the reused specifications is called in this snapshot; results: {out}')
                        return 0
                specs = validate_specs(loaded_specs, candidates, args.cwe, allow_missing_source=allow_missing_source,
                                       allow_sanitizer=args.barriers, allow_missing_sink=builtin_sinks)
                evidence = TypeEvidence(out / 'calls.csv')
                evidence.validate(specs, args.cwe)
                classification = {'classifier': 'provided',
                                  'specifications_sha256': hashlib.sha256(provided_specs).hexdigest(),
                                  'post_validation': evidence.identity}
            else:
                specs, classification = classify(candidates, args.cwe, out / 'spec-cache', allow_missing_source=allow_missing_source)
            if args.barriers and args.spec_mode == 'deepseek' and args.cwe in sanitizer_labels.GOALS:
                # Sanitizers are judged in a separate step from whole function bodies of in-place rewriters.
                execute([codeql, 'query', 'run', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram,
                         '--database', db, '--output', out / 'sanitizer-candidates.bqrs',
                         ROOT / 'src/queries_cpp/fetch_sanitizer_candidates.ql'], args.timeout)
                execute([codeql, 'bqrs', 'decode', '--format=csv', '--output', out / 'sanitizer-candidates.csv',
                         out / 'sanitizer-candidates.bqrs'], args.timeout)
                rewriters, omitted = sanitizer_labels.load_candidates(out / 'sanitizer-candidates.csv', candidates, args.source_root)
                cleaners, labelling = sanitizer_labels.label(rewriters, args.cwe, out / 'sanitizer-cache',
                                                             read_api_key(args.api_key_file), model=args.model)
                labelling['candidates_omitted_by_cap'] = omitted
                (out / 'sanitizer-labelling.json').write_text(json.dumps(labelling, indent=2) + '\n')
                known = {(s['function'], s['access'].get('index')) for s in specs if s['role'] == 'sanitizer'}
                specs = validate_specs(specs + [s for s in cleaners if (s['function'], s['access']['index']) not in known],
                                       candidates, args.cwe, allow_missing_source=allow_missing_source, allow_sanitizer=True,
                                       allow_missing_sink=builtin_sinks)
                classification['sanitizer_step'] = {'version': sanitizer_labels.VERSION, 'status': labelling['status'],
                                                    'total_tokens': labelling['total_tokens']}
            (out / 'specifications.json').write_text(json.dumps(specs, indent=2, sort_keys=True) + '\n')
            (out / 'classification.json').write_text(json.dumps(classification, indent=2, sort_keys=True) + '\n')
            format_models = None
            if args.format_assumptions:
                format_models = prepare_models(json.loads(args.format_assumptions.read_text()),
                                               out / 'format-calls.csv', candidates)
            query = generate(specs, candidates, args.cwe, out / 'generated', format_models=format_models,
                             callback_evidence=args.callback_evidence, argv_source=args.argv_source,
                             public_api_source=args.public_api_size_source, callback_size_source=args.callback_size_source,
                             callback_buffer_source=args.callback_buffer_source, public_api_buffer_source=args.public_api_buffer_source,
                             callback_expanded=args.callback_expanded, callback_correlated=args.callback_correlated,
                             barriers=args.barriers, entry_sources=entry_sources, memory_sinks=args.memory_sinks,
                             field_sources=field_sources, iot_models=args.iot_models,
                             transport_sources=transport_sources)
        # Generated query packs share a logical name across output directories;
        # force execution so CodeQL cannot reuse another specification's results.
        execute([codeql, 'database', 'analyze', '--additional-packs', packs, '--threads', args.threads, '--ram', args.ram, '--rerun', '--format=sarifv2.1.0',
                 '--output', out / 'results.sarif', db, query], args.timeout)
        sarif = json.loads((out / 'results.sarif').read_text())
        findings = []
        for run in sarif.get('runs', []):
            for result in run.get('results', []):
                flows = result.get('codeFlows', [])
                paths = [[loc.get('location', {}).get('physicalLocation', {})
                          for loc in flow.get('locations', [])]
                         for codeflow in flows for flow in codeflow.get('threadFlows', [])]
                text = result.get('message', {}).get('text') or ''
                tagged = re.search(r'Attack surface: ([^;]*);', text)
                surfaces = sorted({domain.surface_of(s.strip()) for s in tagged.group(1).split(',')}, key=domain.position_rank) if tagged else []
                findings.append({'rule_id': result.get('ruleId'), 'status': 'candidate',
                                 'attack_surfaces': surfaces,
                                 'attacker_position': domain.SURFACES[surfaces[0]]['position'] if surfaces else None,
                                 'message': result.get('message', {}).get('text'),
                                 'location': result.get('locations', []),
                                 'related_locations': result.get('relatedLocations', []), 'paths': paths})
        if args.iot_models:
            # Most exposed attacker position first; candidates stay candidates.
            findings.sort(key=lambda f: domain.position_rank(f['attack_surfaces'][0]) if f['attack_surfaces'] else len(domain.POSITIONS))
            surface_map = {}
            for item in json.loads((out / 'generated/mapping.json').read_text()):
                if item.get('role') == 'source':
                    name = domain.surface_of(item.get('surface'))
                    entry = surface_map.setdefault(name, {**domain.SURFACES[name], 'sources': [], 'candidates': 0})
                    entry['sources'].append(item['id'])
            for finding in findings:
                for name in finding['attack_surfaces']:
                    if name in surface_map:
                        surface_map[name]['candidates'] += 1
            ordered = dict(sorted(surface_map.items(), key=lambda kv: domain.position_rank(kv[0])))
            (out / 'attack-surface.json').write_text(json.dumps(ordered, indent=2, ensure_ascii=False) + '\n')
        report = {'cwe': args.cwe, 'spec_mode': args.spec_mode, 'status': 'candidate',
                  'analysis_kind': 'structural_evidence' if args.spec_mode == 'heap-narrowing' else 'taint_path',
                  'query_sha256': hashlib.sha256(query.read_bytes()).hexdigest(),
                  'format_model': 'manual_assumption' if args.format_assumptions else None,
                  'callback_model': ('registration_correlated_may_flow_v1' if args.callback_correlated else
                                     'expanded_may_flow_v1' if args.callback_expanded else 'extended_may_flow') if args.callback_evidence else None,
                  'entry_model': 'model-selected-entries-v1' if args.model_entries else None,
                  'iot_model': 'iot-attack-surface-v1' if args.iot_models else None,
                  'field_model': 'model-selected-fields-v1' if args.model_fields else None,
                  'transport_model': 'model-selected-transports-v1' if args.model_transports else None,
                  'memory_sink_model': ('memory-read-sinks-v1' if args.cwe == 'CWE-125' else 'memory-write-sinks-v2') if args.memory_sinks else None,
                  'barrier_model': ('length-guard-v1' if args.cwe in MEMORY_CLASSES else 'in-place-sanitizer-v1') if args.barriers and args.cwe != 'CWE-134' else None,
                  'argv_model': 'main-argv-v1' if args.argv_source else None,
                  'argv_entries': argv_entries,
                  'public_api_model': 'public-api-integer-v1' if args.public_api_size_source else None,
                  'public_api_entries': public_api_entries,
                  'callback_size_model': 'address-taken-integer-v1' if args.callback_size_source else None,
                  'callback_size_entries': callback_size_entries,
                  'callback_buffer_model': 'address-taken-string-v1' if args.callback_buffer_source else None,
                  'callback_buffer_entries': callback_buffer_entries,
                  'public_api_buffer_model': 'public-api-string-v1' if args.public_api_buffer_source else None,
                  'public_api_buffer_entries': public_api_buffer_entries,
                  'database': str(db), 'source_root': str(args.source_root.resolve()), 'findings': findings}
        (out / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f"Analysis complete: {len(findings)} candidate(s); results: {out}")
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f'IoT analysis failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
