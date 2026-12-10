"""Collect bounded path evidence and validate conservative review suggestions."""
import hashlib
import json
import csv
from pathlib import Path
from urllib.parse import unquote, urlsplit

CODE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.inl'}
VERDICTS = {'vulnerable', 'not_vulnerable', 'uncertain'}


def _resolve_location(location, root, artifacts, include_column=False):
    physical = location.get('location', {}).get('physicalLocation', {})
    artifact = physical.get('artifactLocation', {})
    uri = artifact.get('uri')
    if not uri and type(artifact.get('index')) is int:
        try:
            uri = artifacts[artifact['index']]['location']['uri']
        except (IndexError, KeyError, TypeError):
            uri = None
    if not isinstance(uri, str) or not uri or artifact.get('uriBaseId') not in (None, '%SRCROOT%'):
        raise ValueError('path location has no supported source URI')
    parsed = urlsplit(uri)
    if parsed.scheme not in ('', 'file') or parsed.netloc not in ('', 'localhost') or parsed.query or parsed.fragment:
        raise ValueError('unsupported source URI')
    path = Path(unquote(parsed.path))
    full = (root / path).resolve(strict=True) if not path.is_absolute() else path.resolve(strict=True)
    relative = full.relative_to(root).as_posix()
    line = physical.get('region', {}).get('startLine')
    if full.suffix.lower() not in CODE_SUFFIXES or type(line) is not int or line < 1 or full.stat().st_size > 2_000_000:
        raise ValueError('source location is not a supported bounded C/C++ file')
    item = {'file': relative, 'line': line}
    column = physical.get('region', {}).get('startColumn')
    if include_column and type(column) is int and column > 0:
        item['column'] = column
    return item, full


def collect_paths(sarif_path, source_root, max_paths=50, window=12, max_chars=16000, include_columns=False):
    """Return every SARIF path; malformed locations are retained as uncertain items."""
    root = Path(source_root).resolve(strict=True)
    raw = Path(sarif_path).read_bytes()
    data = json.loads(raw)
    if data.get('version') != '2.1.0' or not isinstance(data.get('runs'), list):
        raise ValueError('expected SARIF 2.1.0 with runs')
    entries = []
    for run_idx, run in enumerate(data['runs']):
        artifacts = run.get('artifacts', [])
        for result_idx, result in enumerate(run.get('results', [])):
            flows = [thread.get('locations', []) for flow in result.get('codeFlows', [])
                     for thread in flow.get('threadFlows', [])]
            if not flows:
                flows = [[]]
            for path_idx, locations in enumerate(flows):
                if len(entries) >= max_paths:
                    raise ValueError('too many paths; reduce input explicitly before review')
                entry = {'id': f'{run_idx}:{result_idx}:{path_idx}', 'rule_id': result.get('ruleId'),
                         'path': [], 'context': [], 'context_error': None}
                try:
                    if len(locations) < 2:
                        raise ValueError('source-to-sink path is missing or incomplete')
                    file_lines, file_hashes, selected = {}, {}, {}
                    for location in locations:
                        item, full = _resolve_location(location, root, artifacts, include_column=include_columns)
                        if item['file'] not in file_lines:
                            content = full.read_bytes()
                            file_hashes[item['file']] = hashlib.sha256(content).hexdigest()
                            file_lines[item['file']] = content.decode('utf-8', errors='replace').splitlines()
                        lines = file_lines[item['file']]
                        if item['line'] > len(lines):
                            raise ValueError('source line does not exist')
                        entry['path'].append(item)
                        selected.setdefault(item['file'], set()).update(range(max(1, item['line'] - window), min(len(lines), item['line'] + window) + 1))
                    remaining = max_chars
                    for filename, line_set in sorted(selected.items()):
                        chunks = []
                        for line in sorted(line_set):
                            text = file_lines[filename][line - 1]
                            if len(text) + 16 > remaining:
                                continue
                            chunks.append({'line': line, 'text': text})
                            remaining -= len(text) + 16
                        if chunks:
                            entry['context'].append({'file': filename, 'sha256': file_hashes[filename], 'lines': chunks})
                    visible = {(c['file'], line['line']) for c in entry['context'] for line in c['lines']}
                    if any((item['file'], item['line']) not in visible for item in entry['path']):
                        raise ValueError('bounded context does not contain every path node')
                except (ValueError, OSError, KeyError, TypeError) as exc:
                    entry['context_error'] = str(exc)
                    entry['context'] = []
                entries.append(entry)
    return hashlib.sha256(raw).hexdigest(), entries


def collect_narrowing_candidates(sarif_path, source_root, max_candidates=50, window=160, max_chars=32000):
    """Collect location evidence without presenting syntactic anchors as an execution path."""
    if not 1 <= max_candidates <= 50 or not 1 <= window <= 200 or not 1000 <= max_chars <= 64000:
        raise ValueError('invalid structural review bounds')
    root = Path(source_root).resolve(strict=True)
    raw = Path(sarif_path).read_bytes()
    data = json.loads(raw)
    if data.get('version') != '2.1.0' or not isinstance(data.get('runs'), list):
        raise ValueError('expected SARIF 2.1.0 with runs')
    entries = []
    for run_idx, run in enumerate(data['runs']):
        artifacts = run.get('artifacts', [])
        for result_idx, result in enumerate(run.get('results', [])):
            if len(entries) >= max_candidates:
                raise ValueError('too many candidates; reduce input explicitly before review')
            entry = {'id': f'{run_idx}:{result_idx}:0', 'rule_id': result.get('ruleId'),
                     'path': [], 'anchors': [], 'context': [], 'context_error': None,
                     'context_incomplete': False}
            try:
                if result.get('ruleId') != 'iot/cpp-heap-narrowed-copy-candidate':
                    raise ValueError('unsupported structural evidence rule')
                primary = result.get('locations', [])
                related = result.get('relatedLocations', [])
                if len(primary) != 1 or len(related) not in (2, 4):
                    raise ValueError('expected a copy and two or four related structural locations')
                kinds = {'the narrower assignment': 'narrowing', 'the allocation': 'allocation',
                         'the original length declaration': 'original_length_declaration',
                         'the narrow length declaration': 'narrow_length_declaration'}
                locations = [('copy', primary[0])] + [
                    (kinds.get(location.get('message', {}).get('text'), 'structural_evidence'), location)
                    for location in related]
                file_lines, hashes, selected = {}, {}, {}
                for kind, location in locations:
                    item, full = _resolve_location({'location': location}, root, artifacts, include_column=True)
                    if item['file'] not in file_lines:
                        content = full.read_bytes()
                        hashes[item['file']] = hashlib.sha256(content).hexdigest()
                        file_lines[item['file']] = content.decode('utf-8', errors='replace').splitlines()
                    lines = file_lines[item['file']]
                    if item['line'] > len(lines):
                        raise ValueError('structural evidence line does not exist')
                    entry['anchors'].append({'kind': kind, **item})
                    before = 8 if kind.endswith('_declaration') else window
                    after = 8 if kind.endswith('_declaration') else min(window, 25)
                    selected.setdefault(item['file'], set()).update(
                        range(max(1, item['line'] - before), min(len(lines), item['line'] + after) + 1))
                remaining = max_chars
                files = sorted(selected.items())
                for position, (filename, indexes) in enumerate(files):
                    if len(indexes) < len(file_lines[filename]):
                        entry['context_incomplete'] = True
                    anchor_lines = [a['line'] for a in entry['anchors'] if a['file'] == filename]
                    chosen = []
                    file_budget = remaining // (len(files) - position)
                    for number in sorted(indexes, key=lambda n: (min(abs(n-a) for a in anchor_lines), n)):
                        line = file_lines[filename][number - 1]
                        if len(line) + 16 > file_budget:
                            entry['context_incomplete'] = True
                            continue
                        chosen.append({'line': number, 'text': line})
                        remaining -= len(line) + 16
                        file_budget -= len(line) + 16
                    entry['context'].append({'file': filename, 'sha256': hashes[filename],
                                             'lines': sorted(chosen, key=lambda x: x['line'])})
                visible = {(c['file'], row['line']) for c in entry['context'] for row in c['lines']}
                if any((a['file'], a['line']) not in visible for a in entry['anchors']):
                    raise ValueError('bounded context does not contain all structural anchors')
            except (ValueError, TypeError, KeyError, OSError) as exc:
                entry.update(context_error=str(exc), context=[], anchors=[])
            entries.append(entry)
    return hashlib.sha256(raw).hexdigest(), entries


def validate_review(review, entry):
    """Ensure each cited quote is present in the exact context sent for review."""
    if not isinstance(review, dict) or set(review) != {'verdict', 'reason', 'evidence', 'missing_evidence'}:
        raise ValueError('review fields do not match schema')
    if not isinstance(review['verdict'], str) or review['verdict'] not in VERDICTS:
        raise ValueError('invalid verdict')
    if not isinstance(review['reason'], str) or not review['reason'].strip() or len(review['reason']) > 2000:
        raise ValueError('invalid reason')
    if not isinstance(review['missing_evidence'], list) or len(review['missing_evidence']) > 10 or any(not isinstance(x, str) or not x.strip() or len(x) > 500 for x in review['missing_evidence']):
        raise ValueError('invalid missing evidence')
    if review['verdict'] == 'uncertain' and not review['missing_evidence']:
        raise ValueError('uncertain verdict requires missing evidence')
    evidence = review['evidence']
    if not isinstance(evidence, list) or len(evidence) > 10 or (review['verdict'] != 'uncertain' and not evidence):
        raise ValueError('decisive verdict requires evidence')
    visible = {(c['file'], line['line']): line['text'] for c in entry['context'] for line in c['lines']}
    for item in evidence:
        if not isinstance(item, dict) or set(item) != {'file', 'line', 'quote'} or type(item['line']) is not int:
            raise ValueError('invalid evidence location')
        if not isinstance(item['file'], str) or not isinstance(item['quote'], str) or not item['quote'].strip():
            raise ValueError('invalid evidence quote')
        if item['quote'] not in visible.get((item['file'], item['line']), ''):
            raise ValueError('evidence quote is not present at the cited source line')
    return review


def verify_database_snapshot(entries, source_root, database):
    """Verify reviewed files against the CodeQL source archive, without extracting it."""
    from zipfile import ZipFile, BadZipFile
    root = Path(source_root).resolve(strict=True)
    archive = Path(database).resolve(strict=True) / 'src.zip'
    digest = hashlib.sha256()
    with archive.open('rb') as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b''):
            digest.update(chunk)
    try:
        with ZipFile(archive) as zip_file:
            names = zip_file.namelist()
            prefix = root.as_posix().lstrip('/')
            for entry in entries:
                if entry['context_error']:
                    continue
                try:
                    for context in entry['context']:
                        relative = context['file']
                        expected = prefix + '/' + relative
                        matches = [name for name in names if name == expected]
                        if not matches:
                            matches = [name for name in names if name == relative or name.endswith('/' + relative)]
                        if len(matches) != 1:
                            raise ValueError('source file not uniquely present in database snapshot')
                        info = zip_file.getinfo(matches[0])
                        if info.file_size > 2_000_000:
                            raise ValueError('source file exceeds database snapshot size limit')
                        if hashlib.sha256(zip_file.read(info)).hexdigest() != context['sha256']:
                            raise ValueError('current source differs from CodeQL database snapshot')
                except (ValueError, OSError, KeyError) as exc:
                    entry['context_error'] = str(exc)
                    entry['context'] = []
    except BadZipFile:
        raise ValueError('CodeQL database source archive is invalid') from None
    return digest.hexdigest()


def add_supporting_context(entries, source_root, locations, window=25, max_chars=12000):
    """Attach explicitly requested local function context without guessing its meaning."""
    if len(locations) > 3:
        raise ValueError('at most three supporting locations may be requested')
    root = Path(source_root).resolve(strict=True)
    additions = []
    for item in locations:
        try:
            relative, raw_line = item.rsplit(':', 1)
            line = int(raw_line)
            if not relative or Path(relative).is_absolute() or line < 1:
                raise ValueError('invalid supporting location')
            full = (root / relative).resolve(strict=True)
            relative = full.relative_to(root).as_posix()
            if full.suffix.lower() not in CODE_SUFFIXES or full.stat().st_size > 2_000_000:
                raise ValueError('unsupported supporting source file')
            content = full.read_bytes()
            lines = content.decode('utf-8', errors='replace').splitlines()
            if line > len(lines):
                raise ValueError('supporting line does not exist')
            remaining, selected = max_chars, []
            for index in range(max(1, line - window), min(len(lines), line + window) + 1):
                text = lines[index - 1]
                if len(text) + 16 > remaining:
                    continue
                selected.append({'line': index, 'text': text})
                remaining -= len(text) + 16
            if not any(item['line'] == line for item in selected):
                raise ValueError('supporting line exceeds context budget')
            additions.append({'file': relative, 'sha256': hashlib.sha256(content).hexdigest(),
                              'origin': 'explicit_supporting_location', 'lines': selected})
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(f'invalid supporting context: {exc}') from None
    for entry in entries:
        if not entry['context_error']:
            entry['context'].extend(additions)


def add_field_declaration_context(entries, source_root, index_path, *, distance=2, window=5,
                                  max_declarations=8, max_chars=12000):
    """Attach bounded declarations for field accesses near path nodes; this is navigation evidence only."""
    if not 0 <= distance <= 12 or not 0 <= window <= 20 or not 1 <= max_declarations <= 20 or not 1000 <= max_chars <= 24000:
        raise ValueError('invalid field-declaration bounds')
    root = Path(source_root).resolve(strict=True)
    index = Path(index_path)
    if index.stat().st_size > 20_000_000:
        raise ValueError('field-declaration index exceeds size limit')
    with index.open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream)
        expected = ['access_file', 'access_line', 'field_name', 'declaration_file', 'declaration_line']
        if reader.fieldnames != expected:
            raise ValueError('invalid field-declaration index schema')
        rows = list(reader)
    for entry in entries:
        if entry.get('context_error'):
            continue
        selected, seen = [], set()
        for row in rows:
            try:
                access_line, declaration_line = int(row['access_line']), int(row['declaration_line'])
            except (ValueError, TypeError, KeyError):
                continue
            if not row['field_name'] or len(row['field_name']) > 160 or access_line < 1:
                continue
            if not any(p['file'] == row['access_file'] and abs(p['line'] - access_line) <= distance for p in entry['path']):
                continue
            key = (row['declaration_file'], declaration_line)
            if key in seen or declaration_line < 1:
                continue
            seen.add(key)
            selected.append((row['declaration_file'], declaration_line, row['field_name'], row['access_file'], access_line))
        selected.sort()
        remaining = max_chars
        added = 0
        for filename, declaration_line, field_name, access_file, access_line in selected:
            if added >= max_declarations:
                break
            try:
                full = (root / filename).resolve(strict=True)
                relative = full.relative_to(root).as_posix()
                if full.suffix.lower() not in CODE_SUFFIXES or full.stat().st_size > 2_000_000:
                    continue
                content = full.read_bytes()
                lines = content.decode('utf-8', errors='replace').splitlines()
                if declaration_line > len(lines):
                    continue
                first, last = max(1, declaration_line - window), min(len(lines), declaration_line + window)
                excerpt = [{'line': i, 'text': lines[i - 1]} for i in range(first, last + 1)]
                cost = sum(len(x['text']) + 16 for x in excerpt)
                if cost > remaining:
                    continue
                entry['context'].append({'file': relative, 'sha256': hashlib.sha256(content).hexdigest(),
                                         'origin': 'nearby_field_declaration', 'field_name': field_name,
                                         'access_file': access_file, 'access_line': access_line, 'lines': excerpt})
                remaining -= cost
                added += 1
            except (OSError, ValueError, TypeError):
                continue
        entry['field_declaration_summary'] = {'candidates': len(selected), 'included': added,
                                              'omitted': len(selected) - added,
                                              'note': 'Field association is static navigation, not proof of a value or guard.'}


def add_direct_callee_context(entries, source_root, index_path, *, distance=2,
                              max_functions=8, max_function_lines=80, max_chars=12000,
                              origin='nearby_direct_callee', require_assignment=False,
                              exclude_existing=False, require_registration=False):
    """Add bounded source definitions for indexed calls near path nodes.

    The CSV is a navigation index, not proof of semantic relevance or provenance.
    Definitions that do not fit are skipped, never silently truncated.
    """
    root = Path(source_root).resolve(strict=True)
    index = Path(index_path)
    if index.stat().st_size > 20_000_000:
        raise ValueError('direct-callee index exceeds size limit')
    expected = ['call_file', 'call_line', 'callee', 'definition_file', 'definition_start', 'definition_end']
    with_assignments = expected + ['assignment_file', 'assignment_line']
    with_registration = with_assignments + ['registration_file', 'registration_line']
    candidates = []
    with index.open(encoding='utf-8', newline='') as file:
        reader = csv.DictReader(file)
        if (reader.fieldnames not in (expected, with_assignments, with_registration)
                or (require_assignment and reader.fieldnames not in (with_assignments, with_registration))
                or (require_registration and reader.fieldnames != with_registration)):
            raise ValueError('direct-callee index has unexpected columns')
        for row in reader:
            try:
                call_line, start, end = (int(row[k]) for k in ('call_line', 'definition_start', 'definition_end'))
                assignment_file = row.get('assignment_file', '')
                assignment_line = int(row['assignment_line']) if assignment_file else 0
                registration_file = row.get('registration_file', '')
                registration_line = int(row['registration_line']) if registration_file else 0
                if min(call_line, start) < 1 or end < start or end - start + 1 > max_function_lines:
                    continue
                if reader.fieldnames in (with_assignments, with_registration) and (not assignment_file or assignment_line < 1):
                    raise ValueError('invalid assignment evidence')
                if reader.fieldnames == with_registration and (not registration_file or registration_line < 1):
                    raise ValueError('invalid registration evidence')
                candidates.append((row['call_file'], call_line, row['callee'], row['definition_file'], start, end,
                                   assignment_file, assignment_line, registration_file, registration_line))
            except (ValueError, TypeError, KeyError):
                raise ValueError('invalid row in direct-callee index') from None
    for entry in entries:
        if entry['context_error']:
            continue
        ranked = []
        for call_file, call_line, callee, filename, start, end, assignment_file, assignment_line, registration_file, registration_line in candidates:
            nearby = [abs(p['line'] - call_line) for p in entry['path'] if p['file'] == call_file]
            if nearby and min(nearby) <= distance:
                ranked.append((min(nearby), call_file, call_line, callee, filename, start, end, assignment_file, assignment_line, registration_file, registration_line))
        seen, remaining, added = set(), max_chars, 0
        if exclude_existing:
            for context in entry['context']:
                if context.get('origin') in {'nearby_direct_callee', 'possible_indirect_callee', 'field_assignment_candidate', 'callback_object_flow_candidate'} and context['lines']:
                    seen.add((context['file'], context['lines'][0]['line'], context['lines'][-1]['line']))
        for _, call_file, call_line, callee, filename, start, end, assignment_file, assignment_line, registration_file, registration_line in sorted(ranked):
            key = (filename, start, end)
            if key in seen:
                continue
            try:
                if Path(filename).is_absolute():
                    continue
                full = (root / filename).resolve(strict=True)
                relative = full.relative_to(root).as_posix()
                if full.suffix.lower() not in CODE_SUFFIXES or full.stat().st_size > 2_000_000:
                    continue
                content = full.read_bytes()
                lines = content.decode('utf-8', errors='replace').splitlines()
                if end > len(lines):
                    continue
                selected = [{'line': i, 'text': lines[i - 1]} for i in range(start, end + 1)]
                size = sum(len(line['text']) + 16 for line in selected)
                assignment_context = None
                registration_context = None
                if assignment_file:
                    if Path(assignment_file).is_absolute():
                        continue
                    assigned_full = (root / assignment_file).resolve(strict=True)
                    assigned_rel = assigned_full.relative_to(root).as_posix()
                    if assigned_full.suffix.lower() not in CODE_SUFFIXES or assigned_full.stat().st_size > 2_000_000:
                        continue
                    assigned_content = assigned_full.read_bytes()
                    assigned_lines = assigned_content.decode('utf-8', errors='replace').splitlines()
                    if assignment_line > len(assigned_lines):
                        continue
                    excerpt = [{'line': i, 'text': assigned_lines[i - 1]}
                               for i in range(max(1, assignment_line - 15), min(len(assigned_lines), assignment_line + 15) + 1)]
                    excerpt_size = sum(len(line['text']) + 16 for line in excerpt)
                    if excerpt_size > 4000:
                        continue
                    size += excerpt_size
                    assignment_context = {'file': assigned_rel, 'sha256': hashlib.sha256(assigned_content).hexdigest(),
                                          'origin': 'possible_callback_assignment', 'callee': callee,
                                          'assignment_line': assignment_line, 'lines': excerpt}
                if registration_file:
                    if Path(registration_file).is_absolute():
                        continue
                    reg_full = (root / registration_file).resolve(strict=True)
                    reg_rel = reg_full.relative_to(root).as_posix()
                    if reg_full.suffix.lower() not in CODE_SUFFIXES or reg_full.stat().st_size > 2_000_000:
                        continue
                    reg_content = reg_full.read_bytes()
                    reg_lines = reg_content.decode('utf-8', errors='replace').splitlines()
                    if registration_line > len(reg_lines):
                        continue
                    excerpt = [{'line': i, 'text': reg_lines[i - 1]}
                               for i in range(max(1, registration_line - 10), min(len(reg_lines), registration_line + 10) + 1)]
                    excerpt_size = sum(len(line['text']) + 16 for line in excerpt)
                    if excerpt_size > 4000:
                        continue
                    size += excerpt_size
                    registration_context = {'file': reg_rel, 'sha256': hashlib.sha256(reg_content).hexdigest(),
                                            'origin': 'possible_callback_object_flow_source', 'callee': callee,
                                            'registration_line': registration_line, 'lines': excerpt}
                if size > remaining:
                    continue
            except (OSError, ValueError):
                continue
            seen.add(key)
            added += 1
            entry['context'].append({'file': relative, 'sha256': hashlib.sha256(content).hexdigest(),
                                     'origin': origin, 'callee': callee,
                                     'call_site': {'file': call_file, 'line': call_line}, 'lines': selected})
            if assignment_context:
                entry['context'].append(assignment_context)
            if registration_context:
                entry['context'].append(registration_context)
            remaining -= size
            if added >= max_functions:
                break


def add_second_hop_callee_context(entries, source_root, index_path, *, max_functions=8,
                                  max_function_lines=80, max_chars=12000):
    """Follow direct calls inside selected whole first-hop definitions once.

    Edges are index claims, not proven runtime call paths. The original SARIF
    nodes, existing contexts, and conservative verdict policy are unchanged.
    """
    index = Path(index_path)
    if index.stat().st_size > 20_000_000:
        raise ValueError('direct-callee index exceeds size limit')
    expected = ['call_file', 'call_line', 'callee', 'definition_file', 'definition_start', 'definition_end']
    with index.open(encoding='utf-8', newline='') as file:
        reader = csv.DictReader(file)
        if reader.fieldnames != expected:
            raise ValueError('second hop requires a direct-callee index')
        call_sites = set()
        for row in reader:
            try:
                line = int(row['call_line'])
                if line < 1:
                    raise ValueError('invalid call line')
                call_sites.add((row['call_file'], line))
            except (ValueError, TypeError, KeyError):
                raise ValueError('invalid row in direct-callee index') from None
    for entry in entries:
        if entry['context_error']:
            continue
        parents = [c for c in entry['context'] if c.get('origin') in
                   {'nearby_direct_callee', 'possible_indirect_callee', 'field_assignment_candidate', 'callback_object_flow_candidate'}]
        parent_lines = {(c['file'], line['line']) for c in parents for line in c['lines']}
        matching = sorted(call_sites & parent_lines)
        if len(matching) > 1000:
            raise ValueError('too many second-hop call sites; reduce the first-hop context')
        shadow = {'path': [{'file': name, 'line': line} for name, line in matching],
                  'context': list(entry['context']), 'context_error': None}
        previous_count = len(shadow['context'])
        add_direct_callee_context([shadow], source_root, index, distance=0, max_functions=max_functions,
                                  max_function_lines=max_function_lines, max_chars=max_chars,
                                  origin='second_hop_direct_callee', exclude_existing=True)
        for context in shadow['context'][previous_count:]:
            call = context['call_site']
            context['possible_callers'] = [{'file': c['file'], 'callee': c['callee'],
                                            'start_line': c['lines'][0]['line'], 'end_line': c['lines'][-1]['line']}
                                           for c in parents if c['file'] == call['file'] and
                                           any(line['line'] == call['line'] for line in c['lines'])]
            entry['context'].append(context)


def apply_review_policy(review):
    """Never equate an LLM suggestion with a verified security finding or suppression."""
    return {'model_suggestion': review['verdict'], 'effective_verdict': 'uncertain',
            'verification': 'requires independent review; no automatic suppression'}
