"""Attach bounded, snapshot-checkable guard evidence to SARIF paths.

A dominating branch and a shared variable are review clues, not a proof that a
check is effective, checks the same value at use time, or prevents a CWE.
"""
import csv
import hashlib
from pathlib import Path
from .context_validator import CODE_SUFFIXES

GUARD_COLUMNS = {'guard_file', 'guard_line', 'guard_function', 'controlling_result',
                 'shared_variable', 'argument_relation', 'call_file', 'call_line',
                 'call_function', 'call_argument_index', 'definition_file',
                 'definition_start', 'definition_end'}
ARGUMENT_COLUMNS = {'call_file', 'call_line', 'call_function', 'call_argument_index',
                    'argument_file', 'argument_line', 'argument_column',
                    'argument_end_line', 'argument_end_column'}
KEY = ('call_file', 'call_line', 'call_function', 'call_argument_index')
COLUMNS = GUARD_COLUMNS | ARGUMENT_COLUMNS


def _read_index(path, columns, integer_fields, max_rows):
    data = []
    with Path(path).open(newline='', encoding='utf-8') as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not columns.issubset(reader.fieldnames):
            raise ValueError('index is missing required columns')
        for row in reader:
            if len(data) >= max_rows:
                raise ValueError('index exceeds row limit')
            try:
                parsed = {key: row[key] for key in columns}
                for field in integer_fields:
                    parsed[field] = int(parsed[field])
            except (KeyError, ValueError, TypeError):
                raise ValueError('index contains invalid fields') from None
            if any(not value or len(value) > 1024 for key, value in parsed.items() if key not in integer_fields):
                raise ValueError('index contains invalid values')
            data.append(parsed)
    return data


def read_guard_index(path, max_rows=100000):
    rows = _read_index(path, GUARD_COLUMNS,
                       ('guard_line', 'call_line', 'definition_start', 'definition_end', 'call_argument_index'), max_rows)
    for row in rows:
        if (min(row['guard_line'], row['call_line'], row['definition_start']) < 1 or
                row['definition_end'] < row['definition_start'] or row['call_argument_index'] < 0 or
                row['controlling_result'] not in ('true', 'false') or
                row['argument_relation'] not in ('direct', 'one_call_wrapper')):
            raise ValueError('guard index contains invalid values')
    return rows


def read_argument_index(path, max_rows=500000):
    rows = _read_index(path, ARGUMENT_COLUMNS, ('call_line', 'call_argument_index', 'argument_line',
                                                 'argument_column', 'argument_end_line', 'argument_end_column'), max_rows)
    for row in rows:
        if (min(row['call_line'], row['argument_line'], row['argument_column'], row['argument_end_column']) < 1 or
                row['call_argument_index'] < 0 or row['argument_end_line'] < row['argument_line'] or
                (row['argument_end_line'] == row['argument_line'] and row['argument_end_column'] < row['argument_column'])):
            raise ValueError('argument index contains invalid values')
    return rows


def join_guard_arguments(guards, arguments):
    """Associate only unique call/name/index matches; skip ambiguous sites."""
    by_call = {}
    for argument in arguments:
        by_call.setdefault(tuple(argument[key] for key in KEY), []).append(argument)
    joined, unmatched, ambiguous = [], 0, 0
    for guard in guards:
        candidates = by_call.get(tuple(guard[key] for key in KEY), [])
        if not candidates:
            unmatched += 1
        elif len(candidates) != 1:
            ambiguous += 1
        else:
            joined.append({**guard, **candidates[0]})
    return joined, {'matched': len(joined), 'unmatched': unmatched, 'ambiguous': ambiguous}


def _context(root, relative, start, end, max_lines=120, max_chars=16000):
    full = (root / relative).resolve(strict=True)
    full.relative_to(root)
    if full.suffix.lower() not in CODE_SUFFIXES or full.stat().st_size > 2_000_000:
        raise ValueError('guard source is not a supported bounded C/C++ file')
    content = full.read_bytes()
    lines = content.decode('utf-8', errors='replace').splitlines()
    if start < 1 or start > len(lines) or end < start or end > len(lines):
        raise ValueError('guard source range does not exist')
    count = end - start + 1
    if count > max_lines:
        return None
    selected = [{'line': number, 'text': lines[number - 1]} for number in range(start, end + 1)]
    if sum(len(line['text']) + 16 for line in selected) > max_chars:
        return None
    return {'file': full.relative_to(root).as_posix(), 'sha256': hashlib.sha256(content).hexdigest(),
            'lines': selected}


def attach_guard_evidence(entries, rows, source_root, max_per_path=20):
    """Match controlled-call locations exactly; retain uncertainty and original paths."""
    root = Path(source_root).resolve(strict=True)
    if not 1 <= max_per_path <= 100:
        raise ValueError('max guard records per path must be 1–100')
    by_call = {}
    for row in rows:
        by_call.setdefault((row['argument_file'], row['argument_line']), []).append(row)
    auxiliaries = []
    for entry in entries:
        entry['guard_evidence'] = []
        entry['guard_evidence_truncated'] = False
        entry['guard_matching'] = {'method': 'file_and_column_within_argument_span',
                                   'missing_columns': sum('column' not in loc for loc in entry.get('path', [])),
                                   'limitation': 'Only locations on the argument start line are joined.'}
        if entry.get('context_error'):
            continue
        hits, keys = [], set()
        for loc in entry.get('path', []):
            for row in by_call.get((loc['file'], loc['line']), []):
                column = loc.get('column')
                if type(column) is not int or column < row['argument_column'] or (
                        row['argument_end_line'] == row['argument_line'] and column > row['argument_end_column']):
                    continue
                key = tuple(row[k] for k in sorted(COLUMNS))
                if key not in keys:
                    keys.add(key)
                    hits.append(row)
        if len(hits) > max_per_path:
            entry['guard_evidence_truncated'] = True
        for row in hits[:max_per_path]:
            item = {'relation': row, 'status': 'unverified', 'effective_verdict': 'uncertain',
                    'limitations': ['Branch control and a shared variable do not prove sanitization.',
                                    'The variable may be modified between check and use.',
                                    'Wrapper-argument association is syntactic; returned data may differ.'],
                    'context': [], 'context_error': None, 'definition_complete': False}
            try:
                check = _context(root, row['guard_file'], row['guard_line'], row['guard_line'])
                definition = _context(root, row['definition_file'], row['definition_start'], row['definition_end'])
                if not check:
                    raise ValueError('guard line exceeds context limits')
                item['context'].append(check)
                if definition:
                    item['context'].append(definition)
                    item['definition_complete'] = True
                # verify_database_snapshot consumes this exact shape and clears invalid contexts.
                auxiliaries.append(item)
            except (OSError, ValueError, KeyError) as exc:
                item['context_error'] = str(exc)
                item['context'] = []
            entry['guard_evidence'].append(item)
    return auxiliaries


def render_guard_report(document):
    """Render a concise advisory report; do not turn evidence into a verdict."""
    def cell(value):
        return str(value).replace('\\', '\\\\').replace('|', '\\|').replace('\n', ' ').replace('\r', ' ')

    lines = ['# 路径检查证据', '',
             '以下仅记录控制流和参数关联，不能证明检查有效，也不会删除原始告警。', '']
    joining = document.get('argument_join')
    if joining:
        lines += [f"索引关联：匹配 {joining['matched']} 条，未匹配 {joining['unmatched']} 条，因歧义跳过 {joining['ambiguous']} 条。", '']
    lines += ['| 路径 | 检查调用 | 受控调用及参数 | 分支结果 | 可达线索 | 同分支线索 | 源码核验 |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for entry in document['entries']:
        if entry.get('context_error'):
            lines.append(f"| {cell(entry['id'])} | 上下文不可用 | — | — | — | — | 未核验 |")
        elif not entry['guard_evidence']:
            lines.append(f"| {cell(entry['id'])} | 未发现可关联检查 | — | — | — | — | — |")
        for item in entry['guard_evidence']:
            relation = item['relation']
            check = f"{relation['guard_function']} ({relation['guard_file']}:{relation['guard_line']})"
            use = f"{relation['call_function']} 参数 {relation['call_argument_index']} ({relation['call_file']}:{relation['call_line']})"
            status = '已匹配数据库源码' if item['status'] == 'snapshot_verified' else '未核验'
            if not item['definition_complete']:
                status += '；定义未完整展示'
            def describe_analysis(analysis):
                status = analysis.get('status')
                text = {'possible_direct_write': '发现可能写入',
                        'no_direct_write_observed': '未观察到直接写入或指针调用',
                        'possible_call_side_effect': '存在可能产生副作用的调用'}.get(status, '未分析')
                if status == 'possible_direct_write' and any(write.get('relation', {}).get('write_kind') == 'possible_call_side_effect'
                                                            for write in analysis.get('writes', [])):
                    text += '及可能副作用调用'
                writes = analysis.get('writes', [])
                if writes:
                    positions = list(dict.fromkeys(f"{write['relation']['write_file']}:{write['relation']['write_line']}" for write in writes))
                    text += '：' + '、'.join(positions[:3])
                    if len(positions) > 3:
                        text += ' 等'
                if any(write.get('status') != 'snapshot_verified' for write in writes):
                    text += '（源码未核验）'
                if analysis.get('truncated'):
                    text += '（已截断）'
                return text
            broad = describe_analysis(item.get('write_analysis', {}))
            branch = describe_analysis(item.get('same_branch_analysis', {}))
            lines.append(f"| {cell(entry['id'])} | {cell(check)} | {cell(use)} | {cell(relation['controlling_result'])} | {cell(broad)} | {cell(branch)} | {status} |")
        if entry.get('guard_matching', {}).get('missing_columns', 0):
            lines.append(f"| {cell(entry['id'])} | 路径节点缺少列信息 | — | — | — | — | 关联不完整 |")
        if entry['guard_evidence_truncated']:
            lines.append(f"| {cell(entry['id'])} | 结果已截断 | — | — | — | — | — |")
    lines += ['', '分支结果表示检查函数返回值的真假，不表示安全或不安全。变量可能在检查后改变；经包装传参不保证包装函数返回相同内容。',
              '仅匹配路径节点与受控参数起始行及列范围；未匹配不表示没有检查。',
              '可达线索允许经过循环；同分支线索更严格但可能遗漏未由该分支支配的写入。两者只覆盖部分直接赋值和指针传参调用；调用不一定改变数据，未观察到也不证明数据未变化。', '']
    return '\n'.join(lines)


WRITE_KEY = ('guard_file', 'guard_line', 'guard_function', 'call_file', 'call_line',
             'call_function', 'call_argument_index', 'shared_variable')
WRITE_COLUMNS = set(WRITE_KEY) | {'write_file', 'write_line', 'write_column', 'write_kind'}


def read_write_index(path, max_rows=500000):
    rows = _read_index(path, WRITE_COLUMNS, ('guard_line', 'call_line', 'call_argument_index',
                                             'write_line', 'write_column'), max_rows)
    for row in rows:
        if (min(row['guard_line'], row['call_line'], row['write_line'], row['write_column']) < 1 or
                row['call_argument_index'] < 0 or row['write_kind'] not in ('variable', 'pointee_or_element', 'possible_call_side_effect')):
            raise ValueError('write index contains invalid values')
    return rows


def attach_write_evidence(entries, rows, source_root, max_per_guard=20, analysis_key='write_analysis'):
    """Attach possible intraprocedural direct writes, never a stability verdict."""
    root = Path(source_root).resolve(strict=True)
    if not 1 <= max_per_guard <= 100:
        raise ValueError('max writes per guard must be 1–100')
    if analysis_key not in ('write_analysis', 'same_branch_analysis'):
        raise ValueError('unsupported write analysis key')
    by_relation = {}
    for row in rows:
        by_relation.setdefault(tuple(row[key] for key in WRITE_KEY), []).append(row)
    auxiliaries = []
    for entry in entries:
        for guard in entry.get('guard_evidence', []):
            key = tuple(guard['relation'][field] for field in WRITE_KEY)
            matches = by_relation.get(key, [])
            seen, unique = set(), []
            for row in matches:
                identity = tuple(row[field] for field in sorted(WRITE_COLUMNS))
                if identity not in seen:
                    unique.append(row)
                    seen.add(identity)
            kinds = {item['write_kind'] for item in unique}
            status = ('possible_direct_write' if kinds & {'variable', 'pointee_or_element'} else
                      'possible_call_side_effect' if 'possible_call_side_effect' in kinds else
                      'no_direct_write_observed')
            guard[analysis_key] = {
                'status': status,
                'writes': [], 'truncated': len(unique) > max_per_guard,
                'limitations': ['Only direct variable/pointee writes and calls receiving a pointer or address of the variable are indexed.',
                                'Aliases, structure fields, calls without a direct pointer argument, concurrent changes and writes inside the check are not covered.',
                                'Unspecified C/C++ expression evaluation orders may not be fully represented.',
                                'CFG reachability is a may relation; a write is not proof of a feasible execution.',
                                'No indexed write does not prove that the checked data is unchanged.']}
            if analysis_key == 'same_branch_analysis':
                guard[analysis_key]['limitations'].append('Only changes and uses both controlled by the same guard branch are included; other paths may be omitted.')
            for row in unique[:max_per_guard]:
                item = {'relation': row, 'status': 'unverified', 'context': [], 'context_error': None}
                try:
                    context = _context(root, row['write_file'], row['write_line'], row['write_line'])
                    if not context:
                        raise ValueError('write line exceeds context limits')
                    item['context'].append(context)
                    auxiliaries.append(item)
                except (OSError, ValueError, KeyError) as exc:
                    item['context_error'] = str(exc)
                    item['context'] = []
                guard[analysis_key]['writes'].append(item)
    return auxiliaries
