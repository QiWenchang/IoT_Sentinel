"""Prepare narrowly scoped, explicitly assumed printf-style flow summaries."""
import csv
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

_IDENTIFIER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_CONVERSION = re.compile(r"%[-+ #0']*(?P<width>\*|[0-9]*)(?:\.(?P<precision>\*|[0-9]*))?(?P<length>hh|ll|[hljztL])?(?P<conversion>[diuoxXfFeEgGaAcspn])")


def string_argument_offsets(format_string):
    """Return variadic offsets read through %s, or None for unsupported syntax.

    This is a small, conservative printf subset. It intentionally rejects
    positional, custom and non-ASCII formats instead of guessing.
    """
    if not isinstance(format_string, str) or len(format_string) > 512 or any(not 32 <= ord(c) <= 126 for c in format_string):
        return None
    i, consumed, offsets, conversions = 0, 0, [], 0
    while i < len(format_string):
        if format_string[i] != '%':
            i += 1
            continue
        if format_string[i:i + 2] == '%%':
            i += 2
            continue
        match = _CONVERSION.match(format_string, i)
        if not match:
            return None
        conversions += 1
        if conversions > 32:
            return None
        consumed += int(match.group('width') == '*') + int(match.group('precision') == '*')
        if match.group('conversion') == 's' and not match.group('length'):
            offsets.append(consumed)
        consumed += 1
        i = match.end()
    return offsets


def prepare_models(document, calls_file, candidates):
    """Bind manual formatter assumptions to observed source-defined variadic calls.

    The CSV is an index, not proof the wrapper really propagates. Origin stays
    manual; users must review implementations and the database/source snapshot.
    """
    if not isinstance(document, dict) or set(document) != {'schema_version', 'formatters'} or document['schema_version'] != 1:
        raise ValueError('invalid format-model document')
    if not isinstance(document['formatters'], list) or not 1 <= len(document['formatters']) <= 20:
        raise ValueError('expected 1–20 manual formatters')
    path = Path(calls_file)
    with path.open(newline='', encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    prepared, seen = [], set()
    required = {'function', 'output_index', 'format_index', 'first_variadic_index', 'origin', 'evidence'}
    for item in document['formatters']:
        if not isinstance(item, dict) or set(item) != required:
            raise ValueError('invalid formatter fields')
        name = item['function']
        if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or name not in candidates or name in seen:
            raise ValueError('formatter must be a unique observed direct function name')
        seen.add(name)
        out, fmt, first = item['output_index'], item['format_index'], item['first_variadic_index']
        if any(type(x) is not int for x in (out, fmt, first)) or not (0 <= out < first <= 20 and 0 <= fmt < first and out != fmt):
            raise ValueError('invalid formatter argument indices')
        if out not in candidates[name] or fmt not in candidates[name]:
            raise ValueError('formatter arguments were not observed')
        if item['origin'] != 'manual' or not isinstance(item['evidence'], list) or not item['evidence'] or any(not isinstance(x, str) or not x.strip() for x in item['evidence']):
            raise ValueError('formatter requires manual origin and evidence')
        matches = [r for r in rows if r.get('function') == name and r.get('literal_index') == str(fmt)
                   and r.get('fixed_parameters') == str(first)]
        if not matches:
            raise ValueError(f'no matching source-defined variadic format calls for {name}')
        formats = {}
        unsupported = set()
        for row in matches:
            value = row.get('literal_value')
            offsets = string_argument_offsets(value)
            if offsets is None:
                unsupported.add(value)
            elif offsets:
                formats[value] = [first + index for index in offsets]
        if not formats:
            raise ValueError(f'no supported string formats observed for {name}')
        if len(formats) > 500 or any(index > 100 for indices in formats.values() for index in indices):
            raise ValueError('format summary exceeds limits')
        definitions = sorted({(r.get('definition_file', ''), r.get('definition_line', '')) for r in matches})
        if len(definitions) != 1 or not all(definitions[0]):
            raise ValueError(f'ambiguous formatter definition for {name}')
        prepared.append({**item, 'formats': formats, 'definition_file': definitions[0][0],
                         'definition_line': int(definitions[0][1]),
                         'observed_calls': len(matches), 'unsupported_format_count': len(unsupported)})
    return {'schema_version': 1, 'call_index_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'formatters': prepared,
            'warning': 'Manual may-flow assumption; not proof of attacker control, reachability, or absence of sanitization.'}


def render_predicate(prepared, candidates):
    """Render validated, literal-specific one-level taint steps."""
    if not isinstance(prepared, dict) or prepared.get('schema_version') != 1 or not isinstance(prepared.get('formatters'), list):
        raise ValueError('invalid prepared format models')
    clauses = []
    for item in prepared['formatters']:
        name = item.get('function')
        out, fmt, first = item.get('output_index'), item.get('format_index'), item.get('first_variadic_index')
        if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or name not in candidates or item.get('origin') != 'manual':
            raise ValueError('invalid prepared formatter')
        if any(type(x) is not int for x in (out, fmt, first)) or not (0 <= out < first <= 20 and 0 <= fmt < first and out != fmt):
            raise ValueError('invalid prepared formatter indices')
        if out not in candidates[name] or fmt not in candidates[name]:
            raise ValueError('prepared formatter arguments were not observed')
        definition_file = item.get('definition_file')
        if (not isinstance(definition_file, str) or not definition_file or len(definition_file) > 512
                or not definition_file.isascii() or any(ord(c) < 32 for c in definition_file)
                or PurePosixPath(definition_file).is_absolute() or '..' in PurePosixPath(definition_file).parts):
            raise ValueError('invalid formatter definition path')
        formats = item.get('formats')
        if not isinstance(formats, dict) or not 1 <= len(formats) <= 500:
            raise ValueError('invalid prepared formats')
        literals = []
        for literal, indices in sorted(formats.items()):
            offsets = string_argument_offsets(literal)
            if not offsets or indices != [first + offset for offset in offsets] or any(index > 100 for index in indices):
                raise ValueError('prepared format mapping is invalid')
            for index in indices:
                literals.append('      (call.getArgument(%d).getUnconverted().(StringLiteral).getValue() = %s and arg = %d)' %
                                (fmt, json.dumps(literal, ensure_ascii=True), index))
        clauses.append('''    exists(FunctionCall call, int arg |
      call.getTarget().hasGlobalName(%s) and
      call.getTarget().hasDefinition() and call.getTarget().getDefinitionLocation().getFile().getRelativePath() = %s and
      call.getTarget().isVarargs() and call.getTarget().getNumberOfParameters() = %d and
      (
%s
      ) and
      input.asIndirectExpr(1) = call.getArgument(arg) and
      output.asDefiningArgument(1) = call.getArgument(%d)
    )''' % (json.dumps(name), json.dumps(definition_file), first, '\n      or\n'.join(literals), out))
    if not clauses:
        raise ValueError('prepared format models cannot be empty')
    return '  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {\n' + '\n    or\n'.join(clauses) + '\n  }\n'
