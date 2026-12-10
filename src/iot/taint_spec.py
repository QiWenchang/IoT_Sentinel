"""Validation of the deliberately narrow initial C/C++ taint specification."""
import re

_IDENTIFIER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_ID = re.compile(r'^[A-Za-z0-9_.-]+$')

# These standard transformations propagate existing data; they are not by
# themselves evidence of an external trust boundary. Manual experiments may
# still deliberately designate intermediate points as assumptions.
# Classes about the bounds of a memory access: a write past a buffer (CWE-122 stands for the write
# classes) and a read past it. They share scalar length sources and scalar length sinks.
MEMORY_CLASSES = ('CWE-122', 'CWE-125')

_TRANSFORMATIONS = {'memcpy', 'memmove', 'strcpy', 'strncpy', 'strcat',
                    'strncat', 'sprintf', 'snprintf', 'vsprintf', 'vsnprintf'}


def validate_specs(specs, candidates, cwe, *, allow_missing_source=False, allow_partial=False, allow_sanitizer=False,
                   allow_missing_sink=False):
    """Reject unsupported semantics, missing candidates and ambiguous entries.

    candidates maps a direct call target name to its observed argument indices.
    The result preserves no unvalidated fields, so it is safe to render as QL.
    """
    if type(allow_missing_source) is not bool:
        raise ValueError('allow_missing_source must be boolean')
    if type(allow_partial) is not bool:
        raise ValueError('allow_partial must be boolean')
    if type(allow_sanitizer) is not bool:
        raise ValueError('allow_sanitizer must be boolean')
    if type(allow_missing_sink) is not bool:
        raise ValueError('allow_missing_sink must be boolean')
    # Where the query brings its own sinks (always for CWE-134; for other classes the caller says so with
    # allow_missing_sink) a specification list may hold sources only, or nothing when sources are built in too.
    builtin_sinks = cwe == 'CWE-134' or allow_missing_sink
    if cwe not in {'CWE-78', 'CWE-22', 'CWE-122', 'CWE-125', 'CWE-134'} or not isinstance(specs, list) or (
            not specs and not allow_partial and not (builtin_sinks and allow_missing_source)):
        raise ValueError('expected a nonempty spec list and a supported CWE')
    result, ids, semantic_keys = [], set(), set()
    required = {'id', 'function', 'role', 'cwe_ids', 'access', 'origin', 'evidence', 'confidence', 'trust_boundary'}
    for spec in specs:
        if not isinstance(spec, dict) or set(spec) not in (required, required | {'call_condition'}):
            raise ValueError('spec fields do not match the required schema')
        ident, fn, role = spec['id'], spec['function'], spec['role']
        if not isinstance(ident, str) or not _ID.fullmatch(ident) or ident in ids:
            raise ValueError('invalid or duplicate spec id')
        if not isinstance(fn, str) or not _IDENTIFIER.fullmatch(fn) or fn not in candidates:
            raise ValueError('function must be a named observed direct call target')
        if not isinstance(role, str) or role not in {'source', 'sink', 'sanitizer'}:
            raise ValueError('only source, sink and sanitizer roles are supported')
        if role == 'sanitizer':
            # A sanitizer rewrites or validates a string buffer in place. It is an
            # assumption about the function's effect, never a proof of safety.
            if not allow_sanitizer:
                raise ValueError('sanitizer specifications require the barrier mode')
            if cwe not in {'CWE-22', 'CWE-78'}:
                raise ValueError('sanitizers are supported only for CWE-22 and CWE-78')
            if 'call_condition' in spec or fn in _TRANSFORMATIONS:
                raise ValueError('a copy or format function, or a conditional call, cannot be a sanitizer')
        if not isinstance(spec['cwe_ids'], list) or spec['cwe_ids'] != [cwe]:
            raise ValueError('spec must target exactly the selected CWE')
        if not isinstance(spec['origin'], str) or spec['origin'] not in {'seed', 'manual', 'mock', 'llm'}:
            raise ValueError('invalid origin')
        if role == 'source' and spec['origin'] == 'llm' and fn in _TRANSFORMATIONS:
            raise ValueError('standard copy/format operations are propagation, not proven input sources')
        if spec['trust_boundary'] not in ('network', 'fixture', 'unknown', 'not_applicable'):
            raise ValueError('unsupported trust boundary')
        evidence = spec['evidence']
        if not isinstance(evidence, list) or not evidence or any(not isinstance(x, str) or not x.strip() for x in evidence):
            raise ValueError('evidence must be a nonempty list of strings')
        confidence = spec['confidence']
        if isinstance(confidence, bool) or not isinstance(confidence, (float, int)) or not 0 <= confidence <= 1:
            raise ValueError('confidence must be a number between 0 and 1')
        access = spec['access']
        if not isinstance(access, dict) or not isinstance(access.get('kind'), str) or access['kind'] not in {'return', 'argument'}:
            raise ValueError('access kind must be return or argument')
        kind = access['kind']
        expected_fields = {'kind', 'direction', 'indirection'} | ({'index'} if kind == 'argument' else set())
        if set(access) != expected_fields or type(access['indirection']) is not int:
            raise ValueError('invalid access fields or indirection')
        allowed_indirections = ({0, 1, 2} if cwe in MEMORY_CLASSES else
                                {0, 1} if role == 'source' and kind == 'return' else {1})
        if access['indirection'] not in allowed_indirections:
            raise ValueError('unsupported indirection for selected CWE')
        if cwe == 'CWE-125' and role == 'sink' and access['indirection'] != 0:
            raise ValueError('a read sink is a scalar length, count or offset argument (indirection 0)')
        if role == 'source' and kind == 'argument' and access['indirection'] == 0:
            raise ValueError('source output arguments require indirect access')
        if access['direction'] != ('input' if role == 'sink' else 'output'):
            raise ValueError('source and sanitizer must be output and sink must be input')
        if role in ('sink', 'sanitizer') and kind != 'argument':
            raise ValueError('only argument sinks and sanitizers are supported')
        if role == 'source' and fn in {'recvmsg', 'recvmmsg'}:
            raise ValueError('recvmsg/recvmmsg network payload requires unsupported nested-field access')
        if kind == 'argument':
            index = access['index']
            if type(index) is not int or index < 0 or index not in candidates[fn]:
                raise ValueError('argument index was not observed for this function')
        condition = spec.get('call_condition')
        if condition is not None and not (condition == 'shell_execl_dash_c' and cwe == 'CWE-78' and
                role == 'sink' and fn in {'execl', 'execlp'} and kind == 'argument' and
                access['index'] == 3 and access['indirection'] == 1):
            raise ValueError('unsupported call condition for this source or sink')
        if ('call_condition' in spec and condition is None):
            raise ValueError('unsupported call condition for this source or sink')
        if spec['origin'] == 'llm' and cwe == 'CWE-78' and role == 'sink' and fn in {'execl', 'execlp'} and condition != 'shell_execl_dash_c':
            raise ValueError('model execl command sinks require the supported shell_execl_dash_c condition on argument 3')
        key = (fn, role, kind, access.get('index'), access['indirection'], condition)
        if key in semantic_keys:
            if spec['origin'] == 'llm':
                continue   # a model repeating a selection costs nothing; keep the first
            raise ValueError('duplicate source or sink semantics')
        ids.add(ident)
        semantic_keys.add(key)
        result.append(spec)
    roles = {spec['role'] for spec in result} - {'sanitizer'}
    if builtin_sinks and (roles == {'source'} or (allow_missing_source and not roles)):
        return sorted(result, key=lambda spec: spec['id'])
    if not allow_partial and roles != {'source', 'sink'} and not (allow_missing_source and roles == {'sink'}):
        raise ValueError('at least one source and one sink are required')
    return sorted(result, key=lambda spec: spec['id'])
