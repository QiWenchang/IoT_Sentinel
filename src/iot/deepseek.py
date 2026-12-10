"""DeepSeek API adapter; credentials are only sent in the authorization header."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.request
from .prompts import SYSTEM_PROMPT
from . import llm
from .llm import NonRetryableError, read_api_key, request_json   # noqa: F401 (re-exported)

MODEL = 'deepseek-flash'
ENDPOINT = llm.DEFAULT_ENDPOINT
PROMPT = SYSTEM_PROMPT.replace('Return one JSON array.', 'Return a JSON object with exactly one key "specifications" whose value is an array.') .replace('Output the JSON array only.', 'Output the JSON object only.')
PROMPT += '''\nJSON shape example (the example function is illustrative, never assume it is present):
{"specifications":[{"id":"example.source","function":"get_param","role":"source","cwe_ids":["CWE-78"],"access":{"kind":"return","direction":"output","indirection":1},"trust_boundary":"unknown","origin":"llm","evidence":["Evidence from call or source"],"confidence":0.5}]}'''

PROMPT += '\nEach specification applies to every observed call of its function, not one call site. Emit at most one entry for each (function, role, access.kind, access.index, access.indirection) combination. Combine evidence from multiple call sites into that one entry. Never duplicate semantics with different IDs.'

PROMPT += '\nRoles describe taint flow, not whether a call itself contains a confirmed vulnerability. A receive operation that writes external bytes into a caller buffer is a SOURCE at that output buffer; writing to the buffer does not make it an input sink. Sources need not prove reachability to a sink: the subsequent static query checks possible flow. For CWE-122 this experiment models COPY LENGTH sinks, so only emit scalar length/count input arguments of copying operations as sinks; do not emit destination buffers as sinks. Nested structure-field accesses such as an iovec buffer cannot be represented by simple pointer depth and must be omitted unless the specific accessible value is justified.'
PROMPT += '\nThe current access schema cannot model recvmsg or recvmmsg payload sources: omit source specifications for these two functions. A pointer to msghdr is not a pointer to the received bytes.'
PROMPT += '\nFor CWE-22 and CWE-78, the supported output-buffer sources and path/command argument sinks must refer to a character or void buffer, not a pointer to an unrelated structure. Use observed argument_base_type to check the exact zero-based index. Do not claim a network trust boundary solely because a function processes a URI; input control requires separate evidence.'
PROMPT += '\nStandard copy and formatting routines propagate existing data; they are not external input sources merely because they write a destination buffer. If no supported input boundary is evidenced, omit it even if that leaves no source.'

def candidate_context(root, calls_file, functions_file, max_chars=24000, candidate_names=None):
    """Extract only bounded C/C++ context from files inside the source tree."""
    root = Path(root).resolve(strict=True)
    items = []
    for csv_file, line_field in ((calls_file, 'line'), (functions_file, 'line')):
        if candidate_names is not None and csv_file == functions_file:
            continue
        with Path(csv_file).open(newline='', encoding='utf-8') as stream:
            for row in csv.DictReader(stream):
                if candidate_names is not None and row.get('callee') not in candidate_names:
                    continue
                try:
                    source = (root / row['file']).resolve(strict=True)
                    source.relative_to(root)
                    line = int(row[line_field])
                    if source.suffix.lower() in {'.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.inl'} and line > 0 and source.stat().st_size <= 2_000_000:
                        items.append((source, row['file'], line))
                except (OSError, ValueError, KeyError):
                    continue
    files = {}
    for source, relative, line in sorted(set(items), key=lambda x: (x[1], x[2])):
        if relative not in files:
            if len(files) >= 8:
                break
            try:
                files[relative] = (source.read_text(encoding='utf-8', errors='replace').splitlines(), set())
            except OSError:
                continue
        lines, indexes = files[relative]
        indexes.update(range(max(0, line - 4), min(len(lines), line + 4)))
    result, remaining = [], max_chars
    ordered = sorted(files.items())
    for position, (relative, (lines, indexes)) in enumerate(ordered):
        # Reserve an equal share of the remaining budget for each remaining file.
        # Unused space is available to later files; no file is guaranteed complete.
        file_budget = remaining // (len(ordered) - position)
        snippets = []
        for i in sorted(indexes):
            text = f'{i + 1}: {lines[i]}'
            if len(text) + 1 > file_budget:
                continue
            snippets.append(text)
            remaining -= len(text) + 1
            file_budget -= len(text) + 1
        if snippets:
            result.append({'file': relative, 'lines': snippets})
    return result


def focused_context(root, calls_file, functions_file, max_chars=24000, max_context_bytes=48000,
                    max_priority_sites=64, candidate_names=None):
    """Reserve half the source budget for generic boundary/copy call sites.

    Names are scheduling hints, never source/sink labels or CVE-specific rules.
    Typed observations describe calls, not proof of attacker control or safety.
    """
    if (type(max_chars) is not int or not 1 <= max_chars <= 100000 or
            type(max_context_bytes) is not int or not 1024 <= max_context_bytes <= 500000 or
            type(max_priority_sites) is not int or not 1 <= max_priority_sites <= 1000):
        raise ValueError('context limits outside supported bounds')
    root = Path(root).resolve(strict=True)
    hints = {'recv', 'recvfrom', 'recvmsg', 'read', 'fread', 'fgetc', 'getc', 'getchar', 'getenv',
             'memcpy', 'memmove', 'strcpy', 'strncpy', 'sprintf', 'snprintf',
             'system', 'popen', 'execl', 'execlp', 'execle', 'execv', 'execvp', 'execve', 'execvpe',
             'posix_spawn', 'posix_spawnp', 'fopen', 'open'}
    with Path(calls_file).open(newline='', encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    if candidate_names is not None:
        rows = [row for row in rows if row.get('callee') in candidate_names]
    sites = {}
    for row in rows:
        # A token-based hint also covers project wrappers such as ctrl_recv.
        # It schedules evidence and does not assign a source role.
        name = row.get('callee', '')
        if name in hints or re.search(r'(?:^|_)(?:recv|receive|read|fgetc|getchar)(?:_|$)', name, re.IGNORECASE):
            sites.setdefault((row['file'], row['line'], row['callee']), []).append(row)
    # Visit distinct function names before taking a second site of any one
    # function. Standard boundary APIs are scheduled first, but scheduling
    # does not assign source/sink roles. The full call-target inventory is
    # still sent separately and is not truncated here.
    groups = {}
    for key, arguments in sorted(sites.items()):
        groups.setdefault(key[2], []).append((key, arguments))
    names = sorted(groups, key=lambda name: (name not in hints, name))
    ordered = []
    offset = 0
    while len(ordered) < min(len(sites), max_priority_sites):
        added = False
        for name in names:
            if offset < len(groups[name]):
                ordered.append(groups[name][offset])
                added = True
                if len(ordered) >= max_priority_sites:
                    break
        if not added:
            break
        offset += 1
    remaining = max_chars // 2
    focused = []
    file_lines = {}
    for position, ((relative, line, callee), arguments) in enumerate(ordered):
        try:
            source = (root / relative).resolve(strict=True)
            source.relative_to(root)
            if source.suffix.lower() not in {'.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.inl'} or source.stat().st_size > 2_000_000:
                continue
            if source not in file_lines:
                file_lines[source] = source.read_text(encoding='utf-8', errors='replace').splitlines()
            lines = file_lines[source]
            center = int(line) - 1
            if not 0 <= center < len(lines):
                continue
        except (ValueError, OSError):
            continue
        budget = remaining // (len(ordered) - position)
        selected = {}
        # The actual call takes precedence over surrounding lines.
        for index in sorted(range(max(0, center - 5), min(len(lines), center + 6)), key=lambda i: (abs(i-center), i)):
            text = f'{index + 1}: {lines[index]}'
            if len(text) + 1 <= budget:
                selected[index] = text
                budget -= len(text) + 1
                remaining -= len(text) + 1
        if selected:
            argument_rows, seen_arguments = [], set()
            for row in arguments:
                observed = {key: row[key][:160] for key in
                            ('argument_index', 'argument_type', 'argument_base_type', 'argument_depth', 'return_type', 'return_depth')
                            if key in row and isinstance(row[key], str)}
                key = tuple(sorted(observed.items()))
                if key not in seen_arguments:
                    seen_arguments.add(key)
                    argument_rows.append(observed)
            focused.append({'file': relative, 'callee': callee, 'call_line': center + 1,
                            'lines': [selected[i] for i in sorted(selected)],
                            'observed_arguments': argument_rows[:16],
                            'observed_arguments_omitted': max(0, len(argument_rows) - 16)})
    general = candidate_context(root, calls_file, functions_file, max_chars // 2 + remaining, candidate_names=candidate_names)
    result = {'strategy': 'generic-boundary-diverse-bounded-context-v5',
              'scheduling_hints_are_not_role_labels': True,
              'source_character_budget': max_chars, 'context_byte_budget': max_context_bytes,
              'priority_sites_observed': len(sites), 'priority_sites_included': len(focused),
              'priority_sites_omitted': len(sites) - len(focused), 'context_is_incomplete': True,
              'general_files_omitted_by_byte_budget': 0,
              'priority_calls': focused, 'general_context': general}
    # Bound serialized context, including source metadata and JSON escaping.
    # Keep counts truthful when a site or general-context file is omitted.
    while len(json.dumps(result, ensure_ascii=False, sort_keys=True).encode('utf-8')) > max_context_bytes:
        if result['priority_calls']:
            result['priority_calls'].pop()
        elif result['general_context']:
            result['general_context'].pop()
            result['general_files_omitted_by_byte_budget'] += 1
        else:
            raise ValueError('context metadata exceeds byte budget')
        result['priority_sites_included'] = len(result['priority_calls'])
        result['priority_sites_omitted'] = len(sites) - len(result['priority_calls'])
    return result


class DeepSeekClassifier:
    def __init__(self, api_key, context, model=MODEL, timeout=90, argv_source=False, public_api_source=False,
                 callback_size_source=False, callback_buffer_source=False, partial_classification=False,
                 public_api_buffer_source=False, sanitizers=False, model_entries=False):
        if not isinstance(sanitizers, bool):
            raise ValueError('sanitizers must be boolean')
        llm.check_model(model)
        if not isinstance(argv_source, bool):
            raise ValueError('argv_source must be boolean')
        if not isinstance(public_api_source, bool):
            raise ValueError('public_api_source must be boolean')
        if not isinstance(callback_size_source, bool):
            raise ValueError('callback_size_source must be boolean')
        if not isinstance(callback_buffer_source, bool):
            raise ValueError('callback_buffer_source must be boolean')
        if not isinstance(partial_classification, bool):
            raise ValueError('partial_classification must be boolean')
        if not isinstance(public_api_buffer_source, bool):
            raise ValueError('public_api_buffer_source must be boolean')
        if sum((argv_source, public_api_source, callback_size_source, callback_buffer_source, public_api_buffer_source)) > 1:
            raise ValueError('conditional source models must be selected individually')
        self._api_key = api_key
        self.context = context
        self.model = model
        self.timeout = timeout
        self.argv_source = argv_source
        self.public_api_source = public_api_source
        self.callback_size_source = callback_size_source
        self.callback_buffer_source = callback_buffer_source
        self.partial_classification = partial_classification
        self.public_api_buffer_source = public_api_buffer_source
        self.sanitizers = sanitizers
        self.model_entries = bool(model_entries)
        self.usage = None
        self.validation_feedback = None
        self.attempt_records = []
        self.returned_model = None
        self.cache_identity = {
            'provider': 'deepseek', 'model': model, 'thinking': 'disabled',
            'retry_feedback': 'validator-v2',
            'temperature': 0, 'max_tokens': 4096,
            'prompt_sha256': hashlib.sha256(PROMPT.encode()).hexdigest(),
            'context_sha256': hashlib.sha256(json.dumps(context, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
        }
        if llm.endpoint() != llm.DEFAULT_ENDPOINT:
            self.cache_identity['endpoint'] = llm.endpoint()
        if argv_source:
            self.cache_identity['additional_source'] = 'main-argv-v1'
        if public_api_source:
            self.cache_identity['additional_source'] = 'public-api-integer-v1'
        if callback_size_source:
            self.cache_identity['additional_source'] = 'address-taken-integer-v1'
        if callback_buffer_source:
            self.cache_identity['additional_source'] = 'address-taken-string-v1'
        if public_api_buffer_source:
            self.cache_identity['additional_source'] = 'public-api-string-v1'
        if sanitizers:
            self.cache_identity['sanitizers'] = 'in-place-argument-v1'
        if model_entries:
            self.cache_identity['additional_source'] = 'model-selected-entries-v1'
        if partial_classification:
            self.cache_identity['classification_scope'] = 'partial-candidate-batch-v2'

    def set_validation_feedback(self, feedback):
        self.validation_feedback = None if feedback is None else str(feedback)[:1000]

    def build_body(self, candidates, cwe):
        if self.public_api_source and cwe != 'CWE-122':
            raise ValueError('public API integer source is supported only for CWE-122')
        if self.callback_size_source and cwe != 'CWE-122':
            raise ValueError('callback integer source is supported only for CWE-122')
        if self.callback_buffer_source and cwe not in {'CWE-22', 'CWE-78'}:
            raise ValueError('callback buffer source is supported only for CWE-22 and CWE-78')
        if self.public_api_buffer_source and cwe not in {'CWE-22', 'CWE-78'}:
            raise ValueError('public API buffer source is supported only for CWE-22 and CWE-78')
        normalized = {name: sorted(indices) for name, indices in sorted(candidates.items())}
        data = {'cwe': cwe, 'candidate_call_targets_and_argument_indices': normalized,
                'source_context_untrusted': self.context}
        if cwe == 'CWE-134':
            data['cwe_instruction'] = (
                'CWE-134 is an uncontrolled format string. Access rules are those of CWE-78: pointer accesses use '
                'indirection 1 and refer to a character or void buffer. The format arguments of printf-style functions '
                'and of the project log wrappers are detected by a separate static step, so return the calls that read '
                'external data as sources; a sink is optional and is only a string argument that some function '
                'interprets as a printf-style format. An answer with sources only, or an empty list, is valid.')
        if cwe == 'CWE-125':
            data['cwe_instruction'] = (
                'CWE-125 is an out-of-bounds read. Access rules are those of CWE-122: a scalar input argument uses '
                'indirection 0, and 1 and 2 mean one or two pointer dereferences. A sink is the scalar length, count '
                'or offset argument of a function that reads that many bytes from a buffer, or reads at that position: '
                'comparing, searching, checksumming, hashing, encoding, sending or copying out of it, and also '
                'advancing, consuming, skipping or pulling a buffer or stream cursor by that many bytes. Do not return '
                'destination buffers, and do not return the length of a function that receives or reads INTO a '
                'buffer (read, recv, fread): that length limits a write. A sink is always an integer argument, never a '
                'pointer or string argument: functions that take only the data and stop at a terminator (strlen, strcmp, '
                'strchr, printf) have no sink. The standard ones (memcpy, memcmp, memchr, send, write, fwrite) and reads '
                'through an index, a pointer offset or a loop are detected by a separate static step, so name the '
                'project and library functions of this kind; return the calls that read external data as sources. '
                'An answer with sources only, or an empty list, is valid.')
        if self.partial_classification:
            data['batch_instruction'] = ('These candidates are one batch of a larger inventory. Classify only this batch. '
                'An empty specifications list or just one role is valid; do not invent a role to complete a pair.')
            if cwe == 'CWE-22':
                data['batch_instruction'] += (' A shell command string is not by itself a filesystem path argument; '
                    'do not label it as a path sink solely because it may contain an executable name.')
        if self.argv_source:
            data['additional_source_model'] = ('A separate static model supplies main argv as a conditional source. '
                'Do not invent another source if the observed calls lack one; still identify relevant sinks. '
                'Command-line controllability and remote reachability are unknown.')
        if self.public_api_source:
            data['additional_source_model'] = ('A separate static model supplies integer parameters of header-declared '
                'non-static functions as conditional sources. Do not invent another source if observed calls lack one; '
                'still identify relevant copy-length sinks. External control and heap bounds are unknown.')
        if self.callback_size_source:
            data['additional_source_model'] = ('A separate static model treats integer parameters of address-taken '
                'functions as conditional sources. Do not invent another source if observed calls lack one; '
                'still identify relevant copy-length sinks. Dispatch, input control and heap bounds are unknown.')
        if self.callback_buffer_source:
            data['additional_source_model'] = ('A separate static model treats character-buffer parameters of address-taken '
                'functions as conditional sources. Do not invent another source if observed calls lack one; '
                'still identify relevant path or command sinks. Dispatch, input control and sanitization are unknown.')
        if self.public_api_buffer_source:
            data['additional_source_model'] = ('A separate static model treats character-buffer parameters of header-declared '
                'non-static functions as conditional sources. Do not invent another source if observed calls lack one; '
                'still identify relevant path or command sinks. Exported visibility, input control and sanitization are unknown.')
        if self.model_entries:
            data['additional_source_model'] = ('A separate step selects entry-point parameters of callbacks and API '
                'functions as conditional sources. Still return every call that reads external data (network, file, '
                'environment) as a source when one is observed, but do not invent a source if none is; always identify '
                'the relevant sinks. Input control and reachability are unknown.')
        if self.sanitizers and cwe in {'CWE-22', 'CWE-78'}:
            data['sanitizer_instruction'] = (
                'In addition to source and sink, you may return items with role "sanitizer" for project functions '
                'whose purpose is to validate, normalise or escape a string buffer in place so that it is safe for the '
                'requested CWE (for example removing ".." path segments or escaping shell metacharacters). A sanitizer '
                'item uses access {"kind":"argument","index":N,"direction":"output","indirection":1} for the buffer it '
                'rewrites, trust_boundary "not_applicable", and evidence quoting the code that shows the cleaning. '
                'Only name functions from the candidate list whose body or call sites in the provided context show this '
                'behaviour; do not label a function a sanitizer from its name alone, and never label copy, format, '
                'length or decoding functions. Returning no sanitizer is valid.')
        if self.validation_feedback:
            data['previous_validation_error'] = self.validation_feedback
            data['retry_instruction'] = ('Correct the validation errors and return the complete specifications object. '
                'If evidence is insufficient, return partial or empty specifications; never invent a source to satisfy the schema.')
        body = {'model': self.model, 'messages': [{'role': 'system', 'content': PROMPT},
                {'role': 'user', 'content': json.dumps(data, ensure_ascii=False, sort_keys=True)}],
                'response_format': {'type': 'json_object'}, 'temperature': 0, 'max_tokens': 8192,
                'thinking': {'type': 'disabled'}, 'stream': False}
        return body

    def __call__(self, candidates, cwe):
        body = self.build_body(candidates, cwe)
        payload = request_json(self._api_key, body, self.timeout)
        usage = payload.get('usage') or {}
        self.usage = {key: usage[key] for key in ('prompt_tokens', 'completion_tokens', 'total_tokens') if type(usage.get(key)) is int}
        self.returned_model = payload.get('model') if isinstance(payload.get('model'), str) else None
        self.attempt_records.append({'usage': self.usage, 'returned_model': self.returned_model,
                                     'validation_feedback': self.validation_feedback,
                                     'request_sha256': hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()})
        try:
            choice = payload['choices'][0]
            if choice.get('finish_reason') != 'stop':
                raise ValueError('DeepSeek response was incomplete')
            result = json.loads(choice['message']['content'])
            if not isinstance(result, dict) or set(result) != {'specifications'}:
                raise ValueError('DeepSeek JSON must contain only specifications')
            specs = result['specifications']
            self.attempt_records[-1]['unvalidated_specifications'] = specs
            if not isinstance(specs, list) or any(not isinstance(s, dict) or s.get('origin') != 'llm' for s in specs):
                raise ValueError('DeepSeek output must contain LLM-origin specifications')
            usage = payload.get('usage') or {}
            self.usage = {key: usage[key] for key in ('prompt_tokens', 'completion_tokens', 'total_tokens') if type(usage.get(key)) is int}
            self.returned_model = payload.get('model') if isinstance(payload.get('model'), str) else None
            return json.dumps(specs)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            raise ValueError('DeepSeek response had invalid JSON or format') from None
