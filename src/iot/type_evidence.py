"""Conservative compatibility checks for direct C string-buffer arguments.

These checks can disprove selected shapes but cannot establish trust, that an
argument is written, or that the model's explanation is correct.
"""
import csv
import hashlib
from pathlib import Path


class TypeEvidence:
    VERSION = 'character-buffer-v3-command-not-path'
    CHARACTER_TYPES = {'char', 'signed char', 'unsigned char', 'wchar_t',
                       'char8_t', 'char16_t', 'char32_t', 'void'}

    def __init__(self, calls_file):
        path = Path(calls_file)
        self.identity = {'rule': self.VERSION, 'calls_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        self.rows = {}
        with path.open(newline='', encoding='utf-8') as stream:
            for row in csv.DictReader(stream):
                try:
                    key = row['callee'], int(row['argument_index'])
                except (ValueError, KeyError):
                    continue
                self.rows.setdefault(key, []).append(row)

    def prune(self, specifications, cwe):
        """Drop the model specifications that validate() would reject; return (kept, dropped).

        One selection of the wrong argument shape should cost that selection, not the whole classification.
        """
        kept, dropped = [], []
        for spec in specifications:
            try:
                self.validate([spec], cwe)
                kept.append(spec)
            except ValueError as exc:
                dropped.append({'id': spec.get('id'), 'function': spec['function'], 'role': spec['role'],
                                'reason': str(exc)[:200]})
        return kept, dropped

    def validate(self, specifications, cwe):
        # CWE-122 intentionally supports non-character length and pointer types.
        if cwe not in {'CWE-22', 'CWE-78', 'CWE-134'}:
            return
        # A shell command is not itself a pathname argument in our schema. This
        # conservative, name-based model guard applies only to model output:
        # projects can define same-named custom functions and use manual specs.
        command_sinks = sorted({spec['function'] for spec in specifications
                                if cwe == 'CWE-22' and spec['origin'] == 'llm' and spec['role'] == 'sink'
                                and spec['function'] in {'system', 'popen'}})
        if command_sinks:
            raise ValueError('CWE-22 cannot treat a shell command string as a direct file-path argument: ' +
                             ', '.join(command_sinks) + '; omit these model sinks (same-named custom functions require manual review)')
        incompatible = []
        affected_functions = set()
        for spec in specifications:
            access = spec['access']
            if access['kind'] != 'argument':
                continue
            rows = self.rows.get((spec['function'], access['index']), [])
            # Missing or incomplete evidence is inconclusive; it is not proof of type safety.
            bases = [r.get('argument_base_type', '').strip() for r in rows]
            if bases and all(bases) and not any(base in self.CHARACTER_TYPES for base in bases):
                incompatible.append(f"{spec['function']} argument {access['index']}")
                affected_functions.add(spec['function'])
        if incompatible:
            hints = []
            for function in sorted(affected_functions):
                indices = sorted(index for (name, index), rows in self.rows.items()
                                 if name == function and any(row.get('argument_base_type', '').strip() in self.CHARACTER_TYPES
                                                             for row in rows))
                if indices:
                    hints.append(f"{function}: {', '.join(map(str, indices[:8]))}")
            message = 'no observed character-buffer type for ' + ', '.join(incompatible)
            if hints:
                message += '; observed type-compatible argument indices (not proof of source/sink role): ' + '; '.join(hints)
            raise ValueError(message)
