#!/usr/bin/env python3
"""Generate synthetic, non-production config for the BusyBox source slice."""
import argparse
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', required=True, type=Path)
    parser.add_argument('--after', required=True, type=Path)
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--check', action='store_true', help='verify existing files without changing them')
    args = parser.parse_args()
    roots = [args.before.resolve(strict=True), args.after.resolve(strict=True)]
    names = set()
    for path in roots[0].rglob('*'):
        if not path.is_file() or path.name == 'iot-analysis-config.h' or path.suffix not in {'.h', '.c', '.src'}:
            continue
        text = path.read_text(encoding='utf-8', errors='ignore')
        names.update(re.findall(r'\bENABLE_([A-Z0-9_]+)', text))
        names.update(re.findall(r'\bIF_(?:NOT_)?([A-Z0-9_]+)\s*\(', text))
    if 'FEATURE_PATH_TRAVERSAL_PROTECTION' in names or 'FEATURE_TAR_LONG_OPTIONS' not in names:
        raise ValueError('unexpected source baseline; inspect configuration before proceeding')
    for root, after in zip(roots, (False, True)):
        target = root / 'iot-analysis-config.h'
        lines = ['/* Synthetic static-analysis config. Not a BusyBox release configuration. */']
        for name in sorted(names):
            enabled = name == 'FEATURE_TAR_LONG_OPTIONS'
            lines.append(f'#define ENABLE_{name} {int(enabled)}')
            if name != 'LITTLE_ENDIAN':
                lines.append(f'#define IF_{name}(...) ' + ('__VA_ARGS__' if enabled else ''))
            lines.append(f'#define IF_NOT_{name}(...)' + ('' if enabled else ' __VA_ARGS__'))
        # The protection flag was introduced by the fix and is appended for both versions.
        lines.extend(['', f'#define ENABLE_FEATURE_PATH_TRAVERSAL_PROTECTION {int(after)}',
                      '#define IF_FEATURE_PATH_TRAVERSAL_PROTECTION(...) ' + ('__VA_ARGS__' if after else ''),
                      '#define IF_NOT_FEATURE_PATH_TRAVERSAL_PROTECTION(...) ' + ('' if after else '__VA_ARGS__')])
        content = '\n'.join(lines) + '\n'
        if args.check:
            if target.read_text(encoding='utf-8') != content:
                raise ValueError(f'{target} differs from the expected configuration')
        else:
            with target.open('w' if args.overwrite else 'x', encoding='utf-8') as file:
                file.write(content)
        print(f'{target}: {len(names)} configuration names')


if __name__ == '__main__':
    main()
