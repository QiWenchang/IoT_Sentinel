#!/usr/bin/env python3
"""Create a C/C++ CodeQL database for a trusted, buildable source tree."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


def find_codeql(value=None):
    candidate = value or os.environ.get('CODEQL_PATH') or shutil.which('codeql')
    if not candidate:
        local = Path(__file__).resolve().parents[2] / 'codeql' / 'codeql'
        candidate = str(local) if local.is_file() else None
    if not candidate or not Path(candidate).is_file():
        raise ValueError('CodeQL not found; pass --codeql-path or set CODEQL_PATH')
    return str(Path(candidate).resolve())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--database', required=True, type=Path)
    parser.add_argument('--build-command', required=True, help='Build command; run only on trusted code')
    parser.add_argument('--codeql-path')
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--timeout', type=int, default=600)
    args = parser.parse_args()
    try:
        root = args.source_root.resolve(strict=True)
        db = args.database.resolve()
        if not root.is_dir():
            raise ValueError('source root must be a directory')
        if db == root or db in root.parents:
            raise ValueError('database must not be the source root or its ancestor')
        if db.exists() and not args.overwrite:
            raise ValueError('database exists; use --overwrite to replace it')
        db.parent.mkdir(parents=True, exist_ok=True)
        command = [find_codeql(args.codeql_path), 'database', 'create', str(db),
                   '--language=c-cpp', '--source-root', str(root), '--command', args.build_command]
        if args.overwrite:
            command.append('--overwrite')
        subprocess.run(command, check=True, timeout=args.timeout)
    except (ValueError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f'database creation failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
