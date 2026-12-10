#!/usr/bin/env python3
"""Build a trusted C/C++ source tree and analyze it with the DeepSeek API."""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot.deepseek import read_api_key


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog='DeepSeek mode sends bounded source excerpts and candidate metadata to the API.')
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--database', required=True, type=Path)
    parser.add_argument('--build-command', required=True, help='Only use a trusted build command')
    parser.add_argument('--cwe', required=True, choices=['CWE-78', 'CWE-22', 'CWE-122'])
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--api-key-file', type=Path, help='Or set DEEPSEEK_API_KEY')
    parser.add_argument('--model', choices=['deepseek-flash', 'deepseek-v4-pro'], default='deepseek-flash')
    parser.add_argument('--codeql-path')
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--argv-source', action='store_true', help='include conditional main argv strings as input')
    parser.add_argument('--public-api-size-source', action='store_true', help='include conditional public API integer parameters')
    parser.add_argument('--callback-size-source', action='store_true', help='include conditional address-taken function integer parameters')
    parser.add_argument('--callback-buffer-source', action='store_true', help='include conditional address-taken function character buffers')
    parser.add_argument('--public-api-buffer-source', action='store_true', help='include conditional header-declared API character buffers')
    parser.add_argument('--candidate-batch-size', type=int, help='candidate targets per request (1–256)')
    parser.add_argument('--max-model-batches', type=int, default=32, help='preflight maximum number of batches')
    parser.add_argument('--batch-attempts', type=int, default=2, help='maximum attempts per batch (1–3)')
    parser.add_argument('--callback-evidence', action='store_true', help='enable experimental CWE-22 callback flow')
    parser.add_argument('--callback-expanded', action='store_true', help='expand callback targets at higher false-positive risk')
    parser.add_argument('--callback-correlated', action='store_true', help='require possible input flow through the associated registration call')
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args()
    try:
        if not 1 <= args.max_model_batches <= 128 or not 1 <= args.batch_attempts <= 3 or (args.candidate_batch_size is not None and not 1 <= args.candidate_batch_size <= 256):
            raise ValueError('model batch limits outside supported bounds')
        if args.argv_source and args.cwe not in {'CWE-22', 'CWE-78'}:
            raise ValueError('argv source is supported only for CWE-22 and CWE-78')
        if args.public_api_size_source and args.cwe != 'CWE-122':
            raise ValueError('public API integer source is supported only for CWE-122')
        if args.callback_size_source and args.cwe != 'CWE-122':
            raise ValueError('callback integer source is supported only for CWE-122')
        if args.callback_buffer_source and args.cwe not in {'CWE-22', 'CWE-78'}:
            raise ValueError('callback buffer source is supported only for CWE-22 and CWE-78')
        if args.public_api_buffer_source and args.cwe not in {'CWE-22', 'CWE-78'}:
            raise ValueError('public API buffer source is supported only for CWE-22 and CWE-78')
        if sum((args.argv_source, args.public_api_size_source, args.callback_size_source, args.callback_buffer_source, args.public_api_buffer_source)) > 1:
            raise ValueError('conditional source models must be selected individually')
        if args.callback_evidence and args.cwe != 'CWE-22':
            raise ValueError('callback evidence is supported only for CWE-22')
        if args.callback_expanded and not args.callback_evidence:
            raise ValueError('--callback-expanded requires --callback-evidence')
        if args.callback_correlated and not args.callback_expanded:
            raise ValueError('--callback-correlated requires --callback-expanded and --callback-evidence')
        # Validate credentials before touching the database; never print the key.
        read_api_key(args.api_key_file)
        build = [sys.executable, str(ROOT / 'scripts/build_iot_codeql_db.py'), '--source-root', str(args.source_root),
                 '--database', str(args.database), '--build-command', args.build_command, '--timeout', str(args.timeout)]
        analysis = [sys.executable, str(ROOT / 'src/iris_iot.py'), '--source-root', str(args.source_root),
                    '--database', str(args.database), '--output', str(args.output), '--cwe', args.cwe,
                    '--spec-mode', 'deepseek', '--model', args.model, '--timeout', str(args.timeout)]
        if args.api_key_file:
            analysis += ['--api-key-file', str(args.api_key_file)]
        if args.codeql_path:
            build += ['--codeql-path', args.codeql_path]
            analysis += ['--codeql-path', args.codeql_path]
        if args.overwrite:
            build.append('--overwrite')
            analysis.append('--overwrite')
        if args.argv_source:
            analysis.append('--argv-source')
        if args.public_api_size_source:
            analysis.append('--public-api-size-source')
        if args.callback_size_source:
            analysis.append('--callback-size-source')
        if args.callback_buffer_source:
            analysis.append('--callback-buffer-source')
        if args.public_api_buffer_source:
            analysis.append('--public-api-buffer-source')
        if args.candidate_batch_size is not None:
            analysis += ['--candidate-batch-size', str(args.candidate_batch_size), '--max-model-batches', str(args.max_model_batches),
                         '--batch-attempts', str(args.batch_attempts)]
        if args.callback_evidence:
            analysis.append('--callback-evidence')
        if args.callback_expanded:
            analysis.append('--callback-expanded')
        if args.callback_correlated:
            analysis.append('--callback-correlated')
        subprocess.run(build, check=True)
        subprocess.run(analysis, check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f'DeepSeek workflow failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
