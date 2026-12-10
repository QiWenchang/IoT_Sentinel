#!/usr/bin/env python3
"""Write the exact non-credential DeepSeek request body for review, without network access."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import candidates_from_csv
from iot.batched_classifier import plan_batches
from iot.deepseek import DeepSeekClassifier, focused_context, ENDPOINT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--candidate-output', type=Path, required=True)
    parser.add_argument('--cwe', choices=['CWE-78', 'CWE-22', 'CWE-122'], required=True)
    parser.add_argument('--model', choices=['deepseek-flash', 'deepseek-v4-pro'], default='deepseek-flash')
    parser.add_argument('--argv-source', action='store_true', help='include the conditional main argv source model')
    parser.add_argument('--public-api-size-source', action='store_true', help='include conditional public API integer parameters')
    parser.add_argument('--callback-size-source', action='store_true', help='include conditional address-taken function integer parameters')
    parser.add_argument('--callback-buffer-source', action='store_true', help='include conditional address-taken function character buffers')
    parser.add_argument('--public-api-buffer-source', action='store_true', help='include conditional header-declared API character buffers')
    parser.add_argument('--candidate-batch-size', type=int, help='candidate targets per request (1–256)')
    parser.add_argument('--max-model-batches', type=int, default=32, help='preflight maximum number of batches')
    parser.add_argument('--batch-attempts', type=int, default=2, help='maximum attempts per batch (1–3)')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if not 1 <= args.batch_attempts <= 3:
            raise ValueError('batch attempts must be between 1 and 3')
        calls = args.candidate_output / 'calls.csv'
        functions = args.candidate_output / 'functions.csv'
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
        options = {'model': args.model, 'argv_source': args.argv_source, 'public_api_source': args.public_api_size_source,
                   'callback_size_source': args.callback_size_source, 'callback_buffer_source': args.callback_buffer_source,
                   'public_api_buffer_source': args.public_api_buffer_source}
        candidates = candidates_from_csv(calls)
        if args.candidate_batch_size is not None:
            batches = plan_batches(candidates, args.candidate_batch_size, args.max_model_batches)
            previews = []
            for index, batch in enumerate(batches, 1):
                context = focused_context(args.source_root, calls, functions, max_chars=8000,
                                          max_context_bytes=16000, max_priority_sites=32, candidate_names=set(batch))
                if not context['priority_calls'] and not context['general_context']:
                    raise ValueError(f'no source context available for candidate batch {index}')
                provider = DeepSeekClassifier('', context, partial_classification=True, **options)
                previews.append({'batch': index, 'candidate_count': len(batch),
                                 'request_body': provider.build_body(batch, args.cwe)})
            result = {'destination': ENDPOINT, 'mode': 'candidate-batches-v1', 'attempt_limit': args.batch_attempts, 'batches': previews}
        else:
            if not 1 <= args.max_model_batches <= 128:
                raise ValueError('maximum model batches must be between 1 and 128')
            context = focused_context(args.source_root, calls, functions)
            if not context['priority_calls'] and not context['general_context']:
                raise ValueError('no source context available')
            provider = DeepSeekClassifier('', context, **options)
            result = {'destination': ENDPOINT, 'request_body': provider.build_body(candidates, args.cwe)}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(f'Preview written to {args.output}')
    except (OSError, ValueError) as exc:
        print(f'Preview failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
