"""Deterministic, all-or-nothing classification of direct-call inventories."""
from .api_classifier import classify
from .taint_spec import validate_specs


def plan_batches(candidates, size, max_batches):
    if type(size) is not int or not 1 <= size <= 256:
        raise ValueError('candidate batch size must be between 1 and 256')
    if type(max_batches) is not int or not 1 <= max_batches <= 128:
        raise ValueError('maximum model batches must be between 1 and 128')
    names = sorted(candidates)
    if not names:
        raise ValueError('no candidate call targets to classify')
    count = (len(names) + size - 1) // size
    if count > max_batches:
        raise ValueError(f'{count} model batches exceed the limit of {max_batches}; no request was sent')
    return [{name: candidates[name] for name in names[i:i + size]} for i in range(0, len(names), size)]


def classify_batches(batches, cwe, cache_dir, make_provider, *, post_validate=None,
                     validation_identity=None, allow_missing_source=False, attempts=2, on_batch=None):
    """Accept partial per-batch replies, but require every batch and a valid aggregate."""
    combined, records, attempt_records = [], [], []
    all_candidates = {}
    for index, candidates in enumerate(batches, 1):
        if set(all_candidates).intersection(candidates):
            raise ValueError('candidate batches overlap')
        all_candidates.update(candidates)
        provider = make_provider(candidates)
        try:
            specs, info = classify(candidates, cwe, cache_dir, provider=provider,
                                   post_validate=post_validate, validation_identity=validation_identity,
                                   allow_partial=True, attempts=attempts)
            # IDs from separate model responses can collide. Preserve each raw ID
            # in its batch cache and namespace it deterministically in the aggregate.
            combined.extend({**spec, 'id': f'batch.{index:03d}.{spec["id"]}'} for spec in specs)
            record = {'batch': index, 'candidate_count': len(candidates), 'status': 'succeeded', 'metadata': info}
        except Exception as exc:
            record = {'batch': index, 'candidate_count': len(candidates), 'status': 'failed', 'error': str(exc)}
            raise
        finally:
            attempt_records.extend({'batch': index, **item} for item in getattr(provider, 'attempt_records', []))
            records.append(record)
            if on_batch:
                on_batch(records, attempt_records)
    try:
        result = validate_specs(combined, all_candidates, cwe, allow_missing_source=allow_missing_source)
        if post_validate is not None:
            post_validate(result, cwe)
    except ValueError as exc:
        records.append({'status': 'aggregate_failed', 'error': str(exc)})
        if on_batch:
            on_batch(records, attempt_records)
        raise
    return result, {'classifier': 'batched', 'complete': True, 'batch_count': len(batches), 'batches': records}
