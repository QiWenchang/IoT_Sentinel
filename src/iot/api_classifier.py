"""Candidate classifiers with validated, provider-aware caching."""
import hashlib
import json
from pathlib import Path
from .taint_spec import validate_specs
from .deepseek import NonRetryableError


class NoUsableSelection(ValueError):
    """The provider answered in the expected form, but no source and sink the query can use were left.

    This is an outcome of the classification, not a transport or format failure: the caller may
    report that nothing can be analysed instead of failing.
    """

    def __init__(self, message, dropped):
        super().__init__(message)
        self.dropped = dropped


def candidates_from_csv(path):
    import csv
    candidates = {}
    with Path(path).open(newline='', encoding='utf-8') as stream:
        for row in csv.DictReader(stream):
            candidates.setdefault(row['callee'], set()).add(int(row['argument_index']))
    return candidates


def mock_response(candidates, cwe):
    # This is a fixture classifier, not an LLM or a general source/sink oracle.
    definitions = [
        ('fixture.request', 'iot_get_request_param', 'source', {'kind': 'return', 'direction': 'output', 'indirection': 1}, 'Fixture-designated request value.'),
        ('libc.recv.buffer', 'recv', 'source', {'kind': 'argument', 'index': 1, 'direction': 'output', 'indirection': 1}, 'recv writes received bytes into argument 1.'),
        ('libc.system.command', 'system', 'sink', {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'system passes its command string to a shell.'),
        ('libc.fopen.path', 'fopen', 'sink', {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'fopen reads the path string in argument 0.'),
        ('fixture.length', 'iot_get_request_length', 'source', {'kind': 'return', 'direction': 'output', 'indirection': 0}, 'Fixture-designated input length.'),
        ('libc.memcpy.length', 'memcpy', 'sink', {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'memcpy reads its copy length in argument 2.'),
    ]
    allowed = {'CWE-78': {'iot_get_request_param', 'recv', 'system'},
               'CWE-22': {'iot_get_request_param', 'fopen'},
               'CWE-122': {'iot_get_request_length', 'recv', 'memcpy'},
               'CWE-125': {'iot_get_request_length', 'recv', 'memcpy'},
               'CWE-134': {'iot_get_request_param', 'recv'}}[cwe]
    specs = [dict(id=ident, function=fn, role=role, cwe_ids=[cwe], access=access,
                  origin='mock', evidence=[evidence], confidence=1.0,
                  trust_boundary=('network' if fn == 'recv' else 'fixture' if fn in {'iot_get_request_param', 'iot_get_request_length'} else 'not_applicable'))
             for ident, fn, role, access, evidence in definitions if fn in candidates and fn in allowed]
    return json.dumps(specs, sort_keys=True)


def classify(candidates, cwe, cache_dir, provider=mock_response, attempts=2, post_validate=None, validation_identity=None,
             post_prune=None, allow_missing_source=False, allow_partial=False, allow_sanitizer=False,
             allow_missing_sink=False):
    """Classify and validate before caching; failures remain explicit and bounded."""
    if hasattr(provider, 'set_validation_feedback'):
        provider.set_validation_feedback(None)
    if attempts < 1 or attempts > 3:
        raise ValueError('attempts must be between 1 and 3')
    if post_validate is not None and not validation_identity:
        raise ValueError('post-validation requires a cache identity')
    normalized = {name: sorted(indices) for name, indices in sorted(candidates.items())}
    identity = getattr(provider, 'cache_identity', {'provider': 'mock', 'version': 2})
    provider_name = identity['provider']
    cache_input = {'version': 4, 'identity': identity, 'cwe': cwe, 'attempt_limit': attempts,
                   'candidates': normalized, 'post_validation': validation_identity}
    if attempts >= 3:
        cache_input['retry_feedback_policy'] = 'aggregate-v1'
    if allow_missing_source:
        cache_input['allow_missing_source'] = True
    if allow_partial:
        cache_input['allow_partial'] = True
    if allow_missing_sink:
        cache_input['allow_missing_sink'] = True
    if allow_sanitizer:
        cache_input['allow_sanitizer'] = True
    key = hashlib.sha256(json.dumps(cache_input, sort_keys=True).encode()).hexdigest()
    cache = Path(cache_dir) / f'{key}.json'
    if cache.is_file():
        cached = json.loads(cache.read_text(encoding='utf-8'))
        specs = validate_specs(cached['specifications'], candidates, cwe, allow_missing_source=allow_missing_source,
                               allow_partial=allow_partial, allow_sanitizer=allow_sanitizer, allow_missing_sink=allow_missing_sink)
        if post_validate is not None:
            post_validate(specs, cwe)
        return specs, {**cached['metadata'], 'cache': 'hit', 'attempts': 0}
    errors, fallback, parsed = [], None, None
    def finish(specs, dropped, attempt):
        info = {'classifier': provider_name, 'model': identity.get('model'),
                'returned_model': getattr(provider, 'returned_model', None),
                'usage': getattr(provider, 'usage', None), 'identity': identity,
                'post_validation': validation_identity, 'dropped_specifications': dropped}
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({'specifications': specs, 'metadata': info}, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return specs, {**info, 'cache': 'miss', 'attempts': attempt, 'previous_errors': errors}
    for attempt in range(1, attempts + 1):
        try:
            answer = json.loads(provider(candidates, cwe))
            if isinstance(answer, list):
                parsed = answer
            # An answer is first held to the full requirement, so that a missing sink is fed back and
            # retried; a selection without sinks is accepted only below, once the attempts are used up.
            specs = validate_specs(answer, candidates, cwe,
                                   allow_missing_source=allow_missing_source, allow_partial=allow_partial,
                                   allow_sanitizer=allow_sanitizer)
            if post_validate is not None:
                fallback = specs
                post_validate(specs, cwe)
            return finish(specs, [], attempt)
        except NonRetryableError:
            raise
        except (ValueError, TypeError, KeyError) as exc:
            errors.append(str(exc))
            if attempt < attempts and hasattr(provider, 'set_validation_feedback'):
                provider.set_validation_feedback('; '.join(errors))
    dropped_invalid = []
    if fallback is None and parsed is not None and post_prune is not None:
        # The last answer parsed but some selection in it is not acceptable (a function that is not
        # called here, an access the query cannot express). One such item must not cost the whole
        # classification: check the selections one by one, keep the valid ones and report the rest.
        kept = []
        for item in parsed:
            try:
                kept += validate_specs([item], candidates, cwe, allow_missing_source=True, allow_partial=True,
                                       allow_sanitizer=allow_sanitizer, allow_missing_sink=allow_missing_sink)
            except (ValueError, TypeError, KeyError) as exc:
                dropped_invalid.append({'function': str(item.get('function'))[:80] if isinstance(item, dict) else None,
                                        'role': str(item.get('role'))[:20] if isinstance(item, dict) else None,
                                        'reason': str(exc)[:200]})
        try:
            fallback = validate_specs(kept, candidates, cwe, allow_missing_source=allow_missing_source,
                                      allow_partial=allow_partial, allow_sanitizer=allow_sanitizer, allow_missing_sink=allow_missing_sink)
        except (ValueError, TypeError, KeyError) as exc:
            errors.append('after dropping invalid selections: ' + str(exc))
    if fallback is not None and post_prune is not None:
        # Every attempt failed, but one answer was well-formed: keep its selections that pass the
        # post-validation and report the rest, instead of losing the whole classification.
        try:
            kept, dropped = post_prune(fallback, cwe)
            kept = validate_specs(kept, candidates, cwe, allow_missing_source=allow_missing_source,
                                  allow_partial=allow_partial, allow_sanitizer=allow_sanitizer, allow_missing_sink=allow_missing_sink)
            post_validate(kept, cwe)
            return finish(kept, dropped_invalid + dropped, attempts)
        except (ValueError, TypeError, KeyError) as exc:
            errors.append('after dropping rejected selections: ' + str(exc))
    message = f'classification failed after {attempts} attempts: ' + '; '.join(errors)
    if parsed is not None and all(isinstance(item, dict) for item in parsed):
        raise NoUsableSelection(message, dropped_invalid)
    raise ValueError(message)
