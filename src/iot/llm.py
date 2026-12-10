"""Chat-completion requests to any model behind an OpenAI-compatible endpoint.

Every model step of the pipeline sends its request through ``request_json``. The request bodies are written
in the dialect of the default endpoint; servers differ in which optional fields they accept and in how
strictly a model keeps to "JSON only", so the differences are absorbed here and the steps stay the same for
every model. Credentials are only sent in the authorization header and never printed.
"""
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ENDPOINT = 'https://api.deepseek.com/chat/completions'
_settings = {'endpoint': DEFAULT_ENDPOINT, 'timeout': None, 'extra': {}}
_accepted = {}      # (endpoint, model) -> index of the request form the server accepted
_room = {}          # (endpoint, model) -> factor on the output limit that this model needed
MAX_OUTPUT_TOKENS = 65536
_FINISHED = {'stop', 'end_turn', 'stop_sequence', 'eos', 'completed'}


class NonRetryableError(ValueError):
    """An error where repeating the exact API call cannot help."""


def endpoint_for(api_base):
    """The chat-completions URL for a base URL such as ``https://host/v1`` (a full URL is kept)."""
    if not isinstance(api_base, str) or not api_base.strip():
        raise NonRetryableError('the API base URL must be a non-empty string')
    url = api_base.strip().rstrip('/')
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {'http', 'https'} or not parts.netloc or parts.query or parts.fragment:
        raise NonRetryableError('the API base URL must be an http(s) URL without query or fragment')
    return url if url.endswith('/chat/completions') else url + '/chat/completions'


def configure(api_base=None, timeout=None, extra=None):
    """Select the endpoint (None: the default), an optional request timeout in seconds and extra request fields.

    ``extra`` is a JSON object merged into every request, for a switch only one provider knows (for example
    its own way of turning reasoning off). It cannot replace the model, the messages or streaming.
    """
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            raise NonRetryableError('the extra request fields must be a JSON object') from None
    if extra is not None and (not isinstance(extra, dict) or set(extra) & {'model', 'messages', 'stream'}):
        raise NonRetryableError('the extra request fields must be a JSON object without model, messages or stream')
    if timeout is not None and (type(timeout) is not int or not 1 <= timeout <= 3600):
        raise NonRetryableError('the API timeout must be between 1 and 3600 seconds')
    _settings['endpoint'] = endpoint_for(api_base) if api_base else DEFAULT_ENDPOINT
    _settings['timeout'] = timeout
    _settings['extra'] = dict(extra or {})
    _accepted.clear()
    _room.clear()


def endpoint():
    return _settings['endpoint']


def check_model(model):
    if not isinstance(model, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}', model):
        raise NonRetryableError('the model name must be 1 to 200 characters of letters, digits and . _ : / @ + -')
    return model


def request_forms(body, url=None):
    """The same request in the forms servers accept, most specific first.

    1. as written, with reasoning switched off the way the default endpoint spells it (``thinking``);
    2. for servers that do not know that switch: without it;
    3. for servers that reject ``max_tokens`` or a fixed ``temperature``: ``max_completion_tokens``, no temperature;
    4. for servers without a JSON response mode: additionally no ``response_format`` (the prompt still asks for JSON).
    Extra fields set with ``configure`` are part of every form.
    """
    first = {**body, **_settings['extra']}
    second = {key: value for key, value in first.items() if key != 'thinking' or key in _settings['extra']}
    third = {key: value for key, value in second.items() if key not in {'temperature', 'max_tokens'} or key in _settings['extra']}
    if 'max_tokens' in second and 'max_tokens' not in third:
        third.setdefault('max_completion_tokens', second['max_tokens'])
    fourth = {key: value for key, value in third.items() if key != 'response_format' or key in _settings['extra']}
    forms = []
    for form in (first, second, third, fourth):
        if form not in forms:
            forms.append(form)
    return forms


def json_text(content):
    """The JSON document in a model answer: as is when it parses, else without reasoning block, code fence or prose around it."""
    if not isinstance(content, str):
        return content
    try:
        json.loads(content)
        return content
    except ValueError:
        pass
    text = re.sub(r'(?s)<think>.*?</think>', '', content).strip()
    fenced = re.search(r'(?s)```(?:json|JSON)?\s*(.*?)```', text)
    for candidate in ([fenced.group(1).strip()] if fenced else []) + [text]:
        starts = [i for i in (candidate.find('{'), candidate.find('[')) if i >= 0]
        if not starts:
            continue
        start = min(starts)
        end = candidate.rfind('}' if candidate[start] == '{' else ']')
        if end > start:
            try:
                json.loads(candidate[start:end + 1])
                return candidate[start:end + 1]
            except ValueError:
                pass
        try:
            # A complete document followed by more text (a remark, a second attempt): keep the first.
            _, length = json.JSONDecoder().raw_decode(candidate[start:])
            return candidate[start:start + length]
        except ValueError:
            continue
    return content


def normalise(payload):
    """Bring a response to the shape the steps read: text content holding JSON and the finish reason ``stop``."""
    if not isinstance(payload, dict):
        raise ValueError('model API response was not a JSON object')
    for choice in payload.get('choices') or []:
        if not isinstance(choice, dict):
            continue
        reason = choice.get('finish_reason')
        if isinstance(reason, str) and reason.lower() in _FINISHED:
            choice['finish_reason'] = 'stop'
        message = choice.get('message')
        if isinstance(message, dict):
            content = message.get('content')
            if isinstance(content, list):       # content given as parts
                content = ''.join(part.get('text', '') for part in content if isinstance(part, dict) and isinstance(part.get('text'), str))
            message['content'] = json_text(content)
    return payload


def _with_room(body, factor):
    limit = body.get('max_tokens')
    if type(limit) is not int or factor == 1:
        return body
    return {**body, 'max_tokens': min(limit * factor, max(limit, MAX_OUTPUT_TOKENS))}


def _cut_short(payload):
    choices = payload.get('choices') or []
    return bool(choices) and isinstance(choices[0], dict) and str(choices[0].get('finish_reason')).lower() in {'length', 'max_tokens'}


def request_json(api_key, body, timeout=90):
    """Post one chat-completion request, without printing request headers or response bodies."""
    url = _settings['endpoint']
    timeout = _settings['timeout'] or timeout
    headers = {'Content-Type': 'application/json'}
    if api_key:
        headers['Authorization'] = 'Bearer ' + api_key
    known = (url, body.get('model'))
    factor = _room.get(known, 1)
    forms = request_forms(_with_room(body, factor), url)
    index = min(_accepted.get(known, 0), len(forms) - 1)
    while True:
        request = urllib.request.Request(url, data=json.dumps(forms[index]).encode(), headers=headers, method='POST')
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.load(response)
            _accepted[known] = index
            payload = normalise(payload)
            if _cut_short(payload) and factor < 16 and _with_room(body, factor * 4) != _with_room(body, factor):
                # A model that reasons before it answers spends the output limit on the reasoning. The limits
                # in the request bodies are sized for the answer alone, so give such a model more room.
                factor *= 4
                _room[known] = factor
                forms = request_forms(_with_room(body, factor), url)
                continue
            return payload
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 422} and index + 1 < len(forms):
                index += 1      # the server rejects a field of this form; try the plainer one
                continue
            error = NonRetryableError if exc.code in {400, 401, 402, 403, 404, 422} else ValueError
            raise error(f'model API HTTP {exc.code}') from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ValueError('model API network request failed') from None
        except ValueError:
            raise ValueError('model API response was not JSON') from None


def read_api_key(key_file=None):
    """The key from ``--api-key-file`` or the environment (IOT_LLM_API_KEY, then DEEPSEEK_API_KEY).

    A key file may be the bare key or a note that contains exactly one ``sk-...`` key. An endpoint other than
    the default may need no key (a local server); then the empty string is returned.
    """
    value = (os.environ.get('IOT_LLM_API_KEY') or os.environ.get('DEEPSEEK_API_KEY') or '').strip()
    if key_file:
        text = Path(key_file).read_text(encoding='utf-8')
        matches = re.findall(r'(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}', text)
        tokens = text.split()
        if len(matches) == 1:
            value = matches[0]
        elif len(tokens) == 1:
            value = tokens[0]
        else:
            raise NonRetryableError('API key file must hold the bare key or exactly one sk-... key')
    if not value:
        if _settings['endpoint'] != DEFAULT_ENDPOINT:
            return ''
        raise NonRetryableError('set IOT_LLM_API_KEY (or DEEPSEEK_API_KEY) or pass --api-key-file')
    if not re.fullmatch(r'[\x21-\x7e]{8,512}', value):
        raise NonRetryableError('invalid API key format')
    return value
