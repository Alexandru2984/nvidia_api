"""Provider abstraction and NVIDIA NIM contract normalization.

Pure Python (zero Django ORM imports) so the isolated model probe can share
exact request, response, discovery, and error semantics with the web backend
without gaining database credentials.
"""
import math
import re
import time
from abc import ABC, abstractmethod

import requests

from .generation import (
    ALLOWED_REASONING_EFFORTS,
    MAX_TOKENS_MAX,
    MAX_TOKENS_MIN,
    TEMPERATURE_MAX,
    TEMPERATURE_MIN,
    TOP_P_MAX,
    TOP_P_MIN,
)
from .nvidia_client import (
    ProviderJSONError,
    ProviderStreamError,
    chat_completion_headers,
    chat_completion_payload,
    strict_provider_json_loads,
)

MODEL_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')
EOL_TIMESTAMP_RE = re.compile(
    r'\b(20[2-9]\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])'
    r'T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\dZ)\b'
)
NVCF_REQID_RE = re.compile(r'^[A-Za-z0-9_-]{1,128}$')

MAX_DISCOVERY_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_DISCOVERED_MODELS = 200
MAX_REPORTED_TOKENS = 10_000_000
MAX_PROBE_ERROR_BODY_BYTES = 4096

# Hard server-side image bounds independent of editable model config.
HARD_IMAGE_MIN_DIM = 256
HARD_IMAGE_MAX_DIM = 1568
HARD_IMAGE_MAX_PIXELS = 2_359_296  # 1536 x 1536
HARD_IMAGE_MAX_STEPS = 50
HARD_IMAGE_MAX_SEED = 4_294_967_295

IMAGE_CONTRACT_FLUX_V1 = 'flux_v1'
IMAGE_CONTRACT_FLUX_V3 = 'flux_v3'
ALLOWED_IMAGE_CONTRACTS = frozenset({IMAGE_CONTRACT_FLUX_V1, IMAGE_CONTRACT_FLUX_V3})

FLUX3_ASPECT_RATIOS = (
    {'label': '1:1', 'width': 1024, 'height': 1024},
    {'label': '16:9', 'width': 1344, 'height': 768},
    {'label': '9:16', 'width': 768, 'height': 1344},
    {'label': '4:5', 'width': 896, 'height': 1152},
    {'label': '5:4', 'width': 1152, 'height': 896},
    {'label': '2:3', 'width': 832, 'height': 1216},
    {'label': '3:2', 'width': 1216, 'height': 832},
)
FLUX3_DIM_MIN = 512
FLUX3_DIM_MAX = 1568
FLUX3_DIM_STEP = 16
FLUX3_MAX_PIXELS = 1_062_400


def is_valid_model_id(value):
    return isinstance(value, str) and bool(MODEL_ID_RE.fullmatch(value))


def extract_eol_timestamp(body_text):
    """Extract an ISO UTC end-of-life timestamp from an NVIDIA 410 payload."""
    if not isinstance(body_text, str) or not body_text:
        return None
    match = EOL_TIMESTAMP_RE.search(body_text[:MAX_PROBE_ERROR_BODY_BYTES])
    return match.group(1) if match else None


def normalize_http_outcome(status_code, *, body_text='', headers=None):
    """Map an upstream HTTP error status to a granular operational outcome.

    Separates temporary overload/throttling/timeout/routing issues from explicit
    retirement so a transient failure never permanently archives a model.
    """
    headers = headers or {}
    meta = {'http_status': status_code}
    if status_code == 410:
        eol_at = extract_eol_timestamp(body_text)
        if eol_at:
            meta['eol_at'] = eol_at
        return 'retired', meta
    if status_code == 404:
        return 'not_found', meta
    if status_code in (400, 422):
        return 'rejected', meta
    if status_code == 429:
        return 'throttled', meta
    if status_code in (401, 403):
        return 'authorization_error', meta
    if status_code == 402:
        return 'entitlement_error', meta
    if status_code == 503:
        return 'overloaded', meta
    if status_code == 504:
        if str(headers.get('Nvcf-Status', '')).lower() == 'errored':
            return 'overloaded', meta
        return 'timeout', meta
    return 'provider_error', meta


def parse_stream_delta(delta):
    """Extract validated content and optional reasoning text from a stream delta."""
    if delta is None:
        return None, None
    if not isinstance(delta, dict):
        raise ProviderStreamError('provider delta was not an object')
    content = delta.get('content')
    if content is not None and not isinstance(content, str):
        raise ProviderStreamError('provider content was not text')
    reasoning = delta.get('reasoning_content')
    if reasoning is not None and not isinstance(reasoning, str):
        raise ProviderStreamError('provider reasoning content was not text')
    return content or None, reasoning or None


def normalize_usage(raw_usage):
    """Extract bounded provider-reported token counters without inventing fields."""
    if not isinstance(raw_usage, dict):
        return None

    def bounded_int(container, key):
        if not isinstance(container, dict):
            return None
        value = container.get(key)
        if value is None or isinstance(value, bool) or not isinstance(value, int):
            return None
        if not 0 <= value <= MAX_REPORTED_TOKENS:
            return None
        return value

    total = bounded_int(raw_usage, 'total_tokens')
    prompt = bounded_int(raw_usage, 'prompt_tokens')
    completion = bounded_int(raw_usage, 'completion_tokens')
    if total is None and prompt is None and completion is None:
        return None
    if total is None and prompt is not None and completion is not None:
        total = prompt + completion
    if prompt is None and total is not None:
        prompt = 0
    if completion is None and total is not None and prompt is not None:
        completion = max(0, total - prompt)
    if total is None or prompt is None or completion is None:
        return None
    if prompt + completion > MAX_REPORTED_TOKENS or total > MAX_REPORTED_TOKENS:
        return None

    normalized = {
        'prompt_tokens': prompt,
        'completion_tokens': completion,
        'total_tokens': max(total, prompt + completion),
    }
    cached = bounded_int(raw_usage.get('prompt_tokens_details'), 'cached_tokens')
    if cached is not None:
        normalized['cached_tokens'] = cached
    reasoning = bounded_int(raw_usage.get('completion_tokens_details'), 'reasoning_tokens')
    if reasoning is not None:
        normalized['reasoning_tokens'] = reasoning
    return normalized


def _read_bounded_bytes(response, max_bytes):
    raw_length = response.headers.get('Content-Length')
    if raw_length not in (None, ''):
        try:
            declared = int(raw_length)
        except (TypeError, ValueError):
            raise ValueError('invalid content length') from None
        if not 0 <= declared <= max_bytes:
            raise ValueError('response exceeds byte bound')
    buf = bytearray()
    for chunk in response.iter_content(chunk_size=16 * 1024):
        if not chunk:
            continue
        if isinstance(chunk, str):
            chunk = chunk.encode('utf-8')
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError('response exceeds byte bound')
    return bytes(buf)


class ProviderAdapter(ABC):
    """Minimal provider boundary for catalog discovery, chat, and image generation."""

    provider_id = 'unknown'

    @abstractmethod
    def build_chat_payload(
        self,
        model_spec,
        messages,
        *,
        max_tokens,
        temperature,
        top_p=None,
        reasoning_effort=None,
        reasoning_enabled=None,
    ):
        raise NotImplementedError

    @abstractmethod
    def validate_image_request(self, model_spec, data):
        raise NotImplementedError

    @abstractmethod
    def build_image_payload(self, model_spec, validated):
        raise NotImplementedError

    @abstractmethod
    def discover_models(self, api_key, *, models_url, nvcf_url=None, timeout=20):
        raise NotImplementedError


class NvidiaProvider(ProviderAdapter):
    """Primary NVIDIA NIM / NVCF provider implementation."""

    provider_id = 'nvidia'

    def build_chat_payload(
        self,
        model_spec,
        messages,
        *,
        max_tokens,
        temperature,
        top_p=None,
        reasoning_effort=None,
        reasoning_enabled=None,
    ):
        generation = model_spec.get('generation') or {}
        temp_spec = generation.get('temperature') or {
            'min': TEMPERATURE_MIN, 'max': TEMPERATURE_MAX, 'default': 0.7,
        }
        tok_spec = generation.get('max_tokens') or {
            'min': MAX_TOKENS_MIN, 'max': MAX_TOKENS_MAX, 'default': 1024,
        }
        bounded_temp = min(
            max(float(temperature), max(TEMPERATURE_MIN, temp_spec['min'])),
            min(TEMPERATURE_MAX, temp_spec['max']),
        )
        bounded_tokens = min(
            max(int(max_tokens), max(MAX_TOKENS_MIN, tok_spec['min'])),
            min(MAX_TOKENS_MAX, tok_spec['max']),
        )

        validated_top_p = None
        if top_p is not None and 'top_p' in generation:
            tp = float(top_p)
            if math.isfinite(tp):
                validated_top_p = min(max(tp, TOP_P_MIN), TOP_P_MAX)

        validated_effort = None
        chat_template_kwargs = None
        reasoning_spec = generation.get('reasoning')
        if isinstance(reasoning_spec, dict):
            mode = reasoning_spec.get('mode')
            if mode == 'effort' and reasoning_effort:
                allowed = set(reasoning_spec.get('efforts') or ALLOWED_REASONING_EFFORTS)
                if reasoning_effort in allowed:
                    validated_effort = reasoning_effort
            elif mode == 'toggle' and isinstance(reasoning_enabled, bool):
                chat_template_kwargs = {'enable_thinking': reasoning_enabled}

        return chat_completion_payload(
            model_spec['id'],
            messages,
            max_tokens=bounded_tokens,
            temperature=bounded_temp,
            top_p=validated_top_p,
            reasoning_effort=validated_effort,
            chat_template_kwargs=chat_template_kwargs,
        )

    def validate_image_request(self, model_spec, data):
        """Validate image generation parameters against the model's exact contract.

        Returns ``(validated_dict, None)`` or ``(None, (error_payload, status_code))``.
        """
        prompt = (data.get('prompt') or '').strip()
        if not prompt:
            return None, ({'error': 'prompt is required'}, 400)
        if len(prompt) > 2000:
            return None, ({'error': 'prompt too long (max 2000 chars)'}, 400)

        contract = model_spec.get('contract') or IMAGE_CONTRACT_FLUX_V1
        supports_seed = bool(model_spec.get('supports_seed', contract == IMAGE_CONTRACT_FLUX_V1))
        max_steps = min(int(model_spec.get('max_steps') or 50), HARD_IMAGE_MAX_STEPS)
        default_steps = min(max(1, int(model_spec.get('default_steps') or 4)), max_steps)

        if not supports_seed and data.get('seed') is not None:
            return None, ({
                'error': f'{model_spec["name"]} does not support the seed parameter.',
                'code': 'unsupported_image_parameter',
                'parameter': 'seed',
            }, 400)

        aspect_ratio = data.get('aspect_ratio')
        ratio_map = {
            item['label']: (item['width'], item['height'])
            for item in (model_spec.get('aspect_ratios') or ())
            if isinstance(item, dict) and 'label' in item
        }
        raw_width = data.get('width')
        raw_height = data.get('height')

        if aspect_ratio is not None and aspect_ratio != '':
            if not ratio_map or aspect_ratio not in ratio_map:
                return None, ({
                    'error': (
                        f'{model_spec["name"]} does not accept aspect_ratio={aspect_ratio!r}.'
                    ),
                    'code': 'invalid_aspect_ratio',
                    'allowed_aspect_ratios': list(ratio_map.keys()),
                }, 400)
            width, height = ratio_map[aspect_ratio]
        else:
            try:
                if raw_width is not None and (isinstance(raw_width, bool) or not isinstance(raw_width, int)):
                    raise ValueError
                if raw_height is not None and (isinstance(raw_height, bool) or not isinstance(raw_height, int)):
                    raise ValueError
                width = 1024 if raw_width is None else int(raw_width)
                height = 1024 if raw_height is None else int(raw_height)
            except (TypeError, ValueError):
                return None, ({'error': 'width/height/steps/seed must be integers'}, 400)

        raw_steps = data.get('steps')
        try:
            if raw_steps is not None and (isinstance(raw_steps, bool) or not isinstance(raw_steps, int)):
                raise ValueError
            steps = default_steps if raw_steps is None else int(raw_steps)
        except (TypeError, ValueError):
            return None, ({'error': 'width/height/steps/seed must be integers'}, 400)

        seed = None
        if supports_seed:
            raw_seed = data.get('seed')
            try:
                if raw_seed is not None and (isinstance(raw_seed, bool) or not isinstance(raw_seed, int)):
                    raise ValueError
                seed = 0 if raw_seed is None else int(raw_seed)
            except (TypeError, ValueError):
                return None, ({'error': 'width/height/steps/seed must be integers'}, 400)
            if not (0 <= seed <= HARD_IMAGE_MAX_SEED):
                return None, ({'error': f'seed must be between 0 and {HARD_IMAGE_MAX_SEED}'}, 400)

        if contract == IMAGE_CONTRACT_FLUX_V3:
            dim_min = max(HARD_IMAGE_MIN_DIM, int(model_spec.get('dim_min') or FLUX3_DIM_MIN))
            dim_max = min(HARD_IMAGE_MAX_DIM, int(model_spec.get('dim_max') or FLUX3_DIM_MAX))
            dim_step = max(1, int(model_spec.get('dim_step') or FLUX3_DIM_STEP))
            max_pixels = min(HARD_IMAGE_MAX_PIXELS, int(model_spec.get('max_pixels') or FLUX3_MAX_PIXELS))
            if (
                not (dim_min <= width <= dim_max and dim_min <= height <= dim_max)
                or width % dim_step != 0
                or height % dim_step != 0
                or width * height > max_pixels
            ):
                return None, ({
                    'error': (
                        f'{model_spec["name"]} requires width and height between {dim_min} and '
                        f'{dim_max} in steps of {dim_step}, with width x height <= {max_pixels:,}.'
                    ),
                    'allowed_dims': model_spec.get('allowed_dims') or [],
                    'allowed_aspect_ratios': list(ratio_map.keys()),
                }, 400)
        else:
            allowed_dims = model_spec.get('allowed_dims')
            if allowed_dims:
                if width not in allowed_dims or height not in allowed_dims:
                    return None, ({
                        'error': (
                            f'{model_spec["name"]} only accepts these dimensions: '
                            f'{", ".join(map(str, allowed_dims))}.'
                        ),
                        'allowed_dims': allowed_dims,
                    }, 400)
            elif not (HARD_IMAGE_MIN_DIM <= width <= 1536 and HARD_IMAGE_MIN_DIM <= height <= 1536):
                return None, ({'error': 'width and height must be between 256 and 1536'}, 400)

        if not (1 <= steps <= max_steps):
            return None, ({'error': f'steps must be 1..{max_steps} for {model_spec["name"]}'}, 400)

        validated = {
            'prompt': prompt,
            'width': width,
            'height': height,
            'steps': steps,
        }
        if supports_seed:
            validated['seed'] = seed
        return validated, None

    def build_image_payload(self, model_spec, validated):
        payload = {
            'prompt': validated['prompt'],
            'width': validated['width'],
            'height': validated['height'],
            'steps': validated['steps'],
        }
        if model_spec.get('supports_seed', False) and validated.get('seed') is not None:
            payload['seed'] = validated['seed']
        return payload

    def discover_models(self, api_key, *, models_url, nvcf_url=None, timeout=20):
        """Fetch documented provider model listings without trusting capabilities."""
        discovered_chat = []
        discovered_nvcf = []
        headers = {
            'Authorization': f'Bearer {api_key}',
            'Accept': 'application/json',
        }
        if models_url:
            response = None
            try:
                response = requests.get(
                    models_url,
                    headers=headers,
                    timeout=timeout,
                    stream=True,
                    allow_redirects=False,
                )
                if response.status_code == 200:
                    raw = _read_bounded_bytes(response, MAX_DISCOVERY_RESPONSE_BYTES)
                    parsed = strict_provider_json_loads(raw)
                    items = parsed.get('data', []) if isinstance(parsed, dict) else []
                    if isinstance(items, list):
                        seen = set()
                        for item in items:
                            if len(discovered_chat) >= MAX_DISCOVERED_MODELS:
                                break
                            if not isinstance(item, dict):
                                continue
                            mid = item.get('id')
                            if is_valid_model_id(mid) and mid not in seen:
                                seen.add(mid)
                                discovered_chat.append(mid)
            except (requests.RequestException, ProviderJSONError, ValueError):
                pass
            finally:
                if response is not None:
                    response.close()

        if nvcf_url:
            response = None
            try:
                response = requests.get(
                    nvcf_url,
                    headers=headers,
                    timeout=timeout,
                    stream=True,
                    allow_redirects=False,
                )
                if response.status_code == 200:
                    raw = _read_bounded_bytes(response, MAX_DISCOVERY_RESPONSE_BYTES)
                    parsed = strict_provider_json_loads(raw)
                    funcs = parsed.get('functions', []) if isinstance(parsed, dict) else []
                    if isinstance(funcs, list):
                        seen = set()
                        for func in funcs:
                            if len(discovered_nvcf) >= MAX_DISCOVERED_MODELS:
                                break
                            if not isinstance(func, dict) or func.get('status') != 'ACTIVE':
                                continue
                            name = func.get('name')
                            if (
                                isinstance(name, str)
                                and 2 <= len(name) <= 120
                                and re.fullmatch(r'[A-Za-z0-9._-]+', name)
                                and name not in seen
                            ):
                                seen.add(name)
                                discovered_nvcf.append(name)
            except (requests.RequestException, ProviderJSONError, ValueError):
                pass
            finally:
                if response is not None:
                    response.close()

        return {
            'chat_ids': sorted(discovered_chat),
            'nvcf_active_names': sorted(discovered_nvcf),
        }

    def probe_image_model(
        self,
        api_key,
        model_spec,
        *,
        genai_base,
        status_base,
        timeout=30,
        max_polls=3,
    ):
        """Run a minimal 1-step synthetic image probe matching the model contract."""
        model_id = model_spec['id']
        headers = {
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'NVCF-POLL-SECONDS': str(min(25, max(5, int(timeout) - 5))),
        }
        payload = self.build_image_payload(
            model_spec,
            {
                'prompt': 'solid blue square',
                'width': 768,
                'height': 768,
                'steps': 1,
                **({'seed': 0} if model_spec.get('supports_seed', False) else {}),
            },
        )
        started = time.monotonic()
        resp = None
        try:
            resp = requests.post(
                f'{genai_base}/{model_id}',
                json=payload,
                headers=headers,
                timeout=(10, timeout),
                stream=True,
                allow_redirects=False,
            )
            polls = 0
            while resp.status_code == 202 and polls < max_polls:
                reqid = resp.headers.get('NVCF-REQID')
                resp.close()
                resp = None
                if not reqid or not NVCF_REQID_RE.fullmatch(reqid):
                    latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
                    return {'outcome': 'protocol_error', 'latency_ms': latency_ms, 'attempts': 1}
                resp = requests.get(
                    f'{status_base}/{reqid}',
                    headers=headers,
                    timeout=(10, timeout),
                    stream=True,
                    allow_redirects=False,
                )
                polls += 1

            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            if resp.status_code == 200:
                content_type = str(resp.headers.get('Content-Type', '')).split(';', 1)[0].strip().lower()
                if content_type != 'application/json':
                    return {
                        'outcome': 'protocol_error',
                        'latency_ms': latency_ms,
                        'attempts': 1,
                        'http_status': 200,
                    }
                try:
                    raw = _read_bounded_bytes(resp, 16 * 1024 * 1024)
                    parsed = strict_provider_json_loads(raw)
                except (ProviderJSONError, ValueError):
                    return {
                        'outcome': 'protocol_error',
                        'latency_ms': latency_ms,
                        'attempts': 1,
                        'http_status': 200,
                    }
                has_image = isinstance(parsed, dict) and bool(
                    parsed.get('image')
                    or (isinstance(parsed.get('artifacts'), list) and parsed['artifacts'])
                    or (isinstance(parsed.get('data'), list) and parsed['data'])
                )
                return {
                    'outcome': 'available' if has_image else 'protocol_error',
                    'latency_ms': latency_ms,
                    'attempts': 1,
                    'http_status': 200,
                }
            if resp.status_code == 202:
                return {
                    'outcome': 'timeout',
                    'latency_ms': latency_ms,
                    'attempts': 1,
                    'http_status': 202,
                }
            body_snippet = ''
            try:
                body_snippet = _read_bounded_bytes(resp, MAX_PROBE_ERROR_BODY_BYTES).decode(
                    'utf-8', errors='replace',
                )
            except ValueError:
                pass
            outcome, meta = normalize_http_outcome(
                resp.status_code, body_text=body_snippet, headers=resp.headers,
            )
            result = {
                'outcome': outcome,
                'latency_ms': latency_ms,
                'attempts': 1,
                'http_status': resp.status_code,
            }
            if meta.get('eol_at'):
                result['eol_at'] = meta['eol_at']
            return result
        except requests.Timeout:
            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            return {'outcome': 'timeout', 'latency_ms': latency_ms, 'attempts': 1}
        except requests.RequestException:
            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            return {'outcome': 'network_error', 'latency_ms': latency_ms, 'attempts': 1}
        finally:
            if resp is not None:
                resp.close()


_PROVIDERS = {
    'nvidia': NvidiaProvider(),
}


def get_provider(provider_id='nvidia'):
    provider = _PROVIDERS.get(provider_id)
    if provider is None:
        raise ValueError(f'Unsupported provider: {provider_id}')
    return provider


def chat_headers(api_key):
    return chat_completion_headers(api_key)
