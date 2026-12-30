"""Probe catalog models against the live NVIDIA API and record signed status.

NVIDIA's /v1/models listing is unreliable in both directions (it lists models
that 404 on invocation and omits ones that work), so availability is verified
with real minimal contract probes while discovery records candidate IDs for
administrative review.

Scheduled in production by `aichat-model-probe.timer`.
"""
import concurrent.futures
import fcntl
import logging
import time
from pathlib import Path

import requests
from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from chat.model_status import (
    CURRENT_SCHEMA_VERSION,
    MAX_INCONCLUSIVE_STREAK,
    TRANSIENT_OUTCOMES,
    _status_file,
    get_status,
    write_status,
)
from chat.models_catalog import (
    CANDIDATE_CHAT_MODELS,
    CANDIDATE_IMAGE_GEN_MODELS,
    IMAGE_GEN_MODELS,
    MODEL_IDS,
    RETIRED_HISTORICAL_CHAT_MODELS,
    RETIRED_IMAGE_GEN_MODELS,
    VISION_MODEL_IDS,
)
from chat.nvidia_client import (
    ProviderJSONError,
    ProviderStreamError,
    chat_completion_headers,
    chat_completion_payload,
    iter_sse_data,
    strict_provider_json_loads,
)
from chat.providers import (
    MAX_PROBE_ERROR_BODY_BYTES,
    get_provider,
    normalize_http_outcome,
    parse_stream_delta,
)

DEFINITIVE_UNAVAILABLE_OUTCOMES = frozenset({'retired', 'rejected'})
INCONCLUSIVE_HIDE_THRESHOLD = 3
# A plain red 128x128 PNG, sent the same way as a user's attachment.
IMAGE_PROBE_PNG = (
    'iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAIAAABMXPacAAAAxElEQVR42u3RMQ0AAAjAsPk3'
    'DTLgaDIFa1M6zAIAAAQAgAAAEAAAAgBAAAAIAAABACAAAAQAgAAAEAAAAgBAAAAIAAABACAA'
    'AAQAgAAAEAAAAgBAAAAIAAABACAAAAQAgAAAEAAAAgBAAAAIAAABAADAAgAABACAAAAQAAAC'
    'AEAAAAgAAAEAIAAABACAAAAQAAACAEAAAAgAAAEAIAAABACAAAAQAAACAEAAAAgAAAEAIAAA'
    'BACAAAAQAAACAEAAAAjAixYgaMOy89oM6gAAAABJRU5ErkJggg=='
)
IMAGE_PROBE_CONTENT = [
    {'type': 'text', 'text': 'Reply OK.'},
    {'type': 'image_url', 'image_url': {'url': f'data:image/png;base64,{IMAGE_PROBE_PNG}'}},
]
security_log = logging.getLogger('security')


def annotate_inconclusive_streaks(results, previous_status, *, results_key='results'):
    """Bound consecutive transient failures without trusting them forever."""
    previous_results = previous_status.get(results_key, {})
    annotated = {}
    for model_id, result in results.items():
        current = dict(result)
        if current['outcome'] in TRANSIENT_OUTCOMES:
            previous = previous_results.get(model_id, {})
            previous_streak = previous.get('inconclusive_streak', 0)
            if previous.get('outcome') in TRANSIENT_OUTCOMES:
                current['inconclusive_streak'] = min(
                    previous_streak + 1, MAX_INCONCLUSIVE_STREAK,
                )
            else:
                current['inconclusive_streak'] = 1
        else:
            current['inconclusive_streak'] = 0
        annotated[model_id] = current
    return annotated


def resolve_unavailable(
    results, previous_status, *, unavailable_key='unavailable',
):
    """Absorb brief provider failures without trusting a dead endpoint forever."""
    prior_unavailable = set(previous_status.get(unavailable_key, []))
    prior_trusted = previous_status.get('state') in {'verified', 'degraded'}
    unavailable = set()
    for model_id, result in results.items():
        outcome = result['outcome']
        if outcome == 'available':
            continue
        if outcome in DEFINITIVE_UNAVAILABLE_OUTCOMES:
            unavailable.add(model_id)
            continue
        if outcome in TRANSIENT_OUTCOMES:
            if (
                not prior_trusted
                or model_id in prior_unavailable
                or result.get('inconclusive_streak', 1) >= INCONCLUSIVE_HIDE_THRESHOLD
            ):
                unavailable.add(model_id)
    return sorted(unavailable)


class Command(BaseCommand):
    help = 'Probe catalog models against the NVIDIA API; write signed model_status.json.'
    # The production runner deliberately has no installed Django applications or
    # database configuration. This command imports only the pure probe/catalog
    # modules and must never widen that credential boundary through app checks.
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument('--timeout', type=int, default=45, help='Per-request timeout in seconds.')
        parser.add_argument('--workers', type=int, default=6, help='Concurrent probe requests.')
        parser.add_argument('--dry-run', action='store_true', help='Probe and report, but do not write the status file.')
        parser.add_argument('--discover', action='store_true', default=None, help='Run provider model discovery.')
        parser.add_argument('--skip-discovery', action='store_true', help='Skip provider model discovery.')
        parser.add_argument('--probe-images', action='store_true', default=None, help='Also probe image generation models.')
        parser.add_argument('--skip-images', action='store_true', help='Skip image generation model probes.')
        parser.add_argument('--include-retired', action='store_true', help='Re-probe models already marked retired with EOL.')

    def _probe(self, model_id, timeout, content='Reply OK.'):
        headers = chat_completion_headers(settings.NVIDIA_API_KEY)
        payload = chat_completion_payload(
            model_id,
            [{'role': 'user', 'content': content}],
            max_tokens=1,
            temperature=0.7,
        )
        started = time.monotonic()
        response = None
        http_status = None
        eol_at = None
        try:
            response = requests.post(
                settings.NVIDIA_API_URL,
                json=payload,
                headers=headers,
                timeout=timeout,
                stream=True,
                allow_redirects=False,
            )
            http_status = response.status_code
            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            if response.status_code == 200:
                outcome = self._stream_outcome(response)
                latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            else:
                body_text = ''
                try:
                    raw = b''
                    for chunk in response.iter_content(chunk_size=1024):
                        if isinstance(chunk, str):
                            chunk = chunk.encode('utf-8')
                        raw += chunk
                        if len(raw) >= MAX_PROBE_ERROR_BODY_BYTES:
                            break
                    body_text = raw[:MAX_PROBE_ERROR_BODY_BYTES].decode('utf-8', errors='replace')
                except Exception:
                    body_text = ''
                outcome, meta = normalize_http_outcome(
                    response.status_code,
                    body_text=body_text,
                    headers=response.headers,
                )
                eol_at = meta.get('eol_at')
        except requests.Timeout:
            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            outcome = 'timeout'
        except requests.RequestException:
            latency_ms = min(round((time.monotonic() - started) * 1000), 120_000)
            outcome = 'network_error'
        finally:
            if response is not None:
                response.close()
        result = {'outcome': outcome, 'latency_ms': latency_ms, 'attempts': 1}
        if http_status is not None:
            result['http_status'] = http_status
        if eol_at:
            result['eol_at'] = eol_at
        return model_id, result

    @staticmethod
    def _stream_outcome(response):
        """Require the same complete SSE contract consumed by real chats."""
        content_type = str(response.headers.get('Content-Type', '')).lower()
        if content_type.split(';', 1)[0].strip() != 'text/event-stream':
            return 'protocol_error'

        saw_event = False
        saw_usage = False
        saw_done = False
        try:
            for data in iter_sse_data(response):
                if data == '[DONE]':
                    saw_done = True
                    break
                try:
                    event = strict_provider_json_loads(data)
                except ProviderJSONError:
                    return 'protocol_error'
                if not isinstance(event, dict) or 'error' in event:
                    return 'protocol_error'
                if 'choices' in event:
                    choices = event['choices']
                    if not isinstance(choices, list):
                        return 'protocol_error'
                    for choice in choices:
                        if not isinstance(choice, dict):
                            return 'protocol_error'
                        parse_stream_delta(choice.get('delta'))
                    saw_event = True
                if 'usage' in event:
                    if not isinstance(event['usage'], dict):
                        return 'protocol_error'
                    saw_usage = True
        except ProviderStreamError:
            return 'protocol_error'
        return 'available' if saw_event and saw_usage and saw_done else 'protocol_error'

    def _probe_all(self, model_ids, timeout, workers, backoff, content='Reply OK.'):
        """Probe models concurrently and retry the failed ones once.

        Serverless NIMs cold-start slowly. Explicit authorization and entitlement
        failures are not retried.
        """
        results = {}
        pending = model_ids
        for attempt in (1, 2):
            if not pending:
                break
            if attempt == 2 and backoff > 0:
                time.sleep(backoff)
            with concurrent.futures.ThreadPoolExecutor(min(workers, len(pending))) as ex:
                for mid, outcome in ex.map(lambda m: self._probe(m, timeout, content), pending):
                    outcome['attempts'] = attempt
                    results[mid] = outcome
            pending = [
                m for m in pending
                if results[m]['outcome'] not in {
                    'available', 'authorization_error', 'entitlement_error',
                }
            ]
        return results

    def _acquire_lock(self, dry):
        if dry:
            return None
        status_path = _status_file()
        status_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_path = status_path.parent / '.probe.lock'
        handle = open(lock_path, 'a+', encoding='utf-8')
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            raise RuntimeError('Another model probe run is already in progress.') from None
        return handle

    def _discover_candidates(self, timeout):
        provider = get_provider('nvidia')
        models_url = getattr(settings, 'NVIDIA_MODELS_URL', '')
        nvcf_url = getattr(settings, 'NVIDIA_NVCF_FUNCTIONS_URL', '')
        discovered_raw = provider.discover_models(
            settings.NVIDIA_API_KEY,
            models_url=models_url,
            nvcf_url=nvcf_url,
            timeout=min(timeout, 25),
        )
        known_ids = (
            set(MODEL_IDS)
            | {m['id'] for m in CANDIDATE_CHAT_MODELS}
            | {m['id'] for m in RETIRED_HISTORICAL_CHAT_MODELS}
            | {m['id'] for m in IMAGE_GEN_MODELS}
            | {m['id'] for m in CANDIDATE_IMAGE_GEN_MODELS}
            | {m['id'] for m in RETIRED_IMAGE_GEN_MODELS}
        )
        candidates = []
        for mid in discovered_raw.get('chat_ids', []):
            if mid not in known_ids:
                candidates.append({'id': mid, 'modality': 'chat'})
        return candidates

    def handle(self, *args, **opts):
        timeout = max(1, min(opts['timeout'], 120))
        workers = max(1, min(opts['workers'], 16))
        dry = opts['dry_run']
        include_retired = bool(opts.get('include_retired'))

        if opts.get('skip_discovery'):
            do_discovery = False
        elif opts.get('discover'):
            do_discovery = True
        else:
            do_discovery = bool(getattr(settings, 'MODEL_PROBE_DISCOVERY_ENABLED', False))

        if opts.get('skip_images'):
            do_images = False
        elif opts.get('probe_images'):
            do_images = True
        else:
            do_images = bool(getattr(settings, 'MODEL_PROBE_IMAGES_ENABLED', False))

        backoff = max(0.0, min(float(getattr(settings, 'MODEL_PROBE_RETRY_BACKOFF_SECONDS', 0.0)), 10.0))

        lock_handle = self._acquire_lock(dry)
        try:
            self._run_probe(
                timeout=timeout,
                workers=workers,
                dry=dry,
                include_retired=include_retired,
                do_discovery=do_discovery,
                do_images=do_images,
                backoff=backoff,
            )
        finally:
            if lock_handle is not None:
                try:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_handle.close()

    def _run_probe(
        self, *, timeout, workers, dry, include_retired, do_discovery, do_images, backoff,
    ):
        ids = sorted(MODEL_IDS)
        previous_status = get_status()
        prior_results = previous_status.get('results', {}) if isinstance(previous_status, dict) else {}
        prior_trusted = previous_status.get('state') in {'verified', 'degraded'}

        results = {}
        to_probe = []
        for mid in ids:
            prev = prior_results.get(mid)
            if (
                not include_retired
                and prior_trusted
                and isinstance(prev, dict)
                and prev.get('outcome') == 'retired'
                and prev.get('eol_at')
            ):
                # Avoid repeatedly probing models already retired with explicit EOL.
                results[mid] = dict(prev)
            else:
                to_probe.append(mid)

        results.update(self._probe_all(to_probe, timeout, workers, backoff))

        results = annotate_inconclusive_streaks(results, previous_status, results_key='results')
        unavailable = resolve_unavailable(results, previous_status, unavailable_key='unavailable')

        # Text can keep working while a provider's image screening is down.
        vision_ids = sorted(m for m in VISION_MODEL_IDS if results[m]['outcome'] == 'available')
        vision_results = self._probe_all(vision_ids, timeout, workers, backoff, IMAGE_PROBE_CONTENT)
        vision_unavailable = sorted(
            m for m in VISION_MODEL_IDS
            if vision_results.get(m, results[m])['outcome'] != 'available'
        )

        image_results = None
        image_unavailable = None
        if do_images and IMAGE_GEN_MODELS:
            provider = get_provider('nvidia')
            genai_base = getattr(settings, 'NVIDIA_GENAI_BASE', 'https://ai.api.nvidia.com/v1/genai')
            status_base = getattr(settings, 'NVIDIA_GENAI_STATUS_BASE', 'https://ai.api.nvidia.com/v1/status')
            raw_image_results = {}
            for spec in IMAGE_GEN_MODELS:
                raw_image_results[spec['id']] = provider.probe_image_model(
                    settings.NVIDIA_API_KEY,
                    spec,
                    genai_base=genai_base,
                    status_base=status_base,
                    timeout=min(timeout, 35),
                )
            image_results = annotate_inconclusive_streaks(
                raw_image_results, previous_status, results_key='image_results',
            )
            image_unavailable = resolve_unavailable(
                image_results, previous_status, unavailable_key='image_unavailable',
            )

        discovered = self._discover_candidates(timeout) if do_discovery else None

        inconclusive = sorted(
            model_id for model_id, result in results.items()
            if result['outcome'] in TRANSIENT_OUTCOMES
        )
        ok = len(ids) - len(unavailable)
        for m in unavailable:
            self.stdout.write(f"  DOWN ({results[m]['outcome']}): {m}")
        for m, result in vision_results.items():
            if result['outcome'] != 'available':
                self.stdout.write(f"  TEXT ONLY ({result['outcome']}): {m}")
        summary = f'{ok}/{len(ids)} models available; {len(unavailable)} marked unavailable.'
        if inconclusive:
            summary += f' {len(inconclusive)} probe results were inconclusive.'
        persistently_inconclusive = sum(
            result['outcome'] in TRANSIENT_OUTCOMES
            and result['inconclusive_streak'] >= INCONCLUSIVE_HIDE_THRESHOLD
            for result in results.values()
        )
        if persistently_inconclusive:
            summary += f' {persistently_inconclusive} exceeded the failure threshold.'
        if image_results is not None:
            img_ok = len(IMAGE_GEN_MODELS) - len(image_unavailable or [])
            summary += f' Images: {img_ok}/{len(IMAGE_GEN_MODELS)} available.'
        if discovered:
            summary += f' Discovered {len(discovered)} uncataloged provider model(s).'

        if dry:
            self.stdout.write(f'[dry-run] {summary}')
            return

        write_status(
            unavailable,
            timezone.now().isoformat(),
            results=results,
            image_unavailable=image_unavailable,
            image_results=image_results,
            vision_unavailable=vision_unavailable,
            discovered=discovered,
            schema_version=CURRENT_SCHEMA_VERSION,
        )

        # Emit privacy-safe operational events for the existing security monitor.
        if inconclusive:
            authorization_failures = sum(
                result['outcome'] in {'authorization_error', 'entitlement_error'}
                for result in results.values()
            )
            security_log.warning(
                'event=model_probe_degraded inconclusive=%s persistent=%s',
                len(inconclusive), persistently_inconclusive,
            )
            if authorization_failures:
                security_log.error(
                    'event=model_probe_authorization_failed count=%s',
                    authorization_failures,
                )

        prior_unavailable = set(previous_status.get('unavailable', [])) if prior_trusted else set()
        current_unavailable = set(unavailable)
        if prior_trusted:
            new_outages = sorted(current_unavailable - prior_unavailable)
            recoveries = sorted(prior_unavailable - current_unavailable)
            if new_outages:
                security_log.warning('event=model_probe_outage count=%s', len(new_outages))
            if recoveries:
                security_log.info('event=model_probe_recovery count=%s', len(recoveries))

        new_eols = [
            mid for mid, res in results.items()
            if res.get('outcome') == 'retired'
            and (not isinstance(prior_results.get(mid), dict) or prior_results[mid].get('outcome') != 'retired')
        ]
        if new_eols:
            security_log.warning('event=model_probe_eol count=%s', len(new_eols))

        if discovered:
            prior_discovered = {
                item['id'] if isinstance(item, dict) else item
                for item in (previous_status.get('discovered') or [])
            }
            freshly_discovered = [d for d in discovered if d['id'] not in prior_discovered]
            if freshly_discovered:
                security_log.info('event=model_probe_discovered count=%s', len(freshly_discovered))

        if image_unavailable is not None and prior_trusted:
            prior_img_down = set(previous_status.get('image_unavailable') or [])
            if set(image_unavailable) != prior_img_down:
                security_log.warning(
                    'event=model_probe_image_changed unavailable=%s',
                    len(image_unavailable),
                )

        self.stdout.write(self.style.SUCCESS(summary))
