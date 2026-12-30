"""Database-backed dynamic model catalog, signed-status sync, and metrics.

Separates administrative lifecycle (PostgreSQL `AIModel`) from operational
availability (Ed25519-signed `model_status.json`), enforces hard server-side
security caps on every capability, and caches catalog reads per worker with
immediate write invalidation.
"""
import logging
import threading
import time
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, OperationalError, ProgrammingError, models, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .generation import (
    ALLOWED_REASONING_EFFORTS,
    MAX_TOKENS_MAX,
    MAX_TOKENS_MIN,
    TEMPERATURE_MAX,
    TEMPERATURE_MIN,
    build_generation_limits,
    model_generation_limits as static_generation_limits,
)
from .model_status import get_status
from .models import AIModel, ModelAvailabilityEvent, ModelDailyMetric
from .models_catalog import (
    CANDIDATE_CHAT_MODELS,
    CANDIDATE_IMAGE_GEN_MODELS,
    DEFAULT_IMAGE_GEN_MODEL_ID,
    DEFAULT_MODEL_ID,
    IMAGE_GEN_MODELS,
    NVIDIA_MODELS,
    RETIRED_HISTORICAL_CHAT_MODELS,
    RETIRED_IMAGE_GEN_MODELS,
    best_for_purpose,
    build_capabilities_contract,
)
from .providers import (
    HARD_IMAGE_MAX_DIM,
    HARD_IMAGE_MAX_PIXELS,
    HARD_IMAGE_MAX_STEPS,
    HARD_IMAGE_MIN_DIM,
    IMAGE_CONTRACT_FLUX_V1,
    IMAGE_CONTRACT_FLUX_V3,
    is_valid_model_id,
    normalize_usage,
)

log = logging.getLogger('chat')
security_log = logging.getLogger('security')

REGISTRY_CACHE_TTL_SECONDS = 15.0
_registry_lock = threading.RLock()
_registry_cache = {
    'expires_at': 0.0,
    'models': None,
}

# Sanitized public status labels — internal auth/entitlement errors never leak
# diagnostic provider details to ordinary users.
PUBLIC_STATUS_MAP = {
    'available': ('available', 'Available', ''),
    'unchecked': ('unchecked', 'Awaiting verification', 'Availability has not been verified yet.'),
    'stale': ('stale', 'Verification stale', 'Availability data is stale; generation is paused until the probe recovers.'),
    'overloaded': ('overloaded', 'Temporarily overloaded', 'This model is temporarily overloaded upstream. Try again shortly or pick another model.'),
    'throttled': ('rate_limited', 'Rate limited', 'Upstream rate limits are currently active for this model.'),
    'timeout': ('timeout', 'Experiencing timeouts', 'Recent availability checks timed out upstream.'),
    'provider_error': ('temporarily_unavailable', 'Temporarily unavailable', 'The upstream provider returned a temporary error.'),
    'network_error': ('temporarily_unavailable', 'Temporarily unavailable', 'The upstream provider could not be reached.'),
    'protocol_error': ('temporarily_unavailable', 'Temporarily unavailable', 'The upstream response did not match the verified streaming contract.'),
    'authorization_error': ('temporarily_unavailable', 'Temporarily unavailable', 'This model is temporarily unavailable.'),
    'entitlement_error': ('temporarily_unavailable', 'Temporarily unavailable', 'This model is temporarily unavailable.'),
    'not_found': ('temporarily_unavailable', 'Unavailable upstream', 'This model endpoint was not found during the latest check.'),
    'rejected': ('temporarily_unavailable', 'Contract mismatch', 'This model rejected the verified request contract.'),
    'retired': ('retired', 'Permanently retired', 'This model has been retired by the provider.'),
}


def invalidate_registry_cache():
    with _registry_lock:
        _registry_cache['expires_at'] = 0.0
        _registry_cache['models'] = None


def _load_db_models():
    now = time.monotonic()
    with _registry_lock:
        if _registry_cache['models'] is not None and now < _registry_cache['expires_at']:
            return _registry_cache['models']
    try:
        rows = list(AIModel.objects.all().order_by('modality', 'sort_order', 'display_name'))
    except (OperationalError, ProgrammingError):
        return None
    with _registry_lock:
        _registry_cache['models'] = rows
        _registry_cache['expires_at'] = time.monotonic() + REGISTRY_CACHE_TTL_SECONDS
    return rows


def _public_probe_performance(result):
    """Expose a coarse successful-probe sample, never private failure details."""
    if not isinstance(result, dict) or result.get('outcome') != 'available':
        return None
    latency_ms = result.get('latency_ms')
    if not isinstance(latency_ms, int) or isinstance(latency_ms, bool):
        return None
    rounded_ms = max(100, min(120_000, round(latency_ms / 100) * 100))
    if rounded_ms < 2_000:
        band = 'fast'
    elif rounded_ms < 8_000:
        band = 'moderate'
    else:
        band = 'slow'
    return {
        'probe_latency_ms': rounded_ms,
        'latency_band': band,
        'sample': 'synthetic_1_token',
    }


def _serialize_chat_model(row, *, runtime_status=None, down_ids=None, probe_results=None):
    max_images = min(int(row.max_images or 0), settings.CHAT_MAX_ATTACHMENTS_PER_MESSAGE)
    max_image_bytes = row.max_image_bytes
    if max_image_bytes is not None:
        max_image_bytes = min(int(max_image_bytes), settings.MAX_ATTACHMENT_SIZE)
    # A model can answer text while its image input is down; offer it as text-only.
    vision_down = row.model_id in (runtime_status or {}).get('vision_unavailable', ())
    capabilities = build_capabilities_contract(
        supports_vision=bool(row.supports_vision) and not vision_down,
        image_mime_types=row.supported_image_mimes if isinstance(row.supported_image_mimes, list) else (),
        max_images=max_images,
        max_image_bytes=max_image_bytes,
    )
    generation = build_generation_limits(
        temperature_min=max(TEMPERATURE_MIN, row.temperature_min),
        temperature_max=min(TEMPERATURE_MAX, row.temperature_max),
        temperature_default=row.default_temperature,
        max_tokens_min=MAX_TOKENS_MIN,
        max_tokens_max=min(MAX_TOKENS_MAX, row.max_output_tokens),
        max_tokens_default=min(row.default_max_tokens, row.max_output_tokens, MAX_TOKENS_MAX),
        supports_top_p=bool(row.supports_top_p),
        top_p_default=row.default_top_p if row.default_top_p is not None else 1.0,
        reasoning_control_mode=row.reasoning_control_mode,
        supported_reasoning_efforts=(
            row.supported_reasoning_efforts
            if isinstance(row.supported_reasoning_efforts, list) else ()
        ),
    )

    state = (runtime_status or {}).get('state', 'unverified')
    result = (probe_results or {}).get(row.model_id) if isinstance(probe_results, dict) else None
    in_down = down_ids is not None and row.model_id in down_ids

    if row.lifecycle_status in {AIModel.LIFECYCLE_ARCHIVED, AIModel.LIFECYCLE_REJECTED}:
        raw_op = 'retired' if row.operational_status == 'retired' or row.eol_at else row.operational_status
        selectable = False
    elif state in {'invalid', 'missing', 'stale'}:
        raw_op = 'stale' if state == 'stale' else 'unchecked'
        selectable = False
    elif state == 'unverified':
        raw_op = row.operational_status if row.operational_status != 'unchecked' else 'unchecked'
        selectable = (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
            and not in_down
        )
    else:
        if isinstance(result, dict):
            raw_op = result.get('outcome') or 'unchecked'
        else:
            raw_op = 'unchecked'
        selectable = (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
            and not in_down
            and isinstance(result, dict)
        )

    public_status, status_label, status_reason = PUBLIC_STATUS_MAP.get(
        raw_op,
        ('temporarily_unavailable', 'Temporarily unavailable', 'This model is temporarily unavailable.'),
    )
    if row.lifecycle_status == AIModel.LIFECYCLE_DEPRECATED and public_status == 'available':
        status_label = 'Deprecated'
        status_reason = row.retirement_reason or 'This model is deprecated and scheduled for removal.'
    elif row.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED:
        public_status = 'retired'
        status_label = 'Archived / Retired'
        status_reason = row.retirement_reason or 'This model has been archived and is no longer available.'

    # Preserve backward-compatible response keys; never include the literal key
    # 'outcome' inside serialized model items.
    return {
        'id': row.model_id,
        'provider': row.provider,
        'name': row.display_name,
        'vendor': row.vendor,
        'family': row.family,
        'description': row.description,
        'context': row.context_window,
        'vision': bool(capabilities['max_images']),
        'purpose': row.purpose,
        'recommended': bool(row.is_recommended),
        'best_for': best_for_purpose(
            row.purpose,
            supports_vision=bool(capabilities['max_images']),
            supports_reasoning=bool(row.supports_reasoning),
        ),
        'capabilities': capabilities,
        'generation': generation,
        'reasoning': {
            'supported': bool(row.supports_reasoning),
            'control_mode': row.reasoning_control_mode,
            'efforts': (
                [e for e in row.supported_reasoning_efforts if e in ALLOWED_REASONING_EFFORTS]
                if row.reasoning_control_mode == 'effort'
                and isinstance(row.supported_reasoning_efforts, list)
                else []
            ),
        },
        'lifecycle_status': row.lifecycle_status,
        'operational_status': public_status,
        'operational_label': status_label,
        'unavailable_reason': '' if selectable else status_reason,
        'selectable': selectable,
        'capability_verified': bool(row.capability_verified),
        'entitlement_status': row.entitlement_status,
        'provider_docs_url': row.provider_docs_url,
        'deprecated_at': row.deprecated_at.isoformat() if row.deprecated_at else None,
        'eol_at': row.eol_at.isoformat() if row.eol_at else None,
        'last_probed_at': (
            (runtime_status or {}).get('checked_at')
            or (row.last_probed_at.isoformat() if row.last_probed_at else None)
        ),
        'last_successful_probe_at': (
            row.last_successful_probe_at.isoformat() if row.last_successful_probe_at else None
        ),
        'performance': _public_probe_performance(result),
    }


def _serialize_image_model(row, *, runtime_status=None):
    cfg = row.image_config if isinstance(row.image_config, dict) else {}
    contract = row.image_contract or IMAGE_CONTRACT_FLUX_V1
    supports_seed = bool(cfg.get('supports_seed', contract == IMAGE_CONTRACT_FLUX_V1))
    max_steps = min(int(cfg.get('max_steps') or 50), HARD_IMAGE_MAX_STEPS)
    default_steps = min(max(1, int(cfg.get('default_steps') or 4)), max_steps)

    state = (runtime_status or {}).get('state', 'unverified')
    image_results = (runtime_status or {}).get('image_results')
    image_unavailable = set((runtime_status or {}).get('image_unavailable') or [])
    result = image_results.get(row.model_id) if isinstance(image_results, dict) else None

    if row.lifecycle_status in {AIModel.LIFECYCLE_ARCHIVED, AIModel.LIFECYCLE_REJECTED}:
        raw_op = 'retired'
        selectable = False
    elif state in {'invalid', 'missing', 'stale'}:
        raw_op = 'stale' if state == 'stale' else 'unchecked'
        selectable = False
    elif isinstance(image_results, dict) and row.model_id in image_results:
        raw_op = result.get('outcome') or 'unchecked'
        selectable = (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
            and row.model_id not in image_unavailable
        )
    else:
        raw_op = row.operational_status
        selectable = (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
            and row.model_id not in image_unavailable
        )

    public_status, status_label, status_reason = PUBLIC_STATUS_MAP.get(
        raw_op,
        ('temporarily_unavailable', 'Temporarily unavailable', 'This image model is temporarily unavailable.'),
    )

    spec = {
        'id': row.model_id,
        'provider': row.provider,
        'name': row.display_name,
        'vendor': row.vendor,
        'family': row.family,
        'modality': AIModel.MODALITY_IMAGE,
        'description': row.description,
        'contract': contract,
        'default_steps': default_steps,
        'max_steps': max_steps,
        'supports_seed': supports_seed,
        'allowed_dims': list(cfg.get('allowed_dims') or []),
        'aspect_ratios': list(cfg.get('aspect_ratios') or []),
        'dim_min': max(HARD_IMAGE_MIN_DIM, int(cfg.get('dim_min') or 512)),
        'dim_max': min(HARD_IMAGE_MAX_DIM, int(cfg.get('dim_max') or 1568)),
        'dim_step': max(1, int(cfg.get('dim_step') or 16)),
        'max_pixels': min(HARD_IMAGE_MAX_PIXELS, int(cfg.get('max_pixels') or HARD_IMAGE_MAX_PIXELS)),
        'lifecycle_status': row.lifecycle_status,
        'operational_status': public_status,
        'operational_label': status_label,
        'unavailable_reason': '' if selectable else status_reason,
        'selectable': selectable,
        'entitlement_status': row.entitlement_status,
        'provider_docs_url': row.provider_docs_url,
        'performance': _public_probe_performance(result),
    }
    return spec


def _approved_visible_chat_rows():
    rows = _load_db_models()
    if rows is None:
        return None
    return [
        row for row in rows
        if row.modality == AIModel.MODALITY_CHAT
        and row.approval_state == AIModel.APPROVAL_APPROVED
        and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
        and row.is_visible
    ]


def active_chat_model_ids():
    """Return the set of approved, visible chat model IDs (DB-first, static fallback)."""
    rows = _approved_visible_chat_rows()
    if rows is None:
        return {m['id'] for m in NVIDIA_MODELS}
    if not rows:
        # Empty table (e.g. unseeded unit test): fall back cleanly if table has 0 rows at all.
        all_rows = _load_db_models()
        if not all_rows:
            return {m['id'] for m in NVIDIA_MODELS}
    return {row.model_id for row in rows}


def active_image_model_ids():
    rows = _load_db_models()
    if not rows:
        return {m['id'] for m in IMAGE_GEN_MODELS}
    return {
        row.model_id for row in rows
        if row.modality == AIModel.MODALITY_IMAGE
        and row.approval_state == AIModel.APPROVAL_APPROVED
        and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
        and row.is_visible
    }


def get_chat_catalog(runtime_status=None, *, down_ids=None):
    """Return (selectable_models, all_visible_models, archived_models_by_id)."""
    runtime_status = runtime_status if runtime_status is not None else get_status()
    probe_results = runtime_status.get('results', {}) if isinstance(runtime_status, dict) else {}
    if down_ids is None:
        down_ids = set(runtime_status.get('unavailable', [])) if isinstance(runtime_status, dict) else set()
    else:
        down_ids = set(down_ids)

    rows = _load_db_models()
    if not rows:
        # Fallback if DB not yet migrated/seeded.
        selectable = []
        all_visible = []
        for static_model in NVIDIA_MODELS:
            item = dict(static_model)
            result = probe_results.get(item['id'])
            item['performance'] = _public_probe_performance(result)
            item['lifecycle_status'] = AIModel.LIFECYCLE_ACTIVE
            is_down = item['id'] in down_ids
            raw_op = (
                result.get('outcome')
                if isinstance(result, dict)
                else ('unchecked' if not is_down else 'retired')
            )
            pub, label, reason = PUBLIC_STATUS_MAP.get(raw_op, ('temporarily_unavailable', 'Temporarily unavailable', ''))
            item['operational_status'] = pub
            item['operational_label'] = label
            item['unavailable_reason'] = '' if not is_down else reason
            item['selectable'] = not is_down
            item['reasoning'] = {
                'supported': bool(static_model.get('supports_reasoning')),
                'control_mode': static_model.get('reasoning_control_mode', 'none'),
                'efforts': list(static_model.get('supported_reasoning_efforts', ())),
            }
            all_visible.append(item)
            if not is_down:
                selectable.append(item)
        return selectable, all_visible, {}

    selectable = []
    all_visible = []
    archived = {}
    for row in rows:
        if row.modality != AIModel.MODALITY_CHAT:
            continue
        if (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
        ):
            serialized = _serialize_chat_model(
                row,
                runtime_status=runtime_status,
                down_ids=down_ids,
                probe_results=probe_results,
            )
            all_visible.append(serialized)
            if serialized['selectable']:
                selectable.append(serialized)
        elif row.lifecycle_status in {AIModel.LIFECYCLE_ARCHIVED, AIModel.LIFECYCLE_DEPRECATED}:
            archived[row.model_id] = {
                'id': row.model_id,
                'name': row.display_name,
                'vendor': row.vendor,
                'family': row.family,
                'purpose': row.purpose,
                'lifecycle_status': row.lifecycle_status,
                'operational_status': (
                    'retired' if row.operational_status == 'retired' or row.eol_at
                    else PUBLIC_STATUS_MAP.get(row.operational_status, ('retired', '', ''))[0]
                ),
                'eol_at': row.eol_at.isoformat() if row.eol_at else None,
                'retirement_reason': row.retirement_reason,
            }
    return selectable, all_visible, archived


def get_chat_model_spec(model_id, *, include_archived=False, runtime_status=None, down_ids=None):
    if not model_id:
        return None
    rows = _load_db_models()
    if rows:
        for row in rows:
            if row.modality == AIModel.MODALITY_CHAT and row.model_id == model_id:
                if not include_archived and (
                    row.approval_state != AIModel.APPROVAL_APPROVED
                    or row.lifecycle_status not in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
                    or not row.is_visible
                ):
                    return None
                rs = runtime_status if runtime_status is not None else get_status()
                probe_results = rs.get('results', {}) if isinstance(rs, dict) else {}
                eff_down = down_ids if down_ids is not None else set(rs.get('unavailable', []))
                return _serialize_chat_model(
                    row, runtime_status=rs, down_ids=eff_down, probe_results=probe_results,
                )
        return None
    for static_model in NVIDIA_MODELS:
        if static_model['id'] == model_id:
            return dict(static_model)
    return None


def get_model_generation_limits(model_id):
    spec = get_chat_model_spec(model_id, include_archived=True)
    if spec is not None and isinstance(spec.get('generation'), dict):
        return spec['generation']
    return static_generation_limits(model_id)


def get_image_catalog(runtime_status=None):
    """Return (selectable_image_models, all_visible_image_models, archived_by_id)."""
    runtime_status = runtime_status if runtime_status is not None else get_status()
    rows = _load_db_models()
    if not rows:
        items = [
            {
                **dict(m),
                'lifecycle_status': AIModel.LIFECYCLE_ACTIVE,
                'operational_status': 'unchecked',
                'operational_label': 'Awaiting verification',
                'unavailable_reason': '',
                'selectable': True,
            }
            for m in IMAGE_GEN_MODELS
        ]
        return items, items, {}

    selectable = []
    all_visible = []
    archived = {}
    for row in rows:
        if row.modality != AIModel.MODALITY_IMAGE:
            continue
        if (
            row.approval_state == AIModel.APPROVAL_APPROVED
            and row.lifecycle_status in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
            and row.is_visible
        ):
            spec = _serialize_image_model(row, runtime_status=runtime_status)
            all_visible.append(spec)
            if spec['selectable']:
                selectable.append(spec)
        elif row.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED:
            archived[row.model_id] = {
                'id': row.model_id,
                'name': row.display_name,
                'vendor': row.vendor,
                'lifecycle_status': row.lifecycle_status,
                'operational_status': 'retired',
                'retirement_reason': row.retirement_reason,
            }
    return selectable, all_visible, archived


def get_image_model_spec(model_id, *, include_archived=False, runtime_status=None):
    if not model_id:
        return None
    rows = _load_db_models()
    if rows:
        for row in rows:
            if row.modality == AIModel.MODALITY_IMAGE and row.model_id == model_id:
                if not include_archived and (
                    row.approval_state != AIModel.APPROVAL_APPROVED
                    or row.lifecycle_status not in {AIModel.LIFECYCLE_ACTIVE, AIModel.LIFECYCLE_DEPRECATED}
                    or not row.is_visible
                ):
                    return None
                rs = runtime_status if runtime_status is not None else get_status()
                return _serialize_image_model(row, runtime_status=rs)
        return None
    for static_model in IMAGE_GEN_MODELS:
        if static_model['id'] == model_id:
            return dict(static_model)
    return None


def default_image_model_id(selectable_models=None):
    if selectable_models is None:
        selectable_models, _, _ = get_image_catalog()
    rows = _load_db_models() or []
    explicit_default = next(
        (
            row.model_id for row in rows
            if row.modality == AIModel.MODALITY_IMAGE and row.is_default
        ),
        DEFAULT_IMAGE_GEN_MODEL_ID,
    )
    selectable_ids = {m['id'] for m in selectable_models}
    if explicit_default in selectable_ids:
        return explicit_default
    if DEFAULT_IMAGE_GEN_MODEL_ID in selectable_ids:
        return DEFAULT_IMAGE_GEN_MODEL_ID
    return selectable_models[0]['id'] if selectable_models else None


def preferred_chat_model_id(selectable_models):
    selectable_ids = {model['id'] for model in selectable_models}
    rows = _load_db_models() or []
    explicit_default = next(
        (
            row.model_id for row in rows
            if row.modality == AIModel.MODALITY_CHAT and row.is_default
        ),
        DEFAULT_MODEL_ID,
    )
    if explicit_default in selectable_ids:
        chosen = next(m for m in selectable_models if m['id'] == explicit_default)
        if chosen.get('recommended'):
            return explicit_default
    if DEFAULT_MODEL_ID in selectable_ids:
        chosen = next(m for m in selectable_models if m['id'] == DEFAULT_MODEL_ID)
        if chosen.get('recommended'):
            return DEFAULT_MODEL_ID
    recommended = next((model['id'] for model in selectable_models if model.get('recommended')), None)
    return recommended or (selectable_models[0]['id'] if selectable_models else None)


def suggest_compatible_replacements(
    model_id,
    *,
    requires_vision=False,
    runtime_status=None,
    down_ids=None,
    limit=3,
):
    """Suggest up to `limit` approved, available replacement chat models."""
    selectable, _, archived = get_chat_catalog(runtime_status=runtime_status, down_ids=down_ids)
    original = get_chat_model_spec(model_id, include_archived=True, runtime_status=runtime_status)
    original_purpose = (original or archived.get(model_id) or {}).get('purpose', 'assistant')
    original_vision = requires_vision or bool((original or {}).get('vision'))

    candidates = [m for m in selectable if m['id'] != model_id]
    if original_vision:
        vision_candidates = [m for m in candidates if m.get('vision')]
        if vision_candidates:
            candidates = vision_candidates

    def score(model):
        same_purpose = 0 if model.get('purpose') == original_purpose else 1
        recommended = 0 if model.get('recommended') else 1
        latency = (model.get('performance') or {}).get('probe_latency_ms') or 999_999
        return (same_purpose, recommended, latency, model['name'])

    candidates.sort(key=score)
    return [
        {
            'id': m['id'],
            'name': m['name'],
            'vendor': m['vendor'],
            'purpose': m['purpose'],
            'vision': m['vision'],
            'operational_status': m['operational_status'],
        }
        for m in candidates[:limit]
    ]


def conversation_model_status(model_id, *, runtime_status=None, down_ids=None, has_images=False):
    """Return structured availability and lifecycle info for a conversation's model."""
    runtime_status = runtime_status if runtime_status is not None else get_status()
    spec = get_chat_model_spec(
        model_id, include_archived=True, runtime_status=runtime_status, down_ids=down_ids,
    )
    if spec is None:
        return {
            'model_id': model_id,
            'known': False,
            'name': model_id.split('/')[-1] if model_id else 'Unknown',
            'vendor': model_id.split('/')[0] if '/' in (model_id or '') else '',
            'lifecycle_status': AIModel.LIFECYCLE_ARCHIVED,
            'operational_status': 'retired',
            'operational_label': 'Retired',
            'selectable': False,
            'reason': 'This model is no longer in the active catalog.',
            'eol_at': None,
            'suggested_models': suggest_compatible_replacements(
                model_id,
                requires_vision=has_images,
                runtime_status=runtime_status,
                down_ids=down_ids,
            ),
        }
    return {
        'model_id': spec['id'],
        'known': True,
        'name': spec['name'],
        'vendor': spec['vendor'],
        'lifecycle_status': spec['lifecycle_status'],
        'operational_status': spec['operational_status'],
        'operational_label': spec['operational_label'],
        'selectable': spec['selectable'],
        'reason': spec['unavailable_reason'],
        'eol_at': spec['eol_at'],
        'suggested_models': [] if spec['selectable'] else suggest_compatible_replacements(
            model_id,
            requires_vision=has_images,
            runtime_status=runtime_status,
            down_ids=down_ids,
        ),
    }


def _display_name_from_id(model_id):
    slug = model_id.split('/')[-1]
    return slug.replace('-', ' ').replace('_', ' ').title()[:160]


def _vendor_from_id(model_id):
    prefix = model_id.split('/', 1)[0] if '/' in model_id else ''
    return {
        'nvidia': 'NVIDIA',
        'meta': 'Meta',
        'google': 'Google',
        'mistralai': 'Mistral AI',
        'moonshotai': 'Moonshot AI',
        'deepseek-ai': 'DeepSeek AI',
        'openai': 'OpenAI',
        'qwen': 'Alibaba Qwen',
        'z-ai': 'Z.ai',
        'poolside': 'Poolside',
        'stepfun-ai': 'StepFun AI',
        'thinkingmachines': 'Thinking Machines',
        'minimaxai': 'MiniMax AI',
        'black-forest-labs': 'Black Forest Labs',
    }.get(prefix, prefix.replace('-', ' ').title()[:80])


def sync_from_signed_status(runtime_status=None, *, dry_run=False):
    """Import verified signed probe availability and discovery into PostgreSQL.

    Never auto-approves or auto-activates newly discovered models and never
    automatically archives models on transient errors.
    """
    runtime_status = runtime_status if runtime_status is not None else get_status()
    state = runtime_status.get('state')
    if state not in {'verified', 'degraded'}:
        return {
            'synced': False,
            'reason': f'status_not_trusted:{state}',
            'discovered_created': 0,
            'status_updated': 0,
            'events_recorded': 0,
            'eol_notices': 0,
            'recoveries': 0,
            'outages': 0,
        }

    checked_at = parse_datetime(runtime_status.get('checked_at') or '') or timezone.now()
    chat_results = runtime_status.get('results') or {}
    image_results = runtime_status.get('image_results') or {}
    discovered = runtime_status.get('discovered') or []

    summary = {
        'synced': True,
        'state': state,
        'checked_at': checked_at.isoformat(),
        'discovered_created': 0,
        'status_updated': 0,
        'events_recorded': 0,
        'eol_notices': 0,
        'recoveries': 0,
        'outages': 0,
    }

    with transaction.atomic():
        existing = {
            row.model_id: row
            for row in AIModel.objects.select_for_update().all()
        }

        all_probe_items = [
            (AIModel.MODALITY_CHAT, chat_results),
            (AIModel.MODALITY_IMAGE, image_results),
        ]
        for modality, results_map in all_probe_items:
            if not isinstance(results_map, dict):
                continue
            for model_id, result in results_map.items():
                if not isinstance(result, dict):
                    continue
                row = existing.get(model_id)
                if row is None or row.modality != modality:
                    continue
                new_status = result.get('outcome') or AIModel.OP_UNCHECKED
                prev_status = row.operational_status
                http_status = result.get('http_status')
                latency_ms = result.get('latency_ms')
                streak = int(result.get('inconclusive_streak') or 0)
                if new_status == AIModel.OP_AVAILABLE:
                    failures = 0
                elif streak > 0:
                    failures = streak
                else:
                    failures = min(row.consecutive_failures + 1, 100)

                parsed_eol = None
                raw_eol = result.get('eol_at')
                if isinstance(raw_eol, str) and raw_eol:
                    parsed_eol = parse_datetime(raw_eol)

                row.operational_status = new_status
                row.last_http_status = http_status if isinstance(http_status, int) else None
                row.last_probe_latency_ms = latency_ms if isinstance(latency_ms, int) else None
                row.consecutive_failures = failures
                row.last_probed_at = checked_at
                if new_status == AIModel.OP_AVAILABLE:
                    row.last_successful_probe_at = checked_at

                eol_newly_detected = False
                if parsed_eol is not None and row.eol_at != parsed_eol:
                    row.eol_at = parsed_eol
                    if not row.retirement_reason:
                        row.retirement_reason = f'Provider reported HTTP 410 EOL ({parsed_eol.date().isoformat()}).'
                    eol_newly_detected = True

                summary['status_updated'] += 1
                if not dry_run:
                    row.save(update_fields=[
                        'operational_status',
                        'last_http_status',
                        'last_probe_latency_ms',
                        'consecutive_failures',
                        'last_probed_at',
                        'last_successful_probe_at',
                        'eol_at',
                        'retirement_reason',
                        'updated_at',
                    ])

                if eol_newly_detected:
                    summary['eol_notices'] += 1
                    summary['events_recorded'] += 1
                    if not dry_run:
                        ModelAvailabilityEvent.objects.create(
                            model=row,
                            occurred_at=checked_at,
                            event_type=ModelAvailabilityEvent.EVENT_EOL_NOTICE,
                            previous_status=prev_status,
                            new_status=new_status,
                            http_status=http_status,
                            latency_ms=latency_ms,
                            consecutive_failures=failures,
                            summary=f'Provider reported EOL {parsed_eol.isoformat()}.',
                        )
                elif prev_status != new_status:
                    is_recovery = (
                        new_status == AIModel.OP_AVAILABLE
                        and prev_status not in {'', AIModel.OP_UNCHECKED, AIModel.OP_AVAILABLE}
                    )
                    if is_recovery:
                        event_type = ModelAvailabilityEvent.EVENT_RECOVERY
                        summary['recoveries'] += 1
                    else:
                        event_type = ModelAvailabilityEvent.EVENT_STATUS_CHANGE
                        if prev_status == AIModel.OP_AVAILABLE and failures >= 3:
                            summary['outages'] += 1
                    summary['events_recorded'] += 1
                    if not dry_run:
                        ModelAvailabilityEvent.objects.create(
                            model=row,
                            occurred_at=checked_at,
                            event_type=event_type,
                            previous_status=prev_status,
                            new_status=new_status,
                            http_status=http_status,
                            latency_ms=latency_ms,
                            consecutive_failures=failures,
                            summary=f'Operational status changed from {prev_status} to {new_status}.',
                        )
                elif (
                    prev_status == new_status
                    and new_status != AIModel.OP_AVAILABLE
                    and failures == 3
                ):
                    summary['outages'] += 1

        # Record discovered models strictly as pending_review with restrictive capabilities.
        for item in discovered:
            if isinstance(item, str):
                mid = item
                modality = AIModel.MODALITY_CHAT
            elif isinstance(item, dict):
                mid = item.get('id')
                modality = item.get('modality') or AIModel.MODALITY_CHAT
            else:
                continue
            if not is_valid_model_id(mid):
                continue
            if modality not in {AIModel.MODALITY_CHAT, AIModel.MODALITY_IMAGE}:
                modality = AIModel.MODALITY_CHAT
            if mid in existing:
                row = existing[mid]
                if not dry_run:
                    row.last_discovered_at = checked_at
                    if row.first_discovered_at is None:
                        row.first_discovered_at = checked_at
                    row.save(update_fields=['first_discovered_at', 'last_discovered_at', 'updated_at'])
                continue
            summary['discovered_created'] += 1
            summary['events_recorded'] += 1
            if not dry_run:
                created = AIModel.objects.create(
                    model_id=mid,
                    provider=AIModel.PROVIDER_NVIDIA,
                    modality=modality,
                    display_name=_display_name_from_id(mid),
                    vendor=_vendor_from_id(mid),
                    purpose=(
                        AIModel.PURPOSE_IMAGE if modality == AIModel.MODALITY_IMAGE
                        else AIModel.PURPOSE_ASSISTANT
                    ),
                    lifecycle_status=AIModel.LIFECYCLE_PENDING,
                    approval_state=AIModel.APPROVAL_PENDING,
                    is_visible=False,
                    is_recommended=False,
                    capability_verified=False,
                    supports_vision=False,
                    max_images=0,
                    supports_top_p=False,
                    supports_reasoning=False,
                    reasoning_control_mode='none',
                    operational_status=AIModel.OP_UNCHECKED,
                    entitlement_status=AIModel.ENTITLEMENT_UNKNOWN,
                    first_discovered_at=checked_at,
                    last_discovered_at=checked_at,
                )
                existing[mid] = created
                ModelAvailabilityEvent.objects.create(
                    model=created,
                    occurred_at=checked_at,
                    event_type=ModelAvailabilityEvent.EVENT_DISCOVERED,
                    previous_status='',
                    new_status=AIModel.OP_UNCHECKED,
                    summary='Discovered via provider listing; awaiting administrative review.',
                )

        if dry_run:
            transaction.set_rollback(True)

    if not dry_run:
        invalidate_registry_cache()
        if summary['discovered_created']:
            security_log.info(
                'event=model_probe_discovered count=%s', summary['discovered_created'],
            )
        if summary['eol_notices']:
            security_log.warning(
                'event=model_probe_eol count=%s', summary['eol_notices'],
            )
        if summary['outages']:
            security_log.warning(
                'event=model_probe_outage count=%s', summary['outages'],
            )
        if summary['recoveries']:
            security_log.info(
                'event=model_probe_recovery count=%s', summary['recoveries'],
            )
    return summary


def record_model_request_metric(
    *,
    model_id,
    modality=AIModel.MODALITY_CHAT,
    succeeded=True,
    error_category='',
    duration_ms=0,
    ttft_ms=None,
    usage=None,
    day=None,
):
    """Record one privacy-free model request outcome into daily aggregates."""
    if not model_id:
        return
    day = day or timezone.localdate()
    bounded_duration = max(0, min(int(duration_ms or 0), 600_000))
    bounded_ttft = (
        max(0, min(int(ttft_ms), 600_000))
        if isinstance(ttft_ms, (int, float)) and not isinstance(ttft_ms, bool) and ttft_ms >= 0
        else None
    )
    normalized_usage = normalize_usage(usage) if usage else None

    updates = {
        'request_count': models.F('request_count') + 1,
        'total_duration_ms': models.F('total_duration_ms') + bounded_duration,
    }
    if succeeded:
        updates['success_count'] = models.F('success_count') + 1
    else:
        updates['failure_count'] = models.F('failure_count') + 1
        if error_category == 'timeout':
            updates['timeout_count'] = models.F('timeout_count') + 1
        elif error_category in {'overloaded', 'throttled'}:
            updates['overload_count'] = models.F('overload_count') + 1
        elif error_category:
            updates['provider_error_count'] = models.F('provider_error_count') + 1

    if bounded_ttft is not None:
        updates['total_ttft_ms'] = models.F('total_ttft_ms') + bounded_ttft
        updates['ttft_samples'] = models.F('ttft_samples') + 1

    if normalized_usage is not None:
        updates['input_tokens'] = models.F('input_tokens') + normalized_usage['prompt_tokens']
        updates['output_tokens'] = models.F('output_tokens') + normalized_usage['completion_tokens']
        updates['cached_tokens'] = models.F('cached_tokens') + normalized_usage.get('cached_tokens', 0)
        updates['reasoning_tokens'] = models.F('reasoning_tokens') + normalized_usage.get('reasoning_tokens', 0)
        updates['usage_reported_count'] = models.F('usage_reported_count') + 1

    try:
        updated = ModelDailyMetric.objects.filter(
            day=day, model_id=model_id, modality=modality,
        ).update(**updates)
        if not updated:
            try:
                ModelDailyMetric.objects.create(
                    day=day,
                    model_id=model_id,
                    modality=modality,
                )
            except IntegrityError:
                pass
            ModelDailyMetric.objects.filter(
                day=day, model_id=model_id, modality=modality,
            ).update(**updates)
    except (OperationalError, ProgrammingError):
        log.debug('Skipping model metric write while database is unavailable.')


def build_model_analytics_summary(days=30):
    """Return sanitized model metrics separating measured, reported, and calculated values."""
    days = max(1, min(int(days), 400))
    since = timezone.localdate() - timedelta(days=days - 1)
    aggregates = (
        ModelDailyMetric.objects.filter(day__gte=since)
        .values('model_id', 'modality')
        .annotate(
            requests=models.Sum('request_count'),
            successes=models.Sum('success_count'),
            failures=models.Sum('failure_count'),
            provider_errors=models.Sum('provider_error_count'),
            timeouts=models.Sum('timeout_count'),
            overloads=models.Sum('overload_count'),
            total_duration_ms=models.Sum('total_duration_ms'),
            total_ttft_ms=models.Sum('total_ttft_ms'),
            ttft_samples=models.Sum('ttft_samples'),
            input_tokens=models.Sum('input_tokens'),
            output_tokens=models.Sum('output_tokens'),
            cached_tokens=models.Sum('cached_tokens'),
            reasoning_tokens=models.Sum('reasoning_tokens'),
            usage_reported_count=models.Sum('usage_reported_count'),
        )
        .order_by('-requests', 'model_id')
    )

    registry_by_id = {row.model_id: row for row in AIModel.objects.all()}
    items = []
    for agg in aggregates:
        req = agg['requests'] or 0
        succ = agg['successes'] or 0
        fail = agg['failures'] or 0
        dur_ms = agg['total_duration_ms'] or 0
        ttft_samples = agg['ttft_samples'] or 0
        ttft_ms = agg['total_ttft_ms'] or 0
        out_tokens = agg['output_tokens'] or 0
        reported_count = agg['usage_reported_count'] or 0

        reg = registry_by_id.get(agg['model_id'])
        avg_duration_ms = round(dur_ms / req, 1) if req else None
        avg_ttft_ms = round(ttft_ms / ttft_samples, 1) if ttft_samples else None
        # Only compute end-to-end tokens/sec when output tokens and duration are both present.
        end_to_end_tps = (
            round(out_tokens / (dur_ms / 1000.0), 2)
            if out_tokens > 0 and dur_ms > 0 and reported_count > 0 else None
        )

        items.append({
            'model_id': agg['model_id'],
            'modality': agg['modality'],
            'lifecycle_status': reg.lifecycle_status if reg else 'unknown',
            'operational_status': reg.operational_status if reg else 'unknown',
            'measured': {
                'request_count': req,
                'success_count': succ,
                'failure_count': fail,
                'provider_error_count': agg['provider_errors'] or 0,
                'timeout_count': agg['timeouts'] or 0,
                'overload_count': agg['overloads'] or 0,
                'total_end_to_end_duration_ms': dur_ms,
                'ttft_sample_count': ttft_samples,
            },
            'provider_reported': {
                'usage_reported_requests': reported_count,
                'input_tokens': agg['input_tokens'] or 0 if reported_count else None,
                'output_tokens': out_tokens if reported_count else None,
                'cached_tokens': agg['cached_tokens'] or 0 if reported_count else None,
                'reasoning_tokens': agg['reasoning_tokens'] or 0 if reported_count else None,
            },
            'calculated': {
                'success_rate': round(succ / req, 4) if req else None,
                'error_rate': round(fail / req, 4) if req else None,
                'timeout_rate': round((agg['timeouts'] or 0) / req, 4) if req else None,
                'mean_end_to_end_duration_ms': avg_duration_ms,
                'mean_ttft_ms': avg_ttft_ms,
                'mean_end_to_end_output_tokens_per_sec': end_to_end_tps,
            },
            'notes': {
                'duration_scope': 'End-to-end application request duration (includes network and streaming overhead, not pure GPU inference time).',
                'probe_observation_frequency': 'Scheduled synthetic probes run twice weekly (Mon/Thu) and do not represent continuous uptime.',
            },
        })

    recent_events = [
        {
            'model_id': ev.model.model_id,
            'occurred_at': ev.occurred_at.isoformat(),
            'event_type': ev.event_type,
            'previous_status': ev.previous_status,
            'new_status': ev.new_status,
            'http_status': ev.http_status,
            'latency_ms': ev.latency_ms,
            'consecutive_failures': ev.consecutive_failures,
            'summary': ev.summary,
        }
        for ev in ModelAvailabilityEvent.objects.select_related('model').all()[:100]
    ]

    return {
        'schema_version': 1,
        'window_days': days,
        'since': since.isoformat(),
        'generated_at': timezone.now().isoformat(),
        'observation_scope': {
            'application_metrics': 'Aggregated live user request counters (no prompts, responses, or user identifiers).',
            'scheduled_probe_frequency': 'Twice weekly (Mon/Thu 04:00 UTC) synthetic checks.',
        },
        'models': items,
        'recent_availability_events': recent_events,
    }


def seed_bootstrap_catalog(model_cls=None):
    """Idempotently seed AIModel from the curated bootstrap definitions."""
    cls = model_cls or AIModel
    now = timezone.now()

    for idx, spec in enumerate(NVIDIA_MODELS, start=1):
        caps = spec['capabilities']
        gen = spec['generation']
        reasoning_spec = gen.get('reasoning') or {}
        defaults = {
            'provider': spec.get('provider', 'nvidia'),
            'modality': 'chat',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': spec['purpose'],
            'lifecycle_status': 'active',
            'approval_state': 'approved',
            'is_visible': True,
            'is_recommended': bool(spec['recommended']),
            'is_default': spec['id'] == DEFAULT_MODEL_ID,
            'sort_order': idx * 10,
            'capability_verified': True,
            'context_window': spec.get('context'),
            'max_output_tokens': gen['max_tokens']['max'],
            'default_max_tokens': gen['max_tokens']['default'],
            'temperature_min': gen['temperature']['min'],
            'temperature_max': gen['temperature']['max'],
            'default_temperature': gen['temperature']['default'],
            'supports_top_p': 'top_p' in gen,
            'default_top_p': gen['top_p']['default'] if 'top_p' in gen else None,
            'supports_streaming': True,
            'supports_vision': bool(caps['max_images']),
            'supports_reasoning': bool(spec.get('supports_reasoning')),
            'reasoning_control_mode': reasoning_spec.get('mode', 'none'),
            'supported_reasoning_efforts': list(reasoning_spec.get('efforts', ())),
            'supported_image_mimes': list(caps['image_mime_types']),
            'max_images': caps['max_images'],
            'max_image_bytes': caps['max_image_bytes'],
            'operational_status': 'unchecked',
            'provider_docs_url': spec.get('provider_docs_url', ''),
            'entitlement_status': spec.get('entitlement_status', 'evaluation_only'),
            'license_notes': spec.get('license_notes', ''),
            'first_discovered_at': now,
            'last_discovered_at': now,
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)

    for idx, spec in enumerate(CANDIDATE_CHAT_MODELS, start=1):
        defaults = {
            'provider': 'nvidia',
            'modality': 'chat',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': spec['purpose'],
            'lifecycle_status': 'pending_review',
            'approval_state': 'pending',
            'is_visible': False,
            'is_recommended': False,
            'is_default': False,
            'sort_order': 500 + idx * 10,
            'capability_verified': False,
            'context_window': spec.get('context'),
            'max_output_tokens': MAX_TOKENS_MAX,
            'default_max_tokens': 1024,
            'temperature_min': TEMPERATURE_MIN,
            'temperature_max': TEMPERATURE_MAX,
            'default_temperature': 0.7,
            'supports_top_p': bool(spec.get('supports_top_p')),
            'default_top_p': 1.0 if spec.get('supports_top_p') else None,
            'supports_streaming': True,
            'supports_vision': False,
            'supports_reasoning': bool(spec.get('supports_reasoning')),
            'reasoning_control_mode': spec.get('reasoning_control_mode', 'none'),
            'supported_reasoning_efforts': list(spec.get('supported_reasoning_efforts', ())),
            'supported_image_mimes': [],
            'max_images': 0,
            'operational_status': spec.get('initial_operational_status', 'unchecked'),
            'provider_docs_url': spec.get('provider_docs_url', ''),
            'entitlement_status': spec.get('entitlement_status', 'evaluation_only'),
            'license_notes': spec.get('license_notes', ''),
            'first_discovered_at': now,
            'last_discovered_at': now,
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)

    for idx, spec in enumerate(RETIRED_HISTORICAL_CHAT_MODELS, start=1):
        parsed_eol = parse_datetime(spec['eol_at']) if spec.get('eol_at') else None
        defaults = {
            'provider': 'nvidia',
            'modality': 'chat',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': spec.get('purpose', 'assistant'),
            'lifecycle_status': 'archived',
            'approval_state': 'approved',
            'is_visible': False,
            'is_recommended': False,
            'is_default': False,
            'sort_order': 900 + idx,
            'capability_verified': True,
            'context_window': spec.get('context'),
            'max_output_tokens': MAX_TOKENS_MAX,
            'default_max_tokens': 1024,
            'temperature_min': TEMPERATURE_MIN,
            'temperature_max': TEMPERATURE_MAX,
            'default_temperature': 0.7,
            'supports_vision': bool(spec.get('vision')),
            'supported_image_mimes': ['image/jpeg', 'image/png'] if spec.get('vision') else [],
            'max_images': 1 if spec.get('vision') else 0,
            'operational_status': spec.get('initial_operational_status', 'retired'),
            'eol_at': parsed_eol,
            'retirement_reason': spec.get('retirement_reason', ''),
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)

    for idx, spec in enumerate(IMAGE_GEN_MODELS, start=1):
        defaults = {
            'provider': 'nvidia',
            'modality': 'image_generation',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': 'image_generation',
            'lifecycle_status': 'active',
            'approval_state': 'approved',
            'is_visible': True,
            'is_recommended': True,
            'is_default': spec['id'] == DEFAULT_IMAGE_GEN_MODEL_ID,
            'sort_order': idx * 10,
            'capability_verified': True,
            'supports_streaming': False,
            'supports_vision': False,
            'max_images': 0,
            'image_contract': spec.get('contract', IMAGE_CONTRACT_FLUX_V3),
            'image_config': {
                'default_steps': spec['default_steps'],
                'max_steps': spec['max_steps'],
                'supports_seed': spec.get('supports_seed', False),
                'allowed_dims': list(spec.get('allowed_dims') or []),
                'aspect_ratios': list(spec.get('aspect_ratios') or []),
                'dim_min': spec.get('dim_min', 512),
                'dim_max': spec.get('dim_max', 1568),
                'dim_step': spec.get('dim_step', 16),
                'max_pixels': spec.get('max_pixels', HARD_IMAGE_MAX_PIXELS),
            },
            'operational_status': 'unchecked',
            'provider_docs_url': spec.get('provider_docs_url', ''),
            'entitlement_status': spec.get('entitlement_status', 'evaluation_only'),
            'license_notes': spec.get('license_notes', ''),
            'first_discovered_at': now,
            'last_discovered_at': now,
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)

    for idx, spec in enumerate(CANDIDATE_IMAGE_GEN_MODELS, start=1):
        defaults = {
            'provider': 'nvidia',
            'modality': 'image_generation',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': 'image_generation',
            'lifecycle_status': 'pending_review',
            'approval_state': 'pending',
            'is_visible': False,
            'is_recommended': False,
            'is_default': False,
            'sort_order': 500 + idx * 10,
            'capability_verified': False,
            'supports_streaming': False,
            'supports_vision': False,
            'max_images': 0,
            'image_contract': spec.get('contract', IMAGE_CONTRACT_FLUX_V3),
            'image_config': {
                'default_steps': spec['default_steps'],
                'max_steps': spec['max_steps'],
                'supports_seed': spec.get('supports_seed', False),
                'allowed_dims': list(spec.get('allowed_dims') or []),
                'aspect_ratios': list(spec.get('aspect_ratios') or []),
                'dim_min': spec.get('dim_min', 512),
                'dim_max': spec.get('dim_max', 1568),
                'dim_step': spec.get('dim_step', 16),
                'max_pixels': spec.get('max_pixels', HARD_IMAGE_MAX_PIXELS),
            },
            'operational_status': spec.get('initial_operational_status', 'unchecked'),
            'provider_docs_url': spec.get('provider_docs_url', ''),
            'entitlement_status': spec.get('entitlement_status', 'evaluation_only'),
            'license_notes': spec.get('license_notes', ''),
            'first_discovered_at': now,
            'last_discovered_at': now,
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)

    for idx, spec in enumerate(RETIRED_IMAGE_GEN_MODELS, start=1):
        defaults = {
            'provider': 'nvidia',
            'modality': 'image_generation',
            'display_name': spec['name'],
            'vendor': spec['vendor'],
            'family': spec.get('family', ''),
            'description': spec['description'],
            'purpose': 'image_generation',
            'lifecycle_status': 'archived',
            'approval_state': 'approved',
            'is_visible': False,
            'is_recommended': False,
            'is_default': False,
            'sort_order': 900 + idx,
            'capability_verified': True,
            'supports_streaming': False,
            'supports_vision': False,
            'max_images': 0,
            'image_contract': spec.get('contract', IMAGE_CONTRACT_FLUX_V1),
            'image_config': {
                'default_steps': spec['default_steps'],
                'max_steps': spec['max_steps'],
                'supports_seed': spec.get('supports_seed', True),
                'allowed_dims': list(spec.get('allowed_dims') or []),
            },
            'operational_status': 'retired',
            'retirement_reason': spec.get('retirement_reason', ''),
        }
        cls.objects.get_or_create(model_id=spec['id'], defaults=defaults)
