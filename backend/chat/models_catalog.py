"""Bootstrap NVIDIA-hosted model catalog and security-bounded capability contracts.

This module stays pure Python (no Django ORM imports at module import time) so
the isolated availability probe can load it under `INSTALLED_APPS = []` without
database credentials. At runtime in the web application, `chat.model_registry`
overrides and extends these seed entries from PostgreSQL while keeping every
server-side capability bound fail-closed.
"""

from .generation import (
    MODEL_GENERATION_OVERRIDES,
    build_generation_limits,
    model_generation_limits,
)
from .providers import (
    FLUX3_ASPECT_RATIOS,
    FLUX3_DIM_MAX,
    FLUX3_DIM_MIN,
    FLUX3_DIM_STEP,
    FLUX3_MAX_PIXELS,
    IMAGE_CONTRACT_FLUX_V1,
    IMAGE_CONTRACT_FLUX_V3,
)

# Active, verified NVIDIA-hosted chat models as of December 2026.
NVIDIA_MODELS = [
    {
        'id': 'nvidia/nemotron-3.5-lightning-30b-a3b',
        'name': 'Nemotron 3.5 Lightning 30B A3B',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3.5',
        'description': 'Fast 30B/3B-active MoE for chat, coding, reasoning, and agentic work.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'toggle',
        'provider_docs_url': 'https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'NVIDIA Open Model License; hosted NIM API governed by developer/evaluation terms unless backed by NVIDIA AI Enterprise.',
    },
    {
        'id': 'nvidia/nemotron-3.5-bolt-e4b',
        'name': 'Nemotron 3.5 Bolt E4B',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3.5',
        'description': 'Compact low-latency text model for reasoning, tool calling, and agentic chat.',
        'context': 65_536,
        'purpose': 'assistant',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'toggle',
        'provider_docs_url': 'https://build.nvidia.com/nvidia/nemotron-3.5-bolt-e4b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'NVIDIA Open Model License; WCE endpoint documented at up to 64K context.',
    },
    {
        'id': 'nvidia/nemotron-3.5-super-vl-120b-a12b',
        'name': 'Nemotron 3.5 Super VL 120B A12B',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3.5',
        'description': 'Early-access multimodal reasoning MoE for agentic, coding, and visual workflows.',
        'context': 1_048_576,
        'purpose': 'vision',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/nvidia/nemotron-3.5-super-vl-120b-a12b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Early-access NIM preview under NVIDIA Open Model License and evaluation terms.',
    },
    {
        'id': 'nvidia/nemotron-3-ultra-550b-a55b',
        'name': 'Nemotron 3 Ultra 550B A55B',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3',
        'description': 'Large long-context hybrid Mamba-Transformer MoE for advanced reasoning, coding, and planning.',
        'context': 1_048_576,
        'purpose': 'reasoning',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/nvidia/nemotron-3-ultra-550b-a55b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'NVIDIA Open Model License; evaluation terms on personal NIM keys.',
    },
    {
        'id': 'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning',
        'name': 'Nemotron 3 Nano Omni 30B A3B Reasoning',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3',
        'description': 'Omni-modal reasoning MoE supporting text, documents, and image understanding up to 256K context.',
        'context': 262_144,
        'purpose': 'reasoning',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'toggle',
        'provider_docs_url': 'https://build.nvidia.com/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'NVIDIA Open Model License; audio/video inputs are not enabled in this app.',
    },
    {
        'id': 'qwen/qwen4-35b-a3b',
        'name': 'Qwen4 35B A3B',
        'vendor': 'Alibaba Qwen',
        'family': 'Qwen4',
        'description': 'Fast 35B/3B-active multimodal MoE for chat, coding, reasoning, and visual understanding.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'toggle',
        'provider_docs_url': 'https://build.nvidia.com/qwen/qwen4-35b-a3b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Apache License 2.0; hosted NIM API governed by the NVIDIA API Trial Terms of Service.',
    },
    {
        'id': 'moonshotai/kimi-k3.1-pro',
        'name': 'Kimi K3.1 Pro',
        'vendor': 'Moonshot AI',
        'family': 'Kimi K3',
        'description': 'Large multimodal MoE with 1M context focused on agentic coding and complex reasoning.',
        'context': 1_048_576,
        'purpose': 'coding',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/moonshotai/kimi-k3_1-pro',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Moonshot AI model terms; NIM queue may experience intermittent 503 overload.',
    },
    {
        'id': 'poolside/laguna-xs-2.1',
        'name': 'Laguna XS 2.1',
        'vendor': 'Poolside',
        'family': 'Laguna 2.1',
        'description': '33B/3B-active MoE specialized for software engineering and long-horizon coding tasks.',
        'context': 262_144,
        'purpose': 'coding',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'none',
        'provider_docs_url': 'https://build.nvidia.com/poolside/laguna-xs-2.1',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Poolside model terms; personal NIM key is evaluation-scoped.',
    },
    {
        'id': 'thinkingmachines/inkling-2-mini',
        'name': 'Inkling 2 Mini',
        'vendor': 'Thinking Machines',
        'family': 'Inkling 2',
        'description': 'Compact low-latency multimodal reasoning assistant with 1M context window.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/thinkingmachines/inkling-2-mini',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Apache License 2.0 and the Thinking Machines acceptable use policy.',
    },
    {
        'id': 'thinkingmachines/inkling-2-small',
        'name': 'Inkling 2 Small',
        'vendor': 'Thinking Machines',
        'family': 'Inkling 2',
        'description': 'Long-context reasoning assistant from Thinking Machines with 1M context window.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/thinkingmachines/inkling-2-small',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Thinking Machines model terms; vision kept disabled until verified on inline image_url.',
    },
    {
        'id': 'stepfun-ai/step-5-preview',
        'name': 'Step 5 Preview',
        'vendor': 'StepFun AI',
        'family': 'Step 5',
        'description': 'Preview 600B/27B-active multimodal MoE with 1M context for reasoning and image analysis.',
        'context': 1_048_576,
        'purpose': 'vision',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'toggle',
        'provider_docs_url': 'https://build.nvidia.com/stepfun-ai/step-5-preview',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Preview endpoint under StepFun and NVIDIA NIM evaluation terms.',
    },
    {
        'id': 'z-ai/glm-5.3-flash',
        'name': 'GLM 5.3 Flash',
        'vendor': 'Z.ai',
        'family': 'GLM 5.3',
        'description': 'Multimodal reasoning MoE with 1M context and multi-image understanding (up to 8 images).',
        'context': 1_048_576,
        'purpose': 'vision',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'provider_docs_url': 'https://build.nvidia.com/z-ai/glm-5-3-flash',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'MIT / Z.ai model terms; may experience upstream timeouts on NIM.',
    },
    {
        'id': 'nvidia/riva-translate-4b-instruct-v2',
        'name': 'Riva Translate 4B Instruct V2',
        'vendor': 'NVIDIA',
        'family': 'Riva Translate',
        'description': 'Translation model covering 37 languages, including Romanian.',
        'context': 32_768,
        'purpose': 'translation',
        'supports_top_p': True,
        'supports_reasoning': False,
        'reasoning_control_mode': 'none',
        'provider_docs_url': 'https://build.nvidia.com/nvidia/riva-translate-4b-instruct-v2',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'NVIDIA Riva NIM evaluation terms; conservative 4096-token output ceiling.',
    },
    {
        'id': 'nvidia/ising-calibration-1.5-31b',
        'name': 'Ising Calibration 1.5 31B',
        'vendor': 'NVIDIA',
        'family': 'Ising',
        'description': 'Specialized vision-language model for analyzing quantum-computing calibration plots.',
        'context': 262_144,
        'purpose': 'specialized',
        'supports_top_p': True,
        'supports_reasoning': False,
        'reasoning_control_mode': 'none',
        'provider_docs_url': 'https://build.nvidia.com/nvidia/ising-calibration-1.5-31b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Specialized domain model built on Gemma 4 31B; not intended for general chat.',
    },
]

# Tracked candidate models kept in pending_review until verified live & approved.
CANDIDATE_CHAT_MODELS = [
    {
        'id': 'minimaxai/minimax-m3.1-flash',
        'name': 'MiniMax M3.1 Flash',
        'vendor': 'MiniMax AI',
        'family': 'MiniMax M3.1',
        'description': 'Native multimodal MoE for coding, agentic workflows, and computer use (pending live verification).',
        'context': 1_000_000,
        'purpose': 'coding',
        'supports_top_p': True,
        'supports_reasoning': True,
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'vision': True,
        'provider_docs_url': 'https://build.nvidia.com/minimaxai/minimax-m3.1-flash',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Listed active on NVIDIA NIM but timed out during December 2026 verification.',
        'initial_operational_status': 'timeout',
    },
]

# Historical retired models retained for database seeding and archived conversation metadata.
RETIRED_HISTORICAL_CHAT_MODELS = [
    {
        'id': 'nvidia/nemotron-3-super-120b-a12b',
        'name': 'Nemotron 3 Super 120B A12B',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3',
        'description': 'Retired long-context MoE replaced by Nemotron 3.5 Super VL.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'eol_at': '2026-10-03T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'moonshotai/kimi-k3',
        'name': 'Kimi K3',
        'vendor': 'Moonshot AI',
        'family': 'Kimi K3',
        'description': 'Retired multimodal MoE replaced by Kimi K3.1 Pro.',
        'context': 1_048_576,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-10-15T08:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'z-ai/glm-5.3',
        'name': 'GLM 5.3',
        'vendor': 'Z.ai',
        'family': 'GLM 5.3',
        'description': 'Retired text MoE.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'eol_at': '2026-10-28T08:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'meta/llama-3.2-11b-vision-instruct',
        'name': 'Llama 3.2 11B Vision Instruct',
        'vendor': 'Meta',
        'family': 'Llama 3.2',
        'description': 'Retired vision-language assistant.',
        'context': 128_000,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-05T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'google/diffusiongemma-26b-a4b-it',
        'name': 'DiffusionGemma 26B A4B IT',
        'vendor': 'Google',
        'family': 'Gemma',
        'description': 'Retired multimodal diffusion LLM.',
        'context': 262_144,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-12T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'deepseek-ai/deepseek-v4.1-flash',
        'name': 'DeepSeek V4.1 Flash',
        'vendor': 'DeepSeek AI',
        'family': 'DeepSeek V4',
        'description': 'Retired long-context multimodal MoE.',
        'context': 1_048_576,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-16T08:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'meta/llama-3.2-90b-vision-instruct',
        'name': 'Llama 3.2 90B Vision Instruct',
        'vendor': 'Meta',
        'family': 'Llama 3.2',
        'description': 'Retired large vision-language assistant.',
        'context': 128_000,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-16T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'meta/llama-guard-4-12b',
        'name': 'Llama Guard 4 12B',
        'vendor': 'Meta',
        'family': 'Llama Guard',
        'description': 'Retired multimodal safety classifier.',
        'context': 128_000,
        'purpose': 'safety',
        'vision': True,
        'eol_at': '2026-11-16T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'nvidia/llama-3.1-nemoguard-8b-content-safety',
        'name': 'Llama 3.1 NemoGuard 8B Content Safety',
        'vendor': 'NVIDIA',
        'family': 'NemoGuard',
        'description': 'Retired text safety classifier.',
        'context': 128_000,
        'purpose': 'safety',
        'eol_at': '2026-11-16T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'openai/gpt-oss-20b',
        'name': 'GPT-OSS 20B',
        'vendor': 'OpenAI',
        'family': 'GPT-OSS',
        'description': 'Retired open-weight MoE.',
        'context': 128_000,
        'purpose': 'assistant',
        'eol_at': '2026-11-18T08:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'meta/muse-glimmer-30b',
        'name': 'Muse Glimmer 30B',
        'vendor': 'Meta',
        'family': 'Muse',
        'description': 'Retired multimodal reasoning model.',
        'context': 131_072,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-24T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'google/gemma-4-31b-it',
        'name': 'Gemma 4 31B IT',
        'vendor': 'Google',
        'family': 'Gemma 4',
        'description': 'Retired multimodal reasoning model.',
        'context': 262_144,
        'purpose': 'vision',
        'vision': True,
        'eol_at': '2026-11-24T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'nvidia/nemotron-3.5-content-safety',
        'name': 'Nemotron 3.5 Content Safety',
        'vendor': 'NVIDIA',
        'family': 'Nemotron 3.5',
        'description': 'Unavailable multimodal safety classifier (HTTP 404 on hosted account).',
        'context': 128_000,
        'purpose': 'safety',
        'vision': True,
        'eol_at': None,
        'initial_operational_status': 'not_found',
        'retirement_reason': 'Hosted NVIDIA function unavailable for this account (HTTP 404).',
    },
    {
        'id': 'mistralai/mistral-large-4-1t-a52b',
        'name': 'Mistral Large 4 1T A52B',
        'vendor': 'Mistral AI',
        'family': 'Mistral Large 4',
        'description': 'Retired granular multimodal MoE for reasoning, coding, and visual analysis.',
        'context': 1_048_576,
        'purpose': 'assistant',
        'vision': True,
        'eol_at': '2026-12-15T09:00:00Z',
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    {
        'id': 'nvidia/llama-3.1-nemotron-safety-guard-8b-v3',
        'name': 'Llama 3.1 Nemotron Safety Guard 8B V3',
        'vendor': 'NVIDIA',
        'family': 'NemoGuard',
        'description': 'Unavailable text safety classifier (HTTP 404 on hosted account).',
        'context': 128_000,
        'purpose': 'safety',
        'eol_at': None,
        'initial_operational_status': 'not_found',
        'retirement_reason': 'Hosted NVIDIA function unavailable for this account (HTTP 404).',
    },
]

DEFAULT_MODEL_ID = 'nvidia/nemotron-3.5-lightning-30b-a3b'
MODEL_IDS = {model['id'] for model in NVIDIA_MODELS}


# Capability metadata is a security boundary, not just UI decoration. Keep this
# conservative: a model is image-capable only after its NVIDIA endpoint/model
# card documents OpenAI-compatible image_url input.
MODEL_IMAGE_CAPABILITIES = {
    'moonshotai/kimi-k3.1-pro',
    'nvidia/ising-calibration-1.5-31b',
    'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning',
    'nvidia/nemotron-3.5-super-vl-120b-a12b',
    'qwen/qwen4-35b-a3b',
    'stepfun-ai/step-5-preview',
    'thinkingmachines/inkling-2-mini',
    'z-ai/glm-5.3-flash',
}
VISION_MODEL_IDS = frozenset(MODEL_IMAGE_CAPABILITIES)

DOCUMENT_EXTENSIONS = ('pdf', 'txt', 'md', 'docx')
DEFAULT_IMAGE_MIME_TYPES = ('image/jpeg', 'image/png')
ALLOWED_MODEL_IMAGE_MIMES = frozenset({'image/jpeg', 'image/png', 'image/webp'})
IMAGE_EXTENSIONS_BY_MIME = {
    'image/jpeg': ('jpg', 'jpeg'),
    'image/png': ('png',),
    'image/webp': ('webp',),
}

# Provider-specific constraints. Unknown limits stay conservative: one JPEG/PNG
# per request. Raise a limit only after the hosted contract documents it and an
# inline-data probe succeeds.
MODEL_IMAGE_OVERRIDES = {
    'z-ai/glm-5.3-flash': {
        'max_images': 8,
        'image_mime_types': (*DEFAULT_IMAGE_MIME_TYPES, 'image/webp'),
    },
}

TRANSLATION_MODEL_IDS = {'nvidia/riva-translate-4b-instruct-v2'}
CODING_MODEL_IDS = {
    'moonshotai/kimi-k3.1-pro',
    'poolside/laguna-xs-2.1',
}
REASONING_MODEL_IDS = {
    'nvidia/nemotron-3-ultra-550b-a55b',
    'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning',
}
VISION_PURPOSE_MODEL_IDS = {
    'nvidia/nemotron-3.5-super-vl-120b-a12b',
    'stepfun-ai/step-5-preview',
    'z-ai/glm-5.3-flash',
}
SPECIALIZED_MODEL_IDS = {'nvidia/ising-calibration-1.5-31b'}


def _purpose_for(model_id, explicit=None):
    if explicit:
        return explicit
    if model_id in TRANSLATION_MODEL_IDS:
        return 'translation'
    if model_id in CODING_MODEL_IDS:
        return 'coding'
    if model_id in REASONING_MODEL_IDS:
        return 'reasoning'
    if model_id in VISION_PURPOSE_MODEL_IDS:
        return 'vision'
    if model_id in SPECIALIZED_MODEL_IDS:
        return 'specialized'
    return 'assistant'


def build_capabilities_contract(
    *,
    supports_vision=False,
    image_mime_types=(),
    max_images=0,
    max_image_bytes=None,
):
    """Build a bounded capability dict using only approved attachment formats."""
    if supports_vision:
        cleaned_mimes = tuple(
            mime for mime in (image_mime_types or DEFAULT_IMAGE_MIME_TYPES)
            if mime in ALLOWED_MODEL_IMAGE_MIMES
        ) or DEFAULT_IMAGE_MIME_TYPES
        bounded_max_images = max(1, min(int(max_images or 1), 8))
    else:
        cleaned_mimes = ()
        bounded_max_images = 0

    image_extensions = tuple(
        extension
        for mime in cleaned_mimes
        for extension in IMAGE_EXTENSIONS_BY_MIME[mime]
    )
    return {
        'input_modalities': [
            'text', 'document', *(['image'] if cleaned_mimes else []),
        ],
        'attachment_extensions': [*DOCUMENT_EXTENSIONS, *image_extensions],
        'document_extensions': list(DOCUMENT_EXTENSIONS),
        'documents_as_text': True,
        'image_mime_types': list(cleaned_mimes),
        'max_images': bounded_max_images,
        'max_image_bytes': max_image_bytes if (cleaned_mimes and max_image_bytes) else None,
    }


def _capabilities_for(model_id):
    image_spec = MODEL_IMAGE_OVERRIDES.get(model_id, {})
    return build_capabilities_contract(
        supports_vision=model_id in VISION_MODEL_IDS,
        image_mime_types=image_spec.get('image_mime_types', DEFAULT_IMAGE_MIME_TYPES),
        max_images=image_spec.get('max_images', 1),
        max_image_bytes=image_spec.get('max_image_bytes'),
    )


def best_for_purpose(purpose, *, supports_vision=False, supports_reasoning=False):
    """Conservative guidance derived only from declared app capabilities."""
    if purpose == 'safety':
        return 'Safety classification and policy checks'
    if purpose == 'translation':
        return 'Translation workflows'
    if purpose == 'coding':
        return 'Code generation and debugging'
    if purpose == 'reasoning':
        return 'Multi-step reasoning and analysis'
    if purpose == 'vision':
        return 'Image and document analysis'
    if purpose == 'specialized':
        return 'Specialized evaluation workflows'
    if supports_vision:
        return 'Image and document analysis'
    return 'General chat and document analysis'


_CLASSIFIED_MODEL_IDS = (
    MODEL_IMAGE_CAPABILITIES
    | TRANSLATION_MODEL_IDS
    | CODING_MODEL_IDS
    | REASONING_MODEL_IDS
    | VISION_PURPOSE_MODEL_IDS
    | SPECIALIZED_MODEL_IDS
)
if len(MODEL_IDS) != len(NVIDIA_MODELS):
    raise RuntimeError('Duplicate NVIDIA model ID in catalog.')
if (
    DEFAULT_MODEL_ID not in MODEL_IDS
    or not (_CLASSIFIED_MODEL_IDS | set(MODEL_GENERATION_OVERRIDES)) <= MODEL_IDS
):
    raise RuntimeError('Model capability metadata references an unknown catalog ID.')

MODEL_BY_ID = {model['id']: model for model in NVIDIA_MODELS}

# Keep the legacy `vision` flag while exposing an extensible capability contract.
for _model in NVIDIA_MODELS:
    _model['provider'] = 'nvidia'
    _model['modality'] = 'chat'
    _model['vision'] = _model['id'] in VISION_MODEL_IDS
    _model['purpose'] = _purpose_for(_model['id'], _model.get('purpose'))
    _model['recommended'] = _model['purpose'] in {'assistant', 'coding', 'reasoning', 'vision'}
    _model['best_for'] = best_for_purpose(
        _model['purpose'],
        supports_vision=_model['vision'],
        supports_reasoning=bool(_model.get('supports_reasoning')),
    )
    _model['capabilities'] = _capabilities_for(_model['id'])
    _override = MODEL_GENERATION_OVERRIDES.get(_model['id'], {})
    _model['generation'] = build_generation_limits(
        temperature_default=_override.get('temperature_default', 0.7),
        max_tokens_max=_override.get('max_tokens_max', 8192),
        max_tokens_default=_override.get('max_tokens_default', 1024),
        supports_top_p=bool(_model.get('supports_top_p')),
        reasoning_control_mode=_model.get('reasoning_control_mode', 'none'),
        supported_reasoning_efforts=_model.get('supported_reasoning_efforts', ()),
    )

    _temperature = _model['generation']['temperature']
    _max_tokens = _model['generation']['max_tokens']
    if not (
        _temperature['min'] <= _temperature['default'] <= _temperature['max']
        and _max_tokens['min'] <= _max_tokens['default'] <= _max_tokens['max']
    ):
        raise RuntimeError(f"Invalid generation limits for {_model['id']}.")


def _static_model_capabilities(model_id):
    model = MODEL_BY_ID.get(model_id)
    return model['capabilities'] if model else None


def model_capabilities(model_id):
    try:
        from django.apps import apps
        if apps.ready and apps.is_installed('chat'):
            from .model_registry import get_chat_model_spec
            spec = get_chat_model_spec(model_id, include_archived=True)
            if spec is not None:
                return spec['capabilities']
    except Exception:
        pass
    return _static_model_capabilities(model_id)


def attachment_capability_issue(model_id, kind, mime_type, size=0):
    """Return a stable error code/message when an attachment is incompatible."""
    capabilities = model_capabilities(model_id)
    if capabilities is None:
        return 'unknown_model', 'The selected model is not in the catalog.'
    if kind == 'document':
        return None
    if kind not in {'image', 'generated_image'}:
        return 'attachment_type_unsupported', 'This attachment type is not supported.'
    if 'image' not in capabilities['input_modalities']:
        return 'images_not_supported', 'The selected model accepts text and documents, but not images.'
    if mime_type not in capabilities['image_mime_types']:
        formats = ', '.join(
            extension.upper()
            for extension in capabilities['attachment_extensions']
            if extension not in DOCUMENT_EXTENSIONS
        )
        return 'image_format_unsupported', f'This model accepts only {formats} images.'
    provider_limit = capabilities['max_image_bytes']
    if provider_limit and size > provider_limit:
        return (
            'image_too_large_for_model',
            f'This model accepts inline images up to {provider_limit // 1024} KB.',
        )
    return None


# Image generation catalog — separate endpoint at NVIDIA_GENAI_BASE/{id}.
FLUX_ALLOWED_DIMS = [768, 832, 896, 960, 1024, 1088, 1152, 1216, 1280, 1344]
FLUX3_ALLOWED_DIMS = [768, 832, 896, 1024, 1152, 1216, 1344]

IMAGE_GEN_MODELS = [
    {
        'id': 'black-forest-labs/flux-3-image-klein',
        'name': 'FLUX 3 Image Klein',
        'vendor': 'Black Forest Labs',
        'family': 'FLUX 3',
        'provider': 'nvidia',
        'modality': 'image_generation',
        'purpose': 'image_generation',
        'description': 'Distilled open-weight FLUX 3 image generator supporting preset aspect ratios (no seed parameter).',
        'contract': IMAGE_CONTRACT_FLUX_V3,
        'default_steps': 16,
        'max_steps': 50,
        'supports_seed': False,
        'dim_min': FLUX3_DIM_MIN,
        'dim_max': FLUX3_DIM_MAX,
        'dim_step': FLUX3_DIM_STEP,
        'max_pixels': FLUX3_MAX_PIXELS,
        'allowed_dims': FLUX3_ALLOWED_DIMS,
        'aspect_ratios': list(FLUX3_ASPECT_RATIOS),
        'provider_docs_url': 'https://build.nvidia.com/black-forest-labs/flux-3-image-klein',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Black Forest Labs open-weight license; NIM evaluation terms unless commercially licensed.',
    },
]

CANDIDATE_IMAGE_GEN_MODELS = [
    {
        'id': 'black-forest-labs/flux.2-klein-4b',
        'name': 'FLUX.2 Klein 4B',
        'vendor': 'Black Forest Labs',
        'family': 'FLUX 2',
        'provider': 'nvidia',
        'modality': 'image_generation',
        'purpose': 'image_generation',
        'description': 'Distilled FLUX.2 Klein 4B candidate (pending capacity and contract verification).',
        'contract': IMAGE_CONTRACT_FLUX_V3,
        'default_steps': 4,
        'max_steps': 50,
        'supports_seed': False,
        'dim_min': FLUX3_DIM_MIN,
        'dim_max': FLUX3_DIM_MAX,
        'dim_step': FLUX3_DIM_STEP,
        'max_pixels': FLUX3_MAX_PIXELS,
        'allowed_dims': FLUX3_ALLOWED_DIMS,
        'aspect_ratios': list(FLUX3_ASPECT_RATIOS),
        'provider_docs_url': 'https://build.nvidia.com/black-forest-labs/flux_2-klein-4b',
        'entitlement_status': 'evaluation_only',
        'license_notes': 'Candidate only — returned NVCF 504 errored during December 2026 verification.',
        'initial_operational_status': 'overloaded',
    },
]

RETIRED_IMAGE_GEN_MODELS = [
    {
        'id': 'black-forest-labs/flux.1-schnell',
        'name': 'FLUX.1 schnell',
        'vendor': 'Black Forest Labs',
        'family': 'FLUX 1',
        'provider': 'nvidia',
        'modality': 'image_generation',
        'purpose': 'image_generation',
        'description': 'Retired 4-step FLUX.1 model (replaced by FLUX 3 Image Klein).',
        'contract': IMAGE_CONTRACT_FLUX_V1,
        'default_steps': 4,
        'max_steps': 8,
        'supports_seed': True,
        'allowed_dims': FLUX_ALLOWED_DIMS,
        'retirement_reason': 'NVCF function inactive on hosted account (HTTP 404).',
    },
    {
        'id': 'black-forest-labs/flux.1-dev',
        'name': 'FLUX.1 dev',
        'vendor': 'Black Forest Labs',
        'family': 'FLUX 1',
        'provider': 'nvidia',
        'modality': 'image_generation',
        'purpose': 'image_generation',
        'description': 'Retired FLUX.1 dev model (replaced by FLUX 3 Image Klein).',
        'contract': IMAGE_CONTRACT_FLUX_V1,
        'default_steps': 28,
        'max_steps': 50,
        'supports_seed': True,
        'allowed_dims': FLUX_ALLOWED_DIMS,
        'retirement_reason': 'NVCF function inactive on hosted account (HTTP 404).',
    },
]

IMAGE_GEN_MODEL_IDS = {model['id'] for model in IMAGE_GEN_MODELS}
IMAGE_GEN_BY_ID = {model['id']: model for model in IMAGE_GEN_MODELS}
DEFAULT_IMAGE_GEN_MODEL_ID = 'black-forest-labs/flux-3-image-klein'
