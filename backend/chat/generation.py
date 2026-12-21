"""Provider-safe generation limits shared by persistence, API, and catalog."""

TEMPERATURE_MIN = 0.0
TEMPERATURE_MAX = 1.0
TEMPERATURE_STEP = 0.1
TEMPERATURE_DEFAULT = 0.7

TOP_P_MIN = 0.05
TOP_P_MAX = 1.0
TOP_P_STEP = 0.05
TOP_P_DEFAULT = 1.0

MAX_TOKENS_MIN = 64
MAX_TOKENS_MAX = 8192
MAX_TOKENS_STEP = 64
MAX_TOKENS_DEFAULT = 1024

ALLOWED_REASONING_EFFORTS = ('low', 'medium', 'high')
ALLOWED_REASONING_MODES = ('none', 'effort', 'toggle')

# Overrides are conservative NVIDIA-hosted endpoint contracts. The Riva v2 API
# documents 0/512 defaults and a 4096-token output ceiling.
MODEL_GENERATION_OVERRIDES = {
    'nvidia/riva-translate-4b-instruct-v2': {
        'temperature_default': 0.0,
        'max_tokens_default': 512,
        'max_tokens_max': 4096,
    },
}


def build_generation_limits(
    *,
    temperature_min=TEMPERATURE_MIN,
    temperature_max=TEMPERATURE_MAX,
    temperature_default=TEMPERATURE_DEFAULT,
    max_tokens_min=MAX_TOKENS_MIN,
    max_tokens_max=MAX_TOKENS_MAX,
    max_tokens_default=MAX_TOKENS_DEFAULT,
    supports_top_p=False,
    top_p_default=TOP_P_DEFAULT,
    reasoning_control_mode='none',
    supported_reasoning_efforts=(),
):
    """Build a bounded generation contract clamped to global server limits."""
    t_min = max(TEMPERATURE_MIN, min(float(temperature_min), TEMPERATURE_MAX))
    t_max = max(t_min, min(float(temperature_max), TEMPERATURE_MAX))
    t_default = min(max(float(temperature_default), t_min), t_max)

    tok_min = max(MAX_TOKENS_MIN, min(int(max_tokens_min), MAX_TOKENS_MAX))
    tok_max = max(tok_min, min(int(max_tokens_max), MAX_TOKENS_MAX))
    tok_default = min(max(int(max_tokens_default), tok_min), tok_max)

    limits = {
        'temperature': {
            'min': t_min,
            'max': t_max,
            'step': TEMPERATURE_STEP,
            'default': t_default,
        },
        'max_tokens': {
            'min': tok_min,
            'max': tok_max,
            'step': MAX_TOKENS_STEP,
            'default': tok_default,
        },
    }
    if supports_top_p:
        clamped_top_p = min(max(float(top_p_default or TOP_P_DEFAULT), TOP_P_MIN), TOP_P_MAX)
        limits['top_p'] = {
            'min': TOP_P_MIN,
            'max': TOP_P_MAX,
            'step': TOP_P_STEP,
            'default': clamped_top_p,
        }
    if reasoning_control_mode == 'effort':
        efforts = [
            effort for effort in supported_reasoning_efforts
            if effort in ALLOWED_REASONING_EFFORTS
        ] or list(ALLOWED_REASONING_EFFORTS)
        limits['reasoning'] = {
            'mode': 'effort',
            'efforts': efforts,
            'default': None,
        }
    elif reasoning_control_mode == 'toggle':
        limits['reasoning'] = {
            'mode': 'toggle',
            'default': None,
        }
    return limits


def model_generation_limits(model_id):
    override = MODEL_GENERATION_OVERRIDES.get(model_id, {})
    return build_generation_limits(
        temperature_default=override.get('temperature_default', TEMPERATURE_DEFAULT),
        max_tokens_max=override.get('max_tokens_max', MAX_TOKENS_MAX),
        max_tokens_default=override.get('max_tokens_default', MAX_TOKENS_DEFAULT),
    )
