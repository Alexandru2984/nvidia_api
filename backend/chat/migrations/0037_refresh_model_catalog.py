"""Approve two verified models and archive two that NVIDIA no longer serves."""
from datetime import UTC, datetime

from django.db import migrations
from django.utils import timezone

APPROVED = {
    'lifecycle_status': 'active',
    'approval_state': 'approved',
    'is_visible': True,
    'is_recommended': True,
    'capability_verified': True,
    'purpose': 'assistant',
    'context_window': 1_048_576,
    'max_output_tokens': 8192,
    'supports_top_p': True,
    'default_top_p': 1.0,
    'supports_vision': True,
    'supported_image_mimes': ['image/jpeg', 'image/png'],
    'max_images': 1,
    'supports_reasoning': True,
    'entitlement_status': 'evaluation_only',
}
ARCHIVED = {
    'lifecycle_status': 'archived',
    'approval_state': 'approved',
    'is_visible': False,
}
CHANGES = {
    'qwen/qwen4-35b-a3b': {
        **APPROVED,
        'display_name': 'Qwen4 35B A3B',
        'vendor': 'Alibaba Qwen',
        'family': 'Qwen4',
        'description': (
            'Fast 35B/3B-active multimodal MoE for chat, coding, reasoning, '
            'and visual understanding.'
        ),
        'reasoning_control_mode': 'toggle',
        'sort_order': 60,
        'provider_docs_url': 'https://build.nvidia.com/qwen/qwen4-35b-a3b',
        'license_notes': (
            'Apache License 2.0; hosted NIM API governed by the NVIDIA API Trial '
            'Terms of Service.'
        ),
    },
    'thinkingmachines/inkling-2-mini': {
        **APPROVED,
        'display_name': 'Inkling 2 Mini',
        'vendor': 'Thinking Machines',
        'family': 'Inkling 2',
        'description': (
            'Compact low-latency multimodal reasoning assistant with 1M context window.'
        ),
        'reasoning_control_mode': 'effort',
        'supported_reasoning_efforts': ['low', 'medium', 'high'],
        'sort_order': 85,
        'provider_docs_url': 'https://build.nvidia.com/thinkingmachines/inkling-2-mini',
        'license_notes': (
            'Apache License 2.0 and the Thinking Machines acceptable use policy.'
        ),
    },
    'mistralai/mistral-large-4-1t-a52b': {
        **ARCHIVED,
        'eol_at': datetime(2026, 12, 15, 9, tzinfo=UTC),
        'retirement_reason': 'NVIDIA endpoint reached end of life (HTTP 410).',
    },
    'nvidia/llama-3.1-nemotron-safety-guard-8b-v3': {
        **ARCHIVED,
        'retirement_reason': 'Hosted NVIDIA function unavailable for this account (HTTP 404).',
    },
}


def _set_lifecycle(apps, model_id, fields, summary):
    """Update one registry row. New databases already hold the seeded result."""
    event = apps.get_model('chat', 'ModelAvailabilityEvent')
    row = apps.get_model('chat', 'AIModel').objects.filter(model_id=model_id).first()
    if row is None or row.lifecycle_status == fields['lifecycle_status']:
        return
    previous = row.lifecycle_status
    for name, value in fields.items():
        setattr(row, name, value)
    row.save()
    event.objects.create(
        model=row,
        occurred_at=timezone.now(),
        event_type='lifecycle_change',
        previous_status=previous,
        new_status=row.lifecycle_status,
        summary=summary,
    )


def refresh(apps, schema_editor):
    for model_id, fields in CHANGES.items():
        _set_lifecycle(apps, model_id, fields, 'Catalog review of 2026-12-30.')


def restore(apps, schema_editor):
    for model_id, fields in CHANGES.items():
        if fields['lifecycle_status'] == 'active':
            previous = {
                'lifecycle_status': 'pending_review',
                'approval_state': 'pending',
                'is_visible': False,
                'is_recommended': False,
                'capability_verified': False,
            }
        else:
            previous = {'lifecycle_status': 'active', 'is_visible': True}
        _set_lifecycle(apps, model_id, previous, 'Catalog review of 2026-12-30 reverted.')


class Migration(migrations.Migration):

    dependencies = [
        ('chat', '0036_keep_previous_release_writable'),
    ]

    operations = [
        migrations.RunPython(refresh, restore),
    ]
