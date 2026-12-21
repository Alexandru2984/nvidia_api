"""Seed the dynamic AIModel registry and preserve historical conversation models."""

from django.db import migrations
from django.utils import timezone


def seed_models(apps, schema_editor):
    from chat.model_registry import _display_name_from_id, _vendor_from_id, seed_bootstrap_catalog
    from chat.providers import is_valid_model_id

    AIModel = apps.get_model('chat', 'AIModel')
    Conversation = apps.get_model('chat', 'Conversation')

    seed_bootstrap_catalog(model_cls=AIModel)

    # Ensure every historical conversation model remains identifiable in the
    # registry even if it predates the October/December 2026 bootstrap catalogs.
    known_ids = set(AIModel.objects.values_list('model_id', flat=True))
    now = timezone.now()
    for mid in (
        Conversation.objects.exclude(model_id='')
        .values_list('model_id', flat=True)
        .distinct()
    ):
        if mid in known_ids or not is_valid_model_id(mid):
            continue
        AIModel.objects.get_or_create(
            model_id=mid,
            defaults={
                'provider': 'nvidia',
                'modality': 'chat',
                'display_name': _display_name_from_id(mid),
                'vendor': _vendor_from_id(mid),
                'family': '',
                'description': 'Historical model retained from existing conversation records.',
                'purpose': 'assistant',
                'lifecycle_status': 'archived',
                'approval_state': 'approved',
                'is_visible': False,
                'is_recommended': False,
                'is_default': False,
                'sort_order': 999,
                'capability_verified': False,
                'supports_streaming': True,
                'supports_vision': False,
                'max_images': 0,
                'operational_status': 'retired',
                'retirement_reason': 'Archived during dynamic catalog migration.',
                'first_discovered_at': now,
                'last_discovered_at': now,
            },
        )
        known_ids.add(mid)


def noop_reverse(apps, schema_editor):
    # Preserve seeded catalog rows on reverse; table drop happens in 0033 reverse.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ('chat', '0033_dynamic_model_catalog_and_controls'),
    ]

    operations = [
        migrations.RunPython(seed_models, noop_reverse),
    ]
