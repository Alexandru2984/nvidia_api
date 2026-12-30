"""Regression tests for the dynamic model catalog, lifecycle separation,
provider normalization, signed v2 sync, FLUX.3 contract, reasoning streaming,
model controls, conversation branching, comparison mode, opt-in fallback,
and sanitized model analytics.
"""
import base64
import json
from datetime import timedelta
from importlib import import_module
from io import StringIO
from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from django.contrib.admin.sites import AdminSite
from django.contrib.admin.models import LogEntry
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.messages.storage.fallback import FallbackStorage
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import RequestFactory
from django.utils import timezone
from rest_framework.test import APIClient

from chat.admin import AIModelAdmin
from chat.model_registry import (
    build_model_analytics_summary,
    invalidate_registry_cache,
    sync_from_signed_status,
)
from chat import model_status
from chat.model_status import get_status, write_status
from chat.models import (
    AIModel,
    DailyAIUsage,
    Attachment,
    ChatPreference,
    Conversation,
    Message,
    ModelAvailabilityEvent,
    ModelComparisonFeedback,
    ModelDailyMetric,
    ProviderDisclosureAcceptance,
    TwoFactor,
)
from chat.models_catalog import DEFAULT_IMAGE_GEN_MODEL_ID, DEFAULT_MODEL_ID
from chat.provider_disclosure import CURRENT_PROVIDER_DISCLOSURE_VERSION
from chat.providers import (
    IMAGE_CONTRACT_FLUX_V3,
    normalize_http_outcome,
    parse_stream_delta,
)
from chat.recent_auth import mark_recent_auth

PNG_1PX = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk'
    'YPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=='
)


def _clear_status_cache():
    model_status._cache.update({
        'path': None, 'file_marker': None, 'key_marker': None,
        'data': {}, 'reported_problem': None,
    })


def _setup_signing_keys(settings, tmp_path):
    private_key = Ed25519PrivateKey.generate()
    priv_pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = tmp_path / 'probe_priv.pem'
    pub_path = tmp_path / 'probe_pub.pem'
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    priv_path.chmod(0o600)
    pub_path.chmod(0o600)
    settings.MODEL_STATUS_PRIVATE_KEY_FILE = str(priv_path)
    settings.MODEL_STATUS_PUBLIC_KEY_FILE = str(pub_path)
    settings.MODEL_STATUS_SIGNATURE_REQUIRED = True
    settings.MODEL_STATUS_SECURE_PERMISSIONS_REQUIRED = False
    return priv_path, pub_path


def _parse_sse(response):
    raw = b''.join(response.streaming_content).decode('utf-8')
    events = []
    for block in raw.split('\n\n'):
        for line in block.splitlines():
            if line.startswith('data: '):
                events.append(json.loads(line[6:]))
    return events


def _fake_stream_response(lines, *, status_code=200, content_type='text/event-stream', headers=None):
    resp = mock.MagicMock()
    resp.status_code = status_code
    resp.headers = {'Content-Type': content_type, **(headers or {})}
    resp.iter_content.return_value = [
        (line.encode('utf-8') if isinstance(line, str) else line) + b'\n\n' for line in lines
    ]
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


def _fake_json_response(status_code=200, json_data=None, headers=None):
    resp = mock.Mock()
    resp.status_code = status_code
    content = json.dumps(json_data).encode('utf-8') if json_data is not None else b''
    resp.headers = {'Content-Type': 'application/json', **(headers or {})}
    if content:
        resp.headers.setdefault('Content-Length', str(len(content)))
    resp.iter_content.return_value = [content] if content else []
    resp.json.return_value = json_data
    return resp


@pytest.fixture(autouse=True)
def _reset_caches():
    invalidate_registry_cache()
    _clear_status_cache()
    yield
    invalidate_registry_cache()
    _clear_status_cache()


@pytest.mark.django_db
class TestDynamicCatalogAndMigration:
    def test_seeded_catalog_contains_refreshed_active_candidates_and_retired(self):
        active_chat = set(
            AIModel.objects.filter(
                modality=AIModel.MODALITY_CHAT,
                lifecycle_status=AIModel.LIFECYCLE_ACTIVE,
                approval_state=AIModel.APPROVAL_APPROVED,
            ).values_list('model_id', flat=True)
        )
        assert DEFAULT_MODEL_ID in active_chat
        assert 'nvidia/nemotron-3.5-super-vl-120b-a12b' in active_chat
        assert 'nvidia/nemotron-3.5-bolt-e4b' in active_chat
        assert 'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning' in active_chat
        assert 'qwen/qwen4-35b-a3b' in active_chat
        assert 'thinkingmachines/inkling-2-mini' in active_chat
        assert 'mistralai/mistral-large-4-1t-a52b' not in active_chat
        assert 'moonshotai/kimi-k3.1-pro' in active_chat
        assert 'thinkingmachines/inkling-2-small' in active_chat
        assert 'stepfun-ai/step-5-preview' in active_chat
        assert 'z-ai/glm-5.3-flash' in active_chat

        # Unverified candidates stay pending_review and hidden.
        minimax = AIModel.objects.get(model_id='minimaxai/minimax-m3.1-flash')
        assert minimax.lifecycle_status == AIModel.LIFECYCLE_PENDING
        assert minimax.approval_state == AIModel.APPROVAL_PENDING
        assert minimax.is_visible is False
        assert minimax.capability_verified is False

        flux2 = AIModel.objects.get(model_id='black-forest-labs/flux.2-klein-4b')
        assert flux2.lifecycle_status == AIModel.LIFECYCLE_PENDING
        assert flux2.is_visible is False

        # FLUX.3 is active default; FLUX.1 is archived (not deleted).
        flux3 = AIModel.objects.get(model_id=DEFAULT_IMAGE_GEN_MODEL_ID)
        assert flux3.lifecycle_status == AIModel.LIFECYCLE_ACTIVE
        assert flux3.image_contract == IMAGE_CONTRACT_FLUX_V3
        flux1 = AIModel.objects.get(model_id='black-forest-labs/flux.1-schnell')
        assert flux1.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED
        assert flux1.is_visible is False

        # Retired chat models remain archived with EOL metadata.
        retired = AIModel.objects.get(model_id='nvidia/nemotron-3-super-120b-a12b')
        assert retired.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED
        assert retired.eol_at is not None

    def test_catalog_refresh_matches_the_seeded_catalog_and_can_be_reverted(self):
        migration = import_module('chat.migrations.0037_refresh_model_catalog')
        fields = [
            f.name for f in AIModel._meta.fields
            if f.name not in {'id', 'sort_order', 'created_at', 'updated_at'}
            and not f.name.endswith(('discovered_at', 'probed_at', 'probe_at'))
        ]
        approved = ['qwen/qwen4-35b-a3b', 'thinkingmachines/inkling-2-mini']
        seeded = {
            row['model_id']: row
            for row in AIModel.objects.filter(model_id__in=approved).values(*fields)
        }

        # An existing database holds these two only as discovered, unreviewed rows.
        AIModel.objects.filter(model_id__in=approved).delete()
        for model_id in approved:
            AIModel.objects.create(
                model_id=model_id, display_name=model_id,
                lifecycle_status=AIModel.LIFECYCLE_PENDING,
                approval_state=AIModel.APPROVAL_PENDING, is_visible=False,
            )
        retired = AIModel.objects.filter(model_id__in=set(migration.CHANGES) - set(approved))
        assert retired.count() == 2
        retired.update(lifecycle_status=AIModel.LIFECYCLE_ACTIVE, is_visible=True)

        migration.refresh(apps, None)
        for row in AIModel.objects.filter(model_id__in=approved):
            row.full_clean()
        assert {
            row['model_id']: row
            for row in AIModel.objects.filter(model_id__in=approved).values(*fields)
        } == seeded
        assert not retired.filter(is_visible=True).exists()
        assert ModelAvailabilityEvent.objects.filter(event_type='lifecycle_change').count() == 4
        migration.refresh(apps, None)
        assert ModelAvailabilityEvent.objects.filter(event_type='lifecycle_change').count() == 4

        migration.restore(apps, None)
        assert not AIModel.objects.filter(model_id__in=approved, is_visible=True).exists()
        assert retired.filter(is_visible=True).count() == 2

    def test_seed_bootstrap_is_idempotent_and_preserves_unknown_historical_model(self, user):
        Conversation.objects.create(
            user=user, title='Legacy', model_id='legacy-vendor/old-chat-1b',
        )
        before_count = AIModel.objects.count()
        seed_models = import_module('chat.migrations.0034_seed_ai_models').seed_models
        seed_models(apps, None)
        assert AIModel.objects.count() == before_count + 1
        legacy = AIModel.objects.get(model_id='legacy-vendor/old-chat-1b')
        assert legacy.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED
        assert legacy.is_visible is False
        # Running again creates zero duplicates.
        seed_models(apps, None)
        assert AIModel.objects.count() == before_count + 1

    def test_pending_and_rejected_models_are_invisible_and_unselectable(self, auth_client):
        resp = auth_client.get('/api/models/')
        assert resp.status_code == 200
        body = resp.json()
        visible_ids = {m['id'] for m in body['models']}
        catalog_ids = {m['id'] for m in body['catalog']}
        assert 'minimaxai/minimax-m3.1-flash' not in visible_ids
        assert 'minimaxai/minimax-m3.1-flash' not in catalog_ids

        # Users cannot create conversations with pending_review or archived models.
        for blocked_id in (
            'minimaxai/minimax-m3.1-flash',
            'nvidia/nemotron-3-super-120b-a12b',
        ):
            r = auth_client.post('/api/conversations/', {'model_id': blocked_id}, format='json')
            assert r.status_code == 400

    def test_capability_hard_caps_cannot_be_weakened(self, settings):
        model = AIModel(
            model_id='test/oversized-cap',
            provider='nvidia',
            modality=AIModel.MODALITY_CHAT,
            display_name='Test Cap',
            max_output_tokens=999_999,
        )
        with pytest.raises(ValidationError):
            model.full_clean()

        bad_images = AIModel(
            model_id='test/too-many-imgs',
            provider='nvidia',
            modality=AIModel.MODALITY_CHAT,
            display_name='Too Many Images',
            supports_vision=True,
            max_images=settings.CHAT_MAX_ATTACHMENTS_PER_MESSAGE + 1,
        )
        with pytest.raises(ValidationError):
            bad_images.full_clean()

        bad_mime = AIModel(
            model_id='test/bad-mime',
            provider='nvidia',
            modality=AIModel.MODALITY_CHAT,
            display_name='Bad Mime',
            supports_vision=True,
            supported_image_mimes=['image/svg+xml'],
            max_images=1,
        )
        with pytest.raises(ValidationError):
            bad_mime.full_clean()

        bad_active = AIModel(
            model_id='test/unapproved-active',
            provider='nvidia',
            modality=AIModel.MODALITY_CHAT,
            display_name='Unapproved Active',
            lifecycle_status=AIModel.LIFECYCLE_ACTIVE,
            approval_state=AIModel.APPROVAL_PENDING,
            is_visible=True,
        )
        with pytest.raises(ValidationError):
            bad_active.full_clean()


@pytest.mark.django_db
class TestProviderNormalizationAndSignedSync:
    def test_http_outcome_normalization_distinguishes_404_410_429_503_504(self):
        assert normalize_http_outcome(404) == ('not_found', {'http_status': 404})
        assert normalize_http_outcome(429) == ('throttled', {'http_status': 429})
        assert normalize_http_outcome(503) == ('overloaded', {'http_status': 503})
        assert normalize_http_outcome(504) == ('timeout', {'http_status': 504})
        assert normalize_http_outcome(504, headers={'Nvcf-Status': 'errored'}) == ('overloaded', {'http_status': 504})
        assert normalize_http_outcome(500) == ('provider_error', {'http_status': 500})
        assert normalize_http_outcome(401) == ('authorization_error', {'http_status': 401})
        assert normalize_http_outcome(403) == ('authorization_error', {'http_status': 403})
        assert normalize_http_outcome(402) == ('entitlement_error', {'http_status': 402})

        outcome, meta = normalize_http_outcome(
            410,
            body_text='Model deprecated. End of life was 2026-04-15T00:00:00Z.',
        )
        assert outcome == 'retired'
        assert meta == {'http_status': 410, 'eol_at': '2026-04-15T00:00:00Z'}

    def test_parse_stream_delta_validates_content_and_reasoning(self):
        assert parse_stream_delta({'content': 'hi', 'reasoning_content': 'step 1'}) == ('hi', 'step 1')
        assert parse_stream_delta({'content': '', 'reasoning_content': None}) == (None, None)
        assert parse_stream_delta({}) == (None, None)

    def test_signed_v2_sync_discovery_overload_recovery_and_tamper_rejection(
        self, settings, tmp_path, auth_client,
    ):
        _setup_signing_keys(settings, tmp_path)
        status_file = tmp_path / 'model_status.json'
        settings.MODEL_STATUS_FILE = str(status_file)
        settings.MODEL_STATUS_REQUIRED = True
        settings.MODEL_STATUS_MAX_AGE_SECONDS = 3600

        target_id = 'moonshotai/kimi-k3.1-pro'
        base_results = {
            mid: {'outcome': 'available', 'latency_ms': 1200, 'attempts': 1, 'http_status': 200}
            for mid in AIModel.objects.filter(
                modality=AIModel.MODALITY_CHAT,
                lifecycle_status=AIModel.LIFECYCLE_ACTIVE,
                approval_state=AIModel.APPROVAL_APPROVED,
            ).values_list('model_id', flat=True)
        }
        base_results[target_id] = {
            'outcome': 'overloaded',
            'latency_ms': 200,
            'attempts': 2,
            'http_status': 503,
            'inconclusive_streak': 1,
        }

        write_status(
            unavailable=[target_id],
            checked_at=timezone.now().isoformat(),
            results=base_results,
            schema_version=2,
            image_results={
                DEFAULT_IMAGE_GEN_MODEL_ID: {
                    'outcome': 'available', 'latency_ms': 1500, 'attempts': 1, 'http_status': 200,
                },
            },
            image_unavailable=[],
            discovered=[
                {'id': 'vendor-x/new-candidate-7b', 'modality': 'chat', 'source': 'v1_models'},
                {'id': 'vendor-x/new-candidate-7b', 'modality': 'chat', 'source': 'v1_models'},
            ],
        )

        parsed = get_status()
        assert parsed['state'] == 'degraded'
        assert parsed['schema_version'] == 2
        assert len(parsed['discovered']) == 1

        # Run sync via management command
        out = StringIO()
        call_command('sync_model_catalog', stdout=out)
        assert '1 new pending review' in out.getvalue()

        # Newly discovered model is created ONCE as pending_review & hidden.
        cand = AIModel.objects.get(model_id='vendor-x/new-candidate-7b')
        assert cand.lifecycle_status == AIModel.LIFECYCLE_PENDING
        assert cand.approval_state == AIModel.APPROVAL_PENDING
        assert cand.is_visible is False
        assert cand.capability_verified is False

        # Overloaded model stays lifecycle ACTIVE (not auto-archived!) with operational overloaded.
        kimi = AIModel.objects.get(model_id=target_id)
        assert kimi.lifecycle_status == AIModel.LIFECYCLE_ACTIVE
        assert kimi.operational_status == AIModel.OP_OVERLOADED

        # Frontend /api/models/ shows it in catalog with granular overloaded status, not in selectable models.
        r = auth_client.get('/api/models/')
        assert r.status_code == 200
        data = r.json()
        assert target_id not in {m['id'] for m in data['models']}
        kimi_entry = next(m for m in data['catalog'] if m['id'] == target_id)
        assert kimi_entry['operational_status'] == 'overloaded'
        assert kimi_entry['selectable'] is False
        assert 'outcome' not in json.dumps(kimi_entry)

        # Recovery on next probe restores operational_status -> available and logs recovery event.
        base_results[target_id] = {
            'outcome': 'available', 'latency_ms': 900, 'attempts': 1, 'http_status': 200,
        }
        write_status(
            unavailable=[],
            checked_at=timezone.now().isoformat(),
            results=base_results,
            schema_version=2,
            image_results={
                DEFAULT_IMAGE_GEN_MODEL_ID: {
                    'outcome': 'available', 'latency_ms': 1500, 'attempts': 1, 'http_status': 200,
                },
            },
            image_unavailable=[],
            discovered=[
                {'id': 'vendor-x/new-candidate-7b', 'modality': 'chat', 'source': 'v1_models'},
            ],
        )
        _clear_status_cache()

        summary = sync_from_signed_status()
        assert summary['synced'] is True
        assert summary['recoveries'] == 1
        assert summary['discovered_created'] == 0  # duplicate discovery ignored
        kimi.refresh_from_db()
        assert kimi.operational_status == AIModel.OP_AVAILABLE
        assert ModelAvailabilityEvent.objects.filter(
            model=kimi, event_type=ModelAvailabilityEvent.EVENT_RECOVERY,
        ).exists()

        # Tampered signature fails closed and refuses DB sync.
        tampered = json.loads(status_file.read_text(encoding='utf-8'))
        tampered['state'] = 'degraded'
        status_file.write_text(json.dumps(tampered), encoding='utf-8')
        _clear_status_cache()
        assert get_status()['state'] == 'invalid'
        assert sync_from_signed_status()['synced'] is False

        # Stale artifact fails closed.
        write_status(
            unavailable=[],
            results=base_results,
            schema_version=2,
            checked_at=(timezone.now() - timedelta(hours=3)).isoformat(),
        )
        _clear_status_cache()
        assert get_status()['state'] == 'stale'
        assert sync_from_signed_status()['synced'] is False

    def test_auth_error_is_sanitized_for_regular_users(self, settings, tmp_path, auth_client):
        _setup_signing_keys(settings, tmp_path)
        status_file = tmp_path / 'model_status.json'
        settings.MODEL_STATUS_FILE = str(status_file)
        settings.MODEL_STATUS_REQUIRED = True

        target_id = 'poolside/laguna-xs-2.1'
        results = {
            mid: {'outcome': 'available', 'latency_ms': 1000, 'attempts': 1}
            for mid in AIModel.objects.filter(
                modality=AIModel.MODALITY_CHAT, lifecycle_status=AIModel.LIFECYCLE_ACTIVE,
            ).values_list('model_id', flat=True)
        }
        results[target_id] = {
            'outcome': 'authorization_error', 'latency_ms': 100, 'attempts': 1, 'http_status': 401,
        }
        write_status(
            unavailable=[target_id],
            checked_at=timezone.now().isoformat(),
            results=results,
            schema_version=2,
        )
        r = auth_client.get('/api/models/')
        entry = next(m for m in r.json()['catalog'] if m['id'] == target_id)
        assert entry['operational_status'] == 'temporarily_unavailable'
        assert 'authorization' not in entry['unavailable_reason'].lower()
        assert '401' not in entry['unavailable_reason']


@pytest.mark.django_db
class TestAdminReviewWorkflow:
    def _admin_request(self, user):
        req = RequestFactory().post('/admin/chat/aimodel/')
        req.user = user
        req.session = {}
        req._messages = FallbackStorage(req)
        return req

    def test_admin_blocks_unsafe_bulk_activation_and_audits_lifecycle_actions(self):
        User = get_user_model()
        staff = User.objects.create_superuser('admin_rev', 'admin@example.com', 'StrongPass123!')
        admin_view = AIModelAdmin(AIModel, AdminSite())
        req = self._admin_request(staff)

        assert admin_view.has_delete_permission(req) is False

        cand = AIModel.objects.get(model_id='minimaxai/minimax-m3.1-flash')
        qs = AIModel.objects.filter(pk=cand.pk)

        # Unsafe bulk activation without capability_verified=True must be refused.
        admin_view.approve_verified_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.approval_state == AIModel.APPROVAL_PENDING
        assert cand.lifecycle_status == AIModel.LIFECYCLE_PENDING

        # Once verified by an admin, approve succeeds and logs a lifecycle transition.
        cand.capability_verified = True
        cand.save(update_fields=['capability_verified'])
        admin_view.approve_verified_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.approval_state == AIModel.APPROVAL_APPROVED
        assert cand.lifecycle_status == AIModel.LIFECYCLE_ACTIVE
        assert cand.is_visible is True

        # Deprecate -> Archive -> Restore -> Reject
        admin_view.deprecate_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.lifecycle_status == AIModel.LIFECYCLE_DEPRECATED
        assert cand.deprecated_at is not None

        admin_view.archive_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.lifecycle_status == AIModel.LIFECYCLE_ARCHIVED
        assert cand.is_visible is False

        admin_view.restore_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.lifecycle_status == AIModel.LIFECYCLE_ACTIVE
        assert cand.is_visible is True

        admin_view.reject_models(req, qs.all())
        cand.refresh_from_db()
        assert cand.approval_state == AIModel.APPROVAL_REJECTED
        assert cand.lifecycle_status == AIModel.LIFECYCLE_REJECTED
        assert cand.is_visible is False
        assert ModelAvailabilityEvent.objects.filter(
            model=cand, event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
        ).count() >= 5
        assert LogEntry.objects.filter(user=staff, object_id=str(cand.pk)).count() >= 5

    def test_activation_rolls_back_if_admin_audit_write_fails(self):
        staff = get_user_model().objects.create_superuser('audit_reviewer', 'review@example.com', 'StrongPass123!')
        admin_view = AIModelAdmin(AIModel, AdminSite())
        cand = AIModel.objects.get(model_id='minimaxai/minimax-m3.1-flash')
        cand.capability_verified = True
        cand.save(update_fields=['capability_verified'])
        before = ModelAvailabilityEvent.objects.filter(model=cand).count()
        with mock.patch('chat.admin._log_admin_model_change', side_effect=RuntimeError('audit failed')):
            with pytest.raises(RuntimeError, match='audit failed'):
                admin_view.approve_verified_models(self._admin_request(staff), AIModel.objects.filter(pk=cand.pk))
        cand.refresh_from_db()
        assert cand.approval_state == AIModel.APPROVAL_PENDING
        assert cand.lifecycle_status == AIModel.LIFECYCLE_PENDING
        assert cand.is_visible is False
        assert ModelAvailabilityEvent.objects.filter(model=cand).count() == before


@pytest.mark.django_db
class TestFlux3ImageContract:
    def test_flux3_rejects_seed_and_validates_aspect_ratio_and_pixel_budget(self, auth_client):
        # Rejects seed explicitly on FLUX.3
        r = auth_client.post('/api/images/generate/', {
            'prompt': 'sunset over mountains',
            'model_id': DEFAULT_IMAGE_GEN_MODEL_ID,
            'seed': 42,
        }, format='json')
        assert r.status_code == 400
        assert 'seed' in r.json()['error'].lower()

        # Rejects dimensions exceeding 1,062,400 pixel budget (e.g. 1568x1568)
        r = auth_client.post('/api/images/generate/', {
            'prompt': 'sunset over mountains',
            'model_id': DEFAULT_IMAGE_GEN_MODEL_ID,
            'width': 1568,
            'height': 1568,
        }, format='json')
        assert r.status_code == 400
        assert '1,062,400' in r.json()['error']

        # Rejects invalid aspect ratio
        r = auth_client.post('/api/images/generate/', {
            'prompt': 'sunset over mountains',
            'model_id': DEFAULT_IMAGE_GEN_MODEL_ID,
            'aspect_ratio': '21:9',
        }, format='json')
        assert r.status_code == 400

    def test_flux3_aspect_ratio_builds_clean_payload_without_seed(self, auth_client):
        captured = {}

        def fake_post(url, json=None, headers=None, timeout=None, allow_redirects=None, stream=None):
            captured['url'] = url
            captured['payload'] = json
            return _fake_json_response(200, {
                'artifacts': [{'base64': base64.b64encode(PNG_1PX).decode('ascii')}],
            })

        with mock.patch('chat.views.requests.post', side_effect=fake_post):
            r = auth_client.post('/api/images/generate/', {
                'prompt': 'minimalist lighthouse',
                'model_id': DEFAULT_IMAGE_GEN_MODEL_ID,
                'aspect_ratio': '16:9',
                'steps': 8,
            }, format='json')

        assert r.status_code == 201
        assert captured['payload'] == {
            'prompt': 'minimalist lighthouse',
            'width': 1344,
            'height': 768,
            'steps': 8,
        }
        assert 'seed' not in captured['payload']
        assert r.json()['model_id'] == DEFAULT_IMAGE_GEN_MODEL_ID

    def test_list_image_models_exposes_flux3_contract_and_hides_retired_flux1(self, auth_client):
        r = auth_client.get('/api/images/models/')
        assert r.status_code == 200
        body = r.json()
        assert body['default'] == DEFAULT_IMAGE_GEN_MODEL_ID
        ids = [m['id'] for m in body['models']]
        assert DEFAULT_IMAGE_GEN_MODEL_ID in ids
        assert 'black-forest-labs/flux.1-schnell' not in ids
        assert 'black-forest-labs/flux.2-klein-4b' not in ids
        flux3 = next(m for m in body['models'] if m['id'] == DEFAULT_IMAGE_GEN_MODEL_ID)
        assert flux3['supports_seed'] is False
        assert {'label': '16:9', 'width': 1344, 'height': 768} in flux3['aspect_ratios']


@pytest.mark.django_db
class TestControlsReasoningBranchingComparisonFallback:
    def test_generation_controls_validated_per_model_and_forwarded(self, auth_client, user):
        # Model with reasoning_control_mode='effort'
        effort_model = 'nvidia/nemotron-3-ultra-550b-a55b'
        convo = Conversation.objects.create(user=user, title='Effort', model_id=effort_model)

        r = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'top_p': 0.85,
            'reasoning_effort': 'medium',
        }, format='json')
        assert r.status_code == 200
        assert r.json()['top_p'] == 0.85
        assert r.json()['reasoning_effort'] == 'medium'

        # Rejects unsupported reasoning_enabled on an effort-only model
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'reasoning_enabled': True,
        }, format='json')
        assert r.status_code == 400

        # Rejects out-of-range top_p
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'top_p': 1.5,
        }, format='json')
        assert r.status_code == 400

        # Model with reasoning_control_mode='toggle'
        toggle_convo = Conversation.objects.create(
            user=user, title='Toggle', model_id='nvidia/nemotron-3.5-lightning-30b-a3b',
        )
        r = auth_client.patch(f'/api/conversations/{toggle_convo.id}/', {
            'reasoning_enabled': False,
        }, format='json')
        assert r.status_code == 200
        assert r.json()['reasoning_enabled'] is False

        # Rejects reasoning_effort on a toggle-only model
        r = auth_client.patch(f'/api/conversations/{toggle_convo.id}/', {
            'reasoning_effort': 'high',
        }, format='json')
        assert r.status_code == 400

    def test_streaming_reasoning_persists_content_model_id_and_records_metrics(
        self, auth_client, user,
    ):
        convo = Conversation.objects.create(
            user=user, title='Reasoning chat', model_id='nvidia/nemotron-3.5-lightning-30b-a3b',
        )
        sse_lines = [
            'data: {"choices":[{"delta":{"reasoning_content":"Thinking carefully. "}}]}',
            'data: {"choices":[{"delta":{"content":"Final answer: 42."}}]}',
            'data: {"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":18,"total_tokens":30,"completion_tokens_details":{"reasoning_tokens":7}}}',
            'data: [DONE]',
        ]
        with mock.patch('chat.views.requests.post', return_value=_fake_stream_response(sse_lines)):
            resp = auth_client.post(
                f'/api/conversations/{convo.id}/messages/',
                {'content': 'What is 6*7?'},
                format='json',
            )
            assert resp.status_code == 200
            events = _parse_sse(resp)

        assert any(e.get('reasoning_chunk') == 'Thinking carefully. ' for e in events)
        assert any(e.get('chunk') == 'Final answer: 42.' for e in events)
        done = next(e for e in events if e.get('done'))
        assistant = done['assistant_message']
        assert assistant['model_id'] == 'nvidia/nemotron-3.5-lightning-30b-a3b'
        assert assistant['reasoning_content'] == 'Thinking carefully. '
        assert assistant['response_meta']['usage']['reasoning_tokens'] == 7

        metric = ModelDailyMetric.objects.get(model_id='nvidia/nemotron-3.5-lightning-30b-a3b')
        assert metric.request_count == 1
        assert metric.success_count == 1
        assert metric.reasoning_tokens == 7

    def test_reasoning_and_reply_share_message_storage_budget(self, auth_client, user, settings):
        settings.CHAT_MAX_ASSISTANT_CHARS = 16
        settings.CHAT_MAX_MESSAGE_BYTES_PER_CONVERSATION = 66
        settings.CHAT_MAX_MESSAGE_BYTES_PER_USER = 66
        settings.CHAT_MAX_MESSAGE_BYTES_GLOBAL = 66
        convo = Conversation.objects.create(user=user, model_id='nvidia/nemotron-3.5-lightning-30b-a3b')
        lines = [
            'data: ' + json.dumps({'choices': [{'delta': {'reasoning_content': 'é' * 16}}]}),
            'data: {"choices":[{"delta":{"content":"answer"}}]}',
            'data: [DONE]',
        ]
        with mock.patch('chat.views.requests.post', return_value=_fake_stream_response(lines)):
            response = auth_client.post(f'/api/conversations/{convo.pk}/messages/', {'content': 'hi'}, format='json')
            assert response.status_code == 200
            events = _parse_sse(response)
        assert any(event.get('done') for event in events)
        assistant = convo.messages.get(role='assistant')
        assert assistant.content == 'answer'
        assert assistant.reasoning_content == 'é' * 10
        assert assistant.response_meta['reasoning_truncated'] is True
        assert assistant.content_bytes == 26
        assert sum(convo.messages.values_list('content_bytes', flat=True)) == 28

    def test_retired_model_conversation_remains_readable_and_can_branch(
        self, auth_client, other_client, user,
    ):
        retired_id = 'nvidia/nemotron-3-super-120b-a12b'
        convo = Conversation.objects.create(user=user, title='Old Chat', model_id=retired_id)
        m1 = Message.objects.create(conversation=convo, role='user', content='Hello old world')
        Message.objects.create(
            conversation=convo, role='assistant', model_id=retired_id, content='Hi from 120B',
        )

        # Readable with structured model_status and suggested replacements
        detail = auth_client.get(f'/api/conversations/{convo.id}/')
        assert detail.status_code == 200
        body = detail.json()
        assert body['model_status']['selectable'] is False
        assert body['model_status']['lifecycle_status'] == AIModel.LIFECYCLE_ARCHIVED
        assert len(body['model_status']['suggested_models']) >= 1
        assert len(body['messages']) == 2

        # Sending to the retired model is blocked
        send = auth_client.post(
            f'/api/conversations/{convo.id}/messages/', {'content': 'Still there?'}, format='json',
        )
        assert send.status_code == 409

        # Other user cannot branch Alice's conversation
        forbidden_branch = other_client.post(
            f'/api/conversations/{convo.id}/branch/', {'model_id': DEFAULT_MODEL_ID}, format='json',
        )
        assert forbidden_branch.status_code == 404

        # Owner can branch to a compatible active model
        branch = auth_client.post(
            f'/api/conversations/{convo.id}/branch/',
            {'model_id': DEFAULT_MODEL_ID, 'title': 'Continued Chat'},
            format='json',
        )
        assert branch.status_code == 201
        b = branch.json()
        assert b['branched_from'] == convo.id
        assert b['model_id'] == DEFAULT_MODEL_ID
        assert len(b['messages']) == 2
        assert b['messages'][1]['model_id'] == retired_id

        # Partial branch up_to_message_id works
        partial = auth_client.post(
            f'/api/conversations/{convo.id}/branch/',
            {'model_id': DEFAULT_MODEL_ID, 'up_to_message_id': m1.id},
            format='json',
        )
        assert partial.status_code == 201
        assert len(partial.json()['messages']) == 1

    def test_compare_models_streams_dual_responses_and_consumes_two_quota_slots(
        self, auth_client, user, settings,
    ):
        model_a = 'nvidia/nemotron-3.5-lightning-30b-a3b'
        model_b = 'nvidia/nemotron-3.5-bolt-e4b'
        settings.AI_USER_DAILY_CHAT_LIMIT = 2

        def fake_post(url, json=None, headers=None, timeout=None, stream=None, allow_redirects=None):
            mid = json['model']
            return _fake_stream_response([
                f'data: {{"choices":[{{"delta":{{"content":"Reply from {mid}"}}}}]}}',
                'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}}',
                'data: [DONE]',
            ])

        with mock.patch('chat.views.requests.post', side_effect=fake_post):
            resp = auth_client.post('/api/compare/', {
                'prompt': 'Compare yourselves briefly.',
                'model_ids': [model_a, model_b],
            }, format='json')
            assert resp.status_code == 200
            events = _parse_sse(resp)

        assert any(e.get('slot') == 0 and e.get('slot_done') for e in events)
        assert any(e.get('slot') == 1 and e.get('slot_done') for e in events)
        assert any(e.get('done') is True for e in events)

        usage = DailyAIUsage.objects.get(user=user, day=timezone.localdate())
        assert usage.chat_requests == 2

        # Quota is now exhausted; a second comparison is rejected with 429 before provider calls.
        with mock.patch('chat.views.requests.post') as post_mock:
            blocked = auth_client.post('/api/compare/', {
                'prompt': 'Another compare',
                'model_ids': [model_a, model_b],
            }, format='json')
            assert blocked.status_code == 429
            post_mock.assert_not_called()

        # Duplicate models or invalid params are rejected with 400.
        assert auth_client.post('/api/compare/', {
            'prompt': 'hi', 'model_ids': [model_a, model_a],
        }, format='json').status_code == 400
        assert auth_client.post('/api/compare/', {
            'prompt': 'hi', 'model_ids': [model_a, model_b], 'temperature': 'bad',
        }, format='json').status_code == 400

        # Privacy-free feedback endpoint records preference cleanly.
        fb = auth_client.post('/api/compare/feedback/', {
            'model_a': model_a, 'model_b': model_b, 'winner': 'a',
        }, format='json')
        assert fb.status_code == 201
        assert ModelComparisonFeedback.objects.filter(user=user, winner='a').count() == 1

    def test_opt_in_fallback_off_by_default_and_disclosed_when_enabled(self, auth_client, user):
        convo = Conversation.objects.create(
            user=user, title='Fallback test', model_id='moonshotai/kimi-k3.1-pro',
        )

        # Without ChatPreference.fallback_enabled=True, allow_fallback=True must NOT switch models.
        with mock.patch(
            'chat.views.requests.post',
            return_value=_fake_stream_response([], status_code=503, content_type='application/json'),
        ) as post_mock:
            resp = auth_client.post(
                f'/api/conversations/{convo.id}/messages/',
                {'content': 'Hello', 'allow_fallback': True},
                format='json',
            )
            events = _parse_sse(resp)
            assert post_mock.call_count == 1
            assert any('error' in e for e in events)
            assert not any('fallback' in e for e in events)

        # Enable user opt-in preference -> bounded single fallback succeeds and discloses origin.
        ChatPreference.objects.update_or_create(user=user, defaults={'fallback_enabled': True})
        calls = []

        def fake_post(url, json=None, headers=None, timeout=None, stream=None, allow_redirects=None):
            calls.append(json['model'])
            if len(calls) == 1:
                return _fake_stream_response([], status_code=503, content_type='application/json')
            return _fake_stream_response([
                'data: {"choices":[{"delta":{"content":"Recovered on fallback"}}]}',
                'data: {"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":4,"total_tokens":8}}',
                'data: [DONE]',
            ])

        with mock.patch('chat.views.requests.post', side_effect=fake_post):
            resp = auth_client.post(
                f'/api/conversations/{convo.id}/messages/',
                {'content': 'Hello again', 'allow_fallback': True},
                format='json',
            )
            events = _parse_sse(resp)

        assert len(calls) == 2
        assert calls[0] == 'moonshotai/kimi-k3.1-pro'
        assert calls[1] != calls[0]
        fb_event = next(e['fallback'] for e in events if 'fallback' in e)
        assert fb_event['from_model_id'] == calls[0]
        assert fb_event['to_model_id'] == calls[1]
        done = next(e for e in events if e.get('done'))
        assert done['assistant_message']['model_id'] == calls[1]
        assert done['assistant_message']['response_meta']['fallback_from'] == calls[0]

        # Consumed quota for both attempts (not silently bypassed).
        usage = DailyAIUsage.objects.get(user=user, day=timezone.localdate())
        assert usage.chat_requests >= 2

    def test_admin_metrics_requires_staff_2fa_and_recent_auth_and_excludes_user_data(
        self, auth_client, user,
    ):
        # Regular user gets 403
        assert auth_client.get('/api/admin/model-metrics/').status_code == 403
        # X-Robots-Tag header is enforced on API routes
        assert auth_client.get('/api/models/')['X-Robots-Tag'] == 'noindex, nofollow'

        User = get_user_model()
        staff = User.objects.create_superuser('metrics_admin', 'm@example.com', 'StrongPass123!')
        TwoFactor.objects.create(user=staff, secret='JBSWY3DPEHPK3PXP', enabled=True)
        staff_client = APIClient()
        staff_client.force_login(staff)

        # Staff without recent step-up auth gets 403
        assert staff_client.get('/api/admin/model-metrics/').status_code == 403

        # Grant session recent auth + 2FA marker using real auth helpers
        from types import SimpleNamespace
        from chat.twofactor import mark_staff_2fa_verified

        session = staff_client.session
        dummy_req = SimpleNamespace(user=staff, session=session)
        mark_staff_2fa_verified(dummy_req, staff)
        mark_recent_auth(dummy_req)
        session.save()

        resp = staff_client.get('/api/admin/model-metrics/?days=30')
        assert resp.status_code == 200
        body = resp.json()
        assert body['schema_version'] == 1
        assert body['window_days'] == 30
        assert 'models' in body
        assert 'recent_availability_events' in body
        # No sensitive user text in export
        serialized = json.dumps(body)
        assert 'alice@example.com' not in serialized

    def test_cleanup_attachments_prunes_old_availability_events_and_metrics(self):
        model = AIModel.objects.get(model_id=DEFAULT_MODEL_ID)
        old_time = timezone.now() - timedelta(days=250)
        old_event = ModelAvailabilityEvent.objects.create(
            model=model,
            occurred_at=old_time,
            event_type=ModelAvailabilityEvent.EVENT_STATUS_CHANGE,
            previous_status='available',
            new_status='timeout',
            summary='Old event',
        )
        fresh_event = ModelAvailabilityEvent.objects.create(
            model=model,
            occurred_at=timezone.now(),
            event_type=ModelAvailabilityEvent.EVENT_RECOVERY,
            previous_status='timeout',
            new_status='available',
            summary='Fresh event',
        )
        old_day = timezone.localdate() - timedelta(days=500)
        ModelDailyMetric.objects.create(
            model_id=DEFAULT_MODEL_ID,
            day=old_day,
            request_count=3,
        )
        ModelDailyMetric.objects.create(
            model_id=DEFAULT_MODEL_ID,
            day=timezone.localdate(),
            request_count=1,
        )

        call_command('cleanup_attachments')

        assert not ModelAvailabilityEvent.objects.filter(pk=old_event.pk).exists()
        assert ModelAvailabilityEvent.objects.filter(pk=fresh_event.pk).exists()
        assert not ModelDailyMetric.objects.filter(day=old_day).exists()
        assert ModelDailyMetric.objects.filter(day=timezone.localdate()).exists()
