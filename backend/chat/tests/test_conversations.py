"""Tests for conversation CRUD, send_message streaming, ownership."""
from unittest.mock import MagicMock, patch

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, transaction
from django.utils import timezone

from chat.models import Attachment, Conversation, Message
from chat.models_catalog import DEFAULT_MODEL_ID, MODEL_IDS, VISION_MODEL_IDS
from chat.nvidia_client import SSE_MAX_LINE_BYTES
from chat.views import _stream_nvidia


def _consume_sse(response):
    """Drain a StreamingHttpResponse and return the decoded body."""
    return b''.join(response.streaming_content).decode()


def _sse_chunks(lines):
    return [b'\n'.join(lines) + (b'\n' if lines else b'')]


@pytest.mark.django_db
class TestConversationsList:
    def test_lists_only_own(self, auth_client, other_client, user, other_user):
        Conversation.objects.create(user=user, title='mine', model_id=DEFAULT_MODEL_ID)
        Conversation.objects.create(user=other_user, title='theirs', model_id=DEFAULT_MODEL_ID)
        r = auth_client.get('/api/conversations/?include_counts=1')
        assert r.status_code == 200
        titles = [c['title'] for c in r.json()['results']]
        assert titles == ['mine']
        assert r.json()['counts'] == {'active': 1, 'archived': 0}

    def test_filters_archived_and_reports_owner_scoped_counts(
        self, auth_client, user, other_user,
    ):
        active = Conversation.objects.create(user=user, title='active', model_id=DEFAULT_MODEL_ID)
        archived = Conversation.objects.create(
            user=user,
            title='archived',
            model_id=DEFAULT_MODEL_ID,
            archived_at=timezone.now(),
        )
        Conversation.objects.create(
            user=other_user,
            title='other archived',
            model_id=DEFAULT_MODEL_ID,
            archived_at=timezone.now(),
        )

        default_body = auth_client.get('/api/conversations/?include_counts=1').json()
        archived_body = auth_client.get(
            '/api/conversations/?view=archived&include_counts=1',
        ).json()
        all_body = auth_client.get('/api/conversations/?view=all&include_counts=1').json()

        assert [item['id'] for item in default_body['results']] == [active.id]
        assert [item['id'] for item in archived_body['results']] == [archived.id]
        assert {item['id'] for item in all_body['results']} == {active.id, archived.id}
        assert archived_body['counts'] == {'active': 1, 'archived': 1}

    def test_pinned_conversations_sort_first(self, auth_client, user):
        regular = Conversation.objects.create(user=user, title='newer', model_id=DEFAULT_MODEL_ID)
        pinned = Conversation.objects.create(
            user=user, title='pinned', model_id=DEFAULT_MODEL_ID, is_pinned=True,
        )
        Conversation.objects.filter(pk=regular.pk).update(updated_at=timezone.now())

        body = auth_client.get('/api/conversations/?include_counts=1').json()

        assert [item['id'] for item in body['results']] == [pinned.id, regular.id]
        assert body['results'][0]['is_pinned'] is True

    def test_rejects_invalid_view(self, auth_client):
        r = auth_client.get('/api/conversations/?view=trash')
        assert r.status_code == 400

    def test_legacy_list_shape_remains_available(self, auth_client, user):
        Conversation.objects.create(user=user, title='legacy', model_id=DEFAULT_MODEL_ID)

        body = auth_client.get('/api/conversations/').json()

        assert isinstance(body, list)
        assert [item['title'] for item in body] == ['legacy']

    def test_signed_cursor_paginates_without_duplicates(self, auth_client, user):
        created = [
            Conversation.objects.create(
                user=user,
                title=f'conversation {index}',
                model_id=DEFAULT_MODEL_ID,
                is_pinned=index == 0,
            )
            for index in range(5)
        ]
        expected = list(
            Conversation.objects.filter(user=user)
            .order_by('-is_pinned', '-updated_at', '-id')
            .values_list('id', flat=True)
        )
        assert created

        returned = []
        cursor = None
        while True:
            url = '/api/conversations/?include_counts=1&limit=2'
            if cursor:
                url += f'&cursor={cursor}'
            response = auth_client.get(url)
            assert response.status_code == 200
            body = response.json()
            returned.extend(item['id'] for item in body['results'])
            cursor = body['next_cursor']
            if cursor is None:
                break

        assert returned == expected
        assert len(returned) == len(set(returned)) == 5

    def test_cursor_is_bound_to_owner_view_and_search(
        self, auth_client, other_client, user, other_user,
    ):
        for owner in (user, other_user):
            Conversation.objects.create(user=owner, title='match one', model_id=DEFAULT_MODEL_ID)
            Conversation.objects.create(user=owner, title='match two', model_id=DEFAULT_MODEL_ID)
        first = auth_client.get(
            '/api/conversations/?include_counts=1&limit=1&q=match&view=active',
        ).json()
        cursor = first['next_cursor']
        assert cursor

        assert other_client.get(
            f'/api/conversations/?include_counts=1&limit=1&q=match&view=active&cursor={cursor}',
        ).status_code == 400
        assert auth_client.get(
            f'/api/conversations/?include_counts=1&limit=1&q=different&view=active&cursor={cursor}',
        ).status_code == 400
        assert auth_client.get(
            f'/api/conversations/?include_counts=1&limit=1&q=match&view=all&cursor={cursor}',
        ).status_code == 400

    def test_rejects_tampered_or_unbounded_pagination_input(self, auth_client, user):
        Conversation.objects.create(user=user, title='one', model_id=DEFAULT_MODEL_ID)
        Conversation.objects.create(user=user, title='two', model_id=DEFAULT_MODEL_ID)
        cursor = auth_client.get(
            '/api/conversations/?include_counts=1&limit=1',
        ).json()['next_cursor']

        assert auth_client.get(
            f'/api/conversations/?include_counts=1&limit=1&cursor={cursor}x',
        ).status_code == 400
        for limit in ('0', '51', 'many'):
            assert auth_client.get(
                f'/api/conversations/?include_counts=1&limit={limit}',
            ).status_code == 400
        assert auth_client.get(
            '/api/conversations/?include_counts=1&q=' + ('x' * 201),
        ).status_code == 400
        assert auth_client.get(
            f'/api/conversations/?cursor={cursor}',
        ).status_code == 400

    def test_legacy_response_is_bounded(self, auth_client, user):
        Conversation.objects.bulk_create([
            Conversation(user=user, title=f'legacy {index}', model_id=DEFAULT_MODEL_ID)
            for index in range(105)
        ])

        body = auth_client.get('/api/conversations/').json()

        assert isinstance(body, list)
        assert len(body) == 100


@pytest.mark.django_db
class TestConversationCreate:
    def test_create_with_default_model(self, auth_client):
        r = auth_client.post('/api/conversations/', {}, format='json')
        assert r.status_code == 201
        assert r.json()['model_id'] == DEFAULT_MODEL_ID

    def test_create_with_explicit_model(self, auth_client):
        m = next(iter(VISION_MODEL_IDS & MODEL_IDS))
        r = auth_client.post('/api/conversations/', {'model_id': m}, format='json')
        assert r.status_code == 201
        assert r.json()['model_id'] == m

    def test_create_uses_model_specific_generation_defaults(self, auth_client):
        model_id = 'nvidia/riva-translate-4b-instruct-v2'

        response = auth_client.post(
            '/api/conversations/', {'model_id': model_id}, format='json',
        )

        assert response.status_code == 201
        assert response.json()['temperature'] == 0.0
        assert response.json()['max_tokens'] == 512

    def test_create_rejects_unknown_model(self, auth_client):
        r = auth_client.post('/api/conversations/', {'model_id': 'fake/model'}, format='json')
        assert r.status_code == 400

    @patch('chat.views.unavailable_model_ids', return_value={DEFAULT_MODEL_ID})
    def test_default_falls_back_when_catalog_default_is_down(self, _unavailable, auth_client):
        r = auth_client.post('/api/conversations/', {}, format='json')
        assert r.status_code == 201
        assert r.json()['model_id'] != DEFAULT_MODEL_ID

    @patch('chat.views.unavailable_model_ids', return_value={DEFAULT_MODEL_ID})
    def test_explicit_unavailable_model_is_rejected(self, _unavailable, auth_client):
        r = auth_client.post('/api/conversations/', {'model_id': DEFAULT_MODEL_ID}, format='json')
        assert r.status_code == 409

    @patch('chat.views.unavailable_model_ids', return_value=set(MODEL_IDS))
    def test_create_fails_when_all_models_are_unavailable(self, _unavailable, auth_client):
        r = auth_client.post('/api/conversations/', {}, format='json')
        assert r.status_code == 503
        assert not Conversation.objects.exists()

    def test_create_truncates_long_title(self, auth_client):
        r = auth_client.post('/api/conversations/', {'title': 'x' * 500}, format='json')
        assert r.status_code == 201
        assert len(r.json()['title']) <= 200


@pytest.mark.django_db
class TestConversationDetail:
    def test_get_own_convo(self, auth_client, convo):
        r = auth_client.get(f'/api/conversations/{convo.id}/')
        assert r.status_code == 200
        assert r.json()['id'] == convo.id

    def test_get_other_users_convo_returns_404(self, auth_client, other_user):
        c = Conversation.objects.create(user=other_user, title='theirs', model_id=DEFAULT_MODEL_ID)
        r = auth_client.get(f'/api/conversations/{c.id}/')
        assert r.status_code == 404

    def test_patch_title(self, auth_client, convo):
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'title': 'renamed'}, format='json')
        assert r.status_code == 200
        convo.refresh_from_db()
        assert convo.title == 'renamed'

    def test_patch_model_id_persists(self, auth_client, convo):
        m = next(iter(VISION_MODEL_IDS & MODEL_IDS))
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'model_id': m}, format='json')
        assert r.status_code == 200
        convo.refresh_from_db()
        assert convo.model_id == m

    def test_patch_unknown_model_rejected(self, auth_client, convo):
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'model_id': 'fake/model'}, format='json')
        assert r.status_code == 400

    @patch('chat.views.unavailable_model_ids', return_value={DEFAULT_MODEL_ID})
    def test_patch_unavailable_model_rejected(self, _unavailable, auth_client, convo):
        replacement = next(model for model in MODEL_IDS if model != DEFAULT_MODEL_ID)
        convo.model_id = replacement
        convo.save(update_fields=['model_id'])
        r = auth_client.patch(
            f'/api/conversations/{convo.id}/', {'model_id': DEFAULT_MODEL_ID}, format='json',
        )
        assert r.status_code == 409
        convo.refresh_from_db()
        assert convo.model_id == replacement

    def test_delete(self, auth_client, convo):
        r = auth_client.delete(f'/api/conversations/{convo.id}/')
        assert r.status_code == 204
        assert not Conversation.objects.filter(pk=convo.id).exists()

    def test_cannot_delete_other_users(self, auth_client, other_user):
        c = Conversation.objects.create(user=other_user, title='theirs', model_id=DEFAULT_MODEL_ID)
        r = auth_client.delete(f'/api/conversations/{c.id}/')
        assert r.status_code == 404

    def test_pin_archive_and_restore(self, auth_client, convo):
        pinned = auth_client.patch(
            f'/api/conversations/{convo.id}/', {'is_pinned': True}, format='json',
        )
        assert pinned.status_code == 200
        assert pinned.json()['is_pinned'] is True

        archived = auth_client.patch(
            f'/api/conversations/{convo.id}/', {'archived': True}, format='json',
        )
        assert archived.status_code == 200
        assert archived.json()['archived_at'] is not None
        assert archived.json()['is_pinned'] is False

        restored = auth_client.patch(
            f'/api/conversations/{convo.id}/', {'archived': False}, format='json',
        )
        assert restored.status_code == 200
        assert restored.json()['archived_at'] is None

    @pytest.mark.parametrize('field,value', [
        ('is_pinned', 'true'),
        ('is_pinned', 1),
        ('is_pinned', None),
        ('archived', 'false'),
        ('archived', 0),
        ('archived', None),
    ])
    def test_pin_and_archive_require_json_booleans(self, auth_client, convo, field, value):
        r = auth_client.patch(
            f'/api/conversations/{convo.id}/', {field: value}, format='json',
        )
        assert r.status_code == 400

    def test_cannot_pin_archived_conversation(self, auth_client, convo):
        convo.archived_at = timezone.now()
        convo.save(update_fields=['archived_at'])

        r = auth_client.patch(
            f'/api/conversations/{convo.id}/', {'is_pinned': True}, format='json',
        )

        assert r.status_code == 409
        convo.refresh_from_db()
        assert convo.is_pinned is False

    def test_cannot_modify_other_users_archive_state(self, auth_client, other_user):
        other = Conversation.objects.create(
            user=other_user, title='theirs', model_id=DEFAULT_MODEL_ID,
        )

        r = auth_client.patch(
            f'/api/conversations/{other.id}/', {'archived': True}, format='json',
        )

        assert r.status_code == 404
        other.refresh_from_db()
        assert other.archived_at is None


@pytest.mark.django_db
class TestMessagePagination:
    def _messages(self, convo, count):
        return [
            Message.objects.create(
                conversation=convo,
                role='user' if index % 2 == 0 else 'assistant',
                content=f'message {index}',
            )
            for index in range(count)
        ]

    def test_detail_returns_latest_page_in_chronological_order(self, auth_client, convo):
        messages = self._messages(convo, 7)

        response = auth_client.get(
            f'/api/conversations/{convo.id}/?message_page=1&limit=3',
        )

        assert response.status_code == 200
        body = response.json()
        assert [item['id'] for item in body['messages']] == [item.id for item in messages[-3:]]
        assert body['message_page']['count'] == 7
        assert body['message_page']['older_cursor']

    def test_older_pages_are_disjoint_and_resource_bound(
        self, auth_client, other_client, convo, user, other_user,
    ):
        messages = self._messages(convo, 7)
        first = auth_client.get(
            f'/api/conversations/{convo.id}/?message_page=1&limit=3',
        ).json()
        cursor = first['message_page']['older_cursor']

        second = auth_client.get(
            f'/api/conversations/{convo.id}/messages/?limit=3&cursor={cursor}',
        )
        assert second.status_code == 200
        assert [item['id'] for item in second.json()['results']] == [
            item.id for item in messages[1:4]
        ]
        assert not ({item['id'] for item in first['messages']}
                    & {item['id'] for item in second.json()['results']})

        another = Conversation.objects.create(
            user=user, title='another', model_id=DEFAULT_MODEL_ID,
        )
        assert auth_client.get(
            f'/api/conversations/{another.id}/messages/?limit=3&cursor={cursor}',
        ).status_code == 400
        other = Conversation.objects.create(
            user=other_user, title='other', model_id=DEFAULT_MODEL_ID,
        )
        assert other_client.get(
            f'/api/conversations/{other.id}/messages/?limit=3&cursor={cursor}',
        ).status_code == 400
        assert auth_client.get(
            f'/api/conversations/{other.id}/messages/?limit=3&cursor={cursor}',
        ).status_code == 404

    def test_rejects_invalid_message_page_inputs(self, auth_client, convo):
        self._messages(convo, 3)
        cursor = auth_client.get(
            f'/api/conversations/{convo.id}/?message_page=1&limit=1',
        ).json()['message_page']['older_cursor']

        assert auth_client.get(
            f'/api/conversations/{convo.id}/messages/?limit=1&cursor={cursor}x',
        ).status_code == 400
        for limit in ('0', '101', 'many'):
            assert auth_client.get(
                f'/api/conversations/{convo.id}/messages/?limit={limit}',
            ).status_code == 400
        assert auth_client.get(
            f'/api/conversations/{convo.id}/?message_page=yes',
        ).status_code == 400

    def test_legacy_detail_is_bounded_to_latest_200(self, auth_client, convo):
        messages = self._messages(convo, 205)

        body = auth_client.get(f'/api/conversations/{convo.id}/').json()

        assert len(body['messages']) == 200
        assert [item['id'] for item in body['messages']] == [item.id for item in messages[-200:]]


def _stream_ok(*args, **kwargs):
    yield ('chunk', 'Hello')
    yield ('chunk', ' world')
    yield ('usage', {'total_tokens': 10})


def _stream_error(*args, **kwargs):
    yield ('error', 'NVIDIA exploded')


def _stream_empty(*args, **kwargs):
    return
    yield  # pragma: no cover  (make this a generator)


class TestNvidiaStreamParser:
    @pytest.fixture(autouse=True)
    def isolate_catalog(self):
        # These parser cases use a synthetic model and must not depend on the
        # database-backed catalog cache populated by earlier integration tests.
        with patch('chat.views.get_chat_model_spec', return_value=None):
            yield

    @patch('chat.views.requests.post')
    def test_decodes_byte_sse_and_requests_terminal_usage(self, mock_post):
        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': 'text/event-stream; charset=utf-8'}
        response.iter_content.return_value = _sse_chunks([
            b'data: {"choices":[{"delta":{"content":"hello"}}]}',
            b'data: {"choices":[],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}',
            b'data: [DONE]',
        ])
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', [{'role': 'user', 'content': 'hi'}]))

        assert events == [
            ('chunk', 'hello'),
            ('usage', {'prompt_tokens': 2, 'completion_tokens': 1, 'total_tokens': 3}),
        ]
        payload = mock_post.call_args.kwargs['json']
        assert payload['stream_options'] == {'include_usage': True}
        assert mock_post.call_args.kwargs['allow_redirects'] is False
        assert mock_post.call_args.kwargs['stream'] is True

    @pytest.mark.parametrize(('content_type', 'lines', 'expected_error'), [
        ('application/json', [], 'NVIDIA API returned an invalid stream. Try again later.'),
        (
            'text/event-stream',
            [b'data: {"error":{"message":"provider detail"}}', b'data: [DONE]'],
            'NVIDIA API stream failed. Try again later.',
        ),
        (
            'text/event-stream',
            [b'data: {"choices":[{"delta":{"content":"partial"}}]}'],
            'NVIDIA API stream ended unexpectedly. Try again later.',
        ),
    ])
    @patch('chat.views.requests.post')
    def test_rejects_invalid_error_or_incomplete_streams(
        self, mock_post, content_type, lines, expected_error,
    ):
        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': content_type}
        response.iter_content.return_value = _sse_chunks(lines)
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', [{'role': 'user', 'content': 'hi'}]))

        assert events[-1] == ('error', expected_error)
        assert 'provider detail' not in repr(events)

    @patch('chat.views.requests.post')
    def test_rejects_oversized_stream_line_before_json_parsing(
        self, mock_post, caplog,
    ):
        caplog.set_level('WARNING', logger='security')
        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': 'text/event-stream'}
        response.iter_content.return_value = [b'data: ' + b'x' * (SSE_MAX_LINE_BYTES + 1)]
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', []))

        assert events == [('error', 'NVIDIA API returned an invalid stream. Try again later.')]
        assert 'event=provider_protocol_rejected kind=chat reason=bounds_or_shape' in caplog.text

    @pytest.mark.parametrize('payload', [
        b'{"choices":[],"choices":[]}',
        b'{"choices":[],"usage":{"total_tokens":NaN}}',
        b'{"choices":[],"metadata":1e9999}',
        b'{"choices":[{"delta":{"content":"\\ud800"}}]}',
        b'not-json',
    ])
    @patch('chat.views.requests.post')
    def test_rejects_noncanonical_json_events(
        self, mock_post, caplog, payload,
    ):
        caplog.set_level('WARNING', logger='security')
        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': 'text/event-stream'}
        response.iter_content.return_value = _sse_chunks([
            b'data: ' + payload,
            b'data: [DONE]',
        ])
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', []))

        assert events == [('error', 'NVIDIA API returned an invalid stream. Try again later.')]
        assert 'event=provider_protocol_rejected kind=chat reason=bounds_or_shape' in caplog.text

    @patch('chat.views.requests.post')
    def test_rejects_provider_json_node_exhaustion(self, mock_post, caplog):
        caplog.set_level('WARNING', logger='security')
        payload = b'{"choices":[],"metadata":[' + (b'0,' * 100_000) + b'0]}'
        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': 'text/event-stream'}
        response.iter_content.return_value = _sse_chunks([
            b'data: ' + payload,
            b'data: [DONE]',
        ])
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', []))

        assert events == [('error', 'NVIDIA API returned an invalid stream. Try again later.')]
        assert 'event=provider_protocol_rejected kind=chat reason=bounds_or_shape' in caplog.text

    @patch('chat.views.requests.post')
    def test_provider_redirect_is_not_followed_and_is_security_logged(
        self, mock_post, caplog,
    ):
        caplog.set_level('WARNING', logger='security')
        response = MagicMock(status_code=307)
        response.headers = {'Location': 'https://attacker.invalid/'}
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', []))

        assert events == [('error', 'NVIDIA API returned an invalid stream. Try again later.')]
        assert 'event=provider_protocol_rejected kind=chat reason=redirect' in caplog.text

    @pytest.mark.parametrize('event', [
        {'choices': {'delta': {'content': 'wrong container'}}},
        {'choices': ['wrong choice']},
        {'choices': [{'delta': 'wrong delta'}]},
        {'choices': [{'delta': []}]},
        {'choices': [{'delta': {'content': {'not': 'text'}}}]},
        {'choices': [], 'usage': 'not an object'},
    ])
    @patch('chat.views.requests.post')
    def test_rejects_malformed_stream_shapes(self, mock_post, event):
        import json

        response = MagicMock(status_code=200)
        response.headers = {'Content-Type': 'text/event-stream'}
        response.iter_content.return_value = _sse_chunks([
            b'data: ' + json.dumps(event).encode(),
            b'data: [DONE]',
        ])
        mock_post.return_value.__enter__.return_value = response

        events = list(_stream_nvidia('test/model', []))

        assert events == [('error', 'NVIDIA API returned an invalid stream. Try again later.')]

    @patch('chat.views.requests.post')
    def test_rejected_request_emits_zero_usage_to_release_reservation(self, mock_post):
        response = MagicMock(status_code=410)
        mock_post.return_value.__enter__.return_value = response
        assert list(_stream_nvidia('retired/model', [])) == [
            ('usage', {'prompt_tokens': 0, 'completion_tokens': 0, 'total_tokens': 0}),
            ('error', 'NVIDIA API error (410). Try again later.'),
        ]

    @patch('chat.views._stream_nvidia')
    def test_successful_stream_reconciles_token_reservation(
        self, mock_stream, auth_client, convo, user, settings,
    ):
        settings.AI_CHAT_TOKEN_RESERVATION = 100
        settings.AI_USER_DAILY_TOKEN_LIMIT = 10_000
        settings.AI_GLOBAL_DAILY_TOKEN_LIMIT = 20_000
        mock_stream.return_value = iter([
            ('chunk', 'ok'),
            ('usage', {'prompt_tokens': 8, 'completion_tokens': 2, 'total_tokens': 10}),
        ])

        response = auth_client.post(
            f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json',
        )
        _consume_sse(response)

        usage = user.daily_ai_usage.get(day=timezone.localdate())
        assert (usage.prompt_tokens, usage.completion_tokens, usage.reserved_tokens) == (8, 2, 0)


@pytest.mark.django_db
class TestSendMessage:
    @patch('chat.views._stream_nvidia', side_effect=_stream_ok)
    def test_happy_path_creates_user_and_assistant_messages(self, mock_stream, auth_client, convo):
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json')
        assert r.status_code == 200
        body = _consume_sse(r)
        assert 'Hello' in body
        assert 'world' in body
        assert convo.messages.count() == 2
        assert convo.messages.get(role='assistant').content == 'Hello world'

    @patch('chat.views._stream_nvidia', side_effect=_stream_ok)
    def test_first_message_sets_title(self, mock_stream, auth_client, convo):
        # New convo title is 'Test convo' (set in fixture). Reset to 'New Chat' so the rename triggers.
        convo.title = 'New Chat'
        convo.save()
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'How big is the moon?'}, format='json')
        _consume_sse(r)
        convo.refresh_from_db()
        assert convo.title == 'How big is the moon?'

    @patch('chat.views._stream_nvidia', side_effect=_stream_error)
    def test_api_error_rolls_back_user_message(self, mock_stream, auth_client, convo):
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json')
        _consume_sse(r)
        # Both user and (never-created) assistant message should be absent.
        assert convo.messages.count() == 0

    @patch('chat.views._stream_nvidia', side_effect=_stream_empty)
    def test_empty_response_rolls_back(self, mock_stream, auth_client, convo):
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json')
        _consume_sse(r)
        assert convo.messages.count() == 0

    def test_empty_content_no_attachments_400(self, auth_client, convo):
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': ''}, format='json')
        assert r.status_code == 400

    def test_message_too_long_400(self, auth_client, convo, settings):
        settings.CHAT_MAX_MESSAGE_CHARS = 50
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'x' * 100}, format='json')
        assert r.status_code == 400

    def test_too_many_attachments_400(self, auth_client, convo, settings):
        settings.CHAT_MAX_ATTACHMENTS_PER_MESSAGE = 2
        r = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': [1, 2, 3]},
            format='json',
        )
        assert r.status_code == 400

    def test_combined_attachment_size_is_bounded(self, auth_client, convo, user, settings):
        settings.CHAT_MAX_ATTACHMENT_BYTES_PER_MESSAGE = 10
        att = Attachment.objects.create(user=user, file=SimpleUploadedFile('x.txt', b'01234567890'),
            original_name='x.txt', mime_type='text/plain', size=11, kind='document')
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': [att.id]}, format='json')
        assert r.status_code == 400

    def test_combined_document_context_is_bounded(self, auth_client, convo, user, settings):
        settings.CHAT_MAX_DOCUMENT_CHARS_PER_MESSAGE = 10
        att = Attachment.objects.create(user=user, file=SimpleUploadedFile('x.txt', b'x'),
            original_name='x.txt', mime_type='text/plain', size=1, kind='document', extracted_text='x' * 11)
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': [att.id]}, format='json')
        assert r.status_code == 400

    def test_invalid_attachment_ids_400(self, auth_client, convo):
        r = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': [99999]},
            format='json',
        )
        assert r.status_code == 400

    @pytest.mark.parametrize('attachment_ids', [
        [True], [0], [1 << 63], {'id': 1}, '1',
    ])
    def test_attachment_ids_require_bounded_integer_list(
        self, auth_client, convo, attachment_ids,
    ):
        response = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': attachment_ids},
            format='json',
        )

        assert response.status_code == 400
        assert not convo.messages.exists()

    def test_cannot_use_other_users_attachment(self, auth_client, other_client, convo):
        # other user uploads
        r = other_client.post(
            '/api/attachments/upload/',
            {'file': SimpleUploadedFile('x.txt', b'test', content_type='text/plain')},
            format='multipart',
        )
        att_id = r.json()['id']
        # we try to send it from our convo
        r2 = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'attachment_ids': [att_id]},
            format='json',
        )
        assert r2.status_code == 400

    def test_cannot_send_to_other_users_convo(self, auth_client, other_user):
        c = Conversation.objects.create(user=other_user, title='theirs', model_id=DEFAULT_MODEL_ID)
        r = auth_client.post(f'/api/conversations/{c.id}/messages/', {'content': 'hi'}, format='json')
        assert r.status_code == 404

    @patch('chat.views.unavailable_model_ids', return_value={DEFAULT_MODEL_ID})
    def test_unavailable_model_blocks_before_budget_or_message_write(
        self, _unavailable, auth_client, convo, user,
    ):
        r = auth_client.post(
            f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json',
        )
        assert r.status_code == 409
        assert not Message.objects.filter(conversation=convo).exists()
        assert not user.daily_ai_usage.exists()

    def test_image_on_non_vision_model_400(self, auth_client, user, convo):
        # convo is on a non-vision default model. Upload image, attach, expect 400.
        png = bytes.fromhex('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489')
        r = auth_client.post(
            '/api/attachments/upload/',
            {'file': SimpleUploadedFile('a.png', png, content_type='image/png')},
            format='multipart',
        )
        att_id = r.json()['id']
        r2 = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'look', 'attachment_ids': [att_id]},
            format='json',
        )
        assert r2.status_code == 400

    @patch('chat.views._stream_nvidia', side_effect=_stream_ok)
    def test_model_override_persists_on_convo(self, mock_stream, auth_client, convo):
        # convo currently uses DEFAULT_MODEL_ID; override to a vision model
        m = next(iter(VISION_MODEL_IDS & MODEL_IDS))
        r = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {'content': 'hi', 'model_id': m},
            format='json',
        )
        _consume_sse(r)
        convo.refresh_from_db()
        assert convo.model_id == m

    @patch('chat.views._stream_nvidia')
    def test_history_truncated_by_char_budget(self, mock_stream, auth_client, convo, settings):
        # 5 prior messages, big enough to blow the budget.
        for i in range(5):
            Message.objects.create(conversation=convo, role='user', content=f'old-{i} ' + ('z' * 1000))
        mock_stream.side_effect = _stream_ok
        settings.CHAT_HISTORY_MAX_CHARS = 1500
        r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'new'}, format='json')
        _consume_sse(r)
        # _stream_nvidia is called with (model_id, history). History should be ≤ 3 messages
        # (newest few that fit in 1500 chars).
        sent_history = mock_stream.call_args[0][1]
        assert len(sent_history) <= 3
        # The newest message must be present.
        assert sent_history[-1]['content'].startswith('new') or sent_history[-1]['content'] == 'new'


@pytest.mark.django_db
class TestHealth:
    def test_health_no_auth(self, client):
        r = client.get('/api/health/')
        assert r.status_code == 200
        assert r.json()['status'] == 'ok'


@pytest.mark.django_db
class TestModelsList:
    def test_lists_models_authenticated(self, auth_client):
        r = auth_client.get('/api/models/')
        assert r.status_code == 200
        body = r.json()
        assert 'models' in body
        assert 'default' in body
        assert body['default'] == DEFAULT_MODEL_ID

    @patch('chat.views.unavailable_model_ids', return_value=set(MODEL_IDS))
    def test_all_models_unavailable_has_no_default(self, _unavailable, auth_client):
        r = auth_client.get('/api/models/')
        assert r.status_code == 200
        assert r.json()['models'] == []
        assert r.json()['default'] is None

    def test_unauthenticated_blocked(self, client):
        r = client.get('/api/models/')
        assert r.status_code in (401, 403)


@pytest.mark.django_db
class TestConversationSearch:
    def _mk(self, user, title, msg=None):
        c = Conversation.objects.create(user=user, title=title, model_id=DEFAULT_MODEL_ID)
        if msg:
            Message.objects.create(conversation=c, role='user', content=msg)
        return c

    def test_search_by_title(self, auth_client, user):
        self._mk(user, 'Django tips')
        self._mk(user, 'Cooking pasta')
        r = auth_client.get('/api/conversations/?q=django&include_counts=1')
        assert [c['title'] for c in r.json()['results']] == ['Django tips']

    def test_search_by_message_content(self, auth_client, user):
        self._mk(user, 'Untitled A', msg='how do I use gunicorn workers?')
        self._mk(user, 'Untitled B', msg='banana bread recipe')
        r = auth_client.get('/api/conversations/?q=gunicorn&include_counts=1')
        assert [c['title'] for c in r.json()['results']] == ['Untitled A']

    def test_search_does_not_leak_other_users(self, auth_client, user, other_user):
        self._mk(other_user, 'Secret gunicorn talk', msg='gunicorn secrets')
        r = auth_client.get('/api/conversations/?q=gunicorn&include_counts=1')
        assert r.json()['results'] == []

    def test_search_no_duplicates_when_title_and_content_match(self, auth_client, user):
        self._mk(user, 'gunicorn', msg='more gunicorn text')
        r = auth_client.get('/api/conversations/?q=gunicorn&include_counts=1')
        assert len(r.json()['results']) == 1

    def test_empty_q_returns_all(self, auth_client, user):
        self._mk(user, 'One')
        self._mk(user, 'Two')
        r = auth_client.get('/api/conversations/?q=&include_counts=1')
        assert len(r.json()['results']) == 2

    def test_search_stays_within_selected_view(self, auth_client, user):
        self._mk(user, 'active match')
        archived = self._mk(user, 'archived match')
        archived.archived_at = timezone.now()
        archived.save(update_fields=['archived_at'])

        active_results = auth_client.get(
            '/api/conversations/?q=match&include_counts=1',
        ).json()['results']
        archived_results = auth_client.get(
            '/api/conversations/?q=match&view=archived&include_counts=1',
        ).json()['results']

        assert [item['title'] for item in active_results] == ['active match']
        assert [item['title'] for item in archived_results] == ['archived match']


@pytest.mark.django_db
class TestConversationGenSettings:
    def test_patch_sets_all_fields(self, auth_client, convo):
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'system_prompt': '  You are terse.  ',
            'temperature': 1.0,
            'max_tokens': 2048,
        }, format='json')
        assert r.status_code == 200, r.content
        body = r.json()
        assert body['system_prompt'] == 'You are terse.'
        assert body['temperature'] == 1.0
        assert body['max_tokens'] == 2048

    def test_temperature_out_of_range_400(self, auth_client, convo):
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'temperature': 1.1}, format='json')
        assert r.status_code == 400
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'temperature': 'hot'}, format='json')
        assert r.status_code == 400
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'temperature': True}, format='json')
        assert r.status_code == 400

    def test_max_tokens_out_of_range_400(self, auth_client, convo):
        assert auth_client.patch(f'/api/conversations/{convo.id}/', {'max_tokens': 10}, format='json').status_code == 400
        assert auth_client.patch(f'/api/conversations/{convo.id}/', {'max_tokens': 999999}, format='json').status_code == 400
        assert auth_client.patch(f'/api/conversations/{convo.id}/', {'max_tokens': 128.5}, format='json').status_code == 400
        assert auth_client.patch(f'/api/conversations/{convo.id}/', {'max_tokens': True}, format='json').status_code == 400

    def test_model_specific_token_limit_is_enforced(self, auth_client, convo):
        model_id = 'nvidia/riva-translate-4b-instruct-v2'

        rejected = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'model_id': model_id, 'max_tokens': 4097,
        }, format='json')
        accepted = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'model_id': model_id, 'max_tokens': 4096,
        }, format='json')

        assert rejected.status_code == 400
        assert accepted.status_code == 200
        assert accepted.json()['max_tokens'] == 4096

    def test_model_switch_clamps_an_incompatible_saved_limit(self, auth_client, convo):
        convo.max_tokens = 8192
        convo.save(update_fields=['max_tokens'])

        response = auth_client.patch(f'/api/conversations/{convo.id}/', {
            'model_id': 'nvidia/riva-translate-4b-instruct-v2',
        }, format='json')

        assert response.status_code == 200
        assert response.json()['max_tokens'] == 4096
        convo.refresh_from_db()
        assert convo.max_tokens == 4096

    def test_database_rejects_generation_values_outside_global_contract(self, convo):
        with pytest.raises(IntegrityError), transaction.atomic():
            Conversation.objects.filter(pk=convo.pk).update(temperature=1.1)
        with pytest.raises(IntegrityError), transaction.atomic():
            Conversation.objects.filter(pk=convo.pk).update(max_tokens=8193)

        Conversation.objects.filter(pk=convo.pk).update(
            model_id='nvidia/riva-translate-4b-instruct-v2', max_tokens=4096,
        )
        with pytest.raises(IntegrityError), transaction.atomic():
            Conversation.objects.filter(pk=convo.pk).update(max_tokens=4097)

    def test_system_prompt_too_long_400(self, auth_client, convo):
        r = auth_client.patch(f'/api/conversations/{convo.id}/', {'system_prompt': 'x' * 4001}, format='json')
        assert r.status_code == 400

    def test_system_prompt_and_params_reach_nvidia(self, auth_client, convo):
        convo.system_prompt = 'You are terse.'
        convo.temperature = 0.2
        convo.max_tokens = 512
        convo.save()
        captured = {}

        def spy(model_id, messages, **kw):
            captured['messages'] = messages
            captured['kw'] = kw
            yield ('chunk', 'ok')

        with patch('chat.views._stream_nvidia', side_effect=spy):
            r = auth_client.post(f'/api/conversations/{convo.id}/messages/', {'content': 'hi'}, format='json')
            _consume_sse(r)
        assert captured['messages'][0] == {'role': 'system', 'content': 'You are terse.'}
        assert captured['kw'] == {'max_tokens': 512, 'temperature': 0.2}

    def test_regenerate_uses_system_prompt(self, auth_client, convo):
        convo.system_prompt = 'Speak like a pirate.'
        convo.save()
        u = Message.objects.create(conversation=convo, role='user', content='hi')
        Message.objects.create(conversation=convo, role='assistant', content='hello')
        captured = {}

        def spy(model_id, messages, **kw):
            captured['messages'] = messages
            yield ('chunk', 'arr')

        with patch('chat.views._stream_nvidia', side_effect=spy):
            r = auth_client.post(f'/api/messages/{u.id}/regenerate/')
            _consume_sse(r)
        assert captured['messages'][0]['role'] == 'system'

    @patch('chat.views._stream_nvidia')
    def test_regenerate_rejects_a_model_removed_from_the_catalog(
        self, mock_stream, auth_client, convo,
    ):
        convo.model_id = 'retired/model'
        convo.save(update_fields=['model_id'])
        user_message = Message.objects.create(
            conversation=convo, role='user', content='hi',
        )

        response = auth_client.post(f'/api/messages/{user_message.id}/regenerate/')

        assert response.status_code == 409
        mock_stream.assert_not_called()

    @patch('chat.views._stream_nvidia', side_effect=_stream_ok)
    def test_message_model_override_clamps_saved_generation_limit(
        self, mock_stream, auth_client, convo,
    ):
        convo.max_tokens = 8192
        convo.save(update_fields=['max_tokens'])

        response = auth_client.post(
            f'/api/conversations/{convo.id}/messages/',
            {
                'content': 'translate hello',
                'model_id': 'nvidia/riva-translate-4b-instruct-v2',
            },
            format='json',
        )
        _consume_sse(response)

        assert mock_stream.call_args.kwargs['max_tokens'] == 4096
        convo.refresh_from_db()
        assert convo.max_tokens == 4096
