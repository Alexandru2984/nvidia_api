"""The release that is live before an upgrade must still work after the migrations.

It serves while they run, and it is the way back when the new release fails. Its models do
not know the new columns, so a required column without a default in the database would stop
every new conversation.
"""
from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase

# The newest migration of the release that is live. Move it forward after each publication.
LIVE_MIGRATION = ('chat', '0032_chatpreference_generation_defaults')


class PreviousReleaseTests(TestCase):
    def test_previous_models_can_write_to_the_new_schema(self):
        user = get_user_model().objects.create_user('previous-release', password='unused')
        live = MigrationExecutor(connection).loader.project_state(LIVE_MIGRATION).apps
        conversation = live.get_model('chat', 'Conversation').objects.create(
            user_id=user.pk, title='Before the upgrade', model_id='meta/llama-3.1-8b-instruct')
        message = live.get_model('chat', 'Message').objects.create(
            conversation_id=conversation.pk, role='user', content='Still here?')
        live.get_model('chat', 'ChatPreference').objects.create(user_id=user.pk, default_max_tokens=512)

        stored = user.conversations.get().messages.get()
        self.assertEqual(stored.pk, message.pk)
        self.assertEqual((stored.model_id, stored.reasoning_content, stored.response_meta), ('', '', {}))
