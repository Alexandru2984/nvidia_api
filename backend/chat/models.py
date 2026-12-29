import secrets

from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.postgres.indexes import GinIndex
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.signals import pre_delete
from django.dispatch import receiver

from .generation import (
    ALLOWED_REASONING_EFFORTS,
    ALLOWED_REASONING_MODES,
    MAX_TOKENS_MAX,
    MAX_TOKENS_MIN,
    TEMPERATURE_MAX,
    TEMPERATURE_MIN,
    TOP_P_MAX,
    TOP_P_MIN,
)
from .providers import (
    ALLOWED_IMAGE_CONTRACTS,
    HARD_IMAGE_MAX_DIM,
    HARD_IMAGE_MAX_PIXELS,
    HARD_IMAGE_MAX_STEPS,
    HARD_IMAGE_MIN_DIM,
    is_valid_model_id,
)


class EmailVerification(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='email_verification',
        on_delete=models.CASCADE,
    )
    code_hash = models.CharField(max_length=128)
    sent_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    attempts = models.PositiveIntegerField(default=0)

    def __str__(self):
        return f'EmailVerification(user={self.user_id}, expires={self.expires_at:%Y-%m-%d %H:%M})'


class PasswordReset(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='password_reset',
        on_delete=models.CASCADE,
    )
    code_hash = models.CharField(max_length=128)
    sent_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    attempts = models.PositiveIntegerField(default=0)

    def __str__(self):
        return f'PasswordReset(user={self.user_id}, expires={self.expires_at:%Y-%m-%d %H:%M})'


class RegistrationInvite(models.Model):
    """One-time registration capability; the plaintext code is never stored."""
    code_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True, db_index=True)
    used_by = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='registration_invite',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )

    def __str__(self):
        state = 'used' if self.used_at else 'unused'
        return f'RegistrationInvite(id={self.pk}, {state}, expires={self.expires_at:%Y-%m-%d %H:%M})'


class TwoFactor(models.Model):
    """Per-user TOTP setup with encrypted secrets and HMAC-hashed recovery codes."""
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='two_factor',
        on_delete=models.CASCADE,
    )
    # Versioned Fernet envelope; the root key is independent of SECRET_KEY.
    # Explicitly enabled legacy rows are rewrapped after a successful TOTP use.
    secret = models.CharField(max_length=256)
    enabled = models.BooleanField(default=False)
    # Versioned key-id envelopes containing HMAC-SHA256 digests.
    recovery_codes = models.JSONField(default=list)
    enrolled_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    # Replay protection: highest TOTP step (epoch//30) we've already accepted.
    last_totp_step = models.BigIntegerField(default=0)
    # Brute-force lockout
    failed_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AuthenticatedSession(models.Model):
    """Indexed, non-secret metadata for one authenticated Django session."""

    session = models.OneToOneField(
        'sessions.Session',
        related_name='chat_authentication',
        on_delete=models.CASCADE,
        primary_key=True,
        db_column='session_key',
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='authenticated_sessions',
        on_delete=models.CASCADE,
    )
    handle = models.CharField(max_length=64, unique=True, editable=False)
    user_agent = models.CharField(max_length=300, blank=True, default='')
    ip_address = models.CharField(max_length=45, blank=True, default='')
    login_at = models.DateTimeField()
    absolute_expires_at = models.DateTimeField(db_index=True)

    class Meta:
        indexes = [
            models.Index(
                fields=['user', '-login_at'],
                name='chat_session_owner_login_idx',
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(absolute_expires_at__gte=models.F('login_at')),
                name='chat_session_absolute_after_login',
            ),
        ]

    def __str__(self):
        return f'AuthenticatedSession(user={self.user_id}, login={self.login_at:%Y-%m-%d %H:%M})'


class ProviderDisclosureAcceptance(models.Model):
    """Versioned evidence that a user saw the external-provider disclosure."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='provider_disclosure_acceptance',
        on_delete=models.CASCADE,
        primary_key=True,
    )
    version = models.PositiveSmallIntegerField()
    accepted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(version__gte=1),
                name='chat_provider_disclosure_version_positive',
            ),
        ]

    def __str__(self):
        return f'ProviderDisclosureAcceptance(user={self.user_id}, version={self.version})'


class ChatStorageGate(models.Model):
    """Singleton admission lock for saved messages, files and upload attempts."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(id=1),
                name='chat_storage_gate_singleton',
            ),
        ]

    def __str__(self):
        return 'ChatStorageGate(singleton)'


class ChatHistoryRetention(models.Model):
    """Owner-selected lifecycle for inactive archived conversations."""

    KEEP_FOREVER = 0
    DELETE_DAYS = (30, 90, 180, 365)
    DAY_CHOICES = [
        (KEEP_FOREVER, 'Keep until I delete'),
        (30, 'Delete after 30 days'),
        (90, 'Delete after 90 days'),
        (180, 'Delete after 180 days'),
        (365, 'Delete after 365 days'),
    ]

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='chat_history_retention',
        on_delete=models.CASCADE,
        primary_key=True,
    )
    archived_days = models.PositiveSmallIntegerField(
        choices=DAY_CHOICES,
        default=KEEP_FOREVER,
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(archived_days__in=[0, 30, 90, 180, 365]),
                name='chat_history_retention_days_valid',
            ),
        ]

    def __str__(self):
        return f'ChatHistoryRetention(user={self.user_id}, days={self.archived_days})'


class ChatPreference(models.Model):
    """Owner-selected chat defaults; an absent row means service defaults."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='chat_preference',
        on_delete=models.CASCADE,
        primary_key=True,
    )
    default_model_id = models.CharField(max_length=120, null=True, blank=True)
    default_temperature = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(TEMPERATURE_MIN), MaxValueValidator(TEMPERATURE_MAX)],
    )
    default_max_tokens = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(MAX_TOKENS_MIN), MaxValueValidator(MAX_TOKENS_MAX)],
    )
    default_top_p = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(TOP_P_MIN), MaxValueValidator(TOP_P_MAX)],
    )
    fallback_enabled = models.BooleanField(default=False, db_default=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(default_temperature__isnull=True)
                | (
                    models.Q(default_temperature__gte=TEMPERATURE_MIN)
                    & models.Q(default_temperature__lte=TEMPERATURE_MAX)
                ),
                name='chat_pref_temperature_range',
            ),
            models.CheckConstraint(
                condition=models.Q(default_max_tokens__isnull=True)
                | (
                    models.Q(default_max_tokens__gte=MAX_TOKENS_MIN)
                    & models.Q(default_max_tokens__lte=MAX_TOKENS_MAX)
                ),
                name='chat_pref_max_tokens_range',
            ),
            models.CheckConstraint(
                condition=models.Q(default_top_p__isnull=True)
                | (
                    models.Q(default_top_p__gte=TOP_P_MIN)
                    & models.Q(default_top_p__lte=TOP_P_MAX)
                ),
                name='chat_pref_top_p_range',
            ),
        ]

    def __str__(self):
        return f'ChatPreference(user={self.user_id}, model={self.default_model_id})'


class AccountDeletionRequest(models.Model):
    """Owner-requested, cancelable deadline for complete live-account deletion."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='account_deletion_request',
        on_delete=models.CASCADE,
        primary_key=True,
    )
    requested_at = models.DateTimeField(auto_now_add=True)
    execute_after = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(execute_after__gte=models.F('requested_at')),
                name='chat_account_deletion_after_request',
            ),
        ]

    def __str__(self):
        return f'AccountDeletionRequest(user={self.user_id}, after={self.execute_after})'


class Conversation(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='conversations',
        on_delete=models.CASCADE,
    )
    title = models.CharField(max_length=200, default='New Chat')
    model_id = models.CharField(max_length=120)
    # Per-conversation generation settings, editable from the UI.
    system_prompt = models.TextField(blank=True, default='')
    temperature = models.FloatField(
        default=0.7,
        validators=[MinValueValidator(TEMPERATURE_MIN), MaxValueValidator(TEMPERATURE_MAX)],
    )
    max_tokens = models.PositiveIntegerField(
        default=1024,
        validators=[MinValueValidator(MAX_TOKENS_MIN), MaxValueValidator(MAX_TOKENS_MAX)],
    )
    top_p = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(TOP_P_MIN), MaxValueValidator(TOP_P_MAX)],
    )
    reasoning_effort = models.CharField(max_length=16, blank=True, default='', db_default='')
    reasoning_enabled = models.BooleanField(null=True, blank=True)
    is_pinned = models.BooleanField(default=False)
    archived_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-is_pinned', '-updated_at']
        indexes = [
            models.Index(
                fields=['user', 'archived_at', '-is_pinned', '-updated_at'],
                name='chat_convo_owner_view_idx',
            ),
            GinIndex(
                fields=['title'],
                name='chat_convo_title_trgm',
                opclasses=['gin_trgm_ops'],
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(temperature__gte=TEMPERATURE_MIN)
                & models.Q(temperature__lte=TEMPERATURE_MAX),
                name='chat_convo_temperature_range',
            ),
            models.CheckConstraint(
                condition=models.Q(max_tokens__gte=MAX_TOKENS_MIN)
                & models.Q(max_tokens__lte=MAX_TOKENS_MAX),
                name='chat_convo_max_tokens_range',
            ),
            models.CheckConstraint(
                condition=~models.Q(model_id='nvidia/riva-translate-4b-instruct-v2')
                | models.Q(max_tokens__lte=4096),
                name='chat_convo_riva_token_limit',
            ),
            models.CheckConstraint(
                condition=models.Q(top_p__isnull=True)
                | (models.Q(top_p__gte=TOP_P_MIN) & models.Q(top_p__lte=TOP_P_MAX)),
                name='chat_convo_top_p_range',
            ),
            models.CheckConstraint(
                condition=models.Q(reasoning_effort__in=['', 'low', 'medium', 'high']),
                name='chat_convo_reasoning_effort_valid',
            ),
        ]

    def __str__(self):
        return f'{self.title} ({self.model_id})'


class GenerationRequest(models.Model):
    """Durable idempotency and outcome record for one provider generation."""

    OPERATION_SEND = 'send'
    OPERATION_REGENERATE = 'regenerate'
    OPERATION_CHOICES = [
        (OPERATION_SEND, 'Send'),
        (OPERATION_REGENERATE, 'Regenerate'),
    ]

    STATE_QUEUED = 'queued'
    STATE_STREAMING = 'streaming'
    STATE_COMPLETED = 'completed'
    STATE_CANCELED = 'canceled'
    STATE_FAILED = 'failed'
    STATE_INTERRUPTED = 'interrupted'
    STATE_CHOICES = [
        (STATE_QUEUED, 'Queued'),
        (STATE_STREAMING, 'Streaming'),
        (STATE_COMPLETED, 'Completed'),
        (STATE_CANCELED, 'Canceled'),
        (STATE_FAILED, 'Failed'),
        (STATE_INTERRUPTED, 'Interrupted'),
    ]
    ACTIVE_STATES = (STATE_QUEUED, STATE_STREAMING)
    REPLAYABLE_STATES = (STATE_COMPLETED, STATE_CANCELED)
    TERMINAL_STATES = (
        STATE_COMPLETED,
        STATE_CANCELED,
        STATE_FAILED,
        STATE_INTERRUPTED,
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='generation_requests',
        on_delete=models.CASCADE,
    )
    conversation = models.ForeignKey(
        Conversation,
        related_name='generation_requests',
        on_delete=models.CASCADE,
    )
    idempotency_key = models.UUIDField(editable=False)
    operation = models.CharField(max_length=12, choices=OPERATION_CHOICES)
    # HMAC-SHA256 of the normalized request. Prompt text is not duplicated here.
    request_fingerprint = models.CharField(max_length=64, editable=False)
    # Kept as an integer because regeneration may legitimately delete its target.
    target_message_id = models.PositiveBigIntegerField(null=True, blank=True)
    state = models.CharField(max_length=12, choices=STATE_CHOICES, default=STATE_QUEUED)
    user_message = models.ForeignKey(
        'Message',
        related_name='+',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    assistant_message = models.ForeignKey(
        'Message',
        related_name='+',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    outcome_code = models.CharField(max_length=64, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'idempotency_key'],
                name='chat_generation_request_user_key_unique',
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(operation='send', target_message_id__isnull=True)
                    | models.Q(operation='regenerate', target_message_id__isnull=False)
                ),
                name='chat_generation_request_target_shape',
            ),
            models.CheckConstraint(
                condition=models.Q(state__in=[
                    'queued',
                    'streaming',
                    'completed',
                    'canceled',
                    'failed',
                    'interrupted',
                ]),
                name='chat_generation_request_state_valid',
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(
                        state__in=['queued', 'streaming'],
                        completed_at__isnull=True,
                    )
                    | models.Q(
                        state__in=['completed', 'canceled', 'failed', 'interrupted'],
                        completed_at__isnull=False,
                    )
                ),
                name='chat_generation_request_completion_shape',
            ),
        ]
        indexes = [
            models.Index(
                fields=['conversation', '-created_at'],
                name='chat_genreq_convo_created_idx',
            ),
            models.Index(
                fields=['state', 'updated_at'],
                name='chat_genreq_state_updated_idx',
            ),
        ]

    def __str__(self):
        return f'GenerationRequest(id={self.pk}, operation={self.operation}, state={self.state})'


class ConversationGenerationLease(models.Model):
    """Cross-worker exclusion for one streamed generation per conversation."""

    conversation = models.OneToOneField(
        Conversation,
        related_name='generation_lease',
        on_delete=models.CASCADE,
        primary_key=True,
    )
    token = models.UUIDField(editable=False)
    generation_request = models.OneToOneField(
        GenerationRequest,
        related_name='lease',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    reserved_messages = models.PositiveSmallIntegerField(default=0)
    reserved_bytes = models.PositiveBigIntegerField(default=0)
    acquired_at = models.DateTimeField(auto_now=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(reserved_messages__lte=2),
                name='chat_generation_reserved_messages_range',
            ),
        ]

    def __str__(self):
        return f'ConversationGenerationLease(conversation={self.conversation_id})'


class DailyAIUsage(models.Model):
    """Durable per-user provider budget for one UTC day."""
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='daily_ai_usage',
        on_delete=models.CASCADE,
    )
    day = models.DateField()
    chat_requests = models.PositiveIntegerField(default=0)
    image_requests = models.PositiveIntegerField(default=0)
    prompt_characters = models.PositiveBigIntegerField(default=0)
    prompt_tokens = models.PositiveBigIntegerField(default=0)
    completion_tokens = models.PositiveBigIntegerField(default=0)
    reserved_tokens = models.PositiveBigIntegerField(default=0)
    unmetered_chat_requests = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['user', 'day'], name='unique_daily_ai_usage'),
        ]
        indexes = [models.Index(fields=['day'])]


class GlobalAIUsage(models.Model):
    """Global circuit-breaker counter shared by every user and worker."""
    day = models.DateField(unique=True)
    chat_requests = models.PositiveIntegerField(default=0)
    image_requests = models.PositiveIntegerField(default=0)
    prompt_characters = models.PositiveBigIntegerField(default=0)
    prompt_tokens = models.PositiveBigIntegerField(default=0)
    completion_tokens = models.PositiveBigIntegerField(default=0)
    reserved_tokens = models.PositiveBigIntegerField(default=0)
    unmetered_chat_requests = models.PositiveIntegerField(default=0)


class AdminAuditEvent(models.Model):
    """Privacy-minimized, append-only mirror of a Django admin LogEntry."""
    ACTION_CHOICES = (
        ('add', 'Add'),
        ('change', 'Change'),
        ('delete', 'Delete'),
    )

    occurred_at = models.DateTimeField(auto_now_add=True, db_index=True)
    admin_log_id = models.PositiveBigIntegerField(unique=True)
    actor_user_id = models.PositiveBigIntegerField(db_index=True)
    action = models.CharField(max_length=10, choices=ACTION_CHOICES)
    model_label = models.CharField(max_length=150, db_index=True)
    object_ref = models.CharField(max_length=64)
    changed_fields = models.JSONField(default=list)
    integrity_tag = models.CharField(max_length=104)

    class Meta:
        ordering = ['-occurred_at']

    def __str__(self):
        return f'AdminAuditEvent(id={self.pk}, action={self.action}, model={self.model_label})'


class Message(models.Model):
    ROLE_CHOICES = [
        ('user', 'user'),
        ('assistant', 'assistant'),
    ]
    conversation = models.ForeignKey(Conversation, related_name='messages', on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=ROLE_CHOICES)
    model_id = models.CharField(max_length=160, blank=True, default='', db_default='')
    content = models.TextField()
    reasoning_content = models.TextField(blank=True, default='', db_default='')
    response_meta = models.JSONField(default=dict, db_default={}, blank=True)
    # Database-derived bytes for both stored text fields, so UTF-8 and bulk
    # writes cannot undercount the message storage budget.
    content_bytes = models.GeneratedField(
        expression=(
            models.Func(models.F('content'), function='OCTET_LENGTH', output_field=models.PositiveBigIntegerField())
            + models.Func(models.F('reasoning_content'), function='OCTET_LENGTH', output_field=models.PositiveBigIntegerField())
        ),
        output_field=models.PositiveBigIntegerField(),
        db_persist=True,
        editable=False,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at']
        indexes = [
            GinIndex(
                fields=['content'],
                name='chat_msg_content_trgm',
                opclasses=['gin_trgm_ops'],
            ),
            models.Index(
                fields=['conversation', '-created_at', '-id'],
                name='chat_msg_convo_recent_idx',
            ),
        ]

    def __str__(self):
        return f'{self.role}: {self.content[:40]}'


def _attachment_path(instance, filename):
    rand = secrets.token_hex(8)
    return f'attachments/{instance.user_id}/{rand}/{filename}'


class PendingFileDeletion(models.Model):
    """Durable outbox for storage deletion after the owning DB row commits."""

    file_name = models.CharField(max_length=500, unique=True)
    attempts = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f'PendingFileDeletion(id={self.pk}, attempts={self.attempts})'


class Attachment(models.Model):
    KIND_IMAGE = 'image'
    KIND_DOCUMENT = 'document'
    KIND_GENERATED = 'generated_image'
    KIND_CHOICES = [
        (KIND_IMAGE, 'Image'),
        (KIND_DOCUMENT, 'Document'),
        (KIND_GENERATED, 'Generated Image'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='attachments',
        on_delete=models.CASCADE,
    )
    message = models.ForeignKey(
        Message,
        related_name='attachments',
        on_delete=models.CASCADE,
        null=True,
        blank=True,
    )
    file = models.FileField(upload_to=_attachment_path)
    original_name = models.CharField(max_length=255)
    mime_type = models.CharField(max_length=120)
    size = models.PositiveIntegerField()
    kind = models.CharField(max_length=20, choices=KIND_CHOICES)
    extracted_text = models.TextField(blank=True, default='')
    # Internal-only, secret-keyed, owner-scoped HMAC-SHA256. Never expose it through an API.
    content_sha256 = models.CharField(max_length=64, blank=True, default='', editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(
                fields=['user', '-created_at', '-id'],
                name='chat_attach_user_recent_idx',
            ),
            models.Index(
                fields=['user', 'kind', '-created_at', '-id'],
                name='chat_attach_kind_recent_idx',
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'content_sha256'],
                condition=models.Q(message__isnull=True) & ~models.Q(content_sha256=''),
                name='unique_pending_attachment_content_per_user',
            ),
        ]

    def __str__(self):
        return f'{self.kind}:{self.original_name} ({self.size}B)'

    @property
    def url(self):
        from django.urls import reverse
        return reverse('attachment-download', args=[self.pk]) if self.file else ''


class AttachmentUploadAttempt(models.Model):
    """Durable coordination record for one browser upload attempt.

    The client-generated UUID lets a cancellation request race safely with the
    upload across Gunicorn workers.  An attempt only owns an attachment when it
    created that row; deduplication may point several attempts at an older file
    which cancellation must never delete.
    """

    STATE_ACTIVE = 'active'
    STATE_COMPLETED = 'completed'
    STATE_CANCELED = 'canceled'
    STATE_CHOICES = [
        (STATE_ACTIVE, 'Active'),
        (STATE_COMPLETED, 'Completed'),
        (STATE_CANCELED, 'Canceled'),
    ]

    id = models.UUIDField(primary_key=True, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='attachment_upload_attempts',
        on_delete=models.CASCADE,
    )
    state = models.CharField(max_length=12, choices=STATE_CHOICES, default=STATE_ACTIVE)
    attachment = models.ForeignKey(
        Attachment,
        related_name='upload_attempts',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    owns_attachment = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(
                fields=['user', '-updated_at'],
                name='chat_upload_user_updated_idx',
            ),
        ]


@receiver(pre_delete, sender=Attachment)
def _attachment_pre_delete(sender, instance, using, **kwargs):
    if instance.file:
        # Import lazily to avoid the helper's model import during app loading.
        from .file_deletions import enqueue_file_deletion

        enqueue_file_deletion(
            instance.file.storage,
            instance.file.name,
            using=using,
        )


APPROVED_PROVIDER_DOC_HOSTS = frozenset({
    'build.nvidia.com',
    'docs.api.nvidia.com',
    'ngc.nvidia.com',
})
ALLOWED_AI_MODEL_IMAGE_MIMES = frozenset({'image/jpeg', 'image/png', 'image/webp'})
ALLOWED_IMAGE_CONFIG_KEYS = frozenset({
    'default_steps',
    'max_steps',
    'supports_seed',
    'allowed_dims',
    'aspect_ratios',
    'dim_min',
    'dim_max',
    'dim_step',
    'max_pixels',
})


class AIModel(models.Model):
    """Dynamic PostgreSQL model registry separating admin lifecycle from probe health."""

    PROVIDER_NVIDIA = 'nvidia'
    PROVIDER_CHOICES = [
        (PROVIDER_NVIDIA, 'NVIDIA NIM'),
    ]

    MODALITY_CHAT = 'chat'
    MODALITY_IMAGE = 'image_generation'
    MODALITY_CHOICES = [
        (MODALITY_CHAT, 'Chat'),
        (MODALITY_IMAGE, 'Image generation'),
    ]

    PURPOSE_ASSISTANT = 'assistant'
    PURPOSE_CODING = 'coding'
    PURPOSE_REASONING = 'reasoning'
    PURPOSE_VISION = 'vision'
    PURPOSE_TRANSLATION = 'translation'
    PURPOSE_SAFETY = 'safety'
    PURPOSE_IMAGE = 'image_generation'
    PURPOSE_SPECIALIZED = 'specialized'
    PURPOSE_CHOICES = [
        (PURPOSE_ASSISTANT, 'General assistant'),
        (PURPOSE_CODING, 'Coding'),
        (PURPOSE_REASONING, 'Reasoning'),
        (PURPOSE_VISION, 'Vision'),
        (PURPOSE_TRANSLATION, 'Translation'),
        (PURPOSE_SAFETY, 'Safety'),
        (PURPOSE_IMAGE, 'Image generation'),
        (PURPOSE_SPECIALIZED, 'Specialized'),
    ]

    LIFECYCLE_PENDING = 'pending_review'
    LIFECYCLE_ACTIVE = 'active'
    LIFECYCLE_DEPRECATED = 'deprecated'
    LIFECYCLE_ARCHIVED = 'archived'
    LIFECYCLE_REJECTED = 'rejected'
    LIFECYCLE_CHOICES = [
        (LIFECYCLE_PENDING, 'Pending review'),
        (LIFECYCLE_ACTIVE, 'Active'),
        (LIFECYCLE_DEPRECATED, 'Deprecated'),
        (LIFECYCLE_ARCHIVED, 'Archived'),
        (LIFECYCLE_REJECTED, 'Rejected'),
    ]

    APPROVAL_PENDING = 'pending'
    APPROVAL_APPROVED = 'approved'
    APPROVAL_REJECTED = 'rejected'
    APPROVAL_CHOICES = [
        (APPROVAL_PENDING, 'Pending'),
        (APPROVAL_APPROVED, 'Approved'),
        (APPROVAL_REJECTED, 'Rejected'),
    ]

    OP_AVAILABLE = 'available'
    OP_UNCHECKED = 'unchecked'
    OP_STALE = 'stale'
    OP_OVERLOADED = 'overloaded'
    OP_THROTTLED = 'throttled'
    OP_TIMEOUT = 'timeout'
    OP_PROVIDER_ERROR = 'provider_error'
    OP_AUTH_ERROR = 'authorization_error'
    OP_ENTITLEMENT_ERROR = 'entitlement_error'
    OP_PROTOCOL_ERROR = 'protocol_error'
    OP_NOT_FOUND = 'not_found'
    OP_RETIRED = 'retired'
    OP_NETWORK_ERROR = 'network_error'
    OP_REJECTED = 'rejected'
    OPERATIONAL_CHOICES = [
        (OP_AVAILABLE, 'Available'),
        (OP_UNCHECKED, 'Unchecked'),
        (OP_STALE, 'Stale'),
        (OP_OVERLOADED, 'Overloaded'),
        (OP_THROTTLED, 'Throttled'),
        (OP_TIMEOUT, 'Timeout'),
        (OP_PROVIDER_ERROR, 'Provider error'),
        (OP_AUTH_ERROR, 'Authorization error'),
        (OP_ENTITLEMENT_ERROR, 'Entitlement error'),
        (OP_PROTOCOL_ERROR, 'Protocol error'),
        (OP_NOT_FOUND, 'Not found'),
        (OP_RETIRED, 'Retired'),
        (OP_NETWORK_ERROR, 'Network error'),
        (OP_REJECTED, 'Rejected'),
    ]

    ENTITLEMENT_EVALUATION = 'evaluation_only'
    ENTITLEMENT_PRODUCTION = 'production_verified'
    ENTITLEMENT_RESTRICTED = 'restricted'
    ENTITLEMENT_UNKNOWN = 'unknown'
    ENTITLEMENT_CHOICES = [
        (ENTITLEMENT_EVALUATION, 'Developer / evaluation only'),
        (ENTITLEMENT_PRODUCTION, 'Production verified'),
        (ENTITLEMENT_RESTRICTED, 'Restricted'),
        (ENTITLEMENT_UNKNOWN, 'Unknown / unverified'),
    ]

    REASONING_MODE_CHOICES = [
        ('none', 'None'),
        ('effort', 'Reasoning effort (low/medium/high)'),
        ('toggle', 'Thinking toggle (enable_thinking)'),
    ]

    model_id = models.CharField(max_length=160, unique=True)
    provider = models.CharField(
        max_length=32, choices=PROVIDER_CHOICES, default=PROVIDER_NVIDIA, db_index=True,
    )
    modality = models.CharField(
        max_length=24, choices=MODALITY_CHOICES, default=MODALITY_CHAT, db_index=True,
    )
    display_name = models.CharField(max_length=160)
    vendor = models.CharField(max_length=80, blank=True, default='')
    family = models.CharField(max_length=80, blank=True, default='')
    description = models.TextField(blank=True, default='')
    purpose = models.CharField(
        max_length=24, choices=PURPOSE_CHOICES, default=PURPOSE_ASSISTANT, db_index=True,
    )

    # Administrative lifecycle (explicitly separate from operational availability).
    lifecycle_status = models.CharField(
        max_length=24, choices=LIFECYCLE_CHOICES, default=LIFECYCLE_PENDING, db_index=True,
    )
    approval_state = models.CharField(
        max_length=24, choices=APPROVAL_CHOICES, default=APPROVAL_PENDING, db_index=True,
    )
    is_visible = models.BooleanField(default=False)
    is_recommended = models.BooleanField(default=False)
    is_default = models.BooleanField(default=False)
    sort_order = models.PositiveIntegerField(default=100)

    # Security-bounded capabilities (unknown capabilities default restrictive).
    capability_verified = models.BooleanField(default=False)
    context_window = models.PositiveIntegerField(null=True, blank=True)
    max_output_tokens = models.PositiveIntegerField(
        default=1024,
        validators=[MinValueValidator(MAX_TOKENS_MIN), MaxValueValidator(MAX_TOKENS_MAX)],
    )
    default_max_tokens = models.PositiveIntegerField(
        default=1024,
        validators=[MinValueValidator(MAX_TOKENS_MIN), MaxValueValidator(MAX_TOKENS_MAX)],
    )
    temperature_min = models.FloatField(
        default=TEMPERATURE_MIN,
        validators=[MinValueValidator(TEMPERATURE_MIN), MaxValueValidator(TEMPERATURE_MAX)],
    )
    temperature_max = models.FloatField(
        default=TEMPERATURE_MAX,
        validators=[MinValueValidator(TEMPERATURE_MIN), MaxValueValidator(TEMPERATURE_MAX)],
    )
    default_temperature = models.FloatField(
        default=0.7,
        validators=[MinValueValidator(TEMPERATURE_MIN), MaxValueValidator(TEMPERATURE_MAX)],
    )
    supports_top_p = models.BooleanField(default=False)
    default_top_p = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(TOP_P_MIN), MaxValueValidator(TOP_P_MAX)],
    )
    supports_streaming = models.BooleanField(default=True)
    supports_vision = models.BooleanField(default=False)
    supports_reasoning = models.BooleanField(default=False)
    reasoning_control_mode = models.CharField(
        max_length=16, choices=REASONING_MODE_CHOICES, default='none',
    )
    supported_reasoning_efforts = models.JSONField(default=list, blank=True)
    supported_image_mimes = models.JSONField(default=list, blank=True)
    max_images = models.PositiveSmallIntegerField(
        default=0,
        validators=[MinValueValidator(0), MaxValueValidator(8)],
    )
    max_image_bytes = models.PositiveIntegerField(null=True, blank=True)
    image_contract = models.CharField(max_length=32, blank=True, default='')
    image_config = models.JSONField(default=dict, blank=True)

    # Operational availability synced from the signed probe artifact.
    operational_status = models.CharField(
        max_length=32, choices=OPERATIONAL_CHOICES, default=OP_UNCHECKED, db_index=True,
    )
    last_http_status = models.PositiveSmallIntegerField(null=True, blank=True)
    last_probe_latency_ms = models.PositiveIntegerField(null=True, blank=True)
    consecutive_failures = models.PositiveSmallIntegerField(default=0)
    last_probed_at = models.DateTimeField(null=True, blank=True)
    last_successful_probe_at = models.DateTimeField(null=True, blank=True)

    # Discovery, provenance, entitlement, and retirement metadata.
    provider_docs_url = models.URLField(max_length=300, blank=True, default='')
    entitlement_status = models.CharField(
        max_length=32, choices=ENTITLEMENT_CHOICES, default=ENTITLEMENT_EVALUATION,
    )
    license_notes = models.CharField(max_length=300, blank=True, default='')
    first_discovered_at = models.DateTimeField(null=True, blank=True)
    last_discovered_at = models.DateTimeField(null=True, blank=True)
    deprecated_at = models.DateTimeField(null=True, blank=True)
    eol_at = models.DateTimeField(null=True, blank=True)
    retirement_reason = models.CharField(max_length=240, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['modality', 'sort_order', 'display_name']
        indexes = [
            models.Index(
                fields=['modality', 'lifecycle_status', 'is_visible', 'sort_order'],
                name='chat_aimodel_active_idx',
            ),
            models.Index(
                fields=['provider', 'operational_status'],
                name='chat_aimodel_provider_op_idx',
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(temperature_min__gte=TEMPERATURE_MIN)
                & models.Q(temperature_max__lte=TEMPERATURE_MAX)
                & models.Q(temperature_min__lte=models.F('temperature_max'))
                & models.Q(default_temperature__gte=models.F('temperature_min'))
                & models.Q(default_temperature__lte=models.F('temperature_max')),
                name='chat_aimodel_temp_bounds',
            ),
            models.CheckConstraint(
                condition=models.Q(max_output_tokens__gte=MAX_TOKENS_MIN)
                & models.Q(max_output_tokens__lte=MAX_TOKENS_MAX)
                & models.Q(default_max_tokens__gte=MAX_TOKENS_MIN)
                & models.Q(default_max_tokens__lte=models.F('max_output_tokens')),
                name='chat_aimodel_token_bounds',
            ),
            models.CheckConstraint(
                condition=models.Q(max_images__lte=8),
                name='chat_aimodel_max_images_cap',
            ),
            models.CheckConstraint(
                condition=~models.Q(is_visible=True)
                | (
                    models.Q(approval_state='approved')
                    & models.Q(lifecycle_status__in=['active', 'deprecated'])
                ),
                name='chat_aimodel_visible_requires_approval',
            ),
        ]

    def clean(self):
        errors = {}
        if not is_valid_model_id(self.model_id):
            errors['model_id'] = 'Model ID must use provider/model characters only.'
        if self.provider_docs_url:
            parsed = urlsplit(self.provider_docs_url)
            if (
                parsed.scheme != 'https'
                or parsed.hostname not in APPROVED_PROVIDER_DOC_HOSTS
                or parsed.username is not None
                or parsed.password is not None
            ):
                errors['provider_docs_url'] = (
                    'Provider documentation URL must point to an approved HTTPS NVIDIA docs host.'
                )
        if self.is_visible and (
            self.approval_state != self.APPROVAL_APPROVED
            or self.lifecycle_status not in {self.LIFECYCLE_ACTIVE, self.LIFECYCLE_DEPRECATED}
        ):
            errors['is_visible'] = (
                'Only approved models in Active or Deprecated lifecycle states may be visible.'
            )
        if self.lifecycle_status in {self.LIFECYCLE_ACTIVE, self.LIFECYCLE_DEPRECATED}:
            if self.approval_state != self.APPROVAL_APPROVED:
                errors['approval_state'] = (
                    'Active or deprecated models must be explicitly approved.'
                )
        if self.max_images > settings.CHAT_MAX_ATTACHMENTS_PER_MESSAGE:
            errors['max_images'] = (
                f'max_images cannot exceed server limit ({settings.CHAT_MAX_ATTACHMENTS_PER_MESSAGE}).'
            )
        if self.max_image_bytes is not None:
            if not 1 <= self.max_image_bytes <= settings.MAX_ATTACHMENT_SIZE:
                errors['max_image_bytes'] = (
                    f'max_image_bytes must be between 1 and {settings.MAX_ATTACHMENT_SIZE}.'
                )
        if self.supports_vision:
            if not isinstance(self.supported_image_mimes, list):
                errors['supported_image_mimes'] = 'supported_image_mimes must be a list.'
            else:
                invalid_mimes = [
                    m for m in self.supported_image_mimes if m not in ALLOWED_AI_MODEL_IMAGE_MIMES
                ]
                if invalid_mimes:
                    errors['supported_image_mimes'] = (
                        f'Unsupported image MIME types: {", ".join(map(str, invalid_mimes))}.'
                    )
            if self.max_images < 1:
                errors['max_images'] = 'Vision models must allow at least 1 image.'
        else:
            if self.max_images != 0:
                errors['max_images'] = 'Non-vision models must have max_images=0.'
            if self.supported_image_mimes:
                errors['supported_image_mimes'] = 'Non-vision models cannot declare image MIME types.'

        if self.reasoning_control_mode not in ALLOWED_REASONING_MODES:
            errors['reasoning_control_mode'] = 'Unsupported reasoning control mode.'
        if not isinstance(self.supported_reasoning_efforts, list) or any(
            effort not in ALLOWED_REASONING_EFFORTS for effort in self.supported_reasoning_efforts
        ):
            errors['supported_reasoning_efforts'] = (
                f'Efforts must be a subset of {", ".join(ALLOWED_REASONING_EFFORTS)}.'
            )

        if self.modality == self.MODALITY_IMAGE:
            if self.image_contract and self.image_contract not in ALLOWED_IMAGE_CONTRACTS:
                errors['image_contract'] = 'Unsupported image generation contract.'
            if not isinstance(self.image_config, dict):
                errors['image_config'] = 'image_config must be a JSON object.'
            else:
                extra_keys = set(self.image_config) - ALLOWED_IMAGE_CONFIG_KEYS
                if extra_keys:
                    errors['image_config'] = (
                        f'Disallowed image_config keys: {", ".join(sorted(extra_keys))}.'
                    )
                else:
                    max_steps = self.image_config.get('max_steps')
                    if max_steps is not None and (
                        not isinstance(max_steps, int)
                        or isinstance(max_steps, bool)
                        or not 1 <= max_steps <= HARD_IMAGE_MAX_STEPS
                    ):
                        errors['image_config'] = (
                            f'max_steps must be an integer in 1..{HARD_IMAGE_MAX_STEPS}.'
                        )
                    dim_min = self.image_config.get('dim_min')
                    dim_max = self.image_config.get('dim_max')
                    if dim_min is not None and (
                        not isinstance(dim_min, int) or dim_min < HARD_IMAGE_MIN_DIM
                    ):
                        errors['image_config'] = f'dim_min must be >= {HARD_IMAGE_MIN_DIM}.'
                    if dim_max is not None and (
                        not isinstance(dim_max, int) or dim_max > HARD_IMAGE_MAX_DIM
                    ):
                        errors['image_config'] = f'dim_max must be <= {HARD_IMAGE_MAX_DIM}.'
                    max_pixels = self.image_config.get('max_pixels')
                    if max_pixels is not None and (
                        not isinstance(max_pixels, int)
                        or not 1 <= max_pixels <= HARD_IMAGE_MAX_PIXELS
                    ):
                        errors['image_config'] = (
                            f'max_pixels must be in 1..{HARD_IMAGE_MAX_PIXELS}.'
                        )
        if errors:
            raise ValidationError(errors)

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        from .model_registry import invalidate_registry_cache
        invalidate_registry_cache()

    def delete(self, *args, **kwargs):
        result = super().delete(*args, **kwargs)
        from .model_registry import invalidate_registry_cache
        invalidate_registry_cache()
        return result

    def __str__(self):
        return f'{self.display_name} ({self.model_id}) [{self.lifecycle_status}/{self.operational_status}]'


class ModelAvailabilityEvent(models.Model):
    """Bounded history of meaningful model availability and lifecycle transitions."""

    EVENT_DISCOVERED = 'discovered'
    EVENT_STATUS_CHANGE = 'status_change'
    EVENT_EOL_NOTICE = 'eol_notice'
    EVENT_RECOVERY = 'recovery'
    EVENT_CONTRACT_CHANGE = 'contract_change'
    EVENT_LIFECYCLE_CHANGE = 'lifecycle_change'
    EVENT_CHOICES = [
        (EVENT_DISCOVERED, 'Discovered'),
        (EVENT_STATUS_CHANGE, 'Status change'),
        (EVENT_EOL_NOTICE, 'EOL notice'),
        (EVENT_RECOVERY, 'Recovery'),
        (EVENT_CONTRACT_CHANGE, 'Contract change'),
        (EVENT_LIFECYCLE_CHANGE, 'Lifecycle change'),
    ]

    model = models.ForeignKey(
        AIModel,
        related_name='availability_events',
        on_delete=models.CASCADE,
    )
    occurred_at = models.DateTimeField(db_index=True)
    event_type = models.CharField(max_length=32, choices=EVENT_CHOICES, db_index=True)
    previous_status = models.CharField(max_length=32, blank=True, default='')
    new_status = models.CharField(max_length=32, db_index=True)
    http_status = models.PositiveSmallIntegerField(null=True, blank=True)
    latency_ms = models.PositiveIntegerField(null=True, blank=True)
    consecutive_failures = models.PositiveSmallIntegerField(default=0)
    summary = models.CharField(max_length=240, blank=True, default='')

    class Meta:
        ordering = ['-occurred_at', '-id']
        indexes = [
            models.Index(
                fields=['model', '-occurred_at'],
                name='chat_model_event_recent_idx',
            ),
        ]

    def __str__(self):
        return f'{self.model.model_id}: {self.event_type} ({self.previous_status}->{self.new_status})'


class ModelDailyMetric(models.Model):
    """Privacy-safe daily aggregate of model request outcomes, latency, and tokens."""

    day = models.DateField(db_index=True)
    model_id = models.CharField(max_length=160, db_index=True)
    modality = models.CharField(max_length=24, default=AIModel.MODALITY_CHAT)
    request_count = models.PositiveIntegerField(default=0)
    success_count = models.PositiveIntegerField(default=0)
    failure_count = models.PositiveIntegerField(default=0)
    provider_error_count = models.PositiveIntegerField(default=0)
    timeout_count = models.PositiveIntegerField(default=0)
    overload_count = models.PositiveIntegerField(default=0)
    total_duration_ms = models.PositiveBigIntegerField(default=0)
    total_ttft_ms = models.PositiveBigIntegerField(default=0)
    ttft_samples = models.PositiveIntegerField(default=0)
    input_tokens = models.PositiveBigIntegerField(default=0)
    output_tokens = models.PositiveBigIntegerField(default=0)
    cached_tokens = models.PositiveBigIntegerField(default=0)
    reasoning_tokens = models.PositiveBigIntegerField(default=0)
    usage_reported_count = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ['-day', 'model_id']
        constraints = [
            models.UniqueConstraint(
                fields=['day', 'model_id', 'modality'],
                name='chat_model_daily_metric_unique',
            ),
        ]

    def __str__(self):
        return f'{self.day} {self.model_id} ({self.success_count}/{self.request_count})'


class ModelComparisonFeedback(models.Model):
    """Privacy-minimized optional preference record for model comparison mode."""

    WINNER_A = 'a'
    WINNER_B = 'b'
    WINNER_TIE = 'tie'
    WINNER_NEITHER = 'neither'
    WINNER_CHOICES = [
        (WINNER_A, 'Model A'),
        (WINNER_B, 'Model B'),
        (WINNER_TIE, 'Tie'),
        (WINNER_NEITHER, 'Neither'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='comparison_feedback',
        on_delete=models.CASCADE,
    )
    model_a = models.CharField(max_length=160)
    model_b = models.CharField(max_length=160)
    winner = models.CharField(max_length=12, choices=WINNER_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [
            models.CheckConstraint(
                condition=models.Q(winner__in=['a', 'b', 'tie', 'neither']),
                name='chat_compare_feedback_winner_valid',
            ),
        ]
        indexes = [
            models.Index(
                fields=['user', '-created_at'],
                name='chat_compare_feedback_user_idx',
            ),
        ]

    def __str__(self):
        return f'CompareFeedback({self.model_a} vs {self.model_b}: {self.winner})'
