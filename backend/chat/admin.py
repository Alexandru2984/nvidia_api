from django.contrib import admin, messages
from django.contrib.admin.models import CHANGE, LogEntry
from django.db import transaction
from django.utils import timezone
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin
from django.contrib.auth.models import Group

from .admin_audit import PrivacyAuditAdminMixin
from .model_registry import invalidate_registry_cache, sync_from_signed_status
from .models import (
    AIModel,
    AccountDeletionRequest,
    AdminAuditEvent,
    ChatHistoryRetention,
    ChatPreference,
    Conversation,
    DailyAIUsage,
    GlobalAIUsage,
    Message,
    ModelAvailabilityEvent,
    ModelComparisonFeedback,
    ModelDailyMetric,
    PendingFileDeletion,
    ProviderDisclosureAcceptance,
    RegistrationInvite,
)

User = get_user_model()
admin.site.unregister(User)
admin.site.unregister(Group)


@admin.register(User)
class AuditedUserAdmin(PrivacyAuditAdminMixin, UserAdmin):
    pass


@admin.register(Group)
class AuditedGroupAdmin(PrivacyAuditAdminMixin, GroupAdmin):
    pass


@admin.register(Conversation)
class ConversationAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    list_display = ('id', 'title', 'model_id', 'is_pinned', 'archived_at', 'updated_at')
    list_filter = ('is_pinned', 'archived_at')
    search_fields = ('title', 'model_id')


@admin.register(Message)
class MessageAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    list_display = ('id', 'conversation', 'role', 'model_id', 'short_content', 'created_at')
    list_filter = ('role',)
    search_fields = ('content', 'model_id')

    def short_content(self, obj):
        return (obj.content[:60] + '…') if len(obj.content) > 60 else obj.content

    # Message writes must pass through the transactional count/byte reservation
    # path. Keep staff visibility without exposing an invariant-bypassing editor.
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def get_readonly_fields(self, request, obj=None):
        return [field.name for field in self.model._meta.fields]


class ReadOnlyUsageAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def get_readonly_fields(self, request, obj=None):
        return [field.name for field in self.model._meta.fields]


class ModelAvailabilityEventInline(admin.TabularInline):
    model = ModelAvailabilityEvent
    extra = 0
    max_num = 0
    can_delete = False
    fields = (
        'occurred_at', 'event_type', 'previous_status', 'new_status',
        'http_status', 'latency_ms', 'consecutive_failures', 'summary',
    )
    readonly_fields = fields
    ordering = ('-occurred_at', '-id')

    def has_add_permission(self, request, obj=None):
        return False


def _log_admin_model_change(request, obj, changed_fields):
    LogEntry.objects.log_actions(
        user_id=request.user.pk,
        queryset=[obj],
        action_flag=CHANGE,
        change_message=[{'changed': {'fields': list(changed_fields)}}],
        single_object=True,
    )


def _model_audit_snapshot(obj):
    return {
        'lifecycle_status': obj.lifecycle_status,
        'approval_state': obj.approval_state,
        'is_visible': obj.is_visible,
        'purpose': obj.purpose,
        'capability_verified': obj.capability_verified,
        'supports_vision': obj.supports_vision,
        'max_images': obj.max_images,
        'max_output_tokens': obj.max_output_tokens,
        'supports_reasoning': obj.supports_reasoning,
        'reasoning_control_mode': obj.reasoning_control_mode,
        'entitlement_status': obj.entitlement_status,
    }


@admin.register(AIModel)
class AIModelAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    list_display = (
        'model_id',
        'display_name',
        'provider',
        'modality',
        'purpose',
        'lifecycle_status',
        'approval_state',
        'is_visible',
        'operational_status',
        'last_http_status',
        'last_probe_latency_ms',
        'consecutive_failures',
        'capability_verified',
        'entitlement_status',
        'last_probed_at',
    )
    list_filter = (
        'lifecycle_status',
        'approval_state',
        'operational_status',
        'modality',
        'purpose',
        'is_visible',
        'capability_verified',
        'entitlement_status',
        'provider',
    )
    search_fields = ('model_id', 'display_name', 'vendor', 'family', 'description')
    readonly_fields = (
        'operational_status',
        'last_http_status',
        'last_probe_latency_ms',
        'consecutive_failures',
        'last_probed_at',
        'last_successful_probe_at',
        'first_discovered_at',
        'last_discovered_at',
        'created_at',
        'updated_at',
    )
    inlines = [ModelAvailabilityEventInline]
    fieldsets = (
        ('Identity', {
            'fields': (
                'model_id', 'provider', 'modality', 'display_name',
                'vendor', 'family', 'purpose', 'description',
            ),
        }),
        ('Administrative Lifecycle & Approval', {
            'fields': (
                'lifecycle_status', 'approval_state', 'is_visible',
                'is_recommended', 'is_default', 'sort_order',
                'capability_verified', 'entitlement_status',
                'provider_docs_url', 'license_notes',
            ),
        }),
        ('Verified Capabilities & Limits', {
            'fields': (
                'context_window', 'max_output_tokens', 'default_max_tokens',
                'temperature_min', 'temperature_max', 'default_temperature',
                'supports_top_p', 'default_top_p', 'supports_streaming',
                'supports_vision', 'supported_image_mimes', 'max_images', 'max_image_bytes',
                'supports_reasoning', 'reasoning_control_mode', 'supported_reasoning_efforts',
                'image_contract', 'image_config',
            ),
        }),
        ('Operational Availability (Synced from Signed Probe)', {
            'fields': (
                'operational_status', 'last_http_status', 'last_probe_latency_ms',
                'consecutive_failures', 'last_probed_at', 'last_successful_probe_at',
                'first_discovered_at', 'last_discovered_at',
            ),
        }),
        ('Deprecation & Retirement', {
            'fields': ('deprecated_at', 'eol_at', 'retirement_reason'),
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
        }),
    )
    actions = [
        'approve_verified_models',
        'reject_models',
        'deprecate_models',
        'archive_models',
        'restore_models',
        'sync_from_probe_artifact',
    ]

    # Prefer archiving over deletion to preserve historical conversation metadata.
    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        before = None
        if change and obj.pk:
            existing = AIModel.objects.filter(pk=obj.pk).first()
            if existing is not None:
                before = _model_audit_snapshot(existing)
        super().save_model(request, obj, form, change)
        after = _model_audit_snapshot(obj)
        if before is None or before != after:
            diffs = []
            for key, new_val in after.items():
                old_val = before.get(key) if before else None
                if old_val != new_val:
                    diffs.append(f'{key}:{old_val}->{new_val}')
            ModelAvailabilityEvent.objects.create(
                model=obj,
                occurred_at=timezone.now(),
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=(before or {}).get('lifecycle_status', ''),
                new_status=obj.lifecycle_status,
                summary=('Admin update: ' + ', '.join(diffs))[:240],
            )
        invalidate_registry_cache()

    @admin.action(description='Approve & activate selected models (requires verified capabilities)')
    @transaction.atomic
    def approve_verified_models(self, request, queryset):
        blocked = [m.model_id for m in queryset if not m.capability_verified]
        if blocked:
            self.message_user(
                request,
                'Refused unsafe bulk activation: review and mark capability_verified=True '
                f'before approving ({", ".join(blocked[:5])}).',
                level=messages.ERROR,
            )
            return
        updated = 0
        now = timezone.now()
        for model in queryset:
            prev = model.lifecycle_status
            model.approval_state = AIModel.APPROVAL_APPROVED
            model.lifecycle_status = AIModel.LIFECYCLE_ACTIVE
            model.is_visible = True
            model.full_clean()
            model.save()
            ModelAvailabilityEvent.objects.create(
                model=model,
                occurred_at=now,
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=prev,
                new_status=AIModel.LIFECYCLE_ACTIVE,
                summary='Approved and activated via admin review.',
            )
            _log_admin_model_change(
                request, model, ['approval_state', 'lifecycle_status', 'is_visible'],
            )
            updated += 1
        invalidate_registry_cache()
        self.message_user(request, f'Approved and activated {updated} model(s).')

    @admin.action(description='Reject selected candidate models')
    @transaction.atomic
    def reject_models(self, request, queryset):
        updated = 0
        now = timezone.now()
        for model in queryset:
            prev = model.lifecycle_status
            model.approval_state = AIModel.APPROVAL_REJECTED
            model.lifecycle_status = AIModel.LIFECYCLE_REJECTED
            model.is_visible = False
            model.is_default = False
            model.full_clean()
            model.save()
            ModelAvailabilityEvent.objects.create(
                model=model,
                occurred_at=now,
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=prev,
                new_status=AIModel.LIFECYCLE_REJECTED,
                summary='Rejected via admin review.',
            )
            _log_admin_model_change(
                request, model, ['approval_state', 'lifecycle_status', 'is_visible'],
            )
            updated += 1
        invalidate_registry_cache()
        self.message_user(request, f'Rejected {updated} model(s).')

    @admin.action(description='Mark selected models as deprecated')
    @transaction.atomic
    def deprecate_models(self, request, queryset):
        updated = 0
        now = timezone.now()
        for model in queryset:
            if model.approval_state != AIModel.APPROVAL_APPROVED:
                continue
            prev = model.lifecycle_status
            model.lifecycle_status = AIModel.LIFECYCLE_DEPRECATED
            if model.deprecated_at is None:
                model.deprecated_at = now
            model.full_clean()
            model.save()
            ModelAvailabilityEvent.objects.create(
                model=model,
                occurred_at=now,
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=prev,
                new_status=AIModel.LIFECYCLE_DEPRECATED,
                summary='Marked deprecated via admin review.',
            )
            _log_admin_model_change(request, model, ['lifecycle_status', 'deprecated_at'])
            updated += 1
        invalidate_registry_cache()
        self.message_user(request, f'Marked {updated} approved model(s) as deprecated.')

    @admin.action(description='Archive selected models (preserves historical conversations)')
    @transaction.atomic
    def archive_models(self, request, queryset):
        updated = 0
        now = timezone.now()
        for model in queryset:
            prev = model.lifecycle_status
            model.lifecycle_status = AIModel.LIFECYCLE_ARCHIVED
            model.is_visible = False
            model.is_default = False
            model.full_clean()
            model.save()
            ModelAvailabilityEvent.objects.create(
                model=model,
                occurred_at=now,
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=prev,
                new_status=AIModel.LIFECYCLE_ARCHIVED,
                summary='Archived via admin review.',
            )
            _log_admin_model_change(request, model, ['lifecycle_status', 'is_visible'])
            updated += 1
        invalidate_registry_cache()
        self.message_user(request, f'Archived {updated} model(s).')

    @admin.action(description='Restore eligible archived models')
    @transaction.atomic
    def restore_models(self, request, queryset):
        ineligible = [
            m.model_id for m in queryset
            if m.approval_state != AIModel.APPROVAL_APPROVED or not m.capability_verified
        ]
        if ineligible:
            self.message_user(
                request,
                'Only approved, capability-verified models can be restored '
                f'({", ".join(ineligible[:5])}).',
                level=messages.ERROR,
            )
            return
        updated = 0
        now = timezone.now()
        for model in queryset:
            prev = model.lifecycle_status
            model.lifecycle_status = AIModel.LIFECYCLE_ACTIVE
            model.is_visible = True
            model.full_clean()
            model.save()
            ModelAvailabilityEvent.objects.create(
                model=model,
                occurred_at=now,
                event_type=ModelAvailabilityEvent.EVENT_LIFECYCLE_CHANGE,
                previous_status=prev,
                new_status=AIModel.LIFECYCLE_ACTIVE,
                summary='Restored to active catalog via admin review.',
            )
            _log_admin_model_change(request, model, ['lifecycle_status', 'is_visible'])
            updated += 1
        invalidate_registry_cache()
        self.message_user(request, f'Restored {updated} model(s).')

    @admin.action(description='Sync availability & discoveries from verified signed probe artifact')
    def sync_from_probe_artifact(self, request, queryset):
        summary = sync_from_signed_status(dry_run=False)
        if not summary.get('synced'):
            self.message_user(
                request,
                f"Sync skipped: signed probe artifact is {summary.get('reason', 'untrusted')}.",
                level=messages.WARNING,
            )
            return
        self.message_user(
            request,
            f"Synced {summary['status_updated']} models, "
            f"{summary['discovered_created']} new pending review, "
            f"{summary['events_recorded']} transitions recorded.",
        )


@admin.register(ModelAvailabilityEvent)
class ModelAvailabilityEventAdmin(ReadOnlyUsageAdmin):
    list_display = (
        'occurred_at', 'model', 'event_type', 'previous_status',
        'new_status', 'http_status', 'latency_ms', 'consecutive_failures',
    )
    list_filter = ('event_type', 'new_status')
    search_fields = ('model__model_id', 'model__display_name', 'summary')
    date_hierarchy = 'occurred_at'


@admin.register(ModelDailyMetric)
class ModelDailyMetricAdmin(ReadOnlyUsageAdmin):
    list_display = (
        'day', 'model_id', 'modality', 'request_count', 'success_count',
        'failure_count', 'timeout_count', 'overload_count',
        'input_tokens', 'output_tokens', 'reasoning_tokens',
    )
    list_filter = ('modality', 'day')
    search_fields = ('model_id',)
    date_hierarchy = 'day'


@admin.register(ModelComparisonFeedback)
class ModelComparisonFeedbackAdmin(ReadOnlyUsageAdmin):
    list_display = ('created_at', 'model_a', 'model_b', 'winner')
    list_filter = ('winner',)
    search_fields = ('model_a', 'model_b')
    date_hierarchy = 'created_at'


@admin.register(ChatHistoryRetention)
class ChatHistoryRetentionAdmin(ReadOnlyUsageAdmin):
    list_display = ('user', 'archived_days', 'updated_at')
    list_filter = ('archived_days',)
    search_fields = ('user__username', 'user__email')


@admin.register(ChatPreference)
class ChatPreferenceAdmin(ReadOnlyUsageAdmin):
    list_display = ('user', 'default_model_id', 'fallback_enabled', 'updated_at')
    search_fields = ('user__username', 'user__email', 'default_model_id')


@admin.register(AccountDeletionRequest)
class AccountDeletionRequestAdmin(ReadOnlyUsageAdmin):
    list_display = ('user', 'requested_at', 'execute_after')
    list_filter = ('requested_at', 'execute_after')
    search_fields = ('user__username', 'user__email')
    date_hierarchy = 'execute_after'


@admin.register(PendingFileDeletion)
class PendingFileDeletionAdmin(ReadOnlyUsageAdmin):
    list_display = ('id', 'attempts', 'created_at', 'last_attempt_at')
    exclude = ('file_name',)
    date_hierarchy = 'created_at'


@admin.register(DailyAIUsage)
class DailyAIUsageAdmin(ReadOnlyUsageAdmin):
    list_display = ('day', 'user', 'chat_requests', 'image_requests', 'prompt_characters')
    list_filter = ('day',)
    search_fields = ('user__username', 'user__email')


@admin.register(GlobalAIUsage)
class GlobalAIUsageAdmin(ReadOnlyUsageAdmin):
    list_display = ('day', 'chat_requests', 'image_requests', 'prompt_characters')
    list_filter = ('day',)


@admin.register(RegistrationInvite)
class RegistrationInviteAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    list_display = ('id', 'created_at', 'expires_at', 'used_at', 'used_by')
    list_filter = ('used_at', 'expires_at')
    exclude = ('code_hash',)
    readonly_fields = ('created_at', 'expires_at', 'used_at', 'used_by')

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


class ReadOnlyAuditAdmin(PrivacyAuditAdminMixin, admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(ProviderDisclosureAcceptance)
class ProviderDisclosureAcceptanceAdmin(ReadOnlyAuditAdmin):
    list_display = ('user', 'version', 'accepted_at')
    list_filter = ('version', 'accepted_at')
    search_fields = ('user__username', 'user__email')
    date_hierarchy = 'accepted_at'
    readonly_fields = ('user', 'version', 'accepted_at')


@admin.register(LogEntry)
class LogEntryAdmin(ReadOnlyAuditAdmin):
    list_display = ('action_time', 'user', 'content_type', 'object_repr', 'action_flag')
    list_filter = ('action_flag', 'content_type')
    date_hierarchy = 'action_time'
    readonly_fields = tuple(field.name for field in LogEntry._meta.fields)


@admin.register(AdminAuditEvent)
class AdminAuditEventAdmin(ReadOnlyAuditAdmin):
    list_display = (
        'occurred_at', 'actor_user_id', 'action', 'model_label', 'object_ref', 'changed_fields',
    )
    list_filter = ('action', 'model_label')
    search_fields = ('=actor_user_id', 'model_label', 'object_ref')
    date_hierarchy = 'occurred_at'
    exclude = ('integrity_tag',)
    readonly_fields = (
        'occurred_at', 'admin_log_id', 'actor_user_id', 'action', 'model_label',
        'object_ref', 'changed_fields',
    )
