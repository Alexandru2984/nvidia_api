import importlib.util
import hashlib
import os
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    'security_monitor', Path(__file__).with_name('security_monitor.py'),
)
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)


class SecurityMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.backups = self.root / 'backups'
        self.backups.mkdir(mode=0o700)
        self.dump = self.backups / 'nvidia_db_20261005_172709_123.sql.gz'
        self.dump.write_bytes(b'test fixture')
        self.dump.chmod(0o600)
        self.restore_log = self.backups / 'restore-drill.log'
        self.restore_log.write_text('2026-10-05 restore drill ok: fixture\n', encoding='utf-8')
        self.restore_log.chmod(0o600)

    def tearDown(self):
        self.temp.cleanup()

    def test_clean_state_has_no_issues(self):
        self.assertEqual(monitor.evaluate(self.backups, self.restore_log, ''), {})

    def test_auth_mail_failures_and_limits_share_one_private_alert(self):
        signals = (
            'event=auth_mail_delivery_failed kind=reset',
            'event=auth_mail_budget_unavailable',
            'event=auth_mail_budget_blocked scope=global kind=verification',
            '\n'.join(['event=auth_mail_budget_blocked scope=recipient kind=reset'] * 5),
        )
        for signal in signals:
            with self.subTest(signal=signal):
                issues = monitor.evaluate(self.backups, self.restore_log, signal)
                self.assertEqual(set(issues), {'auth_mail'})
                self.assertNotIn('user_id', issues['auth_mail'])
                self.assertNotIn('@', issues['auth_mail'])
                notify, resolved = monitor.notification_plan(
                    issues, {'last_sent': {'auth_mail': 1000}}, 1100, 86400,
                )
                self.assertEqual(notify, {})
                self.assertEqual(resolved, {})
        self.assertNotIn('auth_mail', monitor.evaluate(
            self.backups, self.restore_log,
            'event=auth_mail_budget_blocked scope=recipient kind=reset',
        ))

    def test_account_security_changes_share_one_private_alert_key(self):
        events = ('two_factor_enabled', 'recovery_codes_regenerated', 'recovery_code_used',
                  'password_changed', 'password_reset_completed')
        for event in events:
            with self.subTest(event=event):
                issues = monitor.evaluate(self.backups, self.restore_log, f'event={event} user_id=12345')
                self.assertEqual(set(issues), {'account_security_change'})
                self.assertNotIn('user_id', issues['account_security_change'])
                self.assertNotIn('12345', issues['account_security_change'])
                notify, resolved = monitor.notification_plan(
                    issues, {'last_sent': {'account_security_change': 1000}}, 1100, 86400,
                )
                self.assertEqual(notify, {})
                self.assertEqual(resolved, {})

    def test_filesystem_capacity_boundaries_alert_without_private_paths(self):
        for resource in ['bytes', 'inodes']:
            with self.subTest(resource=resource):
                info = SimpleNamespace(f_bavail=512 * 1024 * 1024, f_frsize=1, f_favail=10_000)
                with mock.patch.object(monitor.os, 'statvfs', return_value=info):
                    self.assertEqual(monitor.evaluate(self.backups, self.restore_log, ''), {})
                    if resource == 'bytes':
                        info.f_bavail -= 1
                    else:
                        info.f_favail -= 1
                    issues = monitor.evaluate(self.backups, self.restore_log, '')
                self.assertEqual(set(issues), {'storage_capacity'})
                self.assertNotIn(str(self.backups), issues['storage_capacity'])

    def test_filesystem_capacity_stat_failure_is_private(self):
        with mock.patch.object(monitor.os, 'statvfs', side_effect=OSError('private-path-marker')):
            issues = monitor.evaluate(self.backups, self.restore_log, '')
        self.assertEqual(set(issues), {'storage_capacity'})
        self.assertNotIn('private-path-marker', issues['storage_capacity'])

    def test_attachment_capacity_alert_threshold_and_privacy(self):
        owner_event = 'event=attachment_quota_blocked scope=user resource=attempts user_id=12345'
        self.assertNotIn('attachment_quota', monitor.evaluate(
            self.backups, self.restore_log, '\n'.join([owner_event] * 4),
        ))
        for journal in [
            '\n'.join([owner_event] * 5),
            'event=attachment_quota_blocked scope=global resource=bytes user_id=12345',
        ]:
            with self.subTest(journal=journal):
                issues = monitor.evaluate(self.backups, self.restore_log, journal)
                self.assertEqual(set(issues), {'attachment_quota'})
                self.assertNotIn('user_id', issues['attachment_quota'])
                self.assertNotIn('12345', issues['attachment_quota'])

    def test_detects_auth_rate_admin_budget_and_error_signals(self):
        journal = '\n'.join(
            ['event=auth_failed'] * 5
            + ['event=recent_auth_failed'] * 5
            + ['event=rate_limit'] * 20
            + ['event=admin_access_denied'] * 10
            + ['event=admin_access user_id=1', 'event=admin_change action=change',
               'event=admin_audit_integrity_failed', 'event=two_factor_disabled',
               'event=ai_budget_blocked scope=global',
               'event=ai_token_reservation_exceeded',
               'event=chat_object_quota_blocked code=messages_limit',
               'event=session_registry_mismatch user_id=4',
               *(['event=session_limit_enforced user_id=4 revoked=1'] * 3),
               'event=registration_invite_consumed',
               'event=registration_verified']
            + ['event=ai_usage_unmetered'] * 3
            + ['event=registration_invite_rejected'] * 5
            + ['event=attachment_capability_rejected'] * 5
            + ['event=attachment_malware_rejected source=upload user_id=4']
            + ['event=attachment_scanner_unavailable source=image user_id=4']
            + ['event=attachment_file_delete_failed']
            + ['event=attachment_parser_unavailable user_id=4']
            + ['event=document_parser_failure type=pdf reason=timeout']
            + ['event=provider_protocol_rejected kind=chat reason=bounds_or_shape']
            + ['event=two_factor_key_error operation=totp_login user_id=4']
            + ['event=model_status_invalid reason=schema']
            + ['event=model_probe_degraded inconclusive=2']
            + ['event=model_probe_authorization_failed count=2']
            + ["aichat-model-probe.service: Failed with result 'exit-code'."]
            + ['event=protected_config_changed']
            + ['event=generation_idempotency_conflict'] * 3
            + ['event=generation_request_interrupted']
            + ['event=account_export_completed user_id=4 records=6 bytes=2048']
            + ['event=account_export_bound_exceeded user_id=4']
            + ['event=conversation_export_authorized user_id=4 conversation_id=8 messages=3']
            + ['event=proxy_client_ip_invalid']
            + ['event=account_deleted former_user_id=4 sessions_revoked=2']
            + ['event=account_deletion_scheduled user_id=4']
            + ['event=account_deletion_canceled user_id=4']
            + ['event=account_deletion_executed former_user_id=4 sessions_revoked=2']
            + ["aichat-maintenance.service: Failed with result 'exit-code'."]
            + ["aichat-restore-drill.service: Failed with result 'exit-code'."]
            + ['Internal Server Error:'] * 3
        )
        issues = monitor.evaluate(self.backups, self.restore_log, journal)
        self.assertEqual(
            set(issues),
            {'auth_burst', 'rate_limit_burst', 'admin_probe_burst', 'admin_access',
             'admin_change', 'admin_audit_integrity',
             'two_factor_disabled', 'global_budget', 'unmetered_ai_usage',
             'token_reservation_overrun', 'chat_object_quota',
             'session_registry_mismatch', 'session_limit_burst', 'invite_rejection_burst',
             'attachment_capability_burst',
             'attachment_malware', 'attachment_scanner_unavailable',
             'attachment_file_delete_failed',
             'attachment_parser_unavailable', 'document_parser_failure',
             'provider_protocol_rejected', 'two_factor_key_error',
             'model_status_invalid',
             'model_probe_degraded',
             'model_probe_authorization',
             'model_probe_failed',
             'protected_config_changed',
             'generation_idempotency_conflict', 'generation_interrupted',
             'account_export_completed', 'account_export_bound_exceeded',
             'conversation_export_authorized',
             'proxy_client_ip_invalid',
             'account_deleted',
             'account_deletion_scheduled', 'account_deletion_canceled',
             'account_deletion_executed',
             'maintenance_failed', 'restore_drill_failed',
             'registration_invite_consumed', 'registration_verified', 'error_burst'},
        )
        self.assertNotIn('user_id', issues['account_export_completed'])
        self.assertNotIn('user_id', issues['account_export_bound_exceeded'])
        self.assertNotIn('user_id', issues['conversation_export_authorized'])
        self.assertNotIn('conversation_id', issues['conversation_export_authorized'])
        self.assertEqual(
            issues['restore_drill_failed'],
            'The scheduled isolated database restore drill failed.',
        )
        self.assertNotIn('filename', issues['attachment_file_delete_failed'])
        self.assertNotIn('user_id', issues['attachment_file_delete_failed'])

    def test_clamav_database_requires_recent_protected_daily_signatures(self):
        database_dir = self.root / 'clamav'
        database_dir.mkdir(mode=0o755)
        database = database_dir / 'daily.cvd'
        database.write_bytes(b'signed fixture')
        database.chmod(0o644)

        self.assertEqual(
            monitor.evaluate_clamav_database(database_dir, now=time.time()),
            {},
        )

        old = time.time() - monitor.CLAMAV_DATABASE_MAX_AGE_SECONDS - 60
        os.utime(database, (old, old))
        self.assertIn(
            'malware_database_stale',
            monitor.evaluate_clamav_database(database_dir, now=time.time()),
        )
        database.chmod(0o666)
        self.assertIn(
            'malware_database_integrity',
            monitor.evaluate_clamav_database(database_dir, now=time.time()),
        )

    def test_clamav_database_rejects_missing_or_symlinked_daily_signatures(self):
        database_dir = self.root / 'clamav'
        database_dir.mkdir(mode=0o755)
        self.assertIn(
            'malware_database_integrity',
            monitor.evaluate_clamav_database(database_dir),
        )
        (database_dir / 'daily.cld').symlink_to(self.dump)
        self.assertIn(
            'malware_database_integrity',
            monitor.evaluate_clamav_database(database_dir),
        )

    def test_clamav_socket_rejects_non_socket_path_without_connecting(self):
        not_a_socket = self.root / 'clamd.ctl'
        not_a_socket.write_bytes(b'not a socket')
        with mock.patch.object(monitor.socket, 'socket') as socket_factory:
            issues = monitor.evaluate_clamav_socket(not_a_socket)
        self.assertIn('malware_scanner_health', issues)
        socket_factory.assert_not_called()

    def test_clamav_socket_requires_exact_pong(self):
        socket_path = self.root / 'clamd.ctl'
        socket_path.touch(mode=0o660)
        socket_info = mock.Mock(st_mode=stat.S_IFSOCK | 0o660)
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.recv.return_value = b'PONG\0'
        with (
            mock.patch.object(Path, 'lstat', return_value=socket_info),
            mock.patch.object(monitor.socket, 'socket', return_value=client),
        ):
            self.assertEqual(monitor.evaluate_clamav_socket(socket_path), {})
        client.connect.assert_called_once_with(str(socket_path))
        client.sendall.assert_called_once_with(b'zPING\0')

        client.recv.return_value = b'UNKNOWN\0'
        with (
            mock.patch.object(Path, 'lstat', return_value=socket_info),
            mock.patch.object(monitor.socket, 'socket', return_value=client),
        ):
            self.assertIn(
                'malware_scanner_health',
                monitor.evaluate_clamav_socket(socket_path),
            )

    def test_backend_origin_socket_requires_private_exact_shape(self):
        runtime = self.root / 'backend-runtime'
        runtime.mkdir(mode=0o750)
        path = runtime / 'gunicorn.sock'
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(path))
            path.chmod(0o660)
            self.assertEqual(
                monitor.evaluate_backend_origin_socket(
                    path, expected_uid=os.geteuid(), expected_gid=os.getegid(),
                ),
                {},
            )
            path.chmod(0o666)
            self.assertIn(
                'backend_origin_socket',
                monitor.evaluate_backend_origin_socket(
                    path, expected_uid=os.geteuid(), expected_gid=os.getegid(),
                ),
            )
        finally:
            server.close()

    def test_forbidden_backend_tcp_alerts_only_when_reachable(self):
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.connect_ex.return_value = 111
        with mock.patch.object(monitor.socket, 'socket', return_value=client):
            self.assertEqual(monitor.evaluate_forbidden_backend_tcp(), {})
        client.connect_ex.return_value = 0
        with mock.patch.object(monitor.socket, 'socket', return_value=client):
            self.assertIn(
                'backend_tcp_origin',
                monitor.evaluate_forbidden_backend_tcp(),
            )

    def test_document_parser_socket_requires_exact_private_health_response(self):
        socket_path = self.root / 'parser.sock'
        socket_path.touch(mode=0o660)
        socket_info = mock.Mock(st_mode=stat.S_IFSOCK | 0o660)
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.recv.side_effect = [monitor.PARSER_RESPONSE.pack(monitor.PARSER_MAGIC, 0, 0), b'']
        with (
            mock.patch.object(Path, 'lstat', return_value=socket_info),
            mock.patch.object(monitor.socket, 'socket', return_value=client),
        ):
            self.assertEqual(monitor.evaluate_document_parser_socket(socket_path), {})
        client.connect.assert_called_once_with(str(socket_path))
        client.sendall.assert_called_once_with(
            monitor.PARSER_REQUEST.pack(monitor.PARSER_MAGIC, 0, 0, 0),
        )

        unsafe_info = mock.Mock(st_mode=stat.S_IFSOCK | 0o666)
        with (
            mock.patch.object(Path, 'lstat', return_value=unsafe_info),
            mock.patch.object(monitor.socket, 'socket') as socket_factory,
        ):
            issues = monitor.evaluate_document_parser_socket(socket_path)
        self.assertIn('document_parser_health', issues)
        socket_factory.assert_not_called()

    def create_document_parser_installation(self):
        backend_live, _, _ = self.create_backend_release()
        chat = backend_live.resolve() / 'chat'
        service_source = chat / 'document_parser_service.py'
        worker_source = chat / 'document_worker.py'
        service_source.write_bytes(b'service fixture\n')
        worker_source.write_bytes(b'worker fixture\n')
        service_source.chmod(0o644)
        worker_source.chmod(0o644)
        installed_service = self.root / 'aichat-document-parser'
        installed_worker = self.root / 'aichat-document-worker'
        installed_service.write_bytes(service_source.read_bytes())
        installed_worker.write_bytes(worker_source.read_bytes())
        installed_service.chmod(0o755)
        installed_worker.chmod(0o755)
        return backend_live, installed_service, installed_worker

    def test_document_parser_installation_matches_active_release(self):
        backend_live, installed_service, installed_worker = (
            self.create_document_parser_installation()
        )
        self.assertEqual(
            monitor.evaluate_document_parser_installation(
                backend_live,
                installed_service,
                installed_worker,
                expected_uid=os.getuid(),
                expected_gid=os.getgid(),
            ),
            {},
        )

    def test_document_parser_installation_detects_tampering_and_modes(self):
        backend_live, installed_service, installed_worker = (
            self.create_document_parser_installation()
        )
        installed_worker.write_bytes(b'tampered worker\n')
        issues = monitor.evaluate_document_parser_installation(
            backend_live,
            installed_service,
            installed_worker,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )
        self.assertIn('document_parser_integrity', issues)

        installed_worker.write_bytes(
            (backend_live.resolve() / 'chat' / 'document_worker.py').read_bytes(),
        )
        installed_worker.chmod(0o775)
        issues = monitor.evaluate_document_parser_installation(
            backend_live,
            installed_service,
            installed_worker,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )
        self.assertIn('document_parser_integrity', issues)

    def test_evaluate_rejects_partial_parser_integrity_configuration(self):
        issues = monitor.evaluate(
            self.backups,
            self.restore_log,
            '',
            document_parser_service=self.root / 'missing',
        )
        self.assertIn('document_parser_integrity', issues)

    def test_detects_stale_or_permissive_backup(self):
        old = time.time() - monitor.BACKUP_MAX_AGE_SECONDS - 60
        os.utime(self.dump, (old, old))
        self.dump.chmod(0o640)
        issues = monitor.evaluate(self.backups, self.restore_log, '')
        self.assertIn('backup_stale', issues)
        self.assertIn('backup_permissions', issues)

    def test_last_restore_line_must_be_success(self):
        with self.restore_log.open('a', encoding='utf-8') as handle:
            handle.write('ERROR: restore failed\n')
        issues = monitor.evaluate(self.backups, self.restore_log, '')
        self.assertIn('restore_failed', issues)

    def test_state_round_trip_is_private(self):
        state_path = self.root / 'state' / 'state.json'
        expected = {'active': ['auth_burst'], 'last_sent': {'auth_burst': 1}}
        monitor.save_state(state_path, expected)
        self.assertEqual(monitor.load_state(state_path), expected)
        self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

    def test_notification_cooldown_survives_resolution_and_reappearance(self):
        now = 200_000
        state = {'active': [], 'last_sent': {}}
        issues = {'restore_drill_failed': 'fixture'}

        notify, resolved = monitor.notification_plan(issues, state, now, 86_400)
        self.assertEqual(notify, issues)
        self.assertEqual(resolved, {})
        state = {
            'active': ['restore_drill_failed'],
            'last_sent': {'restore_drill_failed': now},
        }
        notify, resolved = monitor.notification_plan({}, state, now + 300, 86_400)
        self.assertEqual(notify, {})
        self.assertEqual(resolved, {})
        state['active'] = []
        notify, resolved = monitor.notification_plan(
            issues, state, now + 600, 86_400,
        )
        self.assertEqual(notify, {})
        self.assertEqual(resolved, {})
        notify, _ = monitor.notification_plan(
            issues, state, now + 86_401, 86_400,
        )
        self.assertEqual(notify, issues)

    def test_recovery_notifications_are_opt_in_and_cooled_down(self):
        now = 300_000
        state = {
            'active': ['auth_burst'],
            'last_sent': {'auth_burst': now - 60},
            'last_recovery': {},
        }
        _, resolved = monitor.notification_plan(
            {}, state, now, 86_400, recovery_enabled=False,
        )
        self.assertEqual(resolved, {})
        _, resolved = monitor.notification_plan(
            {}, state, now, 86_400, recovery_enabled=True,
        )
        self.assertEqual(resolved, {'auth_burst': 'Condition is no longer present.'})
        state['last_recovery']['auth_burst'] = now
        _, resolved = monitor.notification_plan(
            {}, state, now + 300, 86_400, recovery_enabled=True,
        )
        self.assertEqual(resolved, {})

    def test_monitor_unit_uses_daily_alert_cooldown_without_recovery_spam(self):
        unit = (ROOT / 'ops/systemd/aichat-security-monitor.service').read_text(
            encoding='utf-8',
        )
        self.assertIn('Environment=ALERT_COOLDOWN_SECONDS=86400\n', unit)
        self.assertIn('Environment=RECOVERY_NOTIFICATIONS_ENABLED=false\n', unit)

    def test_backend_deploy_does_not_rewrite_unchanged_protected_units(self):
        deployer = (ROOT / 'scripts/deploy_backend.sh').read_text(encoding='utf-8')
        install_body = deployer.split('install_committed_units() {', 1)[1].split(
            '\n}', 1,
        )[0]
        restore_body = deployer.split('restore_units() {', 1)[1].split('\n}', 1)[0]

        self.assertIn("== '644:root:root'", install_body)
        self.assertIn('cmp --silent -- "$staged" "$target"', install_body)
        self.assertIn('changed_unit_indexes+=("$index")', install_body)
        self.assertIn('for index in "${changed_unit_indexes[@]}"', restore_body)

    def test_state_rejects_unsafe_mode_or_different_owner(self):
        state_path = self.root / 'state' / 'state.json'
        monitor.save_state(state_path, {'active': [], 'last_sent': {}})

        state_path.chmod(0o640)
        with self.assertRaisesRegex(RuntimeError, 'unsafe ownership or permissions'):
            monitor.load_state(state_path)

        state_path.chmod(0o600)
        with mock.patch.object(monitor.os, 'geteuid', return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(RuntimeError, 'unsafe ownership or permissions'):
                monitor.load_state(state_path)

    def test_credentials_parser_accepts_quotes(self):
        env_file = self.root / 'monitor.env'
        env_file.write_text("BOT_TOKEN='token-value'\nCHAT_ID=12345\nIGNORED=value\n", encoding='utf-8')
        env_file.chmod(0o600)
        self.assertEqual(
            monitor.parse_monitor_credentials(env_file),
            {'BOT_TOKEN': 'token-value', 'CHAT_ID': '12345'},
        )

    def test_credentials_parser_rejects_permissive_or_symlinked_file(self):
        env_file = self.root / 'monitor.env'
        env_file.write_text('BOT_TOKEN=token\nCHAT_ID=1\n', encoding='utf-8')
        env_file.chmod(0o640)
        with self.assertRaisesRegex(RuntimeError, 'credentials are unsafe'):
            monitor.parse_monitor_credentials(env_file)
        env_file.chmod(0o600)
        link = self.root / 'monitor-link.env'
        link.symlink_to(env_file)
        with self.assertRaisesRegex(RuntimeError, 'credentials are unsafe'):
            monitor.parse_monitor_credentials(link)

    def test_credentials_parser_accepts_only_exact_systemd_acl(self):
        credential_dir = self.root / 'credentials'
        credential_dir.mkdir()
        env_file = credential_dir / 'telegram.env'
        env_file.write_text('BOT_TOKEN=token\nCHAT_ID=1\n', encoding='utf-8')
        root_systemd_info = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o440,
            st_uid=0,
            st_gid=0,
            st_size=env_file.stat().st_size,
        )
        with (
            mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(credential_dir)}),
            mock.patch.object(Path, 'lstat', return_value=root_systemd_info),
            mock.patch.object(monitor, '_has_exact_acl', return_value=True),
        ):
            self.assertEqual(
                monitor.parse_monitor_credentials(env_file),
                {'BOT_TOKEN': 'token', 'CHAT_ID': '1'},
            )
        with (
            mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(credential_dir)}),
            mock.patch.object(Path, 'lstat', return_value=root_systemd_info),
            mock.patch.object(monitor, '_has_exact_acl', return_value=False),
        ):
            with self.assertRaisesRegex(RuntimeError, 'credentials are unsafe'):
                monitor.parse_monitor_credentials(env_file)

    def test_dedicated_monitor_backup_acl_geometry(self):
        self.backups.chmod(0o750)
        self.restore_log.chmod(0o640)
        with mock.patch.object(monitor, '_has_exact_acl', return_value=True):
            issues = monitor.evaluate(
                self.backups,
                self.restore_log,
                '',
                backup_expected_uid=os.getuid(),
                backup_expected_gid=os.getgid(),
                backup_monitor_uid=os.getuid() + 1,
            )
        self.assertEqual(issues, {})

        with mock.patch.object(monitor, '_has_exact_acl', return_value=False):
            issues = monitor.evaluate(
                self.backups,
                self.restore_log,
                '',
                backup_expected_uid=os.getuid(),
                backup_expected_gid=os.getgid(),
                backup_monitor_uid=os.getuid() + 1,
            )
        self.assertIn('backup_directory_permissions', issues)
        self.assertIn('restore_log_permissions', issues)

    def test_journal_reader_uses_absolute_executable(self):
        completed = mock.Mock(returncode=0, stdout='journal', stderr='')
        with mock.patch.object(monitor.subprocess, 'run', return_value=completed) as run:
            self.assertEqual(monitor.read_journal(), 'journal')
        self.assertEqual(run.call_args.args[0][0], '/usr/bin/journalctl')
        self.assertIn('--unit=aichat-restore-drill.service', run.call_args.args[0])

    def test_required_service_identities_are_checked_through_systemd(self):
        completed = mock.Mock(
            returncode=0,
            stderr='',
            stdout=(
                'Id=aichat-backend.service\n'
                'LoadState=loaded\n'
                'ActiveState=active\n'
                'SubState=running\n'
                'MainPID=123\n'
                'UID=992\n'
                'GID=948\n'
                'User=aichat\n'
                'Group=aichat-origin\n'
                'DynamicUser=no\n'
            ),
        )
        with (
            mock.patch.object(
                monitor.pwd,
                'getpwnam',
                return_value=SimpleNamespace(pw_uid=992),
            ),
            mock.patch.object(
                monitor.grp,
                'getgrnam',
                return_value=SimpleNamespace(gr_gid=948),
            ),
            mock.patch.object(monitor.subprocess, 'run', return_value=completed) as run,
        ):
            self.assertEqual(
                monitor.evaluate_service_identities((
                    ('aichat-backend.service', 'aichat', 'aichat-origin'),
                )),
                {},
            )
        self.assertEqual(run.call_args.args[0][0], '/usr/bin/systemctl')
        self.assertIn('--property=UID', run.call_args.args[0])
        self.assertEqual(
            run.call_args.kwargs['env'],
            {'LANG': 'C', 'PATH': '/usr/bin:/bin'},
        )

    def test_required_service_identity_drift_fails_closed(self):
        baseline = (
            'Id=aichat-backend.service\n'
            'LoadState=loaded\n'
            'ActiveState=active\n'
            'SubState=running\n'
            'MainPID=123\n'
            'UID=992\n'
            'GID=948\n'
            'User=aichat\n'
            'Group=aichat-origin\n'
            'DynamicUser=no\n'
        )
        mutations = (
            baseline.replace('MainPID=123', 'MainPID=0'),
            baseline.replace('UID=992', 'UID=1000'),
            baseline.replace('User=aichat', 'User=micu'),
            baseline.replace('ActiveState=active', 'ActiveState=failed'),
            baseline + 'UID=992\n',
        )
        with (
            mock.patch.object(
                monitor.pwd,
                'getpwnam',
                return_value=SimpleNamespace(pw_uid=992),
            ),
            mock.patch.object(
                monitor.grp,
                'getgrnam',
                return_value=SimpleNamespace(gr_gid=948),
            ),
        ):
            for output in mutations:
                with self.subTest(output=output):
                    completed = mock.Mock(returncode=0, stderr='', stdout=output)
                    with mock.patch.object(
                        monitor.subprocess,
                        'run',
                        return_value=completed,
                    ):
                        issues = monitor.evaluate_service_identities((
                            ('aichat-backend.service', 'aichat', 'aichat-origin'),
                        ))
                    self.assertEqual(set(issues), {'service_identity'})

            failed = mock.Mock(returncode=1, stderr='private diagnostic', stdout='')
            with mock.patch.object(monitor.subprocess, 'run', return_value=failed):
                issues = monitor.evaluate_service_identities((
                    ('aichat-backend.service', 'aichat', 'aichat-origin'),
                ))
            self.assertEqual(set(issues), {'service_identity'})
        self.assertEqual(
            set(monitor.evaluate_service_identities((('malformed',),))),
            {'service_identity'},
        )

    def test_systemd_unit_uses_dedicated_identity_and_credential(self):
        unit = (
            Path(__file__).resolve().parents[1]
            / 'ops/systemd/aichat-security-monitor.service'
        ).read_text(encoding='utf-8')
        self.assertIn('User=aichat-monitor\n', unit)
        self.assertIn('Group=aichat-monitor\n', unit)
        self.assertIn(
            'SupplementaryGroups=systemd-journal clamav aichat-parser '
            'aichat-origin aichat\n',
            unit,
        )
        self.assertIn('ProtectHome=tmpfs\n', unit)
        self.assertIn('LoadCredential=telegram.env:/home/micu/scripts/.env\n', unit)
        self.assertIn('--credentials=%d/telegram.env', unit)
        self.assertNotIn('User=micu\n', unit)
        self.assertNotIn('BindReadOnlyPaths=/home/micu/backups/nvidia_db /home/micu/scripts/.env', unit)

        path_unit = (
            Path(__file__).resolve().parents[1]
            / 'ops/systemd/aichat-config-watch.path'
        ).read_text(encoding='utf-8')
        self.assertIn('PathChanged=/home/micu/nvidia/backend\n', path_unit)
        self.assertIn('PathChanged=/home/micu/nvidia/backend/.env\n', path_unit)
        self.assertIn('PathChanged=/etc/nginx/sites-available/aichat.micutu.com\n', path_unit)
        self.assertIn(
            'PathChanged=/etc/systemd/system/aichat-document-parser.service\n',
            path_unit,
        )
        self.assertIn('PathChanged=/etc/systemd/system/aichat-clamd.service\n', path_unit)
        self.assertIn('PathChanged=/etc/clamav/clamd.conf\n', path_unit)
        self.assertIn('PathChanged=/etc/aichat/model-status-private.pem\n', path_unit)
        self.assertIn('PathChanged=/etc/aichat/model-status-public.pem\n', path_unit)
        self.assertIn(
            'PathChanged=/etc/aichat-release-provenance/private.pem\n',
            path_unit,
        )
        self.assertIn(
            'PathChanged=/etc/aichat-release-provenance/public\n',
            path_unit,
        )
        self.assertIn('PathChanged=/usr/local/libexec/aichat-security-monitor\n', path_unit)
        self.assertIn(
            'PathChanged=/usr/local/libexec/aichat-release-provenance\n',
            path_unit,
        )
        self.assertIn(
            'PathChanged=/usr/local/libexec/aichat-runtime-secret-check\n',
            path_unit,
        )

    def test_release_provenance_monitor_uses_fixed_bounded_verifier(self):
        checker = self.root / 'provenance-checker'
        checker.write_text('#!/bin/sh\n', encoding='ascii')
        checker.chmod(0o755)
        release = self.root / 'release-20261020T010203_123456789'
        release.mkdir(mode=0o755)
        live = self.root / 'active-release'
        live.symlink_to(release)
        completed = mock.Mock(
            returncode=0,
            stdout='Verified frontend release with key ' + ('a' * 64) + '\n',
            stderr='',
        )
        with mock.patch.object(monitor.subprocess, 'run', return_value=completed) as run:
            issues = monitor.evaluate_release_provenance(
                live,
                'frontend',
                checker=checker,
                checker_expected_uid=os.getuid(),
                checker_expected_gid=os.getgid(),
            )
        self.assertEqual(issues, {})
        self.assertEqual(
            run.call_args.args[0],
            [
                str(checker),
                'verify',
                '--family',
                'frontend',
                '--release',
                str(release),
            ],
        )
        self.assertEqual(run.call_args.kwargs['timeout'], 20)
        self.assertEqual(run.call_args.kwargs['env'], {'LANG': 'C', 'PATH': '/usr/bin:/bin'})

    def test_release_provenance_monitor_fails_closed(self):
        checker = self.root / 'provenance-checker'
        checker.write_text('#!/bin/sh\n', encoding='ascii')
        checker.chmod(0o755)
        release = self.root / 'release-20261020T010203_123456789'
        release.mkdir(mode=0o755)
        live = self.root / 'active-release'
        live.symlink_to(release)
        failed = mock.Mock(returncode=1, stdout='', stderr='private diagnostic')
        with mock.patch.object(monitor.subprocess, 'run', return_value=failed):
            issues = monitor.evaluate_release_provenance(
                live,
                'backend',
                checker=checker,
                checker_expected_uid=os.getuid(),
                checker_expected_gid=os.getgid(),
            )
        self.assertEqual(
            issues,
            {
                'backend_provenance': (
                    'The active backend release has missing or invalid signed provenance.'
                ),
            },
        )

    def test_monitor_shared_lock_defers_during_release_operation(self):
        lock = self.root / 'release-operation.lock'
        lock.touch(mode=0o644)
        lock.chmod(0o644)
        descriptor = monitor.acquire_release_monitor_lock(
            lock,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )
        self.assertIsInstance(descriptor, int)
        os.close(descriptor)

        owner = os.open(lock, os.O_RDWR | os.O_CLOEXEC)
        try:
            monitor.fcntl.flock(owner, monitor.fcntl.LOCK_EX | monitor.fcntl.LOCK_NB)
            self.assertIsNone(
                monitor.acquire_release_monitor_lock(
                    lock,
                    expected_uid=os.getuid(),
                    expected_gid=os.getgid(),
                )
            )
        finally:
            os.close(owner)

    def test_monitor_rejects_unsafe_release_operation_lock(self):
        lock = self.root / 'release-operation.lock'
        lock.touch(mode=0o600)
        lock.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'unsafe shape'):
            monitor.acquire_release_monitor_lock(
                lock,
                expected_uid=os.getuid(),
                expected_gid=os.getgid(),
            )

    def create_frontend_release(self):
        release_root = self.root / 'releases'
        release = release_root / 'release-20261007T010203_123456789'
        assets = release / 'assets'
        assets.mkdir(parents=True, mode=0o755)
        release_root.chmod(0o755)
        release.chmod(0o755)
        index = release / 'index.html'
        script = assets / 'index-test.js'
        index.write_text('<!doctype html>\n', encoding='utf-8')
        script.write_text('export default true\n', encoding='utf-8')
        index.chmod(0o644)
        script.chmod(0o644)
        manifest = release / monitor.FRONTEND_MANIFEST
        manifest.write_text(
            ''.join(
                f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(release)}\n'
                for path in (script, index)
            ),
            encoding='ascii',
        )
        manifest.chmod(0o644)
        live = self.root / 'live'
        live.symlink_to(release)
        return live, release_root, index

    def frontend_issues(self, live, release_root):
        return monitor.evaluate_frontend_release(
            live,
            release_root,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )

    def test_frontend_release_manifest_accepts_unchanged_root_owned_shape(self):
        live, release_root, _ = self.create_frontend_release()
        self.assertEqual(self.frontend_issues(live, release_root), {})

    def test_frontend_release_manifest_detects_content_tampering(self):
        live, release_root, index = self.create_frontend_release()
        index.write_text('tampered\n', encoding='utf-8')
        self.assertIn('frontend_integrity', self.frontend_issues(live, release_root))

    def test_frontend_release_manifest_detects_unsafe_permissions(self):
        live, release_root, index = self.create_frontend_release()
        index.chmod(0o664)
        self.assertIn('frontend_integrity', self.frontend_issues(live, release_root))

    def test_frontend_release_manifest_rejects_symlinked_content(self):
        live, release_root, _ = self.create_frontend_release()
        unsafe = live.resolve() / 'assets' / 'unsafe.js'
        unsafe.symlink_to('/etc/passwd')
        self.assertIn('frontend_integrity', self.frontend_issues(live, release_root))

    def test_release_retention_detects_excess_directories(self):
        live, release_root, _ = self.create_frontend_release()
        for sequence in range(3):
            (release_root / f'release-20261007T02020{sequence}_{sequence:09d}').mkdir()
        issues = monitor.evaluate_release_retention(
            live,
            release_root,
            issue_key='frontend_release_retention',
        )
        self.assertIn('frontend_release_retention', issues)

    def test_release_retention_accepts_active_and_two_rollbacks(self):
        live, release_root, _ = self.create_frontend_release()
        for sequence in range(2):
            (release_root / f'release-20261007T02020{sequence}_{sequence:09d}').mkdir()
        self.assertEqual(
            monitor.evaluate_release_retention(
                live,
                release_root,
                issue_key='frontend_release_retention',
            ),
            {},
        )

    def test_release_retention_rejects_unrecognized_entry(self):
        live, release_root, _ = self.create_frontend_release()
        (release_root / '.staging-untrusted').mkdir()
        issues = monitor.evaluate_release_retention(
            live,
            release_root,
            issue_key='frontend_release_retention',
        )
        self.assertIn('frontend_release_retention', issues)

    def create_backend_release(self):
        release_root = self.root / 'backend-releases'
        release = release_root / 'release-20261013T010203_123456789'
        package = release / 'chat'
        package.mkdir(parents=True, mode=0o755)
        release_root.chmod(0o755)
        release.chmod(0o755)
        manage = release / 'manage.py'
        status_check = release / monitor.MODEL_STATUS_CHECK_RELATIVE
        module = package / 'models.py'
        commit = release / '.release-commit'
        manage.write_text('raise SystemExit(0)\n', encoding='utf-8')
        status_check.write_text('raise SystemExit(0)\n', encoding='utf-8')
        module.write_text('DEPLOYED = True\n', encoding='utf-8')
        commit.write_text('a' * 40 + '\n', encoding='ascii')
        for path in (manage, status_check, module, commit):
            path.chmod(0o644)
        manifest = release / monitor.RELEASE_MANIFEST
        manifest.write_text(
            ''.join(
                f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(release)}\n'
                for path in (commit, module, manage, status_check)
            ),
            encoding='ascii',
        )
        manifest.chmod(0o644)
        live = self.root / 'backend-current'
        live.symlink_to(release)
        return live, release_root, manage

    def backend_issues(self, live, release_root):
        return monitor.evaluate_backend_release(
            live,
            release_root,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )

    def test_backend_release_manifest_accepts_unchanged_root_owned_shape(self):
        live, release_root, _ = self.create_backend_release()
        self.assertEqual(self.backend_issues(live, release_root), {})

    def test_backend_release_manifest_detects_content_tampering(self):
        live, release_root, manage = self.create_backend_release()
        manage.write_text('tampered = True\n', encoding='utf-8')
        self.assertIn('backend_integrity', self.backend_issues(live, release_root))

    def test_evaluate_rejects_partial_backend_monitor_configuration(self):
        issues = monitor.evaluate(
            self.backups,
            self.restore_log,
            '',
            backend_live=self.root / 'missing',
        )
        self.assertIn('backend_integrity', issues)

    def create_python_environment_release(self):
        release_root = self.root / 'python-envs'
        release = release_root / 'release-20261013T020304_123456789'
        bin_dir = release / 'bin'
        template_dir = release / 'lib' / 'package' / 'templates'
        bin_dir.mkdir(parents=True, mode=0o755)
        template_dir.mkdir(parents=True, mode=0o755)
        release_root.chmod(0o755)
        release.chmod(0o755)
        for directory in (path for path in release.rglob('*') if path.is_dir()):
            directory.chmod(0o755)
        python = bin_dir / 'python'
        package = release / 'lib' / 'package' / '__init__.py'
        template = template_dir / '[Content_Types].xml'
        commit = release / '.release-commit'
        requirements = release / '.release-requirements.txt'
        requirements_lock = release / '.release-requirements.lock'
        requirements_hash = release / '.release-requirements.sha256'
        sbom = release / '.release-sbom.cdx.json'
        python.write_bytes(b'python fixture\n')
        package.write_text('VERSION = 1\n', encoding='utf-8')
        template.write_text('<types />\n', encoding='utf-8')
        commit.write_text('b' * 40 + '\n', encoding='ascii')
        requirements.write_text('package==1\n', encoding='ascii')
        requirements_lock.write_text('package==1 --hash=sha256:' + 'a' * 64 + '\n', encoding='ascii')
        requirements_hash.write_text('fixture\n', encoding='ascii')
        sbom.write_text('{}\n', encoding='ascii')
        python.chmod(0o755)
        for path in (
            package, template, commit, requirements, requirements_lock,
            requirements_hash, sbom,
        ):
            path.chmod(0o644)
        manifest = release / monitor.RELEASE_MANIFEST
        files = (
            commit, requirements, requirements_lock, requirements_hash, sbom,
            python, package, template,
        )
        manifest.write_text(
            ''.join(
                f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(release)}\n'
                for path in files
            ),
            encoding='ascii',
        )
        manifest.chmod(0o644)
        live = self.root / 'python-current'
        live.symlink_to(release)
        return live, release_root, python

    def python_environment_issues(self, live, release_root):
        return monitor.evaluate_python_environment_release(
            live,
            release_root,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )

    def test_python_environment_manifest_accepts_executable_and_bracketed_path(self):
        live, release_root, _ = self.create_python_environment_release()
        self.assertEqual(self.python_environment_issues(live, release_root), {})

    def test_python_environment_manifest_rejects_non_executable_interpreter(self):
        live, release_root, python = self.create_python_environment_release()
        python.chmod(0o644)
        self.assertIn(
            'python_environment_integrity',
            self.python_environment_issues(live, release_root),
        )

    def test_python_environment_manifest_requires_sbom(self):
        live, release_root, _ = self.create_python_environment_release()
        sbom = live.resolve() / '.release-sbom.cdx.json'
        sbom.unlink()
        manifest = live.resolve() / monitor.RELEASE_MANIFEST
        manifest.write_text(
            ''.join(
                f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(live.resolve())}\n'
                for path in live.resolve().rglob('*')
                if path.is_file() and path.name != monitor.RELEASE_MANIFEST
            ),
            encoding='ascii',
        )
        self.assertIn(
            'python_environment_integrity',
            self.python_environment_issues(live, release_root),
        )

    def test_evaluate_rejects_partial_python_environment_configuration(self):
        issues = monitor.evaluate(
            self.backups,
            self.restore_log,
            '',
            python_environment_live=self.root / 'missing',
        )
        self.assertIn('python_environment_integrity', issues)

    def test_model_status_health_uses_only_immutable_paths_and_minimal_env(self):
        backend_live, _, _ = self.create_backend_release()
        python_live, _, python = self.create_python_environment_release()
        completed = mock.Mock(
            returncode=0,
            stdout='model_status=degraded\n',
            stderr='',
        )
        with mock.patch.object(monitor.subprocess, 'run', return_value=completed) as run:
            self.assertEqual(
                monitor.evaluate_model_status_health(backend_live, python_live),
                {},
            )
        expected_checker = backend_live.resolve() / monitor.MODEL_STATUS_CHECK_RELATIVE
        self.assertEqual(run.call_args.args[0], [str(python), str(expected_checker)])
        self.assertEqual(run.call_args.kwargs['cwd'], backend_live.resolve())
        self.assertNotIn('CREDENTIALS_DIRECTORY', run.call_args.kwargs['env'])
        self.assertNotIn('NVIDIA_API_KEY', run.call_args.kwargs['env'])

    def test_model_status_health_fails_closed_on_error_or_timeout(self):
        backend_live, _, _ = self.create_backend_release()
        python_live, _, _ = self.create_python_environment_release()
        failed = mock.Mock(returncode=1, stdout='', stderr='private diagnostic')
        with mock.patch.object(monitor.subprocess, 'run', return_value=failed):
            issues = monitor.evaluate_model_status_health(backend_live, python_live)
        self.assertEqual(
            issues,
            {'model_status_health': 'The signed runtime model status failed independent verification.'},
        )
        with mock.patch.object(
            monitor.subprocess,
            'run',
            side_effect=subprocess.TimeoutExpired('checker', 15),
        ):
            issues = monitor.evaluate_model_status_health(backend_live, python_live)
        self.assertIn('model_status_health', issues)

    def test_evaluate_requires_both_releases_for_model_status_health(self):
        issues = monitor.evaluate(
            self.backups,
            self.restore_log,
            '',
            model_status_check=True,
        )
        self.assertIn('model_status_health', issues)

    def test_model_lifecycle_probe_events_alert_privately_with_dedup(self):
        journal = '\n'.join([
            'event=model_probe_discovered count=3',
            'event=model_probe_eol count=1',
            'event=model_probe_outage count=2',
            'event=model_probe_recovery count=1',
            'event=model_probe_image_changed unavailable=1',
        ])
        issues = monitor.evaluate(self.backups, self.restore_log, journal)
        expected_keys = {
            'model_probe_discovered',
            'model_probe_eol',
            'model_probe_outage',
            'model_probe_recovery',
            'model_probe_image_changed',
        }
        self.assertEqual(set(issues), expected_keys)
        for key, text in issues.items():
            self.assertNotIn('nvapi-', text)
            self.assertNotIn('prompt', text.lower())
        notify, _ = monitor.notification_plan(
            issues,
            {'last_sent': {k: 1000 for k in expected_keys}},
            1100,
            86400,
        )
        self.assertEqual(notify, {})


if __name__ == '__main__':
    unittest.main()
