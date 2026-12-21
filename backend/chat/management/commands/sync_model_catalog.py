"""Import verified signed model availability and discovery state into PostgreSQL."""
from django.core.management.base import BaseCommand

from chat.model_registry import sync_from_signed_status


class Command(BaseCommand):
    help = 'Sync verified signed model_status.json availability and discovered models into PostgreSQL.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Inspect sync actions without modifying PostgreSQL.',
        )

    def handle(self, *args, **opts):
        dry = bool(opts['dry_run'])
        summary = sync_from_signed_status(dry_run=dry)
        if not summary.get('synced'):
            self.stdout.write(
                self.style.WARNING(
                    f"Model catalog sync skipped ({summary.get('reason', 'untrusted')}).",
                )
            )
            return
        prefix = '[dry-run] ' if dry else ''
        self.stdout.write(
            self.style.SUCCESS(
                f"{prefix}Synced {summary['status_updated']} models; "
                f"{summary['discovered_created']} new pending review; "
                f"{summary['events_recorded']} transitions recorded.",
            )
        )
