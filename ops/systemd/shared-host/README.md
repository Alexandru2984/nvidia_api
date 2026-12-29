# Shared-host service isolation

These units are compensating controls for the owner's explicit decision to keep
passwordless sudo on the interactive `micu` account. Install one service at a
time, with its own config backup, health probes and rollback. Never grant a
service membership in the `micu` group.

## Umami

The unit expects a non-login `umami` user/group and a root-managed environment
file readable only by that group:

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin umami
sudo install -d -o root -g umami -m 0750 /etc/umami
sudo install -o root -g umami -m 0640 /home/micu/umami/.env /etc/umami/umami.env
sudo install -o root -g root -m 0444 /dev/null /etc/umami/empty.env
sudo install -o root -g root -m 0644 ops/systemd/shared-host/umami.service /etc/systemd/system/umami.service
sudo systemctl daemon-reload
sudo systemctl restart umami.service
```

Before restart, retain `/etc/systemd/system/umami.service` and its drop-ins in a
root-readable rollback directory. Acceptance requires all of the following:

```bash
systemctl is-active umami.service
curl -fsS http://127.0.0.1:3010/api/heartbeat
curl -fsS https://analytics.micutu.com/api/heartbeat
systemctl show umami.service -p User -p NoNewPrivileges -p ProtectHome -p ProtectSystem
systemd-analyze security umami.service --no-pager
```

On failure, restore the prior unit/drop-ins, run `systemctl daemon-reload`, and
restart. The dedicated user and protected environment file may remain unused;
do not delete either during an incident rollback.

## Pastebox

Pastebox keeps its mutable SQLite database in a systemd state directory while
the existing build and public assets are mounted read-only. Its hard-coded
`../config.json` lookup resolves from `runtime` to the protected config bind:

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin pastebox
sudo install -d -o root -g pastebox -m 0750 /etc/pastebox
sudo install -o root -g pastebox -m 0440 /home/micu/pastebox/backend/config.json /etc/pastebox/config.json
sudo install -d -o pastebox -g pastebox -m 0700 /var/lib/pastebox/runtime
sudo install -d -o pastebox -g pastebox -m 0700 /var/lib/pastebox/runtime/public
sudo install -d -o pastebox -g pastebox -m 0700 /var/lib/pastebox/runtime/uploads
sudo systemctl stop pastebox.service
sudo sqlite3 /home/micu/pastebox/backend/build/pastebox.db \
  ".backup '/var/lib/pastebox/runtime/pastebox.db'"
sudo chown pastebox:pastebox /var/lib/pastebox/runtime/pastebox.db
sudo chmod 0600 /var/lib/pastebox/runtime/pastebox.db
sudo install -o root -g root -m 0644 ops/systemd/shared-host/pastebox.service /etc/systemd/system/pastebox.service
sudo systemctl daemon-reload
sudo systemctl start pastebox.service
```

Run `PRAGMA quick_check` against both the pre-migration backup and active state,
then probe `/api/health` on loopback and the public hostname. On rollback, stop
the isolated service and use SQLite `.backup` from the active state database
back to the legacy path before restoring the old unit; this preserves pastes
created after migration.

## Video

The Django/Channels service uses a dedicated identity, a root-managed secret
file and a systemd state directory. The application checkout and virtualenv are
visible read-only; the rest of `/home` is hidden from the process.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin videoapp
sudo install -d -o root -g videoapp -m 0750 /etc/video
sudo install -o root -g videoapp -m 0640 /etc/video.env /etc/video/video.env
sudo install -d -o videoapp -g videoapp -m 0700 /var/lib/video
sudo systemctl stop video.service
sudo sqlite3 /home/micu/Video/db.sqlite3 \
  ".backup '/var/lib/video/db.sqlite3'"
sudo chown videoapp:videoapp /var/lib/video/db.sqlite3
sudo chmod 0600 /var/lib/video/db.sqlite3
sudo install -o root -g root -m 0644 ops/systemd/shared-host/video.service /etc/systemd/system/video.service
sudo systemctl daemon-reload
sudo systemctl start video.service
```

Validate both databases with `PRAGMA quick_check`, compare non-sensitive table
counts, and probe `/healthz` through loopback and the public hostname. Verify
that `videoapp` can update its state database but cannot write the checkout or see
other projects below `/home/micu`. On rollback, stop the isolated unit, copy
new writes back with SQLite `.backup`, restore the saved unit and restart.

## Shared Redis

The applications share one Redis server on the loopback interface. Each has its own account, limited to its key prefixes and
to the commands it uses. The default account is off, no application has a Pub/Sub channel, and only `ops_admin` can
administer the server. `redis/users.acl.template` is the policy, with `#HASH` in place of the SHA-256 of each password.

`python3 scripts/test_redis_acl.py` checks the policy on a disposable server without a network port. To change access,
edit the template, run the test, then make the same change in `/etc/redis/users.acl` and run `ACL LOAD` as `ops_admin`.
This prints nothing when the live policy matches the template:

```bash
sudo sed -E 's/#[0-9a-f]{64}/#HASH/g' /etc/redis/users.acl | diff - ops/systemd/shared-host/redis/users.acl.template
```

## Webhook CI/CD

The public receiver must never execute deploy commands directly. It runs as the
dedicated `webhook-cicd` user, validates GitHub's existing HMAC and branch rules,
and writes only to 15 pre-created request files. It cannot create new queue
entries, see `/home`, access sudo, or reach a non-loopback address.

A root dispatcher reads no request body or command: it checks only the fixed
files and starts the matching `webhook-deploy@<id>.service`. The deploy unit is
a short-lived, non-listening automation task under the trusted interactive
`micu` identity. Its root-owned script contains the complete project/target
allowlist and its mount namespace exposes only those checkouts. A compromised
receiver can request approved deploys (availability risk), but cannot supply a
command, path, target or unit name.

Before installation, back up the effective unit, drop-ins, hook config and
scripts to a root-only rollback directory. Then create the identity, protected
config, fixed request files and root-owned executables:

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin webhook-cicd
sudo install -d -o root -g webhook-cicd -m 0750 /etc/webhook-cicd
sudo install -d -o root -g root -m 0755 /var/lib/webhook-cicd
sudo install -d -o root -g webhook-cicd -m 0710 /var/lib/webhook-cicd/requests
for id in brainfuck cobol code-forest crystal drogon-blog lisp lua nvidia pastebox taskmanager ruby pcep expense pixel-art micu-market; do
  sudo install -o root -g webhook-cicd -m 0620 /dev/null "/var/lib/webhook-cicd/requests/$id"
done
sudo install -o root -g webhook-cicd -m 0620 /dev/null /var/lib/webhook-cicd/requests/self-test
sudo install -o root -g root -m 0755 ops/systemd/shared-host/scripts/webhook-cicd-* /usr/local/libexec/
```

Generate `/etc/webhook-cicd/hooks.json` from the current config without printing
or changing its HMAC secret. For every hook, replace `execute-command` with
`/usr/local/libexec/webhook-cicd-enqueue`, replace the working directory with
`/var/lib/webhook-cicd`, and pass only its own hook ID as one fixed string
argument. Install the four tracked units, daemon-reload, enable/start the path
and receiver, then make the legacy config copies root-only.

Acceptance requires: all 15 HMAC and main-branch rules remain present; an
unsigned request causes no queue/deploy; a synthetic `self-test` request starts
only a no-op test instance; the receiver namespace cannot see `/home/micu`; the
request directory rejects new filenames; loopback and public hook endpoints
respond; and the receiver's systemd exposure is `OK`. Do not trigger a real
project deploy merely to test this boundary.

`webhook-cicd-deploy` waits until every workflow run and check of the pushed
commit is green. It then updates a clean checkout of `main` to exactly that
commit and continues by target type:

| Type | Targets | After the checkout is updated |
| --- | --- | --- |
| `restart` | lisp, lua, ruby | Installs gems and assets (ruby), restarts, and waits for a stable health check. A failure restores the previous commit. |
| `release` | cobol, nvidia, pastebox, taskmanager, pixel-art, micu-market | Never restarts. The service runs a release that an operator builds, and the log says `NOT RELEASED` when that release lacks the new commit. |
| `docker` | expense, pcep | Applies compose changes to the pinned image and waits until it is healthy. New images are built by hand, with the same `NOT RELEASED` line. |
| `project` | brainfuck, code-forest, crystal, drogon-blog | Runs the project's own script, which verifies the new version before or after activation. The script of drogon-blog also applies ordinary migrations and updates the checkout itself. |

Every run ends with one line in the log of the target, `RESULT: ...`:

| Result | Exit code | Meaning |
| --- | --- | --- |
| `DEPLOYED` | 0 | The named commit runs and passed the checks of its type |
| `ALREADY LIVE` | 0 | The commit changes nothing that runs |
| `NOT RELEASED` | 0 | The checkout is updated, the service still runs the named older release |
| `NOT DEPLOYED` | 1, 65 or 75 | Nothing changed: CI or the preparation failed (1), the checkout or a migration needs a person (65), or CI is unfinished, cancelled or unknown, or another deployment is running (75) |
| `ROLLED BACK` | 1 | The new commit was started, failed, and the named older one runs again |
| `FAILED`, `DOWN` | other | The line says what is known about the service |

After exit code 75 nothing tries again by itself: run the command in the result line. An
exit code other than 0 fails the unit, which sends an alert through
`swift-vapor-alert@.service`. The alert carries the end of the log, so it ends with the
same line. A script of a project can print its own `RESULT:` line, which is then used. A commit that changes only documentation, tests or
CI does not restart a `restart` target.

A restart cannot apply a change under `db/` (ruby) or in `deps.lock.json` (lisp),
so such a commit is refused before anything changes. Apply it by hand: update the
checkout with `git merge --ff-only origin/main`, run the migration or install the
locked sources, then restart the service.

To see which commit every application really runs, run `release-status` as `micu`
(installed in `/usr/local/bin`, optionally with names of applications). It reads running
processes and containers, compares them with `main` on GitHub and changes nothing. Exit
code 1 means that the parts of one application run different commits, or that a process
still runs a replaced release.

`scripts/test_webhook_deploy.py` covers these rules with stand-in commands. After
a change is merged, install the files from the checkout with the `install`
command above, then run `systemctl daemon-reload` if the unit changed.

Install `ops/nginx/shared-host/webhook-rate-limit.conf` in `/etc/nginx/conf.d/`
and the tracked webhook vhost in `/etc/nginx/sites-available/`, then run
`nginx -t` before reload. The vhost accepts only POST on the proxied route,
rejects peers outside the Cloudflare/tunnel origin boundary, limits each real
client to 30 requests/minute with a small burst, caps GitHub's payload at its
25 MiB delivery limit and bounds proxy/body timeouts. Keep ACME reachable on
plain HTTP. Acceptance includes a 405/403 for a public GET, 429 under a bounded
unsigned burst, no queued deployment, and a clean nginx error journal.

## Finance anomaly detector

The F#/.NET service keeps its published application and static assets read-only
and moves both SQLite and ASP.NET Data Protection keys into a private systemd
state directory. Runtime settings live in a root-managed environment file.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin financeapp
sudo install -d -o root -g financeapp -m 0750 /etc/finance-anomaly-detector
sudo install -o root -g financeapp -m 0640 /home/micu/f_sharp/.env /etc/finance-anomaly-detector/app.env
sudo install -d -o financeapp -g financeapp -m 0700 /var/lib/finance-anomaly-detector/keys
sudo systemctl stop finance-anomaly-detector.service
sudo sqlite3 /home/micu/f_sharp/data/finance.db \
  ".backup '/var/lib/finance-anomaly-detector/finance.db'"
sudo install -o financeapp -g financeapp -m 0600 /home/micu/f_sharp/data/keys/*.xml \
  /var/lib/finance-anomaly-detector/keys/
sudo chown financeapp:financeapp /var/lib/finance-anomaly-detector/finance.db
sudo chmod 0600 /var/lib/finance-anomaly-detector/finance.db
```

Before starting, replace `DB_PATH` and `KEYS_DIR` in the protected environment
with `/var/lib/finance-anomaly-detector/finance.db` and
`/var/lib/finance-anomaly-detector/keys`. Install the tracked unit, reload and
start. Acceptance requires matching safe row counts plus `quick_check`, a
rolled-back write transaction, preserved Data Protection key hashes, public and
loopback pages, login negative-path behavior, hidden unrelated homes, read-only
release/static assets and a clean restart. On rollback, stop the isolated unit,
SQLite-backup current state to the legacy path, restore any newly generated key
files, restore the old unit and start it as `micu`.

## Crystal traffic analyzer

This service legitimately reads nginx access/error logs, but it does not need
the rest of the host. The dedicated `crystaltraffic` identity receives `adm` as
a supplementary group inside a mount namespace where all of `/var/log` is
inaccessible except a read-only bind of `/var/log/nginx`. The checkout is
read-only and its `logs` subdirectory is over-mounted by private service state.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin crystaltraffic
sudo install -d -o root -g crystaltraffic -m 0750 /etc/traffic-analyzer
sudo install -o root -g crystaltraffic -m 0640 \
  /home/micu/crystal/traffic-analyzer/.env /etc/traffic-analyzer/app.env
sudo install -d -o crystaltraffic -g crystaltraffic -m 0700 \
  /var/lib/traffic-analyzer/logs
sudo install -o crystaltraffic -g crystaltraffic -m 0600 \
  /home/micu/crystal/traffic-analyzer/logs/app.log \
  /var/lib/traffic-analyzer/logs/app.log
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/traffic-analyzer.service \
  /etc/systemd/system/traffic-analyzer.service
```

Before restart, move the untracked dotenv/source backup copies into the root-only
rollback directory: they contain superseded credential material and are not
runtime inputs. After acceptance, make the legacy active dotenv root-only. The
old password also exists in Git history, so owner password rotation remains a
mandatory manual gate even though the deployed code uses only a bcrypt hash.

Acceptance requires login/static/redirect/WebSocket-negative behavior, the
ability to follow current nginx logs across a clean restart, a writable private
application log, and namespace proof that other home projects and non-nginx logs
are absent. On rollback, restore the old unit, dotenv ownership, app log and
quarantined backup files, then restart as `micu`.

## Ruby Bookmarks

The Rails service processes public authentication/import input, fetches bookmark
metadata from the network, sends password-reset mail and stores application,
queue, cache and cable state in SQLite. It therefore keeps outbound IPv4/IPv6
access but moves every writable path and secret away from the checkout. The
checkout, including precompiled assets, is read-only; private state is mounted
over `storage` and an ephemeral runtime directory is mounted over `tmp`. The
Ruby image-processing stack uses FFI trampolines, so this unit cannot enable
`MemoryDenyWriteExecute`; the remaining privilege, filesystem and capability
controls still apply.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin bookmarksapp
sudo install -d -o root -g bookmarksapp -m 0750 /etc/bookmarks
sudo install -o root -g bookmarksapp -m 0640 \
  /home/micu/ruby_on_rails/config/master.key /etc/bookmarks/master.key
sudo install -d -o bookmarksapp -g bookmarksapp -m 0700 \
  /var/lib/bookmarks/storage
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/bookmarks.service \
  /etc/systemd/system/bookmarks.service
```

Create `/etc/bookmarks/bookmarks.env` as `root:bookmarksapp` mode `0640` using a
root-controlled editor, with the non-secret runtime settings and SMTP settings
from the previous unit. Never place the SMTP credential on a command line or in
`Environment=`. Stop the old service before taking final SQLite `.backup`
copies of all four production databases into `/var/lib/bookmarks/storage`, then
make every copied database and sidecar private to `bookmarksapp`. Preserve the
old unit, key, environment metadata and consistent database backups in a mode
`0700` root-owned rollback directory.

Acceptance requires dependency/code scans and the full Rails suite, `quick_check`
plus matching safe row counts for every database, no pending migration, login and
CSRF negative paths, public/origin health, outbound metadata and SMTP contract
checks that disclose no secrets, a read-only checkout, hidden unrelated homes,
private state, a clean restart and bounded resource use. The credential exposed
by the previous inline systemd environment must be revoked and replaced at the
SMTP provider; moving it to the protected file only removes further local
disclosure. On rollback, stop the isolated service, back up its current SQLite
state, restore the old databases/unit/key ownership and restart as `micu`.

## GT Shop

GT Shop is deployed only as a legacy Spring Boot fat JAR. Copy the reviewed JAR
into root-owned `/opt/gtshop`; do not execute the `micu`-writable home copy. The
service needs only loopback PostgreSQL access, so the dedicated `gtshopapp`
identity has no home visibility or external network route. JVM JIT prevents use
of `MemoryDenyWriteExecute`; capabilities, namespaces, filesystem access,
resource use and address families remain bounded.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin gtshopapp
sudo install -d -o root -g root -m 0755 /opt/gtshop
sudo install -o root -g root -m 0444 \
  /home/micu/gt-shop-2.0.0.jar /opt/gtshop/gt-shop-2.0.0.jar
sudo install -d -o root -g gtshopapp -m 0750 /etc/gtshop
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/gtshop.service /etc/systemd/system/gtshop.service
```

Create `/etc/gtshop/app.env` as `root:gtshopapp` mode `0640`. It must set the
loopback server address/port, local database URL and user, a newly rotated
database password, a newly generated high-entropy `JWT_SECRET`, and
`SPRING_JPA_HIBERNATE_DDL_AUTO=validate`. The embedded default JWT secret is
known material and must never be used. JWT rotation intentionally invalidates
all existing bearer tokens.

Before rotating anything, preserve the old unit/drop-in/environment, JAR hash,
role attributes, table counts and a verified custom-format `pg_dump` in a mode
`0700` root-owned rollback directory. Rotate the PostgreSQL role password and
activate the matching protected environment in the same stopped-service window.
Rollback must restore both the old role password and old unit/config before
starting the service.

The legacy artifact embeds Spring Boot 3.4.1, Spring Framework 6.2.1, Spring
Security 6.4.2 and Tomcat 10.1.34 and has no source/build checkout on this host.
Isolation does not remediate that dependency debt. A reviewed source recovery,
dependency upgrade, test suite and rebuilt signed artifact remain mandatory.
Until then, nginx must fail closed for the anonymously permitted user, cart and
checkout controllers and must not publish API documentation. Acceptance also
requires database continuity, invalid-token/anonymous denials at the public
boundary, public static/reward behavior, loopback-only listening, namespace and
network isolation, a clean restart and warning-level journal review.

Install `ops/nginx/shared-host/gtshop-rate-limit.conf` in nginx's `http` context
and `ops/nginx/shared-host/gtshop.conf` as the site. The boundary deliberately
allows only `POST /RewardHub/api/auth/login` and
`GET /RewardHub/api/rewards`; every other backend path is denied. This suspends
profile, cart and checkout behavior rather than exposing unauthenticated reads
and writes. Restore those routes only after a rebuilt backend enforces and tests
object-level authorization itself.

## R traffic intelligence

The Shiny dashboard needs loopback PostgreSQL access, a private upload area and
private application logs. It does not need a writable checkout, unrelated home
directories or an external network route. Keep the tracked sample data in the
read-only checkout and over-mount only `data/uploads` and `logs` with dedicated
service state. Install Ubuntu's `r-cran-shiny` and `r-cran-bslib` packages
through APT rather than copying their package trees: their declared JavaScript
dependencies provide the Bootstrap theme and date-picker assets. Retain the
unit's path conditions so a missing or broken dependency fails at startup
instead of returning HTTP 500/404 from new Shiny sessions. Do not add
`RestrictSUIDSGID`: the `fs`/libuv recursive directory helper used while
compiling Shiny theme assets issues `mkdir` calls whose mode bits are rejected
by that systemd filter, including for paths that already exist. The read-only
checkout, empty capability sets and `NoNewPrivileges` still prevent the service
from creating privileged binaries.

```bash
sudo apt-get install --no-install-recommends r-cran-shiny r-cran-bslib
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin rtraffic
sudo install -d -o root -g rtraffic -m 0750 /etc/r-traffic-intel
sudo install -d -o rtraffic -g rtraffic -m 0700 \
  /var/lib/r-traffic-intel/uploads /var/lib/r-traffic-intel/logs
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/r-traffic-intel.service \
  /etc/systemd/system/r-traffic-intel.service
```

Create `/etc/r-traffic-intel/app.env` as `root:rtraffic` mode `0640`. Preserve
the non-secret runtime settings, replace the plaintext `APP_PASSWORD` with an
`APP_PASSWORD_HASH` produced by `sodium::password_store()`, and set a newly
rotated `DB_PASSWORD`. Do not retain a redundant `DATABASE_URL`, because it
duplicates the database credential. The application now rejects missing
database settings and ignores dotenv values when systemd already supplied a
setting.

Before rotation, stop the service and preserve its unit, dotenv file, role
attributes, safe table counts and a verified custom-format `pg_dump` in a
root-owned mode `0700` rollback directory. Rotate the PostgreSQL role password
in the same maintenance window as activating the protected environment. Revoke
`CREATE` on the application database and public schema from both the service
role and `PUBLIC`; grant only database `CONNECT`, schema `USAGE` and the
existing table/sequence privileges needed at runtime.

Acceptance requires all parser/config/auth tests, matching safe row counts,
successful read and rolled-back write transactions as `r_traffic_user`, a
working public page, login failure and rate-limit behavior, an authenticated
upload authorization check, loopback-only listening, hidden unrelated homes,
a read-only checkout, private writable upload/log mounts, a clean restart and a
warning-level journal review. On rollback, stop the isolated unit, restore the
old database password and unit/environment together, and restore any upload or
log files created during the isolated run before restarting as `micu`.

Install `ops/nginx/shared-host/r-traffic-intel-limits.conf` in nginx's `http`
context and `ops/nginx/shared-host/r-traffic-intel.conf` as the site. The vhost
accepts only Cloudflare/loopback origin peers, overwrites client identity
headers after the shared trusted-proxy configuration has resolved them, caps
connections and request bursts per client, limits uploads to 25 MiB and keeps
the long Shiny WebSocket timeout. Its site-specific CSP keeps application
assets and WebSockets on the same origin; only Cloudflare's edge-injected
browser beacon remains external. Rollback must remove the new limit file before
restoring the previous vhost, because nginx rate-limit zone names must be
declared exactly once.

## Unison Idea Evolution

The public FastAPI service accepts anonymous seed ideas and deterministic
mutations, so its application and edge controls must bound both persisted data
and subprocess work. Run it as the dedicated `unisonapp` identity with no
external network route, a read-only checkout and a private SQLite state file.
The frontend is a build artifact: publish a reviewed build as root-owned,
read-only files under `/var/www/unison.micutu.com`; never serve the
`micu`-writable build directory directly.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin unisonapp
sudo install -d -o unisonapp -g unisonapp -m 0700 /var/lib/unison-backend
sudo install -d -o root -g root -m 0755 \
  /var/www/unison.micutu.com /var/www/unison.micutu.com/releases
sudo systemctl stop unison-backend.service
sudo sqlite3 /home/micu/unisonTrying/backend/evolution.db \
  ".backup '/var/lib/unison-backend/evolution.db'"
sudo chown unisonapp:unisonapp /var/lib/unison-backend/evolution.db
sudo chmod 0600 /var/lib/unison-backend/evolution.db
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/unison-backend.service \
  /etc/systemd/system/unison-backend.service
sudo install -o root -g root -m 0644 \
  ops/nginx/shared-host/unison-limits.conf /etc/nginx/conf.d/unison-limits.conf
sudo install -o root -g root -m 0644 \
  ops/nginx/shared-host/unison.conf /etc/nginx/sites-available/unison
```

Before stopping the legacy service, preserve its effective unit, vhost, dotenv
metadata, database, frontend hashes and large legacy log metadata in a
root-owned mode `0700` rollback directory. Take the final database backup while
the service is stopped. Do not copy the 277 MiB legacy log unnecessarily; move
it into the rollback directory after the new journald-backed service is healthy
and retain its hash and original ownership/mode.

Acceptance requires the backend unit tests, Python dependency audit, frontend
lint/build/audit, matching row counts and SQLite `quick_check`, a non-persisting
write test, and a direct mutation-engine smoke test. The deployed service must
keep API documentation disabled, reject unknown mutations and cross-origin
WebSockets, cap request bodies, rows and results, listen only on loopback, see
only its checkout below `/home`, and be unable to change that checkout. Publish
each frontend build in a new root-owned, read-only directory below
`/var/www/unison.micutu.com/releases`, then atomically replace the `current`
symlink. Keep the preceding release until post-deploy verification completes.
The Nginx boundary admits only Cloudflare/loopback origin peers, applies a tighter
POST budget than reads, overwrites client-address headers, validates the
WebSocket origin and serves only root-owned static assets. Rollback must first
SQLite-backup any new state, restore the old unit/vhost and copy the current
database back to the legacy path before restarting as `micu`.

## Cloudflare analytics Telegram bot

The bot handles untrusted Telegram updates and holds credentials for Telegram
and read-only Cloudflare analytics. It must not run from the interactive user's
home: deploy the pinned application and a fresh virtual environment in a
versioned, root-owned directory below `/opt/cf-bot/releases`, then atomically
replace `/opt/cf-bot/current`. Run it as the dedicated `cfbot` identity.

Create `/etc/cf-bot/credentials.json` as `root:cfbot` mode `0640`. The JSON must
contain exactly `bot_token`, `allowed_chat_id`, `cloudflare_api_token` and
`cloudflare_zone_id`; never place their values in argv, unit `Environment=` or
the repository. The application rejects symlinks, non-root ownership, broad
permissions, unexpected fields and malformed values before network startup.

```bash
sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin cfbot
sudo install -d -o root -g cfbot -m 0750 /etc/cf-bot
sudo install -d -o root -g root -m 0755 /opt/cf-bot /opt/cf-bot/releases
sudo install -o root -g root -m 0644 \
  ops/systemd/shared-host/cf-bot.service /etc/systemd/system/cf_bot.service
sudo systemctl daemon-reload
sudo systemctl restart cf_bot.service
```

Membership in `adm` is required only so the process can read the single nginx
error log that is bind-mounted read-only at `/run/cf-bot/nginx-error.log`.
`/var/log` itself is inaccessible in the service namespace, as are every home
directory and unrelated project. Outbound IPv4/IPv6 remains necessary for the
Telegram, Cloudflare and HTTPS IP-information APIs; the service has no listener,
capabilities or writable release path.

Before migration, preserve the effective unit, dependency freeze, source and
credential files in a root-owned mode `0700` rollback directory without
printing values. After acceptance, move every legacy source/config backup that
contains a credential into that directory instead of deleting it. The embedded
Telegram token must be revoked and regenerated through BotFather, and the
Cloudflare analytics token must be replaced with a zone-scoped read-only token;
local isolation alone does not invalidate previously readable credentials.

Acceptance requires unit tests, compile/lint/dependency checks, zero known
advisories, successful root-owned configuration validation, Cloudflare query
and Telegram identity probes that disclose no response bodies or identifiers,
an unauthorized-update regression test, a bounded nginx-tail probe, namespace
proof, read-only release proof, no listener, a clean restart and warning-level
journal review. Roll back by stopping the isolated unit, restoring the saved
unit and legacy files with their recorded ownership, then restarting as `micu`.
