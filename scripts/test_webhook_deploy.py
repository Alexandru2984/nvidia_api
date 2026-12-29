#!/usr/bin/env python3
"""Regressions for the shared deploy webhook, run against a scratch directory.

Git is real and local. systemctl, curl, docker, bundle and sleep are stand-ins, so
no service, container, package index or API is touched.
"""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

SHARED = Path(__file__).resolve().parents[1] / "ops/systemd/shared-host"
SCRIPT = SHARED / "scripts/webhook-cicd-deploy"

WORKDIRS = {
    "ruby": "home/micu/ruby_on_rails",
    "lisp": "srv/canary/lisp.micutu.com/project",
    "taskmanager": "home/micu/taskmanager",
    "pixel-art": "srv/canary/pixelart.micutu.com/app",
    "micu-market": "home/micu/Micu_market",
    "pastebox": "home/micu/pastebox",
    "expense": "home/micu/expenseTracker_cs",
    "crystal": "home/micu/crystal",
    "drogon-blog": "home/micu/drogon_blog",
}

# Each stand-in appends its arguments to $FAKE/calls and reads its behaviour from
# files in $FAKE. A file named <behaviour>@<sha> applies to one checked-out commit.
FAKES = {
    "sleep": "exit 0",
    "systemctl": """
        case "$*" in
            *LoadState*) cat "$FAKE/load_state" 2>/dev/null || echo loaded ;;
            *NRestarts*) cat "$FAKE/restarts@$(head_now)" 2>/dev/null || echo 0 ;;
            *restart*) [[ ! -e "$FAKE/start_fails@$(head_now)" ]] ;;
        esac""",
    "bundle": '[[ ! -e "$FAKE/bundle_fails" ]]',
    "docker": """
        case "$*" in
            inspect*) cat "$FAKE/image_revision" ;;
            *" up "*) [[ ! -e "$FAKE/container_unhealthy" ]] ;;
            *" ps "*) echo container ;;
        esac""",
    "curl": """
        url=${!#}
        case "$url" in
            */actions/runs*) [[ -e "$FAKE/api_down" ]] && exit 22; cat "$FAKE/runs" ;;
            */check-runs*) cat "$FAKE/checks" ;;
            http://127.0.0.1:*) [[ ! -e "$FAKE/not_ready@$(head_now)" ]] ;;
            *) exit 97 ;;
        esac""",
}


class WebhookDeployTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.fake = self.root / "fake"
        (self.root / "bin").mkdir()
        self.fake.mkdir()
        for name, body in FAKES.items():
            path = self.root / "bin" / name
            path.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "{name} $*" >>"$FAKE/calls"\n'
                'head_now() { git -C "$FAKE_WORKDIR" rev-parse HEAD; }\n'
                + textwrap.dedent(body) + "\n"
            )
            path.chmod(0o755)
        self.ci("success")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(self.work), *args],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def project(self, hook: str) -> None:
        """Creates the GitHub side and the production checkout; self.live is its commit."""
        self.hook = hook
        self.work = self.root / WORKDIRS[hook]
        origin = self.root / "github.com/Alexandru2984/project.git"
        origin.parent.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
        self.work.parent.mkdir(parents=True)
        subprocess.run(["git", "clone", "-q", str(origin), str(self.work)], check=True, capture_output=True)
        self.git("checkout", "-q", "-B", "main")
        if hook == "ruby":
            rails = self.work / "bin/rails"
            rails.parent.mkdir()
            rails.write_text(
                '#!/usr/bin/env bash\necho "rails $*" >>"$FAKE/calls"\n'
                '[[ ! -e "$FAKE/assets_fail" ]] || exit 1\necho new >public/assets/.manifest.json\n'
            )
            rails.chmod(0o755)
            (self.work / ".gitignore").write_text("public/assets\n")
            (self.work / "public/assets").mkdir(parents=True)
            (self.work / "public/assets/.manifest.json").write_text("old\n")
        self.live = self.commit("app.txt", "one")
        self.publish()

    def commit(self, name: str, content: str) -> str:
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", name)
        return self.git("rev-parse", "HEAD")

    def publish(self) -> None:
        self.git("push", "-q", "origin", "main")

    def merged_on_github(self, *names: str, content: str = "two") -> str:
        """Adds a commit to GitHub only; the production checkout stays where it was."""
        before = self.head()
        self.git("merge", "-q", "--ff-only", "origin/main")
        for name in names or ("app.txt",):
            merged = self.commit(name, content)
        self.publish()
        self.git("reset", "-q", "--hard", before)
        return merged

    def ci(self, conclusion: str | None, total: int = 1) -> None:
        run = {"id": 1, "workflow_id": 1, "event": "push", "path": "ci.yml", "check_suite_id": 1,
               "conclusion": conclusion}
        check = {"app": {"slug": "github-actions"}, "check_suite": {"id": 1}, "conclusion": conclusion}
        (self.fake / "runs").write_text(json.dumps({"total_count": total, "workflow_runs": [run]}))
        (self.fake / "checks").write_text(json.dumps({"total_count": 1, "check_runs": [check]}))

    def flag(self, name: str, content: str = "") -> None:
        (self.fake / name).write_text(content)

    def deploy(self) -> int:
        result = subprocess.run(
            ["bash", str(SCRIPT), self.hook],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, timeout=60,
            env={"PATH": f"{self.root}/bin:{os.environ['PATH']}", "HOME": str(self.root), "FAKE": str(self.fake),
                 "FAKE_WORKDIR": str(self.work), "WEBHOOK_CICD_ROOT": str(self.root), "WEBHOOK_CICD_POLLS": "2"},
        )
        self.output = result.stdout
        return result.returncode

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    def calls(self, text: str) -> int:
        path = self.fake / "calls"
        return sum(text in line for line in path.read_text().splitlines()) if path.exists() else 0

    def result(self) -> str:
        """The last line, which also ends the alert, and the only one of its kind."""
        lines = self.output.splitlines()
        self.assertRegex(lines[-1], r"^\[\S+\] RESULT: ")
        return lines[-1].split("RESULT: ", 1)[1]

    def assert_refused(self, reason: str, code: int = 65) -> None:
        """Nothing changed, the unit fails (which sends the alert), and the log says why."""
        self.assertEqual(self.deploy(), code, self.output)
        self.assertTrue(self.result().startswith("NOT DEPLOYED: "), self.output)
        self.assertIn(reason, self.result())
        self.assertEqual(self.head(), self.live)
        self.assertEqual(self.calls("restart --"), 0)

    # The gate

    def test_failed_ci_is_not_deployed(self):
        self.project("lisp")
        self.merged_on_github()
        self.ci("failure")
        self.assert_refused("CI failed for ", 1)

    def test_unavailable_ci_status_is_not_deployed(self):
        self.project("lisp")
        self.merged_on_github()
        self.flag("api_down")
        self.assert_refused("GitHub did not give the CI state", 75)

    def test_incomplete_ci_answer_is_not_deployed(self):
        self.project("lisp")
        self.merged_on_github()
        self.ci("success", total=2)
        self.assert_refused("CI is still running", 75)

    def test_unfinished_ci_is_not_deployed(self):
        self.project("lisp")
        self.merged_on_github()
        self.ci(None)
        self.assert_refused("CI is still running", 75)
        self.assertIn("sudo systemctl start webhook-deploy@lisp.service", self.result())

    def test_cancelled_ci_is_not_deployed(self):
        self.project("lisp")
        self.merged_on_github()
        self.ci("cancelled")
        self.assert_refused("CI was cancelled", 75)

    # The checkout

    def test_local_edits_are_left_alone(self):
        self.project("lisp")
        self.merged_on_github()
        (self.work / "app.txt").write_text("work in progress")
        self.assert_refused("local changes")
        self.assertEqual((self.work / "app.txt").read_text(), "work in progress")

    def test_unpublished_commits_are_left_alone(self):
        self.project("lisp")
        self.live = self.commit("local.txt", "unpublished")
        self.assert_refused("commits that are not on origin/main")

    def test_another_branch_is_left_alone(self):
        self.project("expense")
        self.merged_on_github()
        self.git("checkout", "-q", "-b", "feature")
        self.assert_refused("is on branch feature")
        self.assertEqual(self.calls("docker"), 0)

    def test_missing_unit_stops_before_the_pull(self):
        self.project("lisp")
        self.merged_on_github()
        self.flag("load_state", "not-found")
        self.assertEqual(self.deploy(), 66)
        self.assertEqual(self.head(), self.live)

    def test_concurrent_deployment_is_refused(self):
        self.project("lisp")
        self.merged_on_github()
        logs = self.root / "home/micu/apps/cicd/logs"
        logs.mkdir(parents=True)
        with open(logs / ".lisp.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assert_refused("another deployment of lisp is running", 75)

    # Services that run from the checkout

    def test_new_commit_is_live_after_a_verified_restart(self):
        self.project("lisp")
        merged = self.merged_on_github()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.result(), f"DEPLOYED: lisp runs {merged}")
        self.assertEqual(self.head(), merged)
        self.assertEqual(self.calls("restart --"), 1)
        self.assertGreaterEqual(self.calls("8093/healthz"), 5)

    def test_documentation_only_commit_does_not_restart(self):
        self.project("lisp")
        self.merged_on_github()
        self.deploy()
        merged = self.merged_on_github("docs/guide.txt", "README.md", ".github/workflows/ci.yml")
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("ALREADY LIVE: "), self.output)
        self.assertEqual(self.head(), merged)
        self.assertEqual(self.calls("restart --"), 1)

    def test_failed_startup_is_rolled_back(self):
        self.project("lisp")
        self.flag(f"start_fails@{self.merged_on_github()}")
        self.assertEqual(self.deploy(), 1)
        self.assertTrue(self.result().startswith("ROLLED BACK: "), self.output)
        self.assertTrue(self.result().endswith(f"lisp-canary.service is ready at {self.live}"), self.output)
        self.assertEqual(self.head(), self.live)
        self.assertEqual(self.calls("restart --"), 2)

    def test_service_that_never_answers_is_rolled_back(self):
        self.project("lisp")
        self.flag(f"not_ready@{self.merged_on_github()}")
        self.assertEqual(self.deploy(), 1)
        self.assertTrue(self.result().startswith("ROLLED BACK: "), self.output)
        self.assertEqual(self.head(), self.live)

    def test_service_that_dies_and_restarts_is_rolled_back(self):
        self.project("lisp")
        self.flag(f"restarts@{self.merged_on_github()}", "2")
        self.assertEqual(self.deploy(), 1)
        self.assertTrue(self.result().startswith("ROLLED BACK: "), self.output)
        self.assertEqual(self.head(), self.live)

    def test_failed_rollback_asks_for_an_operator(self):
        self.project("lisp")
        self.flag(f"not_ready@{self.merged_on_github()}")
        self.flag(f"not_ready@{self.live}")
        self.assertEqual(self.deploy(), 1)
        self.assertTrue(self.result().startswith("DOWN: "), self.output)

    def test_next_good_commit_recovers(self):
        self.project("lisp")
        self.flag(f"not_ready@{self.merged_on_github()}")
        self.assertEqual(self.deploy(), 1)
        fixed = self.merged_on_github(content="three")
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.head(), fixed)

    def test_failed_gem_install_keeps_the_running_release(self):
        self.project("ruby")
        self.merged_on_github()
        self.flag("bundle_fails")
        self.assert_refused("left alone", 1)

    def test_failed_asset_build_keeps_the_running_release(self):
        self.project("ruby")
        self.merged_on_github()
        self.flag("assets_fail")
        self.assert_refused("left alone", 1)

    def test_gems_and_assets_are_ready_before_the_restart(self):
        self.project("ruby")
        self.merged_on_github()
        self.assertEqual(self.deploy(), 0, self.output)
        calls = (self.fake / "calls").read_text().splitlines()
        order = [next(i for i, line in enumerate(calls) if part in line)
                 for part in ("bundle install", "rails assets:precompile", "restart --")]
        self.assertEqual(order, sorted(order))

    def test_rollback_restores_the_asset_manifest(self):
        self.project("ruby")
        self.flag(f"not_ready@{self.merged_on_github()}")
        self.assertEqual(self.deploy(), 1)
        self.assertEqual((self.work / "public/assets/.manifest.json").read_text(), "old\n")

    def test_new_migration_is_refused(self):
        self.project("ruby")
        self.merged_on_github("db/migrate/1_add.rb")
        self.assert_refused("db/migrate/1_add.rb")

    def test_new_locked_dependency_is_refused(self):
        self.project("lisp")
        self.merged_on_github("deps.lock.json")
        self.assert_refused("deps.lock.json")

    # Services that run a separately built release

    def test_unpublished_release_is_reported_and_not_restarted(self):
        self.project("taskmanager")
        release = self.root / "opt/taskmanager/current"
        release.mkdir(parents=True)
        (release / "REVISION.json").write_text(json.dumps({"revision": self.live}))
        merged = self.merged_on_github()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertIn(
            f"NOT RELEASED: {merged} is checked out, but {self.live} is live. 1 changed files wait", self.result())
        self.assertEqual(self.calls("restart --"), 0)

        (release / "REVISION.json").write_text(json.dumps({"revision": merged}))
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("ALREADY LIVE: "), self.output)

    def test_release_named_after_its_commit_is_recognised(self):
        self.project("micu-market")
        release = self.root / f"opt/micu-market/releases/{self.live[:12]}-20261205T133156Z"
        release.mkdir(parents=True)
        (self.root / "opt/micu-market/current").symlink_to(release)
        self.merged_on_github("README.md")
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("ALREADY LIVE: "), self.output)

    def test_missing_release_is_not_reported_as_live(self):
        self.project("pixel-art")
        self.merged_on_github()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("NOT RELEASED: "), self.output)

    def test_release_without_a_recorded_commit_is_not_reported_as_live(self):
        self.project("pastebox")
        self.merged_on_github()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("NOT RELEASED: "), self.output)

    def test_unhealthy_container_fails_the_deployment(self):
        self.project("expense")
        self.merged_on_github()
        self.flag("container_unhealthy")
        self.assertNotEqual(self.deploy(), 0)
        self.assertTrue(self.result().startswith("FAILED: "), self.output)

    def test_old_image_is_not_reported_as_the_new_commit(self):
        self.project("expense")
        self.merged_on_github()
        self.flag("image_revision", self.live)
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.result().startswith("NOT RELEASED: "), self.output)
        self.assertEqual(self.calls("--wait"), 1)

    # Projects with their own script, and the alert

    def project_script(self, hook: str, lines: str) -> str:
        self.project(hook)
        self.commit("scripts/deploy.sh", "#!/usr/bin/env bash\n" + lines)
        (self.work / "scripts/deploy.sh").chmod(0o755)
        self.live = self.commit("note.txt", "x")
        self.publish()
        return self.live

    def test_project_script_without_a_result(self):
        revision = self.project_script("crystal", '[[ ! -e "$FAKE/script_fails" ]] || exit 3\n')
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.result(), f"DEPLOYED: crystal runs {revision}")
        self.flag("script_fails")
        self.assertEqual(self.deploy(), 3, self.output)
        self.assertTrue(self.result().startswith("FAILED: the script of crystal stopped with exit code 3"))

    def test_the_result_of_the_blog_script_is_kept(self):
        """The script checks migrations before it moves the checkout, so the checkout stays."""
        revision = self.project_script(
            "drogon-blog", 'echo "$DEPLOY_REVISION" >"$FAKE/asked"\ncat "$FAKE/script_output"\nexit "$(cat "$FAKE/script_code")"\n')
        merged = self.merged_on_github()
        for code, text in ((0, f"DEPLOYED {merged}"), (75, "NOT DEPLOYED: another deployment is running"),
                           (65, "NOT DEPLOYED: a migration needs a person"), (1, f"ROLLED BACK to {revision}")):
            with self.subTest(code=code):
                self.flag("script_output", f"building\n[now] RESULT: {text}\n")
                self.flag("script_code", str(code))
                self.assertEqual(self.deploy(), code, self.output)
                self.assertEqual(self.result(), text)
                self.assertEqual((self.fake / "asked").read_text().strip(), merged)
                self.assertEqual(self.head(), revision)

    def test_unit_alerts_the_owner_when_a_deployment_fails(self):
        unit = (SHARED / "webhook-deploy@.service").read_text()
        self.assertRegex(unit, r"(?m)^OnFailure=swift-vapor-alert@%n\.service$")
        self.assertRegex(unit, r"(?m)^NoNewPrivileges=yes$")

    def test_unknown_hook_is_rejected(self):
        self.project("lisp")
        self.hook = "lisp;id"
        self.assertEqual(self.deploy(), 65)


if __name__ == "__main__":
    unittest.main()
