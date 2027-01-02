"""Run the actual merge script against synthetic GitHub responses."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml


class MergeChecks(unittest.TestCase):
    def setUp(self):
        workflow = Path(".github/workflows/dependabot-auto-merge.yml")
        self.jobs = yaml.safe_load(workflow.read_text())["jobs"]
        review = self.jobs["verify"]["steps"]
        self.policy = self.python(review[1])
        self.checks = self.python(review[2])
        self.merge = self.jobs["auto-merge"]["steps"][-1]["run"]
        self.pr = dict(state="OPEN", isDraft=False, baseRefName="main", headRefOid="abc",
                       headRefName="dependabot/cargo/demo", isCrossRepository=False,
                       mergeable="MERGEABLE", mergeStateStatus="CLEAN", statusCheckRollup=[
                           dict(name="tests", conclusion="SUCCESS", status="COMPLETED"),
                           dict(name="security / scan", conclusion="SUCCESS", status="COMPLETED")])
        self.dep = dict(packageEcosystem="cargo", prevVersion="0.31.0", newVersion="0.31.1",
                        updateType="version-update:semver-patch")
        self.env = dict(PR_URL="test", HEAD_SHA="abc", HEAD_REF="dependabot/cargo/demo",
                        GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="owner/demo",
                        GITHUB_RUN_ID="42", REQUIRED="tests,security / scan")

    def python(self, step):
        script, trailer = step["run"].split("<<'PY'\n")[1].split("\nPY\n")
        self.assertFalse(trailer.strip(), "No shell commands may run after a skipped check")
        return script

    def execute(self, script, **env):
        with tempfile.NamedTemporaryFile() as output, \
                patch.dict(os.environ, self.env, GITHUB_OUTPUT=output.name, **env):
            exec(script, {})
            return output.read()

    def run_checks(self, deps=None, *, merge=False, ecosystem="cargo",
                   required="tests,security / scan", error=None):
        data = [self.dep] if deps is None else deps
        with patch("subprocess.check_output", return_value=json.dumps(self.pr)), \
                patch("subprocess.run") as command, redirect_stdout(StringIO()) as output, \
                patch("time.monotonic", side_effect=[0, 1801]):
            try:
                self.assertEqual(self.execute(self.policy, DEPENDENCIES=json.dumps(data),
                                              ECOSYSTEM=ecosystem), b"eligible=true\n")
                self.assertEqual(self.execute(self.checks, REQUIRED=required), b"head=abc\n")
            except SystemExit as stopped:
                self.assertFalse(merge)
                self.assertEqual(stopped.code, error or 0)
                if not error:
                    self.assertIn("::notice::", output.getvalue())
            else:
                self.assertTrue(merge)
            command.assert_not_called()

    def test_only_a_completed_merge_starts_the_shared_sync(self):
        merge = self.jobs["auto-merge"]
        self.assertEqual(merge["steps"][-1]["id"], "merge")
        self.assertEqual(merge["outputs"]["merged"], "${{ steps.merge.outputs.merged }}")
        sync = self.jobs["sync"]
        self.assertEqual(sync["needs"], "auto-merge")
        self.assertEqual(sync["if"], "needs.auto-merge.outputs.merged == 'true'")
        self.assertEqual(sync["uses"], "./.github/workflows/sync-main-to-dev.yml")
        self.assertEqual(sync["permissions"], {"contents": "write", "pull-requests": "write"})

    def test_writer_matches_the_verified_sha_and_only_reports_success(self):
        for rc in (0, 1):
            with self.subTest(rc=rc), tempfile.NamedTemporaryFile() as output:
                stub = 'gh() { echo "$@"; return "$RESULT"; }\n'
                result = subprocess.run(["bash", "-c", stub + self.merge], capture_output=True,
                                        env=dict(self.env, GITHUB_OUTPUT=output.name, RESULT=str(rc)))
                self.assertEqual(result.returncode, rc, result.stderr)
                self.assertEqual(result.stdout.strip(),
                                 b"pr merge test --squash --delete-branch --match-head-commit abc")
                self.assertEqual(output.read(), b"" if rc else b"merged=true\n")

    def test_wait_ignores_only_its_own_run(self):
        job = dict(name="auto-merge / verify", status="IN_PROGRESS",
                   detailsUrl="https://github.com/owner/demo/actions/runs/42/job/15")
        self.pr["statusCheckRollup"].append(job)
        self.run_checks(merge=True)
        job["detailsUrl"] = "https://github.com/owner/demo/actions/runs/420/job/15"
        self.run_checks()
        job.update(name="auto-merge", status="COMPLETED", conclusion="FAILURE")
        self.run_checks()

    def test_pending_build_can_finish_during_read_only_review(self):
        pending = dict(self.pr, statusCheckRollup=[dict(name="tests", status="IN_PROGRESS")])
        with patch("subprocess.check_output", side_effect=[json.dumps(pending), json.dumps(self.pr)]), \
                patch("time.sleep") as wait:
            self.assertEqual(self.execute(self.checks, WAIT_SECONDS="1800"), b"head=abc\n")
            wait.assert_called_once_with(20)

    def test_stale_approval_does_not_authorize_the_writer(self):
        for change in (dict(headRefOid="new"), dict(isDraft=True), dict(isCrossRepository=True),
                       dict(headRefName="other"), dict(statusCheckRollup=[]),
                       dict(statusCheckRollup=[dict(status="PENDING")])):
            with self.subTest(change=change), patch("time.sleep") as wait, \
                    patch("subprocess.check_output", side_effect=[
                        json.dumps(self.pr), json.dumps(dict(self.pr, **change))]):
                self.assertEqual(self.execute(self.checks, WAIT_SECONDS="1800"), b"head=abc\n")
                with self.assertRaises(SystemExit) as stopped:
                    self.execute(self.checks)
                self.assertEqual(stopped.exception.code, 0)
                wait.assert_not_called()

    def test_allowed_updates(self):
        self.run_checks(merge=True)
        self.run_checks([dict(self.dep, prevVersion="1.0", newVersion="1.2.0",
                              updateType="version-update:semver-minor")], merge=True)
        self.run_checks([dict(self.dep, packageEcosystem="github_actions")],
                        ecosystem="github_actions", merge=True)

    def test_incompatible_member_blocks_entire_group(self):
        for old, new in [("0.37.0", "0.44.0"), ("v0.10.9", "v0.11.3"), ("0.31", "0.38"),
                         ("0.0.1", "0.0.2"), ("1.5.0", "2.0.0"), ("1.1.0", "1.0.0"),
                         ("", "0.2.0"), ("0.4.0", "0.4.1-rc.1")]:
            with self.subTest(old=old, new=new):
                self.run_checks([self.dep, dict(self.dep, prevVersion=old, newVersion=new,
                                               updateType="version-update:semver-minor")])

    def test_missing_or_unrecognized_metadata(self):
        self.run_checks([])
        self.run_checks([None])
        self.run_checks([dict(self.dep, updateType="")])
        self.run_checks([dict(self.dep, updateType="version-update:semver-major")])
        self.run_checks([dict(self.dep, packageEcosystem="gradle")])

    def test_missing_skipped_or_pending_scan(self):
        for result in [[], [dict(name="security / scan", conclusion="SKIPPED")],
                       [dict(name="security / scan", status="IN_PROGRESS")]]:
            self.pr["statusCheckRollup"][1:] = result
            self.run_checks()

    def test_blocked_or_superseded(self):
        for field, value in [("mergeStateStatus", "BLOCKED"), ("headRefOid", "def"),
                             ("mergeable", "CONFLICTING"), ("isDraft", True),
                             ("baseRefName", "dev"), ("state", "CLOSED")]:
            with patch.dict(self.pr, {field: value}):
                self.run_checks()

    def test_failed_checks_leave_pr_open_without_a_second_failure(self):
        for job in [dict(name="extra", status="COMPLETED", conclusion="UNKNOWN"),
                    dict(name="extra", conclusion="FAILURE"), dict(name="tests", conclusion="CANCELLED"),
                    dict(name="security / scan", conclusion="TIMED_OUT"), dict(state="ERROR")]:
            self.pr["statusCheckRollup"][2:] = [job]
            self.run_checks()

    def test_configuration_and_api_errors_are_not_silenced(self):
        self.run_checks(required="tests", error="Build and Trivy checks must be configured")
        with patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")), \
                self.assertRaises(subprocess.CalledProcessError):
            self.execute(self.checks)
