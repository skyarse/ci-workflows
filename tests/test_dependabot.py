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
        steps = self.jobs["auto-merge"]["steps"]
        self.output = tempfile.NamedTemporaryFile()
        self.addCleanup(self.output.close)
        body = steps[-1]["run"]
        script, trailer = body.split("<<'PY'\n")[1].split("\nPY\n")
        self.assertFalse(trailer.strip(), "No shell commands may run after a skipped merge")
        self.script = script
        self.pr = dict(state="OPEN", isDraft=False, baseRefName="main", headRefOid="abc",
                       mergeable="MERGEABLE", mergeStateStatus="CLEAN", statusCheckRollup=[
                           dict(name="tests", conclusion="SUCCESS", status="COMPLETED"),
                           dict(name="security / scan", conclusion="SUCCESS", status="COMPLETED")])
        self.dep = dict(packageEcosystem="cargo", prevVersion="0.31.0", newVersion="0.31.1",
                        updateType="version-update:semver-patch")

    def run_checks(self, deps=None, *, merge=False, ecosystem="cargo",
                   required="tests,security / scan", error=None):
        data = [self.dep] if deps is None else deps
        with patch.dict(os.environ, REQUIRED=required, PR_URL="test", HEAD_SHA="abc",
                        GITHUB_OUTPUT=self.output.name,
                        DEPENDENCIES=json.dumps(data), ECOSYSTEM=ecosystem), \
                patch("subprocess.check_output", return_value=json.dumps(self.pr)), \
                patch("subprocess.run") as command, redirect_stdout(StringIO()) as output, \
                patch("time.monotonic", side_effect=[0, 1801]):
            if merge:
                exec(self.script, {})
                command.assert_called_once_with([
                    "gh", "pr", "merge", "test", "--squash", "--delete-branch",
                    "--match-head-commit", "abc",
                ], check=True)
            else:
                with self.assertRaises(SystemExit) as stopped:
                    exec(self.script, {})
                self.assertEqual(stopped.exception.code, error or 0)
                if not error:
                    self.assertIn("::notice::", output.getvalue())
                command.assert_not_called()
        self.assertEqual(self.output.read(), b"merged=true\n" if merge else b"")

    def test_only_a_completed_merge_starts_the_shared_sync(self):
        merge = self.jobs["auto-merge"]
        self.assertEqual(merge["steps"][-1]["id"], "merge")
        self.assertEqual(merge["outputs"]["merged"], "${{ steps.merge.outputs.merged }}")
        sync = self.jobs["sync"]
        self.assertEqual(sync["needs"], "auto-merge")
        self.assertEqual(sync["if"], "needs.auto-merge.outputs.merged == 'true'")
        self.assertEqual(sync["uses"], "./.github/workflows/sync-main-to-dev.yml")
        self.assertEqual(sync["permissions"], {"contents": "write", "pull-requests": "write"})

    def test_failed_merge_does_not_request_sync(self):
        with patch.dict(os.environ, REQUIRED="tests,security / scan", PR_URL="test", HEAD_SHA="abc",
                        DEPENDENCIES=json.dumps([self.dep]), ECOSYSTEM="cargo",
                        GITHUB_OUTPUT=self.output.name), \
                patch("subprocess.check_output", return_value=json.dumps(self.pr)), \
                patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "gh")), \
                self.assertRaises(subprocess.CalledProcessError):
            exec(self.script, {})
        self.assertEqual(self.output.read(), b"")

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
        for job in [dict(name="extra", conclusion="FAILURE"), dict(name="tests", conclusion="CANCELLED"),
                    dict(name="security / scan", conclusion="TIMED_OUT"), dict(state="ERROR")]:
            self.pr["statusCheckRollup"][2:] = [job]
            self.run_checks()

    def test_configuration_and_api_errors_are_not_silenced(self):
        self.run_checks(required="tests", error="Build and Trivy checks must be configured")
        with patch.dict(os.environ, REQUIRED="tests,security / scan", PR_URL="test", HEAD_SHA="abc",
                        DEPENDENCIES=json.dumps([self.dep]), ECOSYSTEM="cargo"), \
                patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")), \
                self.assertRaises(subprocess.CalledProcessError):
            exec(self.script, {})
