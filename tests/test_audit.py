"""Issue handling must not interfere with the scan report or its blocking gates."""
from contextlib import chdir, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml


class AuditIssues(unittest.TestCase):
    def setUp(self):
        path = Path(".github/workflows/trivy-scheduled.yml")
        steps = yaml.safe_load(path.read_text())["jobs"]["audit"]["steps"]
        summary = next(step for step in steps if step.get("id") == "summary")
        self.script = summary["run"].split("<<'PY'\n")[1].split("\nPY")[0]
        self.assertIn("steps.gate-repo.outcome == 'failure'", steps[-1]["if"])

    def audit(self, *, enabled=True, create=True, lookup_error=None):
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp), redirect_stdout(StringIO()), \
                patch.dict(os.environ, clear=True, CREATE_ISSUE=str(create).lower(), AUDIT_TAG="test",
                           SARIF_DIR=tmp, GITHUB_OUTPUT="out", GITHUB_STEP_SUMMARY="summary",
                           GITHUB_REPOSITORY="owner/repo", GITHUB_SERVER_URL="https://example.test",
                           GITHUB_RUN_ID="1", GATE_REPO="failure"), \
                patch("subprocess.check_output", side_effect=lookup_error or [json.dumps(enabled), "[]"]) as query, \
                patch("subprocess.run") as write:
            Path("repository.sarif").write_text('{"runs":[]}')
            exec(self.script, {})
            self.assertIn("FAIL", Path("summary").read_text())
            self.assertIn("has-sarif=true", Path("out").read_text())
            if not create:
                query.assert_not_called()
            elif not enabled:
                self.assertEqual(query.call_count, 1)
            if create and enabled:
                self.assertEqual(write.call_args.args[0][:3], ["gh", "issue", "create"])
            else:
                write.assert_not_called()

    def test_disabled_issues(self):
        self.audit(enabled=False)

    def test_reporting_opt_out(self):
        self.audit(create=False)

    def test_enabled_issues(self):
        self.audit()

    def test_lookup_failure(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.audit(lookup_error=subprocess.CalledProcessError(1, "gh"))
