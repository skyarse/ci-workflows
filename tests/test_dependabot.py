"""Exercise the polling step with local, synthetic GitHub responses."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml


class MergeChecks(unittest.TestCase):
    def setUp(self):
        workflow = Path(".github/workflows/dependabot-auto-merge.yml")
        steps = yaml.safe_load(workflow.read_text())["jobs"]["auto-merge"]["steps"]
        self.script = steps[-1]["run"].split("<<'PY'\n")[1].split("\nPY\n")[0]
        self.pr = dict(state="OPEN", isDraft=False, baseRefName="main", headRefOid="abc",
                       mergeable="MERGEABLE", mergeStateStatus="CLEAN", statusCheckRollup=[
                           dict(name="tests", conclusion="SUCCESS", status="COMPLETED"),
                           dict(name="security / scan", conclusion="SUCCESS", status="COMPLETED")])

    def run_checks(self):
        with patch.dict(os.environ, REQUIRED="tests,security / scan", PR_URL="test", HEAD_SHA="abc"), \
                patch("subprocess.check_output", return_value=json.dumps(self.pr)), \
                patch("time.monotonic", side_effect=[0, 1801]):
            exec(self.script, {})

    def test_success(self):
        self.run_checks()

    def test_missing_skipped_or_pending_scan(self):
        for result in [[], [dict(name="security / scan", conclusion="SKIPPED")],
                       [dict(name="security / scan", status="IN_PROGRESS")]]:
            self.pr["statusCheckRollup"][1:] = result
            with self.assertRaises(SystemExit):
                self.run_checks()

    def test_blocked_or_superseded(self):
        for field, value in [("mergeStateStatus", "BLOCKED"), ("headRefOid", "def"),
                             ("mergeable", "CONFLICTING"), ("isDraft", True)]:
            with patch.dict(self.pr, {field: value}), self.assertRaises(SystemExit):
                self.run_checks()

    def test_failed_peer(self):
        self.pr["statusCheckRollup"].append(dict(name="extra", conclusion="FAILURE"))
        with self.assertRaises(SystemExit):
            self.run_checks()
