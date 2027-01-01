"""Check the real scan setup and the permissions of trusted workflows."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


def workflow(name):
    return yaml.safe_load(Path(f".github/workflows/{name}.yml").read_text())


class WorkflowInputs(unittest.TestCase):
    def test_sarif_category_is_data(self):
        steps = workflow("trivy")["jobs"]["scan"]["steps"]
        prep = next(step for step in steps if step.get("id") == "prep")
        self.assertNotIn("${{", prep["run"])
        self.assertEqual(prep["env"]["SARIF_CATEGORY"], "${{ inputs.sarif-category }}")
        for category, valid in [("planlet", True), ("my $report", True),
                                ("two\nlines", False), ("two\rlines", False)]:
            with self.subTest(category=category), tempfile.TemporaryDirectory() as root:
                output = Path(root, "output")
                env = dict(os.environ, GITHUB_OUTPUT=str(output), RUNNER_TEMP=root,
                           GITHUB_RUN_ID="10", GITHUB_RUN_ATTEMPT="2", SARIF_CATEGORY=category)
                result = subprocess.run(["bash", "-c", prep["run"]], env=env, cwd=root,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, valid, result.stderr)
                if valid:
                    self.assertEqual(output.read_text().splitlines(),
                                     ["ignorefile=", f"sarif-artifact=trivy-sarif-{category}-10-2"])
                else:
                    self.assertFalse(output.exists())

    def test_writes_are_scoped_to_the_jobs_that_need_them(self):
        for name in ("dependabot-auto-merge", "audit", "sync"):
            with self.subTest(name=name):
                config = workflow(name)
                self.assertEqual(config["permissions"], {})
                for job in config["jobs"].values():
                    self.assertIn("permissions", job)

    def test_merge_requires_a_dependabot_pr_from_the_same_repository(self):
        merge = workflow("dependabot-auto-merge")["jobs"]["auto-merge"]
        for condition in ("github.actor == 'dependabot[bot]'",
                          "github.event.pull_request.user.login == 'dependabot[bot]'",
                          "github.event.pull_request.head.repo.full_name == github.repository",
                          "startsWith(github.event.pull_request.head.ref, 'dependabot/')",
                          "github.event.pull_request.base.ref == 'main'"):
            self.assertIn(condition, merge["if"].split(" && "))
        for step in merge["steps"]:
            self.assertFalse(step.get("uses", "").startswith("actions/checkout@"))
