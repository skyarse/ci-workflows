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
        for name in ("dependabot-auto-merge", "audit", "sync",
                     "sync-main-to-dev", "trivy", "trivy-scheduled"):
            with self.subTest(name=name):
                config = workflow(name)
                self.assertEqual(config["permissions"], {})
                for job in config["jobs"].values():
                    self.assertIn("permissions", job)

    def test_merge_requires_a_dependabot_pr_from_the_same_repository(self):
        config = workflow("dependabot-auto-merge")
        events = config[True]
        self.assertEqual(set(events), {"pull_request", "workflow_call"})
        self.assertEqual(events["pull_request"], {
            "branches": ["main"], "types": ["opened", "synchronize", "reopened"],
        })
        review = config["jobs"]["verify"]
        for condition in ("github.event_name == 'pull_request'",
                          "github.event.sender.id == 49699333",
                          "github.event.pull_request.commits == 1",
                          "github.event.pull_request.user.id == 49699333",
                          "github.event.pull_request.user.login == 'dependabot[bot]'",
                          "github.event.pull_request.head.repo.full_name == github.repository",
                          "startsWith(github.event.pull_request.head.ref, 'dependabot/')",
                          "github.event.pull_request.base.ref == 'main'",
                          "!github.event.pull_request.draft"):
            self.assertIn(condition, review["if"].split(" && "))

    def test_only_the_approved_revision_can_reach_the_writer(self):
        jobs = workflow("dependabot-auto-merge")["jobs"]
        review, writer = jobs["verify"], jobs["auto-merge"]
        self.assertEqual(review["permissions"], {
            "contents": "read", "pull-requests": "read", "checks": "read", "statuses": "read",
        })
        metadata = review["steps"][0]
        self.assertRegex(metadata["uses"], r"^dependabot/fetch-metadata@[a-f0-9]{40}$")
        self.assertNotIn("skip-commit-verification", metadata.get("with", {}))
        self.assertNotIn("skip-verification", metadata.get("with", {}))
        self.assertEqual(writer["needs"], "verify")
        self.assertEqual(writer["if"], "needs.verify.outputs.head == github.event.pull_request.head.sha")
        self.assertEqual(writer["permissions"], {
            "contents": "write", "pull-requests": "write", "checks": "read", "statuses": "read",
        })
        self.assertEqual(review["outputs"]["head"], "${{ steps.checks.outputs.head }}")
        self.assertEqual(review["steps"][-1]["if"], "steps.policy.outputs.eligible == 'true'")
        self.assertEqual(writer["steps"][-1]["if"], "steps.checks.outputs.head == github.event.pull_request.head.sha")
        self.assertEqual(review["steps"][-1]["run"], writer["steps"][0]["run"])
        for job in (review, writer):
            for step in job["steps"]:
                self.assertFalse(step.get("uses", "").startswith("actions/checkout@"))
                self.assertNotIn("${{", step.get("run", ""))
        self.assertFalse(any("uses" in step for step in writer["steps"]))
