"""Verify release selection, retries and original Android dependency evidence."""
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import zipfile


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        with patch.dict(os.environ, RUNNER_TEMP=temp.name):
            self.api = runpy.run_path(".github/actions/trivy/recovery.py")
        self.now = datetime(2027, 1, 10, tzinfo=timezone.utc)

    def releases(self, age):
        return [{"tag": "v1", "after": (self.now - timedelta(hours=age)).isoformat()}]

    def database(self, name, age):
        d = self.root / "trivy-cache" / name
        d.mkdir(exist_ok=True, parents=True)
        (d / ("trivy.db" if name == "db" else "trivy-java.db")).write_bytes(b"fixture")
        (d / "metadata.json").write_text(json.dumps({
            "UpdatedAt": (self.now - timedelta(hours=age)).isoformat(),
            "NextUpdate": (self.now + timedelta(hours=1)).isoformat(),
        }))

    def test_wait_for_both_databases_and_include_intermediate_releases(self):
        select = self.api["select"]
        older = self.releases(120) + self.releases(80)
        releases = older + self.releases(4)
        self.database("db", 72)
        self.assertEqual(select(releases, self.now), [])
        self.database("db", 1)
        self.database("java-db", 73)
        self.assertEqual(select(releases, self.now), [])
        self.database("java-db", 4)
        self.assertEqual(select(releases, self.now), older)
        self.database("java-db", 2)
        self.assertEqual(select(releases, self.now), releases)
        (self.root / "trivy-cache/java-db/trivy-java.db").unlink()
        with self.assertRaises(ValueError):
            select(releases, self.now)

    def test_only_successful_scheduled_audits_advance_cursor(self):
        after = self.now.isoformat()
        stamp = int(self.now.timestamp())
        releases = [dict(id=i, tag_name=f"v{i}", published_at=after,
                         updated_at=after, draft=i == 4) for i in [3, 1, 2, 4]]
        receipt = {"name": f"trivy-rechecked-{stamp}-1", "expired": False, "workflow_run": {"id": 9}}
        run = dict(event="schedule", head_branch="main", conclusion="success",
                   path=".github/workflows/trivy-scheduled.yml")
        pending = self.api["pending"]
        with patch.dict(pending.__globals__, pages=lambda url, *args: releases if url == "releases" else [receipt],
                        request=lambda url: json.dumps(run)):
            for event, result, tags in [
                    ("pull_request", "success", ["v1", "v2", "v3"]),
                    ("schedule", "failure", ["v1", "v2", "v3"]),
                    ("schedule", "success", ["v2", "v3"])]:
                run.update(event=event, conclusion=result)
                self.assertEqual([x["tag"] for x in pending()], tags)
            receipt["expired"] = True
            self.assertEqual(len(pending()), 3)
            releases[0]["tag_name"] = "-invalid"
            with self.assertRaises(ValueError):
                pending()

    def test_only_identical_apk_supplies_dependencies(self):
        evidence = self.api["evidence"]
        lock = b"group:module:1=releaseRuntimeClasspath\n"
        for data in [None, lock, b"wrong"]:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("build.apk", b"signed")
                if data:
                    archive.writestr("gradle.lockfile", data)
            self.assertIsNone(evidence(b"changed", buf.getvalue()))
            if data == b"wrong":
                with self.assertRaises(ValueError):
                    evidence(b"signed", buf.getvalue())
            else:
                self.assertEqual(evidence(b"signed", buf.getvalue()), data)

    def test_schedule_does_not_skip_normal_scans_or_acknowledge_failed_batches(self):
        import yaml
        jobs = yaml.safe_load(Path(".github/workflows/trivy-scheduled.yml").read_text())["jobs"]
        self.assertEqual(jobs["plan"]["if"], "inputs.recovery")
        audit = jobs["audit"]
        self.assertIn("!inputs.recovery", audit["if"])
        self.assertIn("!cancelled()", audit["if"])
        self.assertIn("needs.plan.outputs.cursor != ''", audit["if"])
        self.assertEqual(audit["strategy"]["max-parallel"], 1)
        self.assertFalse(audit["strategy"]["fail-fast"])
        verify = next(s for s in audit["steps"] if s.get("id") == "freshness")
        self.assertEqual(verify["with"]["recheck-after"], "${{ matrix.release.after }}")
        checkpoint = jobs["checkpoint"]
        self.assertEqual(set(checkpoint["needs"]), {"plan", "audit"})
        self.assertIn("needs.audit.result == 'success'", checkpoint["if"])
        self.assertIn("needs.plan.outputs.cursor", checkpoint["steps"][-1]["with"]["name"])
        self.assertEqual(checkpoint["permissions"], {})
