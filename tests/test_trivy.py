"""Exercise the same metadata and artifact checks that run on GitHub runners."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

GUARD = Path(".github/actions/trivy/guard.py").resolve()
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


class ReleaseSafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "output"
        self.summary = self.root / "summary"
        self.metadata()

    def metadata(self, db="db", age=1, due=4):
        path = self.root / "trivy-cache" / db / "metadata.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        name = "trivy-java.db" if db == "java-db" else "trivy.db"
        (path.parent / name).write_bytes(b"fixture")
        path.write_text(json.dumps({
            "UpdatedAt": (NOW - dt.timedelta(hours=age)).isoformat(),
            "NextUpdate": (NOW + dt.timedelta(hours=due)).isoformat(),
            "DownloadedAt": NOW.isoformat(),
        }))
        return path

    def guard(self, phase="verify", ok=True, **kwargs):
        self.out.write_text("")
        env = dict(RUNNER_TEMP=str(self.root), GITHUB_OUTPUT=str(self.out),
                   GITHUB_STEP_SUMMARY=str(self.summary), GITHUB_REF="refs/heads/main",
                   GITHUB_EVENT_NAME="push", PHASE=phase)
        result = subprocess.run(["python3", "-I", GUARD], cwd=self.root, text=True,
                                capture_output=True, env={**os.environ, **env, **kwargs})
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return dict(x.split("=", 1) for x in self.out.read_text().splitlines())

    def test_deadline_is_earlier_of_next_update_and_age_limit(self):
        for age, due, remaining in [(3, 5, 5), (21, 8, 3)]:
            self.metadata(age=age, due=due)
            self.assertEqual(int(self.guard()["valid-until"]), NOW.timestamp() + remaining * 3600)
        self.assertIn("UTC", self.summary.read_text())

    def test_today_downloaded_yesterday_built(self):
        for age, due in [(25, 5), (4, -1), (12, 0)]:
            self.metadata(age=age, due=due)
            self.guard(ok=False)
            self.guard(ok=False, GITHUB_REF="refs/tags/v1.0.0")
            self.guard(ok=False, GITHUB_REF="refs/pull/1/merge", GITHUB_EVENT_NAME="pull_request")
            verdict = self.guard(GITHUB_REF="refs/heads/dev")
            self.assertFalse(verdict.get("valid-until"))
            self.assertIn("STALE", self.summary.read_text())

    def test_missing_corrupt_future_and_inconsistent_metadata(self):
        self.metadata().unlink()
        self.guard(ok=False)
        for text in ["{", "{}", "[]", '{"UpdatedAt":false}', '{"UpdatedAt":"2026-01-01"}']:
            self.metadata().write_text(text)
            self.guard(ok=False)
        self.metadata(age=-1)
        self.guard(ok=False, GITHUB_REF="refs/heads/dev")
        self.metadata(age=1, due=-2)
        self.guard(ok=False)

    def test_metadata_alone_is_not_a_database(self):
        (self.metadata().parent / "trivy.db").unlink()
        self.guard(ok=False)

    def test_java_when_required_or_present(self):
        self.guard(ok=False, JAVA_DB="true")
        self.metadata("java-db", age=25)
        self.guard(ok=False)
        self.metadata("java-db", due=1)
        self.assertEqual(int(self.guard(JAVA_DB="true")["valid-until"]), NOW.timestamp() + 3600)

    def test_publish_checks_expiry_and_exact_files(self):
        file = self.root / "trivy-artifacts/apk/app.apk"
        file.parent.mkdir(parents=True)
        file.write_bytes(b"signed")
        verdict = self.guard()
        params = dict(VALID_UNTIL=verdict["valid-until"], DIGEST=verdict["digest"],
                      PACKAGE_DIRS=str(file.parent))
        self.guard("publish", **params)
        self.guard("publish", ok=False, **{**params, "VALID_UNTIL": "0"})
        self.guard("publish", ok=False, **{**params, "DIGEST": ""})
        file.write_bytes(b"changed")
        self.guard("publish", ok=False, **params)
        file.unlink()
        self.guard("publish", ok=False, **params)

    def test_archive_safety(self):
        src = self.root / "trivy-artifacts/xpi"
        src.mkdir(parents=True)
        self.guard("prepare", ok=False)
        for invalid in ["../escape", "/absolute", "a/../escape", "a\\b"]:
            with zipfile.ZipFile(src / "addon.xpi", "w") as archive:
                archive.writestr(invalid, b"unsafe")
            self.guard("prepare", ok=False)
        with zipfile.ZipFile(src / "addon.xpi", "w") as archive:
            archive.writestr("manifest.json", b"{}")
        self.guard("prepare")
        self.assertEqual((self.root / "trivy-targets/archives/xpi/manifest.json").read_bytes(), b"{}")
        (src / "extra.xpi").write_bytes(b"")
        self.guard("prepare", ok=False)


class TrivyWorkflows(unittest.TestCase):
    def test_scans_use_one_database_and_enforce_both_archive_checks(self):
        import yaml
        for file, job in [("trivy", "scan"), ("trivy-scheduled", "audit")]:
            data = yaml.safe_load(Path(f".github/workflows/{file}.yml").read_text())
            steps = data["jobs"][job]["steps"]
            by_id = {s["id"]: i for i, s in enumerate(steps) if "id" in s}
            scans = [i for i, s in enumerate(steps) if "aquasecurity/trivy-action@" in s.get("uses", "")]
            self.assertLess(by_id["databases"], min(scans))
            self.assertGreater(by_id["freshness"], max(scans))
            for i in scans:
                config = steps[i]["with"]
                self.assertIs(config["cache"], False)
                self.assertIs(config["skip-setup-trivy"], True)
                self.assertEqual(config["cache-dir"], "${{ runner.temp }}/trivy-cache")
            for gate in ("gate-archives", "secrets-archives"):
                self.assertEqual(steps[by_id[gate]]["with"]["exit-code"], "1")
                self.assertIn(f"steps.{gate}.outcome == 'failure'", steps[-1]["if"])


    def test_android_dependencies_from_the_build_are_required(self):
        import yaml
        steps = yaml.safe_load(Path(".github/workflows/trivy.yml").read_text())["jobs"]["scan"]["steps"]
        step = next(s for s in steps if s.get("id") == "android-dependencies")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp, "trivy-artifacts/apk/gradle.lockfile")
            dst = Path(tmp, "trivy-targets/archives/android/gradle.lockfile")
            src.parent.mkdir(parents=True)
            for value in (None, "", "group:artifact:1.0=debugRuntimeClasspath",
                          "group:artifact:1.0=releaseRuntimeClasspath"):
                if value is not None:
                    src.write_text(value)
                result = subprocess.run(["bash", "-e", "-c", step["run"]],
                                        env={**os.environ, "RUNNER_TEMP": tmp,
                                             "GITHUB_STEP_SUMMARY": str(Path(tmp, "summary"))})
                self.assertEqual(result.returncode == 0, bool(value and "release" in value))
            self.assertEqual(src.read_bytes(), dst.read_bytes())
