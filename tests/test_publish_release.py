"""Simulate GitHub Releases. No network, secrets or real release files are required."""
from contextlib import chdir, redirect_stdout
from copy import deepcopy
from io import BytesIO, StringIO
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("publish", ".github/actions/publish-release/publish.py")
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)

TAG = "v1.1.9"
TARGET = "a" * 40


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FakeGitHub:
    def __init__(self, project, expected):
        self.repo = "skyarse/" + project
        self.expected = expected
        self.release = None
        self.tags = {}
        self.assets = {}
        self.writes = []
        self.before = None
        self.after = None

    def request(self, repo, method, path, data):
        assert repo == self.repo
        if self.before:
            self.before(method, path)
        if method == "GET":
            if path.startswith("tags?"):
                return [{"name": t, "commit": {"sha": s}} for t, s in self.tags.items()]
            if path.startswith("releases?"):
                return [deepcopy(self.release)] if self.release else []
            if path in ("releases/42", "releases/latest"):
                return deepcopy(self.release)
            if path == "commits/" + TAG:
                return {"sha": self.tags[TAG]}
            if path.startswith("compare/"):
                return {"status": "ahead"}
            raise AssertionError(path)

        self.writes.append((method, path))
        if (method, path) == ("POST", "releases"):
            assert self.release is None and data["draft"]
            self.release = dict(data, id=42, assets=[], prerelease=False)
            result = self.release
        elif method == "POST" and path.startswith("releases/42/assets?name="):
            name = path.split("=")[1]
            assert name not in self.assets and self.release["draft"]
            self.assets[name] = data
            result = dict(name=name, digest="sha256:" + digest(data), state="uploaded")
            self.release["assets"].append(result)
        elif (method, path) == ("PATCH", "releases/42"):
            assert self.release["draft"] and data["make_latest"] == "true"
            assert self.assets == self.expected and not data["draft"]
            self.release.update(data)
            self.tags[TAG] = TARGET
            result = self.release
        else:
            raise AssertionError((method, path))
        if self.after:
            self.after(method, path)
        return deepcopy(result)

    def download(self, url, timeout):
        assert url.startswith(f"https://github.com/{self.repo}/releases/latest/download/")
        return BytesIO(self.assets[url.split("/")[-1]])


class ReleaseCases:
    def setUp(self):
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(redirect_stdout(StringIO()))
        self.app = f"{self.project}-x86_64.AppImage"
        self.bundle = f"{self.project}-1.1.9-x86_64.flatpak"
        Path("dist").mkdir()
        scanned = []
        self.expected = {}
        for source, name in self.packages():
            data = source.encode()
            Path("dist", source).write_bytes(data)
            self.expected[name] = data
            if source.endswith((".flatpak", ".AppImage", ".apk")):
                scanned.append((source, digest(data)))
        sums = "".join(f"{digest(data)}  {name}\n" for name, data in self.expected.items()).encode()
        self.expected["SHA256SUMS"] = sums
        if self.project == "WorkStash":
            Path("dist/SHA256SUMS").write_bytes(sums)
        self.github = FakeGitHub(self.project, self.expected)
        self.enterContext(patch.object(publish, "api", self.github.request))
        self.download = self.enterContext(patch.object(publish, "urlopen", side_effect=self.github.download))
        self.sleep = self.enterContext(patch.object(publish.time, "sleep"))
        self.clock = self.enterContext(patch.object(publish.time, "time", return_value=100))
        self.enterContext(patch.dict(os.environ, clear=True, GITHUB_REPOSITORY=self.github.repo,
                                     GITHUB_REF="refs/heads/main", GITHUB_RUN_ID="123", TARGET_SHA=TARGET,
                                     RELEASE_TAG=TAG, RELEASE_VERSION="1.1.9", RELEASE_MODE=self.mode,
                                     VALID_UNTIL="200", SCAN_DIGEST=digest(json.dumps(sorted(scanned)).encode())))

    def fail_once(self, when, method, path, error):
        def fail(m, p):
            if (m, p) == (method, path):
                setattr(self.github, when, None)
                raise error
        setattr(self.github, when, fail)

    def completed(self):
        publish.Release().publish()
        self.assertEqual(self.github.tags, {TAG: TARGET})
        self.assertEqual(len(self.github.writes), len(self.expected) + 2)
        self.assertEqual(self.github.release["name"], self.project + " " + TAG)
        self.assertEqual(self.github.assets, self.expected)
        self.assertEqual(self.download.call_count, len(self.expected))

    def test_create_rejected_then_succeeds(self):
        self.fail_once("before", "POST", "releases", publish.Retry("HTTP 500"))
        self.completed()
        self.sleep.assert_called_once_with(2)
        self.assertTrue(self.github.release["generate_release_notes"])

    def test_accepted_create_with_lost_response(self):
        self.fail_once("after", "POST", "releases", publish.Retry("timeout"))
        self.completed()

    def test_accepted_upload_with_lost_response(self):
        self.fail_once("after", "POST", "releases/42/assets?name=" + self.bundle, publish.Retry("EOF"))
        self.completed()

    def test_accepted_publish_with_lost_response(self):
        self.fail_once("after", "PATCH", "releases/42", publish.Retry("HTTP 502"))
        self.completed()

    def test_complete_rerun(self):
        self.completed()
        self.download.reset_mock()
        self.completed()

    def test_development_branch_cannot_publish(self):
        with patch.dict(os.environ, GITHUB_REF="refs/heads/dev"):
            with self.assertRaisesRegex(ValueError, "main"):
                publish.Release().publish()
        self.assertEqual(self.github.writes, [])

    def test_download_not_yet_visible(self):
        from urllib.error import HTTPError

        def once(url, timeout):
            self.download.side_effect = self.github.download
            raise HTTPError(url, 404, "Not Found", {}, None)
        self.download.side_effect = once
        publish.Release().publish()
        self.assertEqual(len(self.github.writes), len(self.expected) + 2)
        self.sleep.assert_called_once_with(2)

    def test_retry_after_then_expired_scan(self):
        self.fail_once("before", "POST", "releases/42/assets?name=" + self.app, publish.Retry("HTTP 429", "10"))
        self.sleep.side_effect = lambda _: setattr(self.clock, "return_value", 200)
        with self.assertRaisesRegex(ValueError, "expired"):
            publish.Release().publish()
        self.sleep.assert_called_once_with(10)
        self.assertEqual(self.github.writes, [("POST", "releases")])

    def test_expired_before_publication(self):
        def expire(method, path):
            if len(self.github.assets) == len(self.expected):
                self.clock.return_value = 200
        self.github.after = expire
        with self.assertRaisesRegex(ValueError, "expired"):
            publish.Release().publish()
        self.assertTrue(self.github.release["draft"])
        self.assertEqual(self.github.tags, {})

    def test_different_payload_on_retry(self):
        self.fail_once("before", "POST", "releases/42/assets?name=" + self.app, publish.Retry("HTTP 503"))
        self.sleep.side_effect = lambda _: Path("dist", self.app).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Local asset changed"):
            publish.Release().publish()
        self.assertEqual(self.github.assets, {})

    def test_ambiguous_or_foreign_draft_is_preserved(self):
        self.fail_once("before", "POST", "releases/42/assets?name=" + self.bundle, ValueError("aborted"))
        with self.assertRaisesRegex(ValueError, "aborted"):
            publish.Release().publish()
        writes = self.github.writes.copy()
        draft = deepcopy(self.github.release)
        for key, value in (("name", "Another run"), ("target_commitish", "b" * 40), ("prerelease", True)):
            with self.subTest(key=key):
                self.github.release = {**draft, key: value}
                with self.assertRaises(ValueError):
                    publish.Release().publish()
                self.assertEqual(self.github.writes, writes)
        self.github.release = draft
        self.completed()

    def test_unverifiable_assets_block_publication(self):
        self.fail_once("before", "PATCH", "releases/42", ValueError("aborted"))
        with self.assertRaisesRegex(ValueError, "aborted"):
            publish.Release().publish()
        draft = deepcopy(self.github.release)
        for key, value in (("state", "starter"), ("digest", None), ("digest", "sha256:wrong"), ("name", "other")):
            with self.subTest(key=key, value=value):
                self.github.release = deepcopy(draft)
                self.github.release["assets"][0][key] = value
                with self.assertRaisesRegex(ValueError, "asset conflict"):
                    publish.Release().publish()
                self.assertEqual(len(self.github.writes), len(self.expected) + 1)

    def test_wrong_tag_and_newer_tag(self):
        self.github.tags[TAG] = "b" * 40
        with self.assertRaisesRegex(ValueError, "different commit"):
            publish.Release().publish()
        self.github.tags = {"v1.1.10": TARGET}
        publish.Release().publish()
        self.assertEqual(self.github.writes, [])

    def test_failed_inventory_read_never_creates_a_release(self):
        def offline(method, path):
            if path.startswith("releases?"):
                raise publish.Retry("HTTP 500")
        self.github.before = offline
        with self.assertRaises(publish.Retry):
            publish.Release().publish()
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 4, 8])
        self.assertEqual(self.github.writes, [])

    def test_unverified_scan_or_files(self):
        with patch.dict(os.environ, SCAN_DIGEST="wrong"):
            with self.assertRaisesRegex(ValueError, "differ from scan"):
                publish.Release().publish()
        Path("dist", self.app).unlink()
        with self.assertRaisesRegex(ValueError, "Invalid"):
            publish.Release().publish()
        self.assertEqual(self.github.writes, [])

    def test_failed_readback_never_reuploads(self):
        self.download.side_effect = TimeoutError()
        with self.assertRaises(publish.Retry):
            publish.Release().publish()
        self.assertEqual(len(self.github.writes), len(self.expected) + 2)
        self.download.side_effect = lambda *a, **k: BytesIO(b"different")
        with self.assertRaisesRegex(ValueError, "Downloaded asset"):
            publish.Release().publish()
        self.assertEqual(len(self.github.writes), len(self.expected) + 2)

    def test_published_conflict_cannot_be_accepted_or_repaired(self):
        self.completed()
        good = deepcopy(self.github.release)
        for key, value in (("target_commitish", "b" * 40), ("assets", good["assets"][:-1]),
                           ("prerelease", True)):
            with self.subTest(key=key):
                self.github.release = {**good, key: value}
                with self.assertRaises(ValueError):
                    publish.Release().publish()
                self.assertEqual(len(self.github.writes), len(self.expected) + 2)

    def test_wrong_version_and_expired_scan_block_creation(self):
        with patch.dict(os.environ, RELEASE_VERSION="1.1.10"):
            with self.assertRaisesRegex(ValueError, "version"):
                publish.Release().publish()
        self.clock.return_value = 200
        with self.assertRaisesRegex(ValueError, "expired"):
            publish.Release().publish()
        self.assertEqual(self.github.writes, [])

    def test_change_during_upload_blocks_promotion(self):
        def replace(method, path):
            if len(self.github.assets) == len(self.expected):
                Path("dist", self.app).write_bytes(b"replaced")
        self.github.after = replace
        with self.assertRaisesRegex(ValueError, "Local asset changed"):
            publish.Release().publish()
        self.assertTrue(self.github.release["draft"])

    def test_renamed_draft_does_not_create_another_release(self):
        self.fail_once("after", "POST", "releases", publish.Retry("timeout"))
        self.sleep.side_effect = lambda _: self.github.release.update(tag_name="v1.1.10")
        with self.assertRaisesRegex(ValueError, "target or channel"):
            publish.Release().publish()
        self.assertEqual(len(self.github.writes), 1)

    def test_newer_tag_while_uploading_prevents_publication(self):
        def newer_tag(method, path):
            if len(self.github.assets) == len(self.expected):
                self.github.tags["v1.1.10"] = "b" * 40
        self.github.after = newer_tag
        with self.assertRaisesRegex(ValueError, "superseded"):
            publish.Release().publish()
        self.assertTrue(self.github.release["draft"])

    def test_retry_after_exceeding_deadline_stops_immediately(self):
        self.fail_once("before", "POST", "releases", publish.Retry("HTTP 429", "360"))
        with self.assertRaises(publish.Retry):
            publish.Release().publish()
        self.sleep.assert_not_called()
        self.assertEqual(self.github.writes, [])

    def test_final_attempt_loses_only_the_publish_response(self):
        failures = 0

        def fail(method, path):
            nonlocal failures
            if method == "PATCH" and failures < 3:
                failures += 1
                raise publish.Retry("HTTP 503")
        self.github.before = fail
        self.fail_once("after", "PATCH", "releases/42", publish.Retry("timeout"))
        self.completed()


class WorkStashTest(ReleaseCases, unittest.TestCase):
    project = "WorkStash"
    mode = "auto"

    def packages(self):
        return [(name, name) for name in (self.app, self.app + ".zsync", self.bundle)]

    def test_wrong_checksum_file(self):
        Path("dist/SHA256SUMS").write_text("invalid")
        with self.assertRaisesRegex(ValueError, "checksum"):
            publish.Release().publish()
        self.assertEqual(self.github.writes, [])


class PlanletTest(ReleaseCases, unittest.TestCase):
    project = "Planlet"
    mode = "weekly"

    def packages(self):
        return [
            (self.app, self.app),
            (self.app + ".zsync", self.app + ".zsync"),
            ("Planlet-x86_64.flatpak", self.bundle),
            ("Planlet-android.apk", "Planlet-1.1.9-android.apk"),
            ("Planlet.flatpakref", "Planlet.flatpakref"),
            ("Planlet.flatpakrepo", "Planlet.flatpakrepo"),
        ]

    def test_manual_notes_and_only_public_assets(self):
        os.environ["RELEASE_MODE"] = "manual"
        Path("docs/releases").mkdir(parents=True)
        Path("docs/releases/next.md").write_text("New features")
        Path("dist/gradle.lockfile").write_text("scan only")
        self.completed()
        self.assertEqual(self.github.release["body"], "New features")
        for source, _ in self.packages():
            self.assertTrue(Path("dist", source).is_file())

    def test_unscanned_package_or_missing_repository_file(self):
        Path("dist/Planlet-android.apk").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differ from scan"):
            publish.Release().publish()
        Path("dist/Planlet.flatpakref").unlink()
        with self.assertRaisesRegex(ValueError, "Invalid"):
            publish.Release().publish()
        self.assertEqual(self.github.writes, [])


class TransportTest(unittest.TestCase):
    @patch.dict(os.environ, GH_TOKEN="test-only")
    @patch("http.client.HTTPSConnection")
    def test_http_status_and_upload_destination(self, connection):
        response = connection.return_value.getresponse.return_value
        response.read.return_value = b'{"id":42}'
        for code in (408, 429, 500, 502, 503):
            with self.subTest(code=code):
                response.status = code
                response.getheader.return_value = "20"
                with self.assertRaises(publish.Retry) as retry:
                    publish.api("example/project", "POST", "releases", {})
                self.assertEqual(retry.exception.after, "20")
        for code in (301, 401, 403, 404, 422):
            with self.subTest(code=code):
                response.status = code
                response.getheader.return_value = None
                with self.assertRaises(ValueError):
                    publish.api("example/project", "GET", "releases")
        response.status = 201
        path = "releases/42/assets?name=SHA256SUMS"
        publish.api("example/project", "POST", path, b"data")
        self.assertEqual(connection.call_args.args[0], "uploads.github.com")
        args = connection.return_value.request.call_args.args
        self.assertEqual(args[:3], ("POST", "/repos/example/project/" + path, b"data"))
        self.assertEqual(args[3]["Content-Type"], "application/octet-stream")
        connection.return_value.getresponse.side_effect = TimeoutError()
        with self.assertRaises(publish.Retry):
            publish.api("example/project", "GET", "releases")
