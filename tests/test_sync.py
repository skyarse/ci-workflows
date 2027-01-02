"""Use a disposable local remote and stand in only for GitHub API calls."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


class BranchSync(unittest.TestCase):
    def setUp(self):
        path = Path(".github/workflows/sync-main-to-dev.yml")
        steps = yaml.safe_load(path.read_text())["jobs"]["sync"]["steps"]
        self.assertIn("inputs.source-branch", steps[0]["with"]["ref"])
        self.assertIs(steps[0]["with"]["persist-credentials"], False)
        self.script = steps[-1]["run"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.origin = self.root / "origin.git"
        self.git("init", "--bare", "--initial-branch=main", self.origin)
        self.git("init", "--initial-branch=main")
        self.git("remote", "add", "origin", self.origin)
        self.commit("main")
        self.git("push", "origin", "main")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True,
                                       stderr=subprocess.PIPE).strip()

    def commit(self, filename):
        (self.root / filename).write_text(filename)
        self.git("add", filename)
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                 "commit", "-m", "fixture")

    def sync(self, stub=None):
        stub = stub or """
        gh() {
            if [[ "$1 $2" == 'pr list' ]]; then return 0; fi
            [[ "$*" == "api --method POST repos/owner/repo/git/refs -f ref=refs/heads/dev -f sha=$(git rev-parse main) --silent" ]] || return 1
            git --git-dir=origin.git update-ref refs/heads/dev "$(git rev-parse main)" ''
        }
        """
        subprocess.run(["bash", "-c", stub + self.script], check=True, cwd=self.root,
                       capture_output=True, env=dict(os.environ, GITHUB_REPOSITORY="owner/repo",
                       SOURCE_BRANCH="main", TARGET_BRANCH="dev", SYNC_BRANCH="sync/main-to-dev"))

    def test_missing_dev_and_repeat(self):
        self.sync()
        self.sync()
        self.assertEqual(self.git("--git-dir=origin.git", "rev-parse", "dev"),
                         self.git("rev-parse", "main"))

    def test_auto_merge_and_repeat_fast_forward_to_latest_main(self):
        self.git("push", "origin", "main:dev")
        self.commit("first-update")
        self.commit("second-update")
        self.git("push", "origin", "main")
        self.sync()
        self.sync()
        self.assertEqual(self.git("--git-dir=origin.git", "rev-parse", "dev"),
                         self.git("rev-parse", "main"))

    def make_conflict(self):
        self.git("checkout", "-b", "dev")
        for branch in ("dev", "main"):
            self.git("checkout", branch)
            (self.root / "main").write_text(branch + "-change")
            self.git("add", "main")
            self.commit(branch + "-only")
            self.git("push", "origin", branch)

    def test_cannot_create_pr_keeps_conflict_visible(self):
        self.make_conflict()
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.sync("""
            gh() {
                if [[ "$1 $2" == 'pr list' ]]; then return 0; fi
                return 1
            }
            """)
        self.assertIn(b"::error::", error.exception.stdout)
        self.assertIn(b"/owner/repo/compare/dev...sync/main-to-dev?expand=1", error.exception.stdout)
        self.assertEqual(self.git("--git-dir=origin.git", "show", "dev:main"), "dev-change")
        self.assertEqual(self.git("--git-dir=origin.git", "rev-parse", "sync/main-to-dev"),
                         self.git("rev-parse", "main"))

    def test_conflict_reuses_one_pr_and_preserves_dev(self):
        self.make_conflict()
        stub = """
        gh() {
            case "$1 $2" in
                "pr list") if [[ -f created ]]; then echo 42; fi ;;
                "pr create") [[ "$*" == *"--base dev --head sync/main-to-dev"* ]] || return 1
                             echo create >> created ;;
                "pr edit") [[ "$3" == 42 ]] || return 1
                           echo edit >> created ;;
                *) return 1 ;;
            esac
        }
        """
        for _ in range(2):
            self.sync(stub)
        self.assertEqual((self.root / "created").read_text().split(), ["create", "edit"])
        for branch in ("main", "dev"):
            self.assertEqual(self.git("--git-dir=origin.git", "show", branch + ":main"),
                             branch + "-change")
        self.assertEqual(self.git("--git-dir=origin.git", "rev-parse", "sync/main-to-dev"),
                         self.git("rev-parse", "main"))

    def test_existing_dev_preserves_changes(self):
        self.git("checkout", "-b", "dev")
        self.commit("dev-only")
        self.git("push", "origin", "dev")
        self.git("checkout", "main")
        self.commit("main-only")
        self.git("push", "origin", "main")
        self.sync()
        self.assertEqual(self.git("--git-dir=origin.git", "ls-tree", "--name-only", "dev").split(),
                         ["dev-only", "main", "main-only"])
