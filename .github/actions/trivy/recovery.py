"""Plan read-only catch-up audits and locate the original APK dependency list."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import zipfile
from datetime import datetime, timezone

guard = runpy.run_path(str(Path(__file__).with_name("guard.py")))
utc, write = guard["utc"], guard["write"]
TEMP = guard["TEMP"]
# Include releases since the last DB build before the first known outage.
START = (int(utc("2026-12-31T07:08:14Z").timestamp()), 0)


def request(endpoint):
    return subprocess.check_output(["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}"])


def pages(endpoint, key=None):
    sep = "&" if "?" in endpoint else "?"
    page = 1
    while True:
        response = json.loads(request(f"{endpoint}{sep}per_page=100&page={page}"))
        items = response[key] if key else response
        yield from items
        if len(items) < 100:
            return
        page += 1


def checkpoint():
    # Ignore receipts from PRs, unsuccessful runs and unrelated workflows.
    for item in pages("actions/artifacts", "artifacts"):
        match = re.fullmatch(r"trivy-rechecked-(\d+)-(\d+)", item["name"])
        if not match or item["expired"]:
            continue
        run = json.loads(request(f"actions/runs/{int(item['workflow_run']['id'])}"))
        if (run["event"] == "schedule" and run["head_branch"] == "main"
                and run["path"] == ".github/workflows/trivy-scheduled.yml"
                and run["conclusion"] == "success"):
            return tuple(map(int, match.groups()))
    return START


def pending():
    cursor = checkpoint()
    releases = []
    for item in pages("releases"):
        if item["draft"] or not item["published_at"]:
            continue
        date = max(utc(item["published_at"]), utc(item["updated_at"]))
        key = (int(date.timestamp()), item["id"])
        if key <= cursor:
            continue
        tag = item["tag_name"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", tag) or tag == "HEAD":
            raise ValueError("Invalid release tag")
        releases.append({"tag": tag, "after": date.isoformat(), "key": key})
    # Limit work per run. Older unchecked versions always come first.
    return sorted(releases, key=lambda x: x["key"])[:10]


def select(releases, now):
    dates = []
    for db in guard["databases"]():
        updated, due = guard["metadata"](db)
        if guard["database_status"](updated, due, now) != "FRESH":
            print(f"::warning::Waiting for a fresh Trivy {db} before rechecking releases.")
            return []
        dates.append(updated)
    return [r for r in releases if utc(r["after"]) < min(dates)]


def evidence(apk, archive):
    with zipfile.ZipFile(io.BytesIO(archive)) as files:
        packages = [f for f in files.namelist() if f.endswith(".apk")]
        if len(packages) != 1 or files.read(packages[0]) != apk:
            return None
        locks = [f for f in files.namelist() if Path(f).name == "gradle.lockfile"]
        if len(locks) != 1:
            return None
        data = files.read(locks[0])
        if not re.search(rb"(?m)^[^#=:\n]+:[^=:\n]+:[^=\n]+=releaseRuntimeClasspath$", data):
            raise ValueError("Invalid Android dependency evidence")
        return data


def android():
    apk, = (TEMP / "trivy-artifacts/apk").glob("*.apk")
    content = apk.read_bytes()
    name = "android-apk" if os.environ["GITHUB_REPOSITORY"].endswith("/Planlet") else "wuwa-map-progress-signed-xpi"
    for artifact in pages(f"actions/artifacts?name={name}", "artifacts"):
        if artifact["expired"] or artifact["size_in_bytes"] > 256 * 1024**2:
            continue
        run = json.loads(request(f"actions/runs/{int(artifact['workflow_run']['id'])}"))
        if (run["event"] not in ("push", "schedule", "workflow_dispatch")
                or run["path"] not in (".github/workflows/planlet.yml", ".github/workflows/release.yml")
                or run["head_branch"] not in ("main", os.environ["AUDIT_TAG"])):
            continue
        archive = request(f"actions/artifacts/{int(artifact['id'])}/zip")
        if "sha256:" + hashlib.sha256(archive).hexdigest() != artifact["digest"]:
            raise ValueError("Artifact digest mismatch")
        lock = evidence(content, archive)
        if lock:
            (TEMP / "trivy-targets/archives/apk/gradle.lockfile").write_bytes(lock)
            write("GITHUB_STEP_SUMMARY", "Android dependencies verified against the published APK.")
            return
    gap = "No matching build lockfile. Compiled Android dependencies are not covered."
    print("::warning::" + gap)
    write("GITHUB_STEP_SUMMARY", "**Incomplete Android coverage.** " + gap)


if __name__ == "__main__":
    queue = TEMP / "trivy-releases.json"
    if os.environ["PHASE"] == "pending":
        items = pending()
        queue.write_text(json.dumps(items))
        write("GITHUB_OUTPUT", f"pending={str(bool(items)).lower()}")
        write("GITHUB_STEP_SUMMARY", f"Pending release checks in this batch: {len(items)}")
    elif os.environ["PHASE"] == "select":
        items = select(json.loads(queue.read_text()), datetime.now(timezone.utc))
        write("GITHUB_OUTPUT", "targets=" + json.dumps(items, separators=(",", ":")))
        if items:
            key = "-".join(map(str, items[-1]["key"]))
            write("GITHUB_OUTPUT", "cursor=" + key)
        else:
            write("GITHUB_STEP_SUMMARY", "Waiting for newer databases. No release marked as checked.")
    else:
        android()
