"""Validate the databases used by Trivy and bind releases to the scanned files."""
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import stat
import zipfile

TEMP = Path(os.environ["RUNNER_TEMP"])
FORMATS = {"appimage": ".AppImage", "flatpak": ".flatpak", "apk": ".apk", "xpi": ".xpi"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write(key, text):
    with open(os.environ[key], "a", encoding="utf-8") as stream:
        print(text, file=stream)


def files():
    for kind, suffix in FORMATS.items():
        folder = TEMP / "trivy-artifacts" / kind
        if folder.is_dir():
            items = list(folder.rglob("*" + suffix))
            require(len(items) == 1 and items[0].parent == folder, f"Expected exactly one {suffix} package")
            require(items[0].is_file() and not items[0].is_symlink(), f"Invalid {suffix} package")
            yield kind, items[0]


def unpack():
    for kind, path in files():
        if kind not in ("apk", "xpi"):
            continue
        dest = TEMP / "trivy-targets/archives" / kind
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            require(0 < len(members) <= 50000 and sum(m.file_size for m in members) <= 2**30,
                    "Empty or oversized archive")
            names = set()
            for item in members:
                name = item.filename.rstrip("/")
                require(name and "\\" not in name and not set(name.split("/")) & {"", ".", ".."}
                        and not stat.S_ISLNK(item.external_attr >> 16) and name not in names,
                        "Unsafe or duplicate archive entry")
                names.add(name)
            required = "AndroidManifest.xml" if kind == "apk" else "manifest.json"
            require(any(m.filename == required and m.file_size for m in members),
                    f"Missing {kind} manifest")
            dest.mkdir(parents=True, exist_ok=False)
            archive.extractall(dest)


def fingerprint(paths):
    records = []
    for path in paths:
        require(path.is_file() and not path.is_symlink(), "Invalid release file")
        with path.open("rb") as stream:
            records.append((path.name, hashlib.file_digest(stream, "sha256").hexdigest()))
    require(records, "No release packages found")
    return hashlib.sha256(json.dumps(sorted(records)).encode()).hexdigest()


def utc(value):
    parsed = datetime.fromisoformat(value)
    require(parsed.tzinfo is not None, "Missing database time zone")
    return parsed.astimezone(timezone.utc)


def verify(now):
    cache = TEMP / "trivy-cache"
    databases = ["db"]
    if os.environ.get("JAVA_DB") == "true" or (cache / "java-db").exists():
        databases.append("java-db")
    write("GITHUB_STEP_SUMMARY", "### Trivy databases (UTC)\n\n"
          "| Database | Updated | Next update | Age | Status |\n|---|---|---|---|---|")
    deadlines = []
    for db in databases:
        name = "trivy.db" if db == "db" else "trivy-java.db"
        require((cache / db / name).stat().st_size > 0, f"Empty {db} database")
        meta = json.loads((cache / db / "metadata.json").read_text())
        updated, due = utc(meta["UpdatedAt"]), utc(meta["NextUpdate"])
        require(updated <= now and updated < due, f"Invalid {db} timestamps")
        age = (now - updated).total_seconds() / 3600
        deadline = min(due, updated + timedelta(hours=24))
        status = "FRESH" if now < deadline else "STALE"
        deadlines.append(deadline)
        row = f"| {db} | {updated:%F %T} | {due:%F %T} | {age:.2f} h | {status} |"
        print(row)
        write("GITHUB_STEP_SUMMARY", row)
    if min(deadlines) <= now:
        if (os.environ["GITHUB_REF"] == "refs/heads/dev"
                and os.environ["GITHUB_EVENT_NAME"] in ("push", "workflow_dispatch")):
            print("::warning::Stale Trivy data. Development build only. Publication blocked.")
            return
        raise ValueError("Trivy database expired or at least 24 hours old. Rescan before release.")
    packages = [path for _, path in files()]
    if packages:
        write("GITHUB_OUTPUT", "digest=" + fingerprint(packages))
    write("GITHUB_OUTPUT", f"valid-until={int(min(deadlines).timestamp())}")


def publish(now):
    dirs = os.environ.get("PACKAGE_DIRS", "").splitlines()
    expected = os.environ.get("DIGEST", "")
    if dirs or expected:
        paths = (p for d in dirs for p in Path(d).iterdir() if p.suffix in FORMATS.values())
        require(fingerprint(paths) == expected, "Release files differ from the Trivy scan")
    deadline = os.environ.get("VALID_UNTIL", "")
    require(deadline.isdecimal() and now.timestamp() < int(deadline),
            "No current Trivy scan. Run the security job again before publishing.")


if __name__ == "__main__":
    try:
        phase = os.environ["PHASE"]
        if phase == "prepare":
            unpack()
        else:
            {"verify": verify, "publish": publish}[phase](datetime.now(timezone.utc))
    except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile) as exc:
        print(f"::error::Trivy validation failed: {exc}")
        write("GITHUB_STEP_SUMMARY", "**Trivy validation failed.** Check the database and package logs.")
        raise SystemExit(1) from None
