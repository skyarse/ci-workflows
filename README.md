# ci-workflows

Shared GitHub Actions reusable workflows for `skyarse` repositories, standardized on `ubuntu-26.04`.

## Workflows

| Workflow | Purpose |
| :--- | :--- |
| `.github/workflows/trivy.yml` | Read-only Trivy scan (repo, AppImage, Flatpak, APK, XPI or Docker image) with unwaived SARIF upload in a separate job and blocking gate on fixed `HIGH`/`CRITICAL` findings (respecting `.trivyignore.yaml`) plus secrets. |
| `.github/workflows/trivy-scheduled.yml` | Weekly/manual audit of the repository and latest published release artifacts (AppImage/Flatpak/image), waiver hygiene check for `.trivyignore.yaml`, SARIF upload, and tracking issue management when Issues are enabled. Disabling Issues leaves the security gate and reports active. |
| `.github/workflows/dependabot-auto-merge.yml` | Merges verified patch and minor Dependabot updates after CI and Trivy pass (`pull_request`, separate read-only review and merge jobs). |
| `.github/workflows/sync-main-to-dev.yml` | Creates a missing `dev` from `main`, merges regular updates and opens or updates a single `sync/main-to-dev` PR when conflicts occur. |

## Usage

Pin callers to a full commit SHA with the release tag comment so Dependabot (`github-actions`) updates them automatically:

```yaml
uses: skyarse/ci-workflows/.github/workflows/dependabot-auto-merge.yml@<sha> # v1.0.0
```

Callers must declare the required `permissions:` explicitly.

### `dependabot-auto-merge.yml`

```yaml
name: Dependabot Auto-Merge
on:
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened]

permissions: {}

jobs:
  auto-merge:
    permissions:
      contents: write
      pull-requests: write
      checks: read
      statuses: read
    uses: skyarse/ci-workflows/.github/workflows/dependabot-auto-merge.yml@<sha>
    with:
      required-checks: "tests,security / scan"
```

When migrating from `pull_request_target`, check the repository's Actions event policy first. If it restricts this file, allow `pull_request` alongside the previous event for this workflow path before opening the migration PR. Keep `workflow_call` enabled in the shared repository. Update the caller event and the pinned revision together. Once the default branch uses the new trigger, remove the old event from the policy.

The read-only job verifies that Dependabot opened the PR and sent the event, checks the signed commit and update group, then waits for CI. A group can contain several dependency updates in one commit. PRs with extra commits require manual review.

Only the approved head SHA passes to the merge job. It checks the current PR and results again and asks GitHub to merge that exact revision. Neither job checks out the PR or executes its code.

A successful auto-merge calls the shared sync workflow directly to bring `main` into `dev`. GitHub does not start a push workflow for merges made with `GITHUB_TOKEN`. Keep the separate push trigger for other changes to `main`. Both paths use the same synchronization queue.

Use the exact job names from the PR checks. Keep required checks enabled on `main`. A failed, missing or skipped required check leaves the PR open. The workflow records a notice and the original build or security failure remains visible. Each Cargo update in a group must stay within the same compatible version range. Changes between 0.x minor versions and updates to 0.0.x require manual review.

### `sync-main-to-dev.yml`

```yaml
name: Sync main to dev
on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: write
  pull-requests: write

jobs:
  sync:
    uses: skyarse/ci-workflows/.github/workflows/sync-main-to-dev.yml@<sha> # v1.0.0
```

### `trivy.yml`

Use `source-sha` for a scheduled snapshot. Supply one final package of each requested type through `appimage-artifact`, `flatpak-artifact`, `apk-artifact` or `xpi-artifact`. APK scans require the Java index and a sibling `gradle.lockfile` generated for `releaseRuntimeClasspath` during assembly. Trivy uses these versions to identify libraries compiled into Android bytecode. Weekly audits accept `scan-apk` and `scan-xpi`.

Each scan downloads the latest databases into an empty cache. The Actions summary reports each database in UTC. Age starts at `UpdatedAt`. Passing `NextUpdate` signals a refresh is due. Downloading the same version does not reset its age.

| Database age | Passing scan |
|---|---|
| Under 72 hours | Publication allowed |
| 72 hours to under 7 days | Actions warning, publication allowed |
| 7 days or more | Blocked. Only ordinary non-publishing dev builds may continue with a warning and no publication deadline. |

The oldest required database determines the deadline. Missing or invalid databases and failed scans always block publication.

Require the security job to succeed. Before uploading, use `.github/actions/trivy` at the same pinned revision with `phase: publish`, the scan's `valid-until` and `digest` outputs, and one final directory per line in `package-dirs`. Rerun the scan if the deadline passes or a package changes.

```yaml
security:
  needs: [build]
  permissions:
    contents: read
    security-events: write
  uses: skyarse/ci-workflows/.github/workflows/trivy.yml@<sha> # v1.0.0
  with:
    title: Trivy pre-release scan
    appimage-artifact: my-appimage
```

### `.github/actions/publish-release`

WorkStash and Planlet use this action in a serialized `main` release job with `contents: write`. Download the tested artifacts into `dist/`, run the Trivy publication check there, and pass the same `valid-until` and `digest` along with the tested `target-sha`, `tag` and `version`. WorkStash uses the default mode. Planlet uses `weekly` for generated notes or `manual` to prefer `docs/releases/next.md` from the tested revision.

Rerun the failed job in the same workflow run to resume its draft. The action checks the existing assets before uploading missing files and verifies every public download after publication. If the scan expired, rerun security first. Inspect conflicts or unverifiable draft assets manually. The action never replaces or deletes them.

### `trivy-scheduled.yml`

Grant the caller job `actions: read` to locate build artifacts. Weekly and manual audits keep their normal target. Set `recovery: true` only for the additional daily schedule. Recovery covers all published versions since the last successful batch, including intermediate versions. It starts at the last database build before the December 2026 outage. Each batch checks up to ten releases in order, one at a time, once every required database is newer than the release and under 72 hours old. Pending versions wait until the next run. Failed batches never advance the checkpoint. Expired checkpoints cause another scan.

Recovery writes per-version SARIF artifacts and a completion receipt without publishing packages or changing releases. Only receipts from successful scheduled runs of `.github/workflows/trivy-scheduled.yml` on main are accepted. Android dependency checks require a build artifact with a byte-identical APK and its runtime lockfile. Missing evidence is reported as incomplete coverage.

```yaml
name: Trivy Scheduled Audit
on:
  schedule:
    - cron: '0 9 * * 5'
  workflow_dispatch:
    inputs:
      tag:
        description: Release tag to scan (defaults to latest release)
        required: false
        type: string

permissions:
  contents: read
  actions: read
  issues: write
  security-events: write

jobs:
  audit:
    uses: skyarse/ci-workflows/.github/workflows/trivy-scheduled.yml@<sha> # v1.0.0
    with:
      tag: ${{ inputs.tag || '' }}
      scan-appimage: true
```

## License

MIT License. See [LICENSE](LICENSE).
