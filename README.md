# ci-workflows

Shared GitHub Actions reusable workflows for `skyarse` repositories, standardized on `ubuntu-26.04`.

## Workflows

| Workflow | Purpose |
| :--- | :--- |
| `.github/workflows/trivy.yml` | Read-only Trivy scan (repo, AppImage, Flatpak, or Docker image) with unwaived SARIF upload in a separate job and blocking gate on fixed `HIGH`/`CRITICAL` findings (respecting `.trivyignore.yaml`) plus secrets. |
| `.github/workflows/trivy-scheduled.yml` | Weekly/manual audit of the repository and latest published release artifacts (AppImage/Flatpak/image), waiver hygiene check for `.trivyignore.yaml`, SARIF upload, and tracking issue management when Issues are enabled. Disabling Issues leaves the security gate and reports active. |
| `.github/workflows/dependabot-auto-merge.yml` | Merges verified patch and minor Dependabot updates after CI and Trivy pass (`pull_request_target`, no PR code checkout). |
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
  pull_request_target:
    types: [opened, synchronize, reopened]

permissions:
  contents: write
  pull-requests: write
  checks: read
  statuses: read

jobs:
  auto-merge:
    uses: skyarse/ci-workflows/.github/workflows/dependabot-auto-merge.yml@<sha>
    with:
      required-checks: "tests,security / scan"
```

A successful auto-merge calls the shared sync workflow directly to bring `main` into `dev`. GitHub does not start a push workflow for merges made with `GITHUB_TOKEN`. Keep the separate push trigger for other changes to `main`. Both paths use the same synchronization queue.

Use the exact job names from the PR checks. Restrict the Actions policy for `pull_request_target` to this caller file. Keep required checks enabled on `main`. A failed, missing or skipped required check leaves the PR open. The merge job records a notice and the original build or security failure remains visible. Each Cargo update in a group must stay within the same compatible version range. Changes between 0.x minor versions and updates to 0.0.x require manual review.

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

### `trivy-scheduled.yml`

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
