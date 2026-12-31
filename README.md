# GeekWala Security Scan Action

[![Test](https://github.com/Geekwala/security-scan-action/actions/workflows/test.yml/badge.svg)](https://github.com/Geekwala/security-scan-action/actions/workflows/test.yml)
[![Coverage](https://img.shields.io/badge/coverage-85%25+-brightgreen.svg)](https://github.com/Geekwala/security-scan-action)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-GeekWala%20Security%20Scan-blue.svg)](https://github.com/marketplace/actions/geekwala-security-scan)

GitHub Action to scan your dependencies for known vulnerabilities using the [GeekWala](https://geekwala.com) API, enriched with **EPSS** (Exploit Prediction Scoring System) and **CISA KEV** (Known Exploited Vulnerabilities) data.

## Why GeekWala?

| Feature | GeekWala Action | Trivy | Grype | Snyk |
|---------|-----------------|-------|-------|------|
| EPSS scores | Yes | Not found in docs | Yes | Yes (Snyk Reports; plan not checked) |
| CISA KEV flags | Yes | Not found in docs | Yes | Yes (web UI and Reports; plan not checked) |
| Built-in option to fail a build on a KEV finding | Yes (`fail-on-kev`) | Not found in docs | Not found in docs | Not found in docs |
| Built-in option to fail a build on an EPSS score | Yes (`epss-threshold`) | Not found in docs | Not found in docs | Not found in docs |
| SARIF output | Yes | Yes | Yes | Yes |
| Vulnerability suppression | Yes | Yes | Yes | Yes |
| Free to use | No: needs Pro or an active Pro trial | Yes (open source) | Yes (open source) | Free plan with test limits |

Checked on 2026-12-30 against each vendor's public documentation. "Not found in docs" means the pages listed here do not mention it. It does not mean the tool cannot do it: other pages, plans or your own script may.

- Trivy: [vulnerability scanning](https://trivy.dev/latest/docs/scanner/vulnerability/), [reporting](https://trivy.dev/latest/docs/configuration/reporting/), [filtering](https://trivy.dev/latest/docs/configuration/filtering/), [`trivy filesystem` flags](https://trivy.dev/latest/docs/references/configuration/cli/trivy_filesystem/), [data types](https://github.com/aquasecurity/trivy-db/blob/main/pkg/types/types.go), [project and license](https://github.com/aquasecurity/trivy)
- Grype: [interpreting results (EPSS, KEV)](https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/), [filtering and suppression](https://oss.anchore.com/docs/guides/vulnerability/filter-results/), [CLI reference](https://oss.anchore.com/docs/reference/grype/cli/), [configuration](https://oss.anchore.com/docs/reference/grype/configuration/), [project and license](https://github.com/anchore/grype)
- Snyk: [report columns (EPSS, KEV)](https://docs.snyk.io/manage-risk/analytics/reports-tab/issue-columns-dictionary.md), [CISA KEV filter](https://updates.snyk.io/identify-cisa-kev-vulnerabilities-for-compliance/), [failing builds in the CLI](https://docs.snyk.io/developer-tools/snyk-cli/scan-and-maintain-projects-using-the-cli/failing-of-builds-in-snyk-cli.md), [`snyk test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/test), [`snyk ignore`](https://docs.snyk.io/developer-tools/snyk-cli/commands/ignore), [plans](https://snyk.io/plans/)

**What the Action offers:** two build gates, `fail-on-kev` and `epss-threshold`, so a pipeline can fail on known-exploited or likely-to-be-exploited vulnerabilities and not only on severity.

## Quick Start

The Action needs a GeekWala API token with the `scan:write` ability, which requires Pro or an active Pro trial (see [Getting an API Token](#getting-an-api-token)).

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
```

## Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `api-token` | GeekWala API token with `scan:write` ability | **Yes** | - |
| `file-path` | Path to dependency file (auto-detected if omitted) | No | Auto-detect |
| `severity-threshold` | Minimum severity that triggers failure: `none`, `low`, `medium`, `high`, `critical` | No | `critical` (via legacy `fail-on-critical`) |
| `fail-on-kev` | Fail if any CISA Known Exploited Vulnerability found | No | `false` |
| `epss-threshold` | Fail if any vulnerability EPSS score is at or above this value (0.0-1.0) | No | Disabled |
| `only-fixed` | Only count vulnerabilities with known fixes toward failure | No | `false` |
| `fail-on-unchecked` | Fail if the scan is partial and a severity, KEV or EPSS gate is on (see [Partial scans](#partial-scans)) | No | `true` |
| `sarif-file` | Path to save SARIF file for GitHub Code Scanning | No | Disabled |
| `ignore-file` | Path to ignore config YAML (empty string to disable) | No | `.geekwala-ignore.yml` |
| `output-format` | Comma-separated: `summary`, `json`, `table` | No | `summary` |
| `json-file` | Path to save JSON report | No | Disabled |
| `fail-on-critical` | *(Legacy)* Fail on critical vulns. Use `severity-threshold` instead. | No | `true` |
| `fail-on-high` | *(Legacy)* Fail on high vulns. Use `severity-threshold` instead. | No | `false` |
| `api-base-url` | GeekWala API base URL | No | `https://www.geekwala.com` |
| `retry-attempts` | Number of retry attempts for transient failures | No | `3` |
| `timeout-seconds` | Request timeout in seconds | No | `300` |

## Outputs

| Output | Description | Example |
|--------|-------------|---------|
| `total-packages` | Total number of packages scanned | `150` |
| `vulnerable-packages` | Number of packages with vulnerabilities | `3` |
| `safe-packages` | Number of packages checked and found without vulnerabilities | `147` |
| `unchecked-packages` | Number of packages that could not be checked. Can include packages that are also in `vulnerable-packages` (see [Partial scans](#partial-scans)) | `0` |
| `partial-scan` | Boolean: a package was not checked, the API does not read a part of the file, or a finding lacks data a gate needs (an unrated severity does not count) | `false` |
| `critical-count` | Number of critical severity vulnerabilities | `1` |
| `high-count` | Number of high severity vulnerabilities | `2` |
| `medium-count` | Number of medium severity vulnerabilities | `5` |
| `low-count` | Number of low severity vulnerabilities | `10` |
| `unknown-count` | Number of vulnerabilities with unknown severity | `0` |
| `scan-status` | Overall scan status: `PASS`, `FAIL`, or `ERROR` | `PASS` |
| `has-vulnerabilities` | Boolean indicating if vulnerabilities were found | `true` |
| `ignored-count` | Number of suppressed vulnerabilities | `2` |
| `sarif-file` | Path to generated SARIF file | `results.sarif` |

## Partial scans

A scan is partial when the API could not check some packages, when the file has parts that the API does not read (see [Maven](#maven) and [SBOM files](#sbom-files)), or when a finding lacks data that one of your gates needs: the API could not enrich it (severity, KEV status, or with `only-fixed` the fix version), or a CVE has no EPSS score. Unchecked packages are never counted as safe. An advisory the API enriched but that has no published severity is reported as unknown severity and does not fail a severity gate. A KEV status that the API reports as unknown counts as missing when `fail-on-kev` is on. If the API reports "not exploited" although it could not read the KEV catalog, the Action cannot tell. A partial scan adds a warning to the run, is listed in the job summary, table and JSON report, and sets `partial-scan` to `true`.

A version that the API could not resolve to one release, such as an open range, also counts as not checked. The vulnerability database can still return findings for it, but they may be wrong or incomplete. These findings are reported and can fail a gate, and the package is then counted as both vulnerable and unchecked.

When a gate is on (`severity-threshold` other than `none`, `fail-on-kev` or `epss-threshold`), a partial scan fails the step, because the gate could not be evaluated. A new CVE may have no EPSS score yet, which counts when `epss-threshold` is set. To accept one finding that lacks data, add it to the [ignore file](#using-an-ignore-file). The ignore file has no effect on unchecked packages. To let partial scans pass:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    fail-on-unchecked: false
```

If the API sends warnings about your dependency file, for example about lines it could not read, the run shows how many. It does not repeat their text, which can quote registry credentials. Warnings do not make the scan partial or fail the step. So `partial-scan: false` does not cover entries that the API skipped: for example, a `requests` line with no version in `requirements.txt` is skipped with a warning. Git and path dependencies in a lockfile may be skipped with no warning, or checked as the registry release with the same name and version. A version that is a URL or a path is shown as `(URL or path, not shown)`, because it can hold a token.

The SARIF file lists findings only. GitHub code scanning closes an alert that is missing from a newer upload, so the [example below](#sarif--github-code-scanning) does not upload it after a partial scan. New findings then do not reach code scanning either, so the example also fails the job.

## Upgrading from v1 to v2

v1 counts a package that could not be checked as safe, so a step can pass without checking it. v2 counts these packages separately and, when a gate is on, fails the step. The `critical` severity gate is on by default, so this applies unless you turned it off.

To upgrade, change `@v1` to `@v2`. All v1 inputs still work. Workflows that stay on `@v1` keep the old behavior.

### Projects that fail on every run

The API can only check a package when it knows the exact version. It resolves most version ranges for npm and Packagist packages, but none for other ecosystems. With a gate on, v2 fails on every run while the scanned file has entries like these:

| File | Entries that cannot be checked |
|------|--------------------------------|
| `Cargo.toml` | Any version without `=`. Cargo reads `serde = "1.0"` as a range |
| `requirements.txt` | Any version not pinned with `==`, such as `requests>=2.0` or `django~=4.2` |
| `*.csproj` | Floating versions and ranges, such as `1.*` or `[1.0,2.0)`, and, from v2.1.0, a `$(...)` variable or a space in the package name |
| `pom.xml` | Version ranges such as `[1.0,2.0)` or `[1.5]`, `LATEST` and `RELEASE`, a `${...}` variable in a `groupId` or `artifactId`, `<modules>`, dependencies in `<profiles>`, a version property that a profile changes or that Maven sets itself, such as `project.version`, and an attribute, a namespace prefix or a repeated list in `<dependencies>` or `<properties>` |
| `bom.json`, `*.cdx.json` | Components nested inside other components |
| `package.json` | Git and tarball URLs, `file:`, `link:`, `workspace:`, `catalog:` and `npm:` alias entries, tags such as `next`, ranges for private packages, prerelease ranges with no stable release, and ranges such as `>= 2.1.2 < 3` or `~> 1.2` |
| `composer.json` | Named branches such as `dev-main`, ranges for packages that are not on Packagist, and ranges such as `^9.0 \| ^10.0` or `>= 2.1.2 < 3` |
| `composer.lock` | Packages installed from a named branch, such as `dev-main`. This includes `roave/security-advisories` (`dev-latest`) |
| `package-lock.json` from npm 6 or older | Git, tarball, `file:` and `npm:` alias dependencies |

In v1 these packages counted as safe, or were judged on findings that may be wrong for the version you use.

Other projects can fail now and then: when the vulnerability database or a package registry does not answer for some packages, or, with `epss-threshold`, when a new CVE has no EPSS score yet.

### What you can do

1. Scan a lockfile. Apart from the entries in the table, it lists exact versions, and auto-detection picks it before the manifest.
2. Pin the entry to an exact version.
3. Set `fail-on-unchecked: false`. The scan still reports what it could not check, but does not fail because of it. This weakens the gate: a pull request can then add a vulnerable package that cannot be checked and pass, and a finding with missing severity, KEV or EPSS data no longer fails the step.

### Other changes

- `safe-packages` no longer includes packages that could not be checked. They are in the new output `unchecked-packages`. The new output `partial-scan` is described in [Partial scans](#partial-scans), including what it does not cover.
- Behind a proxy (`HTTPS_PROXY`), the Action now reaches the API through an encrypted tunnel, so the proxy must allow `CONNECT`. With v1, the proxy can read each request, including the API token and the dependency file, and with an `http://` proxy they are sent to it unencrypted. If you used v1 behind a proxy, consider replacing the token.
- A dependency file whose name has control characters or `##[` in it is refused.
- The JSON report has new fields: `partialScan`, `uncheckedPackages`, `incompleteFindings`, `unreadParts`, `warningCount` and `summary.unchecked_packages`.
- A version that is a URL or a path is replaced with `(URL or path, not shown)` in every output.

## Using the Action as a gate on pull requests

The Action reads its files from the branch it scans, so a pull request can change them:

- **Ignore file:** a pull request can add its own findings to `.geekwala-ignore.yml`. Protect that file, or set `ignore-file: ''`.
- **Workflow file:** with `on: pull_request`, the workflow also comes from the pull request, which can turn off a gate or remove the step. Protect `.github/workflows`.
- **Auto-detection:** only one file is scanned. A pull request can add a file that is picked first, such as a harmless `package-lock.json` in a Python project. Set `file-path` to the file you want checked.
- **Skipped entries:** an entry that the API skips passes the gate (see [Partial scans](#partial-scans)). When you review a pull request, look at new git dependencies and, in `requirements.txt`, at entries with no version, wildcard pins such as `==4.2.*`, `name @ URL` lines, and `-r` or `-e` lines. Files included with `-r` are not scanned.
- **Maven:** the Action reads one `pom.xml`. Other files can change what Maven uses: `.mvn/maven.config` can replace a version, and a parent POM can add dependencies. To check what the build uses, scan an [SBOM](#sbom-files).

To protect a file, list it in `CODEOWNERS` and turn on required review from code owners in the branch protection settings. `CODEOWNERS` alone only requests a review. Also make the scan job a required status check, because a failed job does not block a merge on its own.

## Example Workflows

### Basic Scan

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
```

### Strict Security Gate

Fail on any high+ vulnerability and any known-exploited vulnerability:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    severity-threshold: high
    fail-on-kev: true
```

### SARIF + GitHub Code Scanning

Upload results to GitHub's Security tab. Requires `security-events: write` permission, and `actions: read` in a private repository:

```yaml
permissions:
  actions: read  # only needed in private repositories
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4

  - uses: geekwala/security-scan-action@v2
    id: scan
    with:
      api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
      sarif-file: results.sarif
      severity-threshold: none  # Don't fail on findings, just report them

  - uses: github/codeql-action/upload-sarif@v4
    if: always() && steps.scan.outputs.partial-scan == 'false'
    with:
      sarif_file: results.sarif

  # Without this step, a partial scan uploads nothing and the job still passes.
  # fail-on-unchecked does not change it; to keep the job passing, remove the step.
  - name: Fail on a partial scan
    if: always() && steps.scan.outputs.partial-scan == 'true'
    run: |
      echo "::error::Partial scan: results were not uploaded to code scanning"
      exit 1
```

### EPSS-Based Filtering

Only fail on vulnerabilities with an exploit probability of 30% or higher:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    epss-threshold: '0.3'
    severity-threshold: none
```

### Warn-Only Mode

Report vulnerabilities without failing the build:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    severity-threshold: none
```

### Soft-Fail (Report + Continue)

Report vulnerabilities and mark the step as failed, but don't block the workflow:

```yaml
- uses: geekwala/security-scan-action@v2
  continue-on-error: true
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    severity-threshold: high
```

### Using an Ignore File

Create `.geekwala-ignore.yml` in your repo root:

```yaml
ignore:
  - id: CVE-2021-23337
    reason: "Not exploitable in our usage of lodash"
    expires: 2027-06-01  # auto-unignore after this date
  - id: GHSA-xxxx-yyyy
    reason: "Accepted risk per security review #42"
```

The action picks it up automatically:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
```

### Scheduled Weekly Scan

```yaml
name: Weekly Security Scan
on:
  schedule:
    - cron: '0 9 * * 1'  # Every Monday at 9am

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: geekwala/security-scan-action@v2
        with:
          api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
          severity-threshold: low
          fail-on-kev: true
          output-format: summary,table
```

### Only Fail on Fixable Vulnerabilities

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    severity-threshold: high
    only-fixed: true
```

## Supported Ecosystems

| Ecosystem | Lockfiles (Prioritized) | Manifests |
|-----------|-------------------------|-----------|
| **npm** | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | `package.json` |
| **Python** | `poetry.lock`, `Pipfile.lock` | `requirements.txt` |
| **PHP** | `composer.lock` | `composer.json` |
| **Go** | `go.sum` | `go.mod` |
| **Rust** | `Cargo.lock` | `Cargo.toml` |
| **Ruby** | `Gemfile.lock` | - |
| **.NET** | `packages.lock.json` | `*.csproj` |
| **Java (Maven)**, from v2.1.0 | - | `pom.xml` |

Auto-detection picks a `package.json` in the same folder before `packages.lock.json`. In a repository with both, set `file-path` for .NET. It picks a `pom.xml` only when the folder has none of the other files.

Auto-detection scans one file per step. Add a step with `file-path` for each other file.

### Maven

From a `pom.xml`, the API reads the `<dependencies>` of the project itself, so indirect dependencies are not checked. Each entry needs a `<version>`, written out or taken from `<properties>` in the same file.

| What the `pom.xml` has | Result |
|------------------------|--------|
| A version that comes from a parent POM or a BOM | The step fails with the reason, whatever `fail-on-unchecked` says |
| No dependencies of its own | The same |
| `<modules>`, dependencies in `<profiles>`, a version property that a profile changes or that Maven sets itself, such as `project.version`, or an attribute, a namespace prefix or a repeated list in `<dependencies>` or `<properties>` | The scan is [partial](#partial-scans): the rest is checked, and these parts are not |
| A parent POM that has dependencies | They are not checked, and the Action cannot tell |
| Build plugins | They are not checked |

If one of these applies, or to include indirect dependencies, scan an SBOM that the workflow builds itself.

The whole file is sent to the API, so keep passwords out of it.

### SBOM files

From v2.1.0, the Action also scans SBOMs in JSON format: CycloneDX (`bom.json`, `*.cdx.json`) and SPDX (`*.spdx.json`). They are never auto-detected, because an SBOM in the repository can describe an older build. Set `file-path`.

This example uses the [CycloneDX Maven plugin](https://github.com/CycloneDX/cyclonedx-maven-plugin), which by default leaves out dependencies with `test` scope. The build runs code from the branch, so it has its own job, without the API token:

```yaml
jobs:
  sbom:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'
      # Remove a committed SBOM, so that the upload fails if the build does not write a new one
      - run: rm -rf target/bom.json
      - run: >
          mvn -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom
          -Dcyclonedx.skipNotDeployed=false
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: target/bom.json
          if-no-files-found: error

  scan:
    needs: sbom
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: sbom
      - uses: geekwala/security-scan-action@v2
        with:
          api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
          file-path: bom.json
```

Make both jobs required status checks. If `sbom` fails, GitHub skips `scan`, and a skipped job does not block a merge.

If your modules depend on each other, run `package -DskipTests` before the goal in the same command, so that Maven can find them.

An SBOM is only as reliable as the build that writes it: a pull request can change the build so that a package is left out.

The API skips an entry whose package URL (`purl`) is missing, has no version, or is of a type it does not cover, such as operating system packages. The run then shows a warning with the number of messages about the file, but does not fail, unless every entry is skipped. The API does not read CycloneDX components nested inside other components, and then the scan is [partial](#partial-scans). Nested entries whose `purl` it could not check are not reported, and neither are the parts of the project itself, under `metadata`. `cyclonedx-npm` nests components unless you add `--flatten-components`.

The `scan` job above has no checkout, so it does not see an [ignore file](#using-an-ignore-file). If you use one, add `actions/checkout` as its first step, with the `contents: read` permission.

The limits of 512KB and 500 packages apply to SBOMs too.

## Getting an API Token

1. Sign up at [geekwala.com](https://geekwala.com)
2. Make sure your account is on Pro or an active Pro trial ([pricing](https://geekwala.com/pricing)). Free accounts can only create read-only tokens, which the Action cannot use.
3. Navigate to [Developers > API Tokens](https://geekwala.com/developers/api-tokens)
4. Create a new token with `scan:write` ability
5. Add the token to your repository secrets as `GEEKWALA_API_TOKEN`

## Troubleshooting

### Authentication failed (401) or API error (403)
Verify your token at https://geekwala.com/developers/api-tokens and ensure it has `scan:write` permission. A read-only token (the only kind a free account can create) cannot run scans.

### No Dependency File Found
Ensure your repository contains a supported dependency file, or use the `file-path` input to specify it.

### File Size Exceeded
The limits are 512KB and 500 packages per scan. For large lockfiles you can scan the manifest instead, but a manifest such as `package.json`, `composer.json`, `Cargo.toml`, `pom.xml` or `*.csproj` lists direct dependencies only, so vulnerable indirect dependencies are missed. A manifest with version ranges can also make the scan partial (see [Projects that fail on every run](#projects-that-fail-on-every-run)).

### Rate Limit Exceeded
The API accepts 30 scan requests per minute on Pro or a Pro trial. If you hit the limit, wait for the time given in the response, space out parallel jobs, or run the Action conditionally (`if: github.event_name == 'pull_request'`).

### Monorepo Support
Auto-detection only scans the repository root for dependency files. For monorepos or projects with dependency files in subdirectories, use the `file-path` input to specify the exact path:

```yaml
- uses: geekwala/security-scan-action@v2
  with:
    api-token: ${{ secrets.GEEKWALA_API_TOKEN }}
    file-path: packages/backend/package-lock.json
```

To scan multiple dependency files, use separate steps for each file.

## Contributing

Contributions are welcome! Please open an issue or pull request.

## License

MIT License - see [LICENSE](LICENSE) for details.

---

**Powered by [GeekWala](https://geekwala.com)** | Enriched with EPSS & CISA KEV data
