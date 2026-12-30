<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: Lufox Digital GmbH -->

# CI/CD Security Pipeline for PHP Projects

A comprehensive reference for integrating security scanning tools into CI/CD pipelines for PHP applications.

## Overview

A defense-in-depth CI pipeline catches different vulnerability classes at different stages. No single tool covers everything.

```
Source Code ──> Dependencies ──> Static Analysis ──> Secrets ──> Container ──> SBOM
   │                │                  │                │           │            │
   ▼                ▼                  ▼                ▼           ▼            ▼
 Semgrep      composer audit       PHPStan          Gitleaks    Trivy      CycloneDX
 CodeQL       Trivy (deps)         Psalm (taint)    TruffleHog  Hadolint
              npm audit            Semgrep
```

## Dependency Scanning

### composer audit (Built-in)

Available since Composer 2.4. Checks installed dependencies against the PHP Security Advisories Database (Packagist).

```yaml
# .github/workflows/security.yml
name: Security Checks

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 06:00 UTC

jobs:
  composer-audit:
    name: Composer Audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
          tools: composer

      - name: Install dependencies
        run: composer install --no-interaction --no-progress

      - name: Run composer audit
        run: composer audit --format=json | tee audit-results.json

      - name: Upload audit results
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: composer-audit
          path: audit-results.json
```

**Key options:**
- `composer audit` - Check for known vulnerabilities
- `composer audit --format=json` - Machine-readable output
- `composer audit --locked` - Check against lock file (faster, no install needed)
- `composer audit --abandoned=ignore|report|fail` - How abandoned packages affect the exit code

#### Abandoned packages fail the audit too

`composer audit` exits non-zero for an **abandoned** package even when no
advisory matches — verified on Composer 2.10.2, where a lock containing one
abandoned package produced `Found 1 abandoned package` and exit 1 with zero
vulnerabilities. Set the repo-level default in `composer.json` when the
abandoned dependency is unavoidable (a transitive dependency of the last
release supporting your minimum PHP version, for example):

```json
{
    "config": {
        "audit": {
            "abandoned": "report"
        }
    }
}
```

`report` lists them without failing; `ignore` hides them; `fail` — the
behavior observed with no config set on Composer 2.10.2 — makes an abandoned
package fail the audit.

The abandonment marker is written **into `composer.lock`** at `composer
update` time, not looked up live at audit time. Two consequences:

- A stale lock hides an abandonment that Packagist already records — the audit
  stays green until someone refreshes the lock.
- Refreshing the lock can therefore turn a green audit red with no new CVE.
  When updating a lock to clear an advisory, re-run `composer audit --locked`
  against the **new** lock before pushing, or CI trades one red audit for
  another.

#### Read the record before you state what an advisory covers

The name of the affected package, the version range and the first fixed version are fields
of the record. A summary or a headline can name another package. Read them for every
statement about an advisory:

```bash
gh api "/advisories?cve_id=CVE-YYYY-NNNN" \
  --jq '.[].vulnerabilities[] | "\(.package.ecosystem) \(.package.name) \(.vulnerable_version_range) fixed: \(.first_patched_version)"'
```

Some advisories have no CVE number. Read those by their GHSA number, with
`gh api /advisories/GHSA-xxxx-xxxx-xxxx` and the filter from `.vulnerabilities[]` on.

No output is no all-clear: an advisory that nobody reviewed, or one without a package, prints
nothing. For the version to install, read the next section.

When you replace one module with another, look at both. The advisory can be about the
module that you change to.

#### A silent audit does not prove that the fix is installed

`composer audit` compares the installed version with the range in the advisory.
The range of a fresh advisory often ends at the release that was current when the
report was written, while the fix is in a later release. A version between the two
is affected, and the audit says nothing about it. Seen on 2026-12-28:

- egulias/email-validator: GHSA-gqww-hx7q-rvqm names versions up to 4.0.5. The fix
  is in 4.0.7, and 4.0.6 does not contain it.
- masterminds/html5: the advisories of that day name versions up to 2.12.0 or
  2.13.0. The fixes are spread over 2.13.1, 2.14.0, 2.15.0 and 2.15.1, all released
  on that day. GHSA-p6mp-phfc-4fr2 names no package, so the audit never reports it.

Take the needed version from the fix, not from the range. List the advisories, then
read the commits between your version and the newest one:

```bash
gh api --paginate repos/Masterminds/html5-php/security-advisories \
  --jq '.[] | "\(.ghsa_id) \(.published_at) \([.vulnerabilities[]? | "\(.package.name) \(.vulnerable_version_range)"] | join(", ")) \(.summary)"'
gh api repos/Masterminds/html5-php/compare/2.14.0...2.15.1 --jq .status
gh api --paginate repos/Masterminds/html5-php/compare/2.14.0...2.15.1 \
  --jq '.commits[] | "== \(.sha[0:8]) \(.commit.committer.date)\n\(.commit.message)"'
```

The status has to be `ahead`. With `diverged`, the two tags are on different branches:
then check each fix in the code of the newer release instead.

Read the commits for security fixes, and for a later commit that reverts one. The merge of a private report can have the subject
`Merge commit from fork`, and its body then names the fix. Each fix in this list is
missing from the tag that you have installed, so take the newest release. An advisory
without a commit in the list is either fixed in your tag or not fixed at all: read the
commits before your tag to tell the two apart. The publication time alone decides
nothing: an advisory can appear minutes after the release that fixes it.

Repeat this check right before each rollout, because more advisories can follow on
the same day. In a ticket, write "the newest release, at least X (as of date and
time)", never a bare version.

#### Composer: accepting an advisory on purpose

**Check the range before accepting.** `composer audit` reads the advisories
of the configured repositories. For packagist.org that is its
security-advisories API, which merges GitHub's reviewed advisories with the
FriendsOfPHP database; its `sources` field names where a record came from.
A GitHub reviewed range can be wider than the range the maintainer published.
Seen with CVE-2026-84308: Packagist's record comes from GHSA-q97c-8qh3-fpc6
and says `<3.0.57`, the phpseclib repository advisory names
`>= 3.0.0, <= 3.0.56` and 4.0.0, so the audit also blocks phpseclib 2. Read
the record the audit used, compare it with the maintainer's, read the affected
code in the version you ship, and only then ignore the advisory by its ID with
the reason written next to it:

```bash
curl -s 'https://packagist.org/api/security-advisories/?packages[]=phpseclib/phpseclib' \
  | jq '.advisories[][] | select(.cve == "CVE-2026-84308") | {advisoryId, affectedVersions, sources}'
gh api "/advisories?cve_id=CVE-2026-84308" \
  --jq '.[] | .ghsa_id, (.vulnerabilities[] | {package: .package.name, vulnerable_version_range})'
gh api --paginate repos/phpseclib/phpseclib/security-advisories \
  --jq '.[] | select(.cve_id == "CVE-2026-84308") | .vulnerabilities'
```

An ignore by ID covers every version of the package, including versions the
advisory rightly covers. Re-check it whenever the lock changes the package's
version, and remove it once the reviewed range is corrected.

A wrong reviewed range is corrected by a PR against github/advisory-database.
Search its open PRs by the GHSA ID or the package name before opening one:
those PRs are titled `Update GHSA-….json`, so a search for the CVE ID finds
nothing (`gh search prs --repo github/advisory-database --state open
GHSA-q97c-8qh3-fpc6` finds github/advisory-database#10865).

Three more things decide whether an accepted advisory actually stays accepted.

**Where the ignore goes.** `config.policy` exists since Composer 2.10.0
(`src/Composer/Policy/` is absent in 2.10.0-RC1 and 2.9.8, present from
2.10.0-RC2). Composer 2.10 reads `config.audit.ignore` only when
`config.policy.advisories` is absent; once `policy.advisories` is set, an
`audit.ignore` entry is silently dropped. Put per-advisory ignores into
`policy.advisories.ignore-id` and package-wide ones into
`policy.advisories.ignore` (`AdvisoriesPolicyConfig::fromRawConfig()`, lines
171-198 at tag 2.10.3):

```bash
composer config policy.advisories   # set? then audit.ignore is not read
composer audit --locked             # the ignored ID must not be reported
```

**A blocked stable release can turn into a dev branch.** When block-insecure
filtering removes every stable version of a package and the root sets
`minimum-stability: dev`, the solver falls back to a dev branch without an
error. Seen in a TYPO3 12 project: after
[TYPO3-CORE-SA-2026-022](https://typo3.org/security/advisory/typo3-core-sa-2026-022)
(affects 12.0.0-12.4.48) blocked all stable 12.4 releases, `typo3/cms-backend`
was locked as `12.4.x-dev`. Check the lock
for dev versions of packages that should be stable:

```bash
composer show --locked | grep -- '-dev'
```

**An advisory blocks the solver, not the lock file.** Seen with Composer
2.11.4, where every version of a transitive package that the constraints allow
was affected. The path to a new release of the direct dependency depends on the
command:

| Command | Result |
|---|---|
| `composer install` from the lock file | works |
| `composer update vendor/direct` | works if the new release accepts the locked versions of its other dependencies; the affected package stays locked |
| `composer update vendor/direct --with-dependencies`, `-W` or a full `composer update` | fails, the affected versions "were not loaded" |
| new installation without a lock file | fails |

So release notes for such a case name the exact command without a dependency
option. If the release needs a newer version of another, unaffected package,
name that package in the command too:
`composer update vendor/direct vendor/other`. Otherwise Composer can print
`Nothing to modify in lock file` and exit 0 without the update, so check that
the lock file holds the new version. Composer 2.8 does not block and only
reports the advisory.

**Before you build your own mitigation for a dependency, look at the fixed
version.** A direct dependency can hold the affected package back, and a check
in your own code then looks like the way out. Answer three questions first:

1. Does the fixed version of the affected package do the same check? Your
   constraints exclude it, so install it alone in a scratch project and write a
   small script there that passes the triggering input directly to the
   affected package, without your own code. If it does the check, yours is
   redundant as soon as your release requires a fixed version. A constraint
   that only also allows the fixed version is not enough: an update of the
   direct dependency alone keeps the locked, affected one. Skip this question while no
   fixed version is released.
2. Will a release with your mitigation reach anybody before the release that
   requires a fixed version? A required advisory check that is red for your
   package stops your release too.
3. Does the advisory name a change of the environment, such as a PHP extension?
   Measure it. It helps users now, without a release.

Build the mitigation only if it serves a time that nothing else covers. When
it needs a second parser for the input of the dependency, expect the two to
disagree, and have the difference reviewed before you rely on it. A
constructor of the dependency can do the work before your first check, so read
the dependency's code, starting with the constructor or method that your code
calls first.

**A global plugin in the CI image is loaded for every project.** What it does
depends on the plugin, not on the project's own config. Seen:
`netresearch/composer-audit-responsibility` activates for framework package
types (`typo3-cms-extension`, bundles, modules, plugins), not for
`type: project`. Up to 0.4.0 it ignored the project's advisory ignores and
failed `composer install`; 0.4.1 fixes it. Check inside the CI image:

```bash
composer global show
composer -vvv about | grep -i plugin
```

### Trivy (Multi-Purpose Scanner)

Trivy scans dependencies, containers, IaC files, and checks licenses. It is a strong starting point because a single tool covers multiple categories.

```yaml
  trivy-scan:
    name: Trivy Vulnerability Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Trivy filesystem scan
        uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1  # v0.35.0
        with:
          scan-type: 'fs'
          scan-ref: '.'
          format: 'sarif'
          output: 'trivy-results.sarif'
          severity: 'CRITICAL,HIGH'

      - name: Upload Trivy results to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'trivy-results.sarif'
```

**Trivy scan types:**
- `fs` - Filesystem (composer.lock, package-lock.json, Dockerfile, Terraform, etc.)
- `image` - Container images
- `repo` - Remote git repository
- `config` - IaC misconfigurations only

### npm audit (Frontend Assets)

If your PHP project includes frontend assets managed by npm.

```yaml
  npm-audit:
    name: npm Audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node
        uses: actions/setup-node@v4
        with:
          node-version: '22'

      - name: Install dependencies
        run: npm ci

      - name: Run npm audit
        run: npm audit --audit-level=high
```

## SAST (Static Application Security Testing)

### Semgrep with PHP Rules

Semgrep is a fast, pattern-matching SAST tool with community-maintained PHP rulesets. It finds injection flaws, insecure configurations, and framework-specific issues.

```yaml
  semgrep:
    name: Semgrep SAST
    runs-on: ubuntu-latest
    container:
      image: semgrep/semgrep
    steps:
      - uses: actions/checkout@v4

      - name: Run Semgrep
        run: |
          semgrep scan \
            --config "p/php" \
            --config "p/owasp-top-ten" \
            --config "p/security-audit" \
            --sarif \
            --output semgrep-results.sarif \
            .

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: semgrep-results.sarif
```

**Custom Semgrep rules for PHP:**

```yaml
# .semgrep/custom-rules.yml
rules:
  - id: php-dangerous-unserialize
    pattern: unserialize($INPUT)
    message: >
      unserialize() with untrusted input can lead to object injection attacks.
      Use json_decode() or implement allowed_classes parameter.
    languages: [php]
    severity: ERROR
    metadata:
      cwe: ['CWE-502']
      owasp: ['A08:2021']

  - id: php-missing-htmlspecialchars-flags
    pattern: htmlspecialchars($INPUT)
    fix: htmlspecialchars($INPUT, ENT_QUOTES | ENT_HTML5, 'UTF-8')
    message: >
      htmlspecialchars() called without ENT_QUOTES flag. Single quotes will not be encoded.
    languages: [php]
    severity: WARNING

  - id: php-sql-concat
    patterns:
      - pattern: |
          $QUERY = "..." . $INPUT . "...";
          ...
          $DB->query($QUERY);
      - metavariable-regex:
          metavariable: $QUERY
          regex: .*(SELECT|INSERT|UPDATE|DELETE).*
    message: String concatenation in SQL query. Use prepared statements.
    languages: [php]
    severity: ERROR
    metadata:
      cwe: ['CWE-89']
```

### CodeQL for PHP

GitHub's CodeQL provides deep semantic analysis. It understands data flow and can trace taint from sources (user input) to sinks (dangerous functions).

```yaml
  codeql:
    name: CodeQL Analysis
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Initialize CodeQL
        uses: github/codeql-action/init@v3
        with:
          languages: javascript  # CodeQL PHP support via extractors
          # For PHP: CodeQL has experimental PHP support
          # Consider using Semgrep as primary PHP SAST instead

      - name: Perform CodeQL Analysis
        uses: github/codeql-action/analyze@v3
```

**Note:** CodeQL's PHP support is less mature than its support for JavaScript, Python, and Java. For PHP projects, Semgrep and Psalm taint analysis typically provide better coverage.

### PHPStan (Security-Focused Rules)

PHPStan at higher rule levels catches type-safety issues that have security implications. Combine with security-focused extensions.

```yaml
  phpstan:
    name: PHPStan Static Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'

      - name: Install dependencies
        run: composer install --no-interaction

      - name: Run PHPStan
        run: vendor/bin/phpstan analyse --error-format=sarif > phpstan-results.sarif || true

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: phpstan-results.sarif
```

**Security-relevant PHPStan configuration:**

```neon
# phpstan.neon
parameters:
    level: max  # Level 9: strictest type checking

    # Security-sensitive checks enabled at higher levels:
    # Level 5+: Checks argument types in function calls (prevents type confusion)
    # Level 6+: Reports missing typehints (forces explicit contracts)
    # Level 7+: Checks union type handling (prevents null reference)
    # Level 8+: Reports nullable method calls
    # Level 9:  Strict mixed type checking (prevents untyped data flow)

includes:
    - vendor/phpstan/phpstan-strict-rules/rules.neon
    # - vendor/phpstan/phpstan-deprecation-rules/rules.neon
```

### Psalm (Taint Analysis)

Psalm's taint analysis tracks data flow from user-controlled sources to security-sensitive sinks. This is one of the most powerful PHP-specific security analysis capabilities.

```yaml
  psalm-taint:
    name: Psalm Taint Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'

      - name: Install dependencies
        run: composer install --no-interaction

      - name: Run Psalm taint analysis
        run: vendor/bin/psalm --taint-analysis --output-format=sarif > psalm-taint.sarif || true

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: psalm-taint.sarif
```

**Read the result by type, not by the word `ERROR`.** The label of a taint finding in the console output depends on the major version of Psalm (measured with 5.26.1, 6.24.0 and 7.59.0):

| Psalm | Without `--taint-analysis` | Label of a taint finding |
|---|---|---|
| 5 and 6 | shows no taint finding | `ERROR: TaintedHtml` |
| 7 | shows taint findings | `SECURITY: TaintedHtml` |

On Psalm 7, a filter for `ERROR` hides every taint finding, so the log looks as if the dangerous class were clean. Colored output adds a second trap: a color code stands between the label and the colon, so a search for `ERROR:` or `SECURITY:` finds nothing. Read the JSON output instead. The type of every taint finding starts with `Tainted` in all three versions:

```bash
code=0
vendor/bin/psalm --taint-analysis --show-info=true --output-format=json > psalm.json || code=$?
case "$code" in
  0|2) jq -r '.[] | select(.type | startswith("Tainted")) | "\(.file_name):\(.line_from) \(.type) \(.severity)"' psalm.json ;;
  *) echo "Psalm did not finish, exit code $code" >&2; false ;;
esac
```

`--show-info=true` is necessary: without it, Psalm leaves out each finding that `psalm.xml` or a baseline lowers to `info`. Such a finding does not change the exit code. Exit code 0 therefore means that Psalm found nothing above the level `info`, and 2 means that it found an error. With any other code Psalm did not finish, and an empty report proves nothing. The block only lists the taint findings, and it succeeds when there are some. A CI job that has to fail on errors uses the exit code of Psalm. `@psalm-suppress` in the code can hide a taint finding even with this option (seen with 7.59.0), so search the code for `@psalm-suppress` too.

After a change to the configuration, prove that the scan still finds a fault. Put `echo (string) ($_GET['q'] ?? '');` into a method of a scanned class, expect `TaintedHtml`, and remove the line again.

**Psalm taint sources and sinks:**

```php
<?php

// Psalm automatically recognizes these as taint sources:
// $_GET, $_POST, $_REQUEST, $_COOKIE, $_SERVER, file_get_contents('php://input')

// And these as taint sinks:
// echo, print, PDO::query, mysqli_query, shell_exec, header, file_put_contents

// Custom taint annotations:
/**
 * @psalm-taint-source input
 */
function getUserInput(): string
{
    return file_get_contents('php://input');
}

/**
 * @psalm-taint-sink sql $query
 */
function executeQuery(string $query): void
{
    // ...
}

/**
 * @psalm-taint-escape sql
 */
function sanitizeForSql(string $input): string
{
    // Psalm trusts this function removes SQL taint
    return addslashes($input);
}
```

### SARIF Upload to GitHub

All tools that output SARIF (Static Analysis Results Interchange Format) can upload findings to GitHub's Security tab.

```yaml
      - name: Upload SARIF results
        uses: github/codeql-action/upload-sarif@v3
        if: always()  # Upload even if scan found issues
        with:
          sarif_file: results.sarif
          category: tool-name  # Distinguishes findings from different tools
```

**Requirements:**
- Repository must have GitHub Advanced Security enabled (free for public repos)
- Workflow needs `security-events: write` permission
- SARIF file must be valid (max 10 MB, max 5000 results)

## Secret Scanning

### GitHub Native Secret Scanning + Push Protection

GitHub's built-in secret scanning detects leaked credentials in commits. Push protection blocks pushes containing detected secrets before they reach the repository.

**Setup (via repository settings):**
1. Settings > Code security and analysis
2. Enable "Secret scanning"
3. Enable "Push protection"

No workflow configuration needed -- this runs automatically on all pushes.

**Custom patterns (organization-level):**
```
# Settings > Code security > Secret scanning > Custom patterns
Pattern name: Internal API Key
Pattern: INTERNAL_[A-Z]+_KEY_[a-zA-Z0-9]{32,}
```

### Gitleaks (Pre-commit and CI)

Gitleaks scans git history for secrets. Use it as both a pre-commit hook and a CI check.

```yaml
  gitleaks:
    name: Secret Scanning
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Full history for scanning

      - name: Run Gitleaks
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

**Pre-commit hook configuration:**

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
```

**Custom Gitleaks rules:**

```toml
# .gitleaks.toml
title = "Custom Gitleaks Config"

[[rules]]
id = "typo3-encryption-key"
description = "TYPO3 Encryption Key"
regex = '''encryptionKey\s*=\s*['"][a-f0-9]{96}['"]'''
secretGroup = 0

[[rules]]
id = "php-database-password"
description = "PHP Database Password in Configuration"
regex = '''(?i)(db_password|database_password|DB_PASS)\s*=\s*['"][^'"]{8,}['"]'''
secretGroup = 0

[allowlist]
paths = [
    '''\.gitleaks\.toml$''',
    '''tests/fixtures/''',
]
```

### TruffleHog

TruffleHog provides deep scanning with verification -- it checks whether detected secrets are actually valid.

```yaml
  trufflehog:
    name: TruffleHog Secret Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: TruffleHog Scan
        uses: trufflesecurity/trufflehog@main
        with:
          extra_args: --only-verified
```

## SBOM Generation

### CycloneDX for PHP

Software Bill of Materials (SBOM) documents all dependencies in your project for compliance and vulnerability tracking.

```yaml
  sbom:
    name: Generate SBOM
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
          tools: composer

      - name: Install dependencies
        run: composer install --no-interaction

      - name: Install CycloneDX Composer plugin
        run: composer require --dev cyclonedx/cyclonedx-php-composer

      - name: Generate SBOM
        run: composer make-bom --output-file=sbom.json --spec-version=1.5

      - name: Upload SBOM
        uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom.json
```

### SPDX Format

For organizations requiring SPDX format instead of CycloneDX.

```yaml
      - name: Generate SPDX SBOM with Trivy
        uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1  # v0.35.0
        with:
          scan-type: 'fs'
          format: 'spdx-json'
          output: 'sbom-spdx.json'
```

## Container Security

### Hadolint for Dockerfile Linting

Hadolint checks Dockerfiles for best practices and security issues.

```yaml
  hadolint:
    name: Dockerfile Lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Hadolint
        uses: hadolint/hadolint-action@v3.1.0
        with:
          dockerfile: Dockerfile
          failure-threshold: warning
```

**Security-relevant Hadolint rules:**
- `DL3002` - Do not switch to root USER (last user should not be root)
- `DL3003` - Use WORKDIR instead of `cd`
- `DL3006` - Always tag the image version (no `FROM php:latest`)
- `DL3008` - Pin package versions in apt-get
- `DL3018` - Pin package versions in apk add
- `DL3047` - Avoid `wget`; use `ADD` or `curl` with checksum verification

### Trivy Container Scanning

```yaml
  container-scan:
    name: Container Security Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build Docker image
        run: docker build -t myapp:scan .

      - name: Run Trivy container scan
        uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1  # v0.35.0
        with:
          image-ref: 'myapp:scan'
          format: 'sarif'
          output: 'container-scan.sarif'
          severity: 'CRITICAL,HIGH'

      - name: Upload container scan results
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'container-scan.sarif'
```

### Distroless/Slim Base Images

Minimize the attack surface by using minimal base images.

```dockerfile
# VULNERABLE: Full OS image with unnecessary packages
FROM php:8.4-apache

# BETTER: Alpine-based minimal image
FROM php:8.4-fpm-alpine

# BEST: Multi-stage build with minimal runtime
FROM php:8.4-cli-alpine AS builder
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --optimize-autoloader

FROM php:8.4-fpm-alpine AS runtime
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=builder /app/vendor /app/vendor
COPY . /app
USER appuser
```

## Recommended Minimal Pipeline

For projects just starting with CI security, this three-tool combination provides strong baseline coverage with minimal setup.

```yaml
# .github/workflows/security.yml
name: Security Pipeline

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'  # Weekly

permissions:
  contents: read
  security-events: write

jobs:
  # 1. Known vulnerabilities in dependencies
  dependency-check:
    name: Dependency Audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'

      - name: Install dependencies
        run: composer install --no-interaction --no-progress

      - name: Composer audit
        run: composer audit

  # 2. Code quality and type safety
  static-analysis:
    name: PHPStan Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'

      - name: Install dependencies
        run: composer install --no-interaction --no-progress

      - name: Run PHPStan
        run: vendor/bin/phpstan analyse

  # 3. Multi-purpose vulnerability scan
  trivy:
    name: Trivy Security Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Trivy
        uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1  # v0.35.0
        with:
          scan-type: 'fs'
          format: 'sarif'
          output: 'trivy.sarif'
          severity: 'CRITICAL,HIGH'

      - name: Upload results
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'trivy.sarif'
```

### Why These Three?

| Tool | Covers | False Positive Rate | Setup Effort |
|------|--------|---------------------|--------------|
| composer audit | Known CVEs in PHP dependencies | Very low | Minimal |
| PHPStan (level max) | Type safety, null reference, logic errors | Low | Needs config |
| Trivy | Dependencies, containers, IaC, licenses | Low | Minimal |

### Expanding the Pipeline

Add these tools as your security posture matures:

| Stage | Add | When |
|-------|-----|------|
| 2 | Semgrep | When you need pattern-based vulnerability detection |
| 2 | Psalm taint analysis | When you need data flow analysis |
| 3 | Gitleaks | When you need secret scanning in git history |
| 3 | CycloneDX SBOM | When compliance requires dependency inventory |
| 4 | Container scanning | When deploying containerized applications |
| 4 | SLSA provenance | When you need supply chain attestations |

## Detection Patterns for CI Configuration Audit

```
# Find workflows missing security scanning
# Check: .github/workflows/*.yml should contain at least one security job

# Find unpinned GitHub Actions (use SHA instead of tags)
uses:\s+\w+/\w+@v\d+

# Find overly permissive workflow permissions
permissions:\s*write-all
permissions:\s*\n\s+contents:\s+write

# Find missing schedule trigger (should run periodic scans)
# Workflows should have: schedule: - cron:

# Find missing SARIF upload (findings should go to GitHub Security tab)
# Security scan jobs should include: github/codeql-action/upload-sarif
```

## Related References

- `supply-chain-security.md` - SLSA, Sigstore, OpenSSF Scorecard
- `owasp-top10.md` - Vulnerability patterns these tools detect
- `php-security-features.md` - Language features PHPStan/Psalm enforce
