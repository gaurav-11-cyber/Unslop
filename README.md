# Unslop: a CI/CD security gate for pull requests

**A GitHub Action that checks what every pull request adds: AI-hallucinated (slopsquatted) dependencies, known vulnerabilities and leaked secrets. It publishes an SBOM and blocks the merge when your policy says so.**

[![Tests](https://github.com/gaurav-11-cyber/Unslop/actions/workflows/tests.yml/badge.svg)](https://github.com/gaurav-11-cyber/Unslop/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## What it does

On every pull request, Unslop looks only at what changed and runs four checks. It then applies one policy and leaves one comment.

| Check | What it looks for |
|---|---|
| **Slopsquatting** | New PyPI or npm packages whose names look invented by an AI or registered to trick one, including install commands inside READMEs, agent files, scripts and CI files |
| **Known vulnerabilities** | Exactly pinned dependency versions that match an advisory in the OSV database, with severity and the fixed version |
| **Secrets** | Known secret formats and private keys in the lines the PR adds. The value is never printed |
| **SBOM** | A CycloneDX 1.5 bill of materials for the changed dependency files, attached to the workflow run |

The result is a pull request comment, a job summary, findings in GitHub's code scanning tab (SARIF), and a pass or fail check.

![Unslop comment on a pull request that adds an install command to an agent skill file](docs/images/pr-comment-docs.png)

A pull request that only adds well-known packages passes without noise:

![Unslop comment on a pull request that adds only popular packages](docs/images/pr-comment-clean.png)

<!-- Add after saving the screenshot: ![Unslop finding shown in GitHub code scanning](docs/images/code-scanning.png) -->

## Why it exists

AI coding assistants sometimes suggest packages that do not exist. A 2025 USENIX Security study found roughly **1 in 5** package names suggested by code models were made up. An attacker can register such a name with malware inside, and the next person who runs `pip install` or `npm install` on the AI's suggestion installs it. This attack is called **slopsquatting**, and it has already happened:

- `huggingface-cli`: a researcher registered a harmless placeholder for a name AI tools kept suggesting. It got 30,000+ real downloads in three months.
- `react-codeshift`: a name an AI invented by merging two real packages. It spread through 237 repositories via agent skill files before a researcher claimed it defensively.

Dependency scanners usually read only the dependency file. These names also travel through READMEs, setup scripts, Dockerfiles, CI files and AI agent instruction files, so Unslop reads those too. Alongside that, it covers the standard supply-chain checks (vulnerabilities, secrets, SBOM) in one gate with one policy.

## Quick start: GitHub Action

```yaml
name: Unslop
on: pull_request
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: gaurav-11-cyber/Unslop@v0.3.0
```

Inputs (all optional): `comment`, `fail-on-block`, `strict-docs`, `policy` (default `unslop.toml`), `vulnerabilities` (default `true`), `python-version`.

The Action uses `pull_request`, not `pull_request_target`, so code from forks never runs with your secrets. It stays quiet when a pull request has nothing to report.

**To make a failed check actually stop merges**, require the Unslop check in your default branch's protection rules (Settings, then Rules). Findings appear in the code scanning tab when the repository is public or has GitHub Advanced Security.

With the check required, a pull request that fails it cannot be merged:

![A pull request with the merge button disabled because the Unslop check failed](docs/images/merge-blocked.png)

## Policy

Put an `unslop.toml` in the repository root. Every key is optional; these are the defaults:

```toml
[policy]
block_on_vulnerability = "high"   # none | low | medium | high | critical
block_on_secret = true            # high-confidence secret formats; the generic credential rule only warns
block_on_slopsquat = true         # BLOCK verdicts from the name and registry checks
fail_on_error = false             # true: a failed lookup exits with code 2 instead of passing

[[waiver]]                        # a waiver needs a reason; give it an expiry date
id = "CVE-2018-18074"             # vulnerability id, "secret:<fingerprint>", or "pkg:pypi:name" / "pkg:npm:name"
reason = "not reachable: we never follow redirects"
expires = 2026-12-31
```

An expired waiver stops waiving. An advisory with no severity rating never blocks. See [`unslop.example.toml`](unslop.example.toml).

## Command line

Requires Python 3.11 or newer.

```bash
pip install git+https://github.com/gaurav-11-cyber/Unslop.git@v0.3.0

unslop gate requirements.txt package.json --base origin/main   # the full gate on what changed
unslop scan requirements.txt                                   # slopsquatting check only
unslop sbom requirements.txt package-lock.json -o sbom.cdx.json
```

Useful `gate` options: `--policy FILE`, `--markdown FILE`, `--json FILE`, `--sarif FILE`, `--sbom FILE`, `--strict-docs`, `--no-vulns`, `--no-cache`.
Exit codes: `0` passed, `1` blocked by policy, `2` the gate could not run.

## How the gate decides

```mermaid
flowchart LR
    A[Pull request] --> B[Changed files and added lines]
    B --> C[New dependencies: slopsquatting check]
    B --> D[Pinned versions: OSV vulnerability lookup]
    B --> E[Added lines: secret scan]
    B --> F[Dependency files: SBOM]
    C --> G{Policy and waivers}
    D --> G
    E --> G
    G --> H[PR comment, SARIF, SBOM artifact, pass or fail]
```

### The slopsquatting check

| Signal | What it means |
|---|---|
| Documented incident | The name is in a small, sourced list of known cases |
| Does not exist | A hallucinated name that nobody has registered yet |
| Typosquat | One character away from a popular package (for example `reqeusts`) |
| npm security placeholder | npm removed the original package as malware |
| Registry metadata | Very new, few downloads, no source repository, one maintainer |
| Name resembles two packages | Weak hint only; never a warning on its own |

Packages in the top 5,000 for their registry skip the lookup. A registry outage is reported as "could not verify", never as "does not exist". In docs and scripts, an unknown package is a warning, not a block, unless you pass `--strict-docs`.

## How well does it work?

The slopsquatting rules were measured on a held-out split of 600 legitimate and 600 malicious package names (PyPI and npm). Malicious labels come from the OpenSSF malicious-packages repository, and rule settings were tuned on a separate dev split.

| Check | Result |
|---|---|
| Lesser-known legitimate packages wrongly flagged | **0 of 600** (95% confidence interval up to 1.3% per ecosystem) |
| Typosquat rule, malicious PyPI names | catches 8.7% at a 2.3% false-positive rate |
| Typosquat rule, malicious npm names | 0% (the sample is mostly random spam names, not typosquats) |
| Malicious packages that are still live and look ordinary | **0 of 119 flagged** |

**Honest reading:** the slopsquatting check is a low-noise gate for hallucinated and squatted names. It is not a general malware scanner. Method and limits are in [`eval/results.md`](eval/results.md). The vulnerability, secret and SBOM checks are covered by unit tests and an end-to-end script that calls the real registries and OSV, but they have not been through a held-out evaluation.

## Security of the gate itself

- Untrusted files are only parsed (JSON, TOML, text, `shlex`); nothing from a pull request is executed.
- Package names from a pull request are validated before any registry call, and all text is sanitised before it reaches comments, SARIF or terminal output.
- Secret values are never printed anywhere. Findings carry a short preview and a fingerprint.
- The workflow and Action are tested for script-injection patterns (`${{ }}` inside shell steps), and third-party actions are version-pinned.

## Limits

- "Malicious" is not the same as "AI-hallucinated". No labelled set of hallucinated names was available, so that claim rests on the existence check and the incident list, and is not measured.
- Only exactly pinned versions are checked for vulnerabilities. A range such as `^1.2` is reported as unpinned, never guessed.
- The secret rules are a small set of high-confidence formats. Run a dedicated scanner alongside for full coverage.
- Scores and weights are set by judgment, not fitted. The "resembles two packages" rule showed no recall on the sample and is kept as a weak hint.
- A registry or OSV outage produces a warning, not a block, unless `fail_on_error` is set.
- Top-5,000 packages are trusted by name. A hijacked popular package is out of scope.

## How this relates to GitHub's own features

GitHub has its own secret scanning, Dependabot alerts, dependency review and SBOM export; what you get depends on your plan and on whether the repository is public. Unslop does not replace them. It sends its findings to GitHub's code scanning tab and to a pull request comment, and adds what those tools are not built for: AI-hallucinated or squatted package names, install commands in docs and agent files, and one policy with expiring waivers across every check.

Other open-source projects tackle slopsquatting, including two named SlopGuard (a Ruby one by Aditya Tiwari and a Python one), plus commercial tools such as Socket and Snyk. Unslop's emphasis is a pull request gate that combines the checks above, and a published evaluation with stated limits.

## Development

```bash
git clone https://github.com/gaurav-11-cyber/Unslop.git && cd Unslop
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
pytest -q                      # offline unit tests, including the Action's shell step
python scripts/e2e_cli.py      # 41 end-to-end cases against the real registries and OSV
bash scripts/make_test_prs.sh create   # throwaway branches for testing the Action with real pull requests
```

```text
unslop/       gate, slopsquatting rules, vulnerability lookup, secret scanner, SBOM, policy, SARIF and report output
action.yml    reusable GitHub Action
eval/         labelled datasets, evaluation scripts, results
scripts/      end-to-end tests, comparison-list builder, test-PR helper
tests/        unit tests
```

See [CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md). Licensed under the [MIT License](LICENSE).
