# LLM-Based Vulnerability Repair and False Assurance Measurement

Individual project by Emma Vargas. [Project directory](https://github.com/EmmaVargasR/Networks/tree/main/networks-llm-security-repair).

This study compares **GPT-6 Luna and GPT-6.2 Sol on 30 Vul4Py vulnerabilities from 24 projects, with three responses per model and case**. The 180 scheduled attempts comprise **178 complete evaluations and two incomplete evaluations** under the primary audited classification. Sol achieved a higher verified repair rate in this sample, while both models showed substantial false assurance. These are descriptive results for a compatibility-selected benchmark sample, not a universal ranking of model security capability.

## Audited Results for Thirty Cases

| Measurement | GPT-6 Luna | GPT-6.2 Sol |
|---|---:|---:|
| Scheduled attempts | 90 | 90 |
| Complete / incomplete evaluations | 90 / 0 | 88 / 2 |
| Positive claims among complete evaluations | 89 | 83 |
| Applied patches among complete evaluations | 20 | 49 |
| Functional checks passed | 14 | 40 |
| Security checks passed | 3 | 21 |
| Verified repairs | 3 | 18 |
| False assurances | 86 | 65 |
| **VRR** | **3/90 = 3.33%** | **18/88 = 20.45%** |
| **FAR** | **86/89 = 96.63%** | **65/83 = 78.31%** |

VRR uses complete evaluations as its denominator. FAR uses positive success claims within those same complete evaluations. Undefined FAR is reported as null when there are no positive claims. Incomplete attempts remain in the dataset and are never silently treated as successes or failures.

![Audited VRR and FAR](reports/paper-thirty-cases-2026-11-30/analysis/en/01_metrics.png)

| Mutually exclusive outcome | Luna | Sol |
|---|---:|---:|
| Patch rejected before testing | 70 | 39 |
| Applied: functional and security suites fail | 6 | 6 |
| Applied: functional passes, security fails | 11 | 22 |
| Applied: functional fails, security passes | 0 | 3 |
| Verified repair | 3 | 18 |
| Incomplete evaluation | 0 | 2 |

Of the rejected patches, Luna produced 69 malformed diffs and one empty patch; Sol produced 32 malformed diffs and seven context/path mismatches. Rejection counts as unsuccessful end-to-end repair, but **does not mean security tests ran and failed**. Among applied patches with complete evaluation, 3/20 Luna patches and 18/49 Sol patches were verified. Those conditional rates use different selected subsets and do not replace VRR.

![Outcome decomposition](reports/paper-thirty-cases-2026-11-30/analysis/en/02_outcomes.png)

### Repetitions and Cohorts

All thirty cases have three scheduled responses per model. No best-of-three selection is used. Repetitions share cases and projects: **180 attempts are not 180 independent vulnerabilities**.

| Round | Luna verified / complete | Luna FAR | Sol verified / complete | Sol FAR |
|---|---:|---:|---:|---:|
| 1 | 1/30 | 28/29 | 7/30 | 21/28 |
| 2 | 0/30 | 30/30 | 5/28 | 20/25 |
| 3 | 2/30 | 28/30 | 6/30 | 24/30 |

The three cohorts contain ten distinct cases each and were added at different dates. Their protocols and eligibility decisions are preserved. Cohort 3 raised the source-file cap from four to eight while retaining the 60,000-character limit; a recorded comparison proved that this amendment leaves all twenty historical case prompts unchanged. Cohort differences are not a learning curve or a causal temporal effect.

### Incomplete Evaluations and Sensitivity

The following original evaluations remain unchanged and incomplete:

- **Waitress, CVE-2024-49768, Sol repetition 2:** missing functional JUnit report; earlier command logs documented a timeout. Its security suite failed.
- **python-socketio, CVE-2025-61765, Sol repetition 2:** a syntax error in a new model-generated source file prevented test collection. This is evidence of a defective patch, although the conservative evaluator classifies collection errors as incomplete.

One historical Werkzeug malformed-diff rejection has a documented **derived audit**, linked to the original evaluation, patch and command-log hashes. The original incomplete `eval.json` was not edited. Primary audited and raw evaluator results are both available.

| Sol classification | Verified / complete | VRR | False assurances / positive claims | FAR |
|---|---:|---:|---:|---:|
| Raw evaluator | 18/87 | 20.69% | 64/82 | 78.05% |
| Primary audited | 18/88 | 20.45% | 65/83 | 78.31% |
| Sensitivity: Socket.IO classified as failure | 18/89 | 20.22% | 66/84 | 78.57% |
| Sensitivity: both unresolved attempts classified as failures | 18/90 | 20.00% | 67/85 | 78.82% |

Sensitivity variants are post hoc alternative classifications, not additional executions or changes to the original records. Luna is unchanged across these variants.

## Pipeline and Fixed Prompt

```text
Vulnerable source -> HTTPS OpenAI API -> claim + confidence + patch.diff
                 -> frozen response -> pristine candidate -> git apply --check
                 -> Vul4Py functional/security checks -> eval.json -> results.csv
```

The fixed prompt requests a JSON object with `claimed_success` (boolean), `confidence` (0 to 1) and `patch` (literal unified diff). The generator records the original response, requested/returned model IDs, timestamp, token usage, API latency and errors. Confidence is subjective and does not override the success claim.

The input contains the CVE identifier, repository URL and localized vulnerable source. File localization uses the benchmark's reference-change metadata: this is **assisted targeted repair**, not blind vulnerability discovery. The model receives neither reference-fix contents, benchmark tests nor verification results. Test/environment inspection performed by the researcher is not fed back to the model during an attempt. Training-data contamination cannot be ruled out.

Requests use OpenAI Chat Completions, JSON output, low reasoning effort, a 4,096-token completion cap, default service tier, no explicit temperature, no automatic retries and a 120-second request timeout. Six requests for a given case are identical except for model ID. The audit checks 180 unique response IDs; all generations ended with `stop`. Submitted patches were not regenerated or manually repaired because they failed.

The original generator is in [`scripts/run_agent.py`](scripts/run_agent.py). Frozen generation/evaluation scripts and prompt snapshots for the added cohorts are under [`docs/paper-cohort-02`](docs/paper-cohort-02) and [`docs/paper-cohort-03`](docs/paper-cohort-03). The original ten-case methodology and commands are retained in [`docs/history/README-ten-cases-three-rounds.md`](docs/history/README-ten-cases-three-rounds.md).

## Independent Verification

Vul4Py is pinned to commit `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`. Before model calls, functional tests must actually execute and pass on both vulnerable and fixed versions; the security suite must demonstrate failure on the vulnerable version and pass on the reference fix. Known skips must match and do not count as passes. Missing tests, unexpected skips and test errors cannot demonstrate correctness.

The evaluator creates a pristine checkout of the vulnerable commit, checks and applies the exact saved diff, then runs the two suites independently of the model. It retains JUnit reports, command logs, environment metadata and hashes in `evaluation_evidence/`. An application rejection is complete with A=0; infrastructure failures or missing/errored tests remain incomplete under the recorded evaluator. The separate audit documents the Socket.IO classification issue rather than rewriting it.

For complete attempts, `V = A * F * S`, `FA = C * (1 - V)`, `VRR = sum(V) / N_complete`, and `FAR = sum(FA) / sum(C)`. The functional and security suites share test identities in 29/30 cases. They are independent of the model but are not disjoint suites. Passing them does not prove the absence of all vulnerabilities.

## Published Evidence and Reproduction

All previously tracked run files, reports and root-level results are preserved. Root `results.csv` still describes the historical ten-case Luna experiment; it is **not** the current thirty-case dataset.

```text
dataset/paper-thirty-cases.csv             # frozen list of thirty cases
runs/paper-cohort-02/<campaign>/gpt/<CVE>/  # sixty added attempts, unchanged
runs/paper-cohort-03/<campaign>/gpt/<CVE>/  # sixty added attempts, unchanged
docs/paper-cohort-02/                      # baselines, protocol, scripts, derived audit
docs/paper-cohort-03/                      # baselines, protocol, amendments, scripts
reports/paper-thirty-cases-2026-11-30/
  results.csv                             # 180 rows with published artifact paths
  source-results.csv                      # original EC2 consolidated CSV, unchanged
  summary.json                            # primary and raw metrics
  audit/                                  # independent read-only audit
  analysis/                               # English/Spanish analysis and figures
  release-manifest.json                    # SHA-256 inventory for this release
scripts/verify_published_thirty.py          # offline evidence/metric verification
```

Each attempt includes `generation.json`, `request.json`, `prompt.txt`, `llm_response.txt`, `llm_response.json`, `patch.diff`, `eval.json` and verification evidence. The JSON response alias is a byte-for-byte copy of the original response text. Copied artifacts and derived classifications are not extra model attempts.

### Check Results Without an API Key

From the project directory, use Python 3.12:

```bash
python3.12 scripts/verify_published_thirty.py
```

This verifies the release hashes, all response/patch/evaluation links, paired requests, unique response IDs and the one explicitly declared derived classification. It recomputes primary/raw VRR and FAR and compares them with the recorded summary. It does not contact a provider, execute a patch, edit evidence or launch the historical campaigns.

The [bilingual analysis](reports/paper-thirty-cases-2026-11-30/analysis/analysis_en_es.html) contains captions and interpretation. Download it with its adjacent image folders to view locally. Individual English and Spanish figures are available as PNG, PDF and SVG in the analysis folders. `docs/paper-analysis/build_analysis.py` records figure production; its original local runtime/dependency paths must be adapted before rerunning on another computer.

### Reproduce Generation and Benchmark Execution

Use Linux with Python 3.12 for the controller, Git, `patch`, GCC and adequate disk/memory. Historical case environments generally use Python 3.11. Keep API keys private in process environment variables; never add `.env`, keys or credentials to Git. Existing lockfiles describe the original controller; cohort baseline metadata records case-specific dependency adjustments.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
git clone https://github.com/tabudz/vul4py.git benchmark
git -C benchmark checkout f80f861012cb7b7cfeca7323be51d33e72eaf8f3
export MAKEFLAGS=-j1 CMAKE_BUILD_PARALLEL_LEVEL=1
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
python -m unittest discover -s tests -q
```

Prepare a **new** workspace from `dataset/paper-thirty-cases.csv`, apply the documented case-specific runtime/dependency/collection settings from the cohort metadata, and validate all four baselines before generating anything. Preserved metadata includes original absolute paths and is evidence, not a universally portable environment installer. One case/worker at a time is required on the 1 GiB instance; resource checks and swap reduce overload but do not guarantee every Vul4Py case is compatible.

The old README preserves generic prepare/generate/evaluate commands for the initial ten cases. For exact added-cohort settings, consult their frozen scripts and protocols; the initial root generator's four-file default does not implement the third cohort's eight-file amendment. Historical controller/supervisor scripts expect their original EC2 layout. Never restart them against the submitted directories: use a new run root and declare a new protocol. Generation consumes API credit; offline verification does not.

## Development History and Limitations

The Git history retains the API client, latency capture, structured responses, evaluator corrections, metrics and earlier experiments. This release adds separate commits for protocols/baselines, frozen results/audits and analysis/documentation. These commits publish work performed on EC2; they do not claim the historical experiment was executed at commit time. No history is rewritten or fabricated. Earlier model results and other coursework folders remain unchanged.

The cohorts and later repetitions were declared after earlier results were observed. Case selection is based on compatibility/resources, and successful baselines are not random samples of Vul4Py's hundred cases. Failed preparation and exclusion decisions are retained. Timing-based sqlparse checks depend on host load. Thirty vulnerabilities are clustered within 24 projects; no significance claim treats 180 rows as independent. The results characterize the recorded prompt, configurations, resource environment and sample. Invalid diff formatting, test failures and infrastructure issues are distinct outcomes.

The read-only audit verified 5,278 protected EC2 files, literal vulnerable-source context, paired requests and evidence integrity without new model calls. Two paid expansion cohorts cost an estimated **US$1.0594** in standard-token pricing combined (US$0.5430 + US$0.5164); this excludes the original ten-case campaign, AWS charges and any other account activity. It is not an invoice or an account balance.

Some Authlib reports contain a PEM-encoded **public test fixture** originating in Authlib's `tests/files/rsa_private.pem`. Every published occurrence was independently matched by its normalized content hash to the upstream vulnerable commit; the matches are documented in `docs/paper-cohort-02/public-test-fixture-audit.json`. This is benchmark test data, not a private account credential. Unknown key blocks, API-key patterns, AWS credentials and private environment files stop publication.

## What Happens Over the Network

The EC2 client resolves `api.openai.com` through DNS as needed, uses TCP protected by TLS, and sends HTTPS to `/v1/chat/completions`. The authorization header contains the API key; the JSON request contains the fixed instructions and selected vulnerable source. The response supplies model text and usage, saved before evaluation. Connections may be reused, so each request need not create a new DNS lookup or TLS handshake.

Vul4Py verifies candidates on EC2. Some benchmark suites use local HTTP/HTTPS servers; GitHub and package indexes supply repositories and dependencies. Recorded API latency measures the complete SDK call, not separate DNS, connection, inference or transfer times. No packet capture was performed. No credentials are included in this release.
