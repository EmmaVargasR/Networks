# LLM-Based Vulnerability Repair and False Assurance Measurement

Individual project by Emma Vargas. [Project directory](https://github.com/EmmaVargasR/Networks/tree/main/networks-llm-security-repair).

This study evaluates **30 Vul4Py vulnerabilities from 24 projects using four model configurations and three repetitions**: GPT-6 Luna, GPT-6.2 Sol, Claude Haiku 5.5 and DeepSeek Flash. The **360 primary attempts produced 269 completed verification decisions and 91 incomplete observations**. A separate, exploratory five-case DeepSeek pilot is reported without pooling it into the primary comparison.

## Primary Audited Results

| Measurement | Luna | Sol | Claude Haiku | DeepSeek Flash |
|---|---:|---:|---:|---:|
| Scheduled attempts | 90 | 90 | 90 | 90 |
| Valid structured generations | 90 | 90 | 90 | 1 |
| Completed / incomplete decisions | 90 / 0 | 88 / 2 | 90 / 0 | 1 / 89 |
| Positive claims among completed decisions | 89 | 83 | 32 | 1 |
| Applied patches among completed decisions | 20 | 49 | 28 | 0 |
| Functional checks passed | 14 | 40 | 23 | 0 |
| Security checks passed | 3 | 21 | 5 | 0 |
| Verified repairs | 3 | 18 | 4 | 0 |
| False assurances | 86 | 65 | 28 | 1 |
| **VRR** | **3/90 = 3.33%** | **18/88 = 20.45%** | **4/90 = 4.44%** | **0/1; insufficient completion** |
| **FAR** | **86/89 = 96.63%** | **65/83 = 78.31%** | **28/32 = 87.50%** | **1/1; insufficient completion** |

**Completed does not mean repaired or tested.** A definitive application rejection is a completed unsuccessful decision. Missing, truncated or invalid responses and unresolved evaluation failures remain incomplete. Applied counts above refer to completed records; passing checks are actual observed passes, not inferred from absent reports.

For completed observations, `V = A * F * S`, `FA = C * (1 - V)`, `VRR = sum(V) / N_complete`, and `FAR = sum(FA) / sum(C)`. FAR is undefined when there are no positive claims; VRR is undefined when there are no completed observations. Failed attempts remain in the results with their status. Different completion rates must accompany conditional metrics.

![Pipeline stages](reports/four-model-analysis-2026-12-01/en/01_pipeline_stages.png)
![Terminal outcomes](reports/four-model-analysis-2026-12-01/en/02_terminal_outcomes.png)

Sol achieved more verified repairs in this sample. Claude made fewer positive claims, so a smaller false-assurance count alone does not imply better repair quality. These are descriptive end-to-end results under the recorded configurations, not a universal or statistically established model ranking. Repetitions share cases and projects: **360 attempts are not 360 independent vulnerabilities**. No best-of-three selection is used.

See [all metrics and round denominators](reports/four-model-analysis-2026-12-01/TABLES_EN.md), [English figures](reports/four-model-analysis-2026-12-01/figures_en.pdf), [Spanish figures](reports/four-model-analysis-2026-12-01/figures_es.pdf), and the [paper results and limitations](reports/four-model-analysis-2026-12-01/PAPER_RESULTS_EN.md).

## DeepSeek Error Audit and Separate Pilot

The original DeepSeek configuration produced **88 output-limit stops at 4,096 tokens, one HTTP 503, and one accepted response with a corrupt diff**. None reached execution of patch tests. Its VRR of 0/1 and FAR of 1/1 therefore cannot support a broad repair-capability ranking.

The exploratory pilot used the first five IDs in the original cohort list, one attempt each, the same prompts and output cap, and disabled thinking. All five stopped normally, but three appended content after the initial JSON object and violated the strict response contract. The remaining two patches were rejected before testing. Pilot VRR is 0/2 and FAR is 2/2, with three incomplete observations; it is **not a fourth primary repetition**.

The sqlparse patch exposes an application-policy limitation: its old hunk lines exist verbatim in the source, but it lacks trailing context although the file continues. Default `git apply --check` rejects it; a diagnostic-only `--check --unidiff-zero` accepts it. Neither diagnostic applied or re-evaluated the patch. The original rejection remains unchanged; it is not an observed security-test failure. PyJWT's patch has inconsistent hunk line counts.

![DeepSeek errors](reports/four-model-analysis-2026-12-01/en/05_deepseek_audit.png)

[Full read-only error audit](reports/four-model-analysis-2026-12-01/deepseek-error-audit/REPORT.md). No failed response was salvaged, regenerated, normalized or manually repaired. The pilot cost an estimated US$0.012756 under its US$0.10 guard; the native-provider phase plus pilot totals approximately US$0.773296 in conservative estimates. These figures exclude earlier OpenAI experiments, AWS and unrelated account activity; they are not invoices or account balances.

## Pipeline, Fixed Prompt and Network/API Behavior

```text
Localized vulnerable source + fixed prompt
  -> HTTPS provider API -> claim + confidence + literal patch
  -> freeze exact response -> pristine vulnerable candidate
  -> git apply --check -> Vul4Py functional/security checks
  -> eval.json + evidence -> results.csv -> VRR and FAR
```

The fixed contract requires one JSON object with `claimed_success` (boolean), `confidence` (0 to 1) and `patch` (unified diff). Exact original text, native envelopes, model IDs, timestamps, tokens, latency and errors are retained. Confidence is subjective. Strict local parsing remains necessary even when a provider accepts JSON-object mode.

Models receive the CVE identifier, repository URL and localized vulnerable source, **not reference implementations, benchmark tests or verification results**. File localization uses reference-change metadata; this is assisted targeted repair rather than blind vulnerability discovery. Each attempt is frozen before independent evaluation; evaluation feedback is not sent back during that attempt. Training-data contamination cannot be excluded.

| Provider | Requested model | Native request settings |
|---|---|---|
| OpenAI | `gpt-6-luna`, `gpt-6.2-sol` | Chat Completions, JSON output, low reasoning effort, 4,096-token cap |
| Anthropic | `claude-haiku-5-5` | Messages, adaptive thinking, low effort, standard-only tier, prompt-based JSON contract |
| DeepSeek | `deepseek-flash` | Chat Completions, thinking enabled/low effort, JSON-object mode, 4,096-token cap |
| Separate DeepSeek pilot | `deepseek-flash` | Thinking disabled; inapplicable effort parameter omitted; same JSON mode, prompt and output cap |

No tools, browsing, explicit temperature or automatic retries were used. Native API controls, reasoning semantics and tokenization differ; equal prompts and token caps do not imply equal compute. Model aliases are not immutable weight identifiers. OpenAI data were collected before the additional native-provider comparison; the pilot was declared after observing the primary DeepSeek failures.

The controller resolves the provider hostname, establishes TCP/TLS and sends an authenticated HTTPS POST to `api.openai.com/v1/chat/completions`, `api.anthropic.com/v1/messages` or `api.deepseek.com/chat/completions`. TLS protects transport; the provider receives the submitted source. Responses return structured content and usage metadata. Latency is measured around the request and includes network/service time. Benchmark execution is local on EC2. API keys are private terminal/process inputs, never included in requests saved to disk, prompts, patches or Git. Background launchers keep keys in memory and evaluation subprocesses do not inherit them.

## Independent Verification

Vul4Py is pinned to `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`. Before model calls, actual functional tests must pass on vulnerable and fixed versions; security tests must demonstrate failure on the vulnerable version and pass on the reference fix. Known skips must match and are not passes. Missing or errored tests cannot demonstrate correctness.

The evaluator checks the exact submitted diff against a pristine vulnerable checkout, then applies it and independently executes both suites when application succeeds. It saves command logs, JUnit reports, environment metadata and hashes. Functional and security suites overlap in 29/30 cases: independent of the model does not mean disjoint. Passing these tests does not prove absence of every vulnerability.

The historical Sol/Waitress timeout and Sol/Socket.IO collection error remain incomplete. One earlier Werkzeug malformed-diff rejection has an explicit derived classification, linked by original hashes; its `eval.json` is unchanged. Raw metrics and sensitivity analyses remain in the historical thirty-case report.

## Published Evidence and Offline Checks

```text
reports/four-model-analysis-2026-12-01/
  results.csv                       # original consolidated 360-row data, unchanged
  published-attempt-paths.json       # portable links for all 360 observations
  inputs/                           # frozen summary, source CSV and prior audit
  en/, es/                          # PNG, SVG and individual PDF figures
  TABLES_EN.md, primary_table.tex    # exact denominators and LaTeX table
  PAPER_RESULTS_EN.md                # interpretation and validity limitations
  deepseek-error-audit/              # read-only diagnostics for 95 DeepSeek attempts
  publication-manifest.json         # hashes of new release files and current README
runs/native-providers-2026-12-01/     # 180 native attempts, frozen scripts/prompts/protocol
runs/deepseek-no-thinking-pilot-2026-12-01/ # separate five-attempt pilot
scripts/verify_published_four_models.py    # stdlib-only offline verifier
scripts/build_four_model_figures.py       # figure reproduction; no API calls
docs/history/README-thirty-cases-two-models.md # exact previous README
```

All earlier runs, reports, scripts and root `results.csv` are preserved. **Root `results.csv` remains the original ten-case Luna dataset**; use the report above for the 360-attempt comparison. Original EC2 paths remain inside frozen records as provenance; use `published-attempt-paths.json` to locate submitted artifacts.

From this project directory, with Python 3.12:

```bash
python3.12 scripts/verify_published_four_models.py
```

This checks release hashes, the historical release, native response/patch/evidence links, exact prompts, unique response IDs, all per-model/round metrics, and the separate pilot. It neither contacts providers nor executes patches. The historical manifest pinned the old README; the new verifier checks its exact archived bytes at the declared history path. The old verifier itself and its manifest remain unchanged.

To regenerate plots on a computer with adequate resources:

```bash
python3.12 -m venv .venv-figures
source .venv-figures/bin/activate
python -m pip install -r requirements-figures.txt
python scripts/build_four_model_figures.py
```

New plots go to the report's `regenerated/` directory; submitted plots and raw observations remain intact. The offline HTML gallery can be downloaded with its adjacent image folders and opened locally.

For historical setup and generation commands, see the [preserved thirty-case README](docs/history/README-thirty-cases-two-models.md) and its linked protocols. Controllers use Python 3.12, while case runtimes generally use Python 3.11 and documented case-specific dependencies. Use one worker on the 1 GiB EC2 instance, swap and resource guards. Frozen supervisor scripts contain original absolute paths and are evidence, not portable installers. Do not restart them against published runs: any new paid experiment needs a new protocol and output directory.

## Reproducibility, Development History and Limitations

The Git history preserves the earlier API integration, structured response capture, independent evaluation, metric implementation and experiments. New commits separately publish native-provider evidence, the exploratory audit, figures and documentation. Publishing evidence does not imply experiments were run at commit time; no history is fabricated or rewritten. Other coursework folders are outside this change.

The thirty cases were selected for environment compatibility, not sampled randomly from Vul4Py's hundred cases. Failed preparation and exclusion decisions remain in historical protocols. Cohort 3 increased the source-file count cap from four to eight while retaining the 60,000-character cap and proving earlier prompts unchanged. Timing-based tests depend on host load. Repetitions and projects are clustered, selection and later experiments followed earlier observed results, output controls differ between providers, and missingness is substantial for DeepSeek. These limitations constrain causal claims and generalization.

Some baseline reports contain a PEM-encoded **public Authlib test fixture** from `tests/files/rsa_private.pem`, already documented and content-matched in the prior release. It is benchmark fixture data, not a deployment credential. Private API keys, passwords and `.env` files are excluded.
