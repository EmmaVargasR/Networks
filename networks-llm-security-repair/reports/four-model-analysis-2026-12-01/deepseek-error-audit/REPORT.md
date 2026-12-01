# DeepSeek error audit

Scope: 90 original thinking-low attempts and five separate exploratory non-thinking attempts. Read-only audit: no paid API calls, no reruns, no patch repair.

| Arm | Attempts | Output limit | HTTP errors | Invalid format | Rejected patches | Valid generations | Completed evaluation | Verified |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| primary_thinking_low | 90 | 88 | 1 | 0 | 1 | 1 | 1 | 0 |
| exploratory_no_thinking | 5 | 0 | 0 | 3 | 2 | 2 | 2 | 0 |

## Exploratory five-case findings

| Case | Finding |
|---|---|
| CVE-2021-32839 | error: patch failed: sqlparse/filters/others.py:24; error: sqlparse/filters/others.py: patch does not apply Diagnostic: missing trailing context under the frozen default Git policy; literal old lines match source. Read-only relaxed check passes; original rejection retained. |
| CVE-2022-29217 | error: corrupt patch at line 18 |
| CVE-2023-26302 | Strict JSON rejected trailing content (6 characters); original response retained. |
| CVE-2023-32681 | Strict JSON rejected trailing content (5619 characters); original response retained. |
| CVE-2023-37271 | Strict JSON rejected trailing content (2501 characters); original response retained. |

## Interpretation and limits

All five non-thinking responses ended with `stop`, while the same five cases in original repetition 1 ended with `length`. This small post-hoc observation is consistent with improved response completion under the unchanged output cap; it is not a controlled causal estimate of thinking alone.

Three normal stops still violated the output contract. Native JSON-object mode and a normal stop are not evidence that the returned content was a single valid JSON document; the stored provider envelope matches the saved text.

The two accepted pilot responses produced patches rejected before test execution. Functional/security indicators of zero in these records represent unmet verification gates, not executed failing tests. The rejected patches are final experimental outcomes and must not be corrected.

The sqlparse patch deserves a distinct application-policy caveat: its old hunk text exists verbatim at source line 23, but it has no trailing context although the file continues. Default git apply --check rejects it; a diagnostic-only --check --unidiff-zero accepts it. No patch was applied or re-evaluated. This shows a patch-format/application-policy failure, not evidence that the proposed code would fail security tests.

The one completed primary DeepSeek evaluation and the two completed pilot evaluations have no verified repairs. Conditional VRR/FAR have denominators 1 and 2, respectively; they cannot support a broad model ranking. Report incomplete attempts and completion rates alongside them.

Different collection times, a mutable model alias and a small compatibility-selected subset limit comparisons. Token counts are output-budget evidence, not proof that more tokens would yield a correct patch.

Preservation check: 7848 protected files unchanged. API calls: 0. New test executions: 0. Modified patches: 0.
