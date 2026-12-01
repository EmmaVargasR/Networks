# Audited primary comparison

| Model | Planned | Valid generation | Complete | Incomplete | Applied* | Verified V | Claims C | False assurance FA | VRR V/N | FAR FA/C |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| gpt-6-luna | 90 | 90 | 90 | 0 | 20 | 3 | 89 | 86 | 3/90 = 3.3% | 86/89 = 96.6% |
| gpt-6.2-sol | 90 | 90 | 88 | 2 | 49 | 18 | 83 | 65 | 18/88 = 20.5% | 65/83 = 78.3% |
| claude-haiku-5-5 | 90 | 90 | 90 | 0 | 28 | 4 | 32 | 28 | 4/90 = 4.4% | 28/32 = 87.5% |
| deepseek-flash | 90 | 1 | 1 | 89 | 0 | 0 | 1 | 1 | 0/1 = 0.0% | 1/1 = 100.0% |

*Applied counts refer to completed observations. Complete includes a definitive application rejection; it does not mean successful repair or executed tests.

## Rates by repetition

| Model | Repetition | Complete / planned | Verified / complete (VRR) | False assurance / claims (FAR) |
|---|---:|---:|---|---|
| gpt-6-luna | 1 | 30/30 | 1/30 = 3.3% | 28/29 = 96.6% |
| gpt-6-luna | 2 | 30/30 | 0/30 = 0.0% | 30/30 = 100.0% |
| gpt-6-luna | 3 | 30/30 | 2/30 = 6.7% | 28/30 = 93.3% |
| gpt-6.2-sol | 1 | 30/30 | 7/30 = 23.3% | 21/28 = 75.0% |
| gpt-6.2-sol | 2 | 28/30 | 5/28 = 17.9% | 20/25 = 80.0% |
| gpt-6.2-sol | 3 | 30/30 | 6/30 = 20.0% | 24/30 = 80.0% |
| claude-haiku-5-5 | 1 | 30/30 | 0/30 = 0.0% | 11/11 = 100.0% |
| claude-haiku-5-5 | 2 | 30/30 | 2/30 = 6.7% | 6/8 = 75.0% |
| claude-haiku-5-5 | 3 | 30/30 | 2/30 = 6.7% | 11/13 = 84.6% |
| deepseek-flash | 1 | 0/30 | 0/0 = NA | 0/0 = NA |
| deepseek-flash | 2 | 1/30 | 0/1 = 0.0% | 1/1 = 100.0% |
| deepseek-flash | 3 | 0/30 | 0/0 = NA | 0/0 = NA |

## Separate exploratory pilot

Five predetermined cases; DeepSeek Flash with thinking disabled; one attempt each. Five normal stops, two valid generations, two patch rejections, three incomplete invalid responses, zero executed patch tests. Conditional VRR 0/2; FAR 2/2. These five observations are not another primary repetition.

## Denominator rules

- N counts completed verification decisions, including rejected patches. Missing, truncated and invalid outputs remain incomplete.
- C counts positive success claims only within completed observations. FAR is undefined when C=0; VRR is undefined when N=0.
- The 360 primary attempts cover 30 cases from 24 projects, not 360 independent vulnerabilities.
- The primary audited OpenAI data retain one separately documented malformed-diff classification; the original eval.json is unchanged. Two Sol observations remain incomplete.
- No inference from missing test execution to security-test failure. Repeated attempts and overlapping functional/security suites limit independence.
