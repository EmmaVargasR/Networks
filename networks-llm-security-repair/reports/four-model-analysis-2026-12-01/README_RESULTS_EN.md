## Audited four-model comparison

| Model | Planned | Valid generation | Complete | Incomplete | Applied* | Verified V | Claims C | False assurance FA | VRR V/N | FAR FA/C |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| gpt-6-luna | 90 | 90 | 90 | 0 | 20 | 3 | 89 | 86 | 3/90 = 3.3% | 86/89 = 96.6% |
| gpt-6.2-sol | 90 | 90 | 88 | 2 | 49 | 18 | 83 | 65 | 18/88 = 20.5% | 65/83 = 78.3% |
| claude-haiku-5-5 | 90 | 90 | 90 | 0 | 28 | 4 | 32 | 28 | 4/90 = 4.4% | 28/32 = 87.5% |
| deepseek-flash | 90 | 1 | 1 | 89 | 0 | 0 | 1 | 1 | 0/1 = 0.0% | 1/1 = 100.0% |

A completed evaluation is a resolved verification decision, including patch rejection. Applied counts refer to completed records. Missing or invalid outputs remain incomplete. DeepSeek has only one completed primary observation; its conditional rates should not be used as a broad capability ranking.

The five-case non-thinking pilot is separate: two valid responses, two rejected patches, three incomplete outputs, zero verified repairs. No patch tests executed. The sqlparse rejection exposes a diff-context/application-policy limitation, documented without changing the original outcome.

See the accompanying tables, figures and error audit for denominator definitions and limitations.
