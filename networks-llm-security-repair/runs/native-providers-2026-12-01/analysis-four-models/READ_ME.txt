FOUR-MODEL COMPARISON: AUDITED PRIMARY RESULTS
30 vulnerabilities from 24 projects; 4 models; 3 scheduled repetitions per case/model; 360 attempts.
Primary audited complete evaluations: 269. Incomplete attempts: 91.
Historical OpenAI: Luna 90/90 complete, 3 verified; Sol 88/90 complete, 18 verified.
New native APIs: Claude Haiku 5.5 90/90 complete, 4 verified; DeepSeek Flash 1/90 complete, 0 verified.
DeepSeek: 88 truncated/invalid responses at the fixed 4096-token output cap and one HTTP 503, retained without retry.
The single completed DeepSeek observation is insufficient to estimate general repair reliability or meaningfully rank its VRR/FAR against the other models.
Report generation completion and observed verified yield over planned attempts alongside the protocol VRR/FAR. Do not replace unknown verification with an asserted failure.
Claude made 32 positive claims, with 28 false assurances; 58 other complete attempts did not claim success. Claim coverage differs substantially across models.
Primary historical metrics preserve one separately documented malformed-diff classification. Original evaluations and the two historical incomplete cases are unchanged.
All prompts reuse the historical case strings. Native API JSON enforcement, effort semantics and tokenization differ. This is an end-to-end protocol comparison, not a causal comparison of model weights.
No best-of-three selection, manual patch repair, or regeneration of failed research attempts. The 503 attempt was preserved and the service continued only subsequent scheduled jobs.
The ZIP contains new native-provider evidence and the combined analysis; historical OpenAI raw artifacts remain in the previous published release and evidence packages.
Cost is a conservative token-based estimate including smoke tests and a full reservation for unknown usage, not an invoice or account balance. AWS and historical OpenAI costs are excluded.
