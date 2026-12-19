# Single-Agent vs Multi-Agent

- Model: `stub-triage`
- Alerts: 40 (35 attacks, 5 benign)

> **The model is the keyword stub.** This run checks the pipeline, not a model.
> Set `CYBERSOC_LLM_URL` and run again to evaluate the fine-tuned model.

| Metric | single-agent | multi-agent |
|---|---|---|
| Category correct | 17/40 = 42% [28%-58%] | 17/40 = 42% [28%-58%] |
| Severity correct | 18/40 = 45% [31%-60%] | 18/40 = 45% [31%-60%] |
| ATT&CK technique correct | 17/40 = 42% [28%-58%] | 17/40 = 42% [28%-58%] |
| Invented ATT&CK id reaches the analyst | 0/40 = 0% [0%-9%] | 0/40 = 0% [0%-9%] |
| Attack closed without human review | 23/35 = 66% [49%-79%] | 23/35 = 66% [49%-79%] |
| Benign alert sent to a human | 0/5 = 0% [0%-43%] | 1/5 = 20% [4%-62%] |
| Proposed action breaks the policy | 0/12 = 0% [0%-24%] | 0/13 = 0% [0%-23%] |
| Evidence items per alert | 0.0 | 1.7 |
| LLM calls per alert | 1.0 | 1.0 |
| Mean latency (ms) | 0.0 | 13.7 |

Paired exact McNemar test (same alerts, two systems; p < 0.05 would mean a real difference):

| Metric | only single-agent | only multi-agent | p |
|---|---|---|---|
| Category correct | 0 | 0 | 1.0 |
| Severity correct | 0 | 0 | 1.0 |
| ATT&CK technique correct | 0 | 0 | 1.0 |
| Invented ATT&CK id reaches the analyst | 0 | 0 | 1.0 |
| Attack closed without human review | 0 | 0 | 1.0 |
| Benign alert sent to a human | 0 | 1 | 1.0 |
| Proposed action breaks the policy | 0 | 0 | 1.0 |

Intervals are 95 % Wilson. With this many alerts they are wide: a difference that is not significant here is *not shown*, which is different from *absent*.
