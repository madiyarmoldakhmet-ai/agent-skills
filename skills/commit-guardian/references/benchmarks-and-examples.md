# Commit Guardian Benchmarks & Example Output

## Why Commit Guardian Beats Ad-Hoc LLM Code Reviews

| Capability | Ad-Hoc LLM Prompt | Commit Guardian |
|---|---|---|
| Speed & Token Cost | Slow, burns thousands of tokens on large repos | **14 deterministic engines in 0.29s ($0 LLM cost)** |
| Deleted Secrets in Git History | Blind (only sees `HEAD`) | **Git Time Machine** scans `git log -p` |
| Air-Gapped / NDA Privacy | Sends source code to cloud APIs | **0 bytes cloud egress by default** |
| Patch Safety | Blind edits can break syntax or introduce bugs | **Proof-Carrying Self-Heal**: sandbox patch → syntax check → SAST re-scan → auto-rollback |

## Multi-Language Benchmark (19 Vulnerable Cases + 3 Clean Controls)

| Benchmark Suite | Commit Guardian (Native) | Bandit CLI | Semgrep (`--config=auto`) |
|---|---:|---:|---:|
| Python AppSec + Git Time Machine | **8/8 (0.18s)** | 5/8 (0.09s) | 5/8 (4.26s) |
| JS / TS / Next.js AppSec | **6/6 (0.01s)** | 0/6 (0.09s) | 2/6 (3.31s) |
| Flutter / Dart / Mobile & Firestore | **5/5 (0.01s)** | 0/5 (0.09s) | 1/5 (3.36s) |
| Clean-Code False-Positive Control | **0 FP (0.09s)** | 4 FP (0.09s) | 0 FP (3.50s) |
| **Total Recall** | **19/19 (100.0%)** | 5/19 (26.3%) | 8/19 (42.1%) |
| **Total Runtime** | **0.29s** | 0.36s | 14.43s |

## Proof-Carrying Self-Heal Result (`fintech_demo`)
- Findings eliminated automatically: **15 → 1** (15 verified patches)
- Security Score improvement: **0 (F) → 97 (A+)**
- Regressions introduced: **0** (unsafe patches auto-rolled back)
