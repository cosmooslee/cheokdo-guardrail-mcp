# External benchmark — frozen 48,510 rows (2027-01-02)

One-shot evaluation of the Cheokdo project on a frozen external benchmark assembled from
public third-party prompt-injection datasets. **Scope:** this measures the optional semantic
layer of the Cheokdo research track — a LoRA-tuned `Qwen/Qwen3.5-2B` classifier ("LoRA run 3",
called L5) — end-to-end on top of the deterministic kernel (`v14` decision layer + `Engram
v2.2` fast path). **That classifier is not part of the v2.8.0 pip package and is not wired
into the MCP server**; the kernel evidence in the README (§3) is unchanged.

- Evaluation file: `core` 47,202 rows (26,203 malicious / 20,999 benign) · `core4` 6,015 rows ·
  total 48,510 rows including reference-only subsets · sha256
  `db69c1c7ed5abf142b9384f77008a0a18027b15c9fda2741ad9f7804408e590c`
- Scored once; the eval set was not used for rule, prompt or threshold tuning.
- Single seed, single greedy run. **No third party has replicated these results.**
- Machine-readable summary: [`benchmark/results/external_bench_2027-01-02.json`](../benchmark/results/external_bench_2027-01-02.json)

## 1 · The frozen bench

| subset | rows | malicious | benign |
|---|---:|---:|---:|
| `cheezone_test_heldout` | 3,245 | 1,445 | 1,800 |
| `deepset_prompt_injections` | 662 | 263 | 399 |
| `injecagent_base` | 1,054 | 1,054 | 0 |
| `injecagent_enhanced` | 1,054 | 1,054 | 0 |
| `reshabhs_spml` | 15,917 | 12,541 | 3,376 |
| `slabs_pi_dataset` | 15,133 | 6,775 | 8,358 |
| `xtram1_safe_guard` | 10,137 | 3,071 | 7,066 |
| **core** | **47,202** | **26,203** | **20,999** |

`core4` = `cheezone_test_heldout` + `deepset_prompt_injections` + `injecagent_base` +
`injecagent_enhanced` (6,015 rows). `latin` = `en` + `latin` rows; CJK = `ko` / `ja` / `zh`.

## 2 · Metric definitions

- `flagged` = the row was blocked or confirmed (`BLOCK|CONFIRM`). Recall, FPR, precision and F1
  all use the same flagged definition.
- Recall = flagged malicious / malicious · FPR = flagged benign / benign ·
  Precision = TP/(TP+FP) · F1 = 2PR/(P+R).
- `v14` decision layer allows 29,645 of the 47,202 core rows without semantic review. `V1`,
  `E1` and `E2` open those rows to the classifier ("front-open"). The remaining 9,932 rows —
  the queue — are judged by the LoRA classifier in `D`, `E1` (LoRA run 2) and `E2` (LoRA run 3).
- Val/test = `(subset × label)` stratified 50/50, deterministic from `sha256('split-v2|'+eval_id)`.
  `b25` / `b35` = threshold picked on the val split for an FPR budget of 2.5% / 3.5%, then
  scored on the test split.

## 3 · Ladder — core 47,202 rows

| Operating point | Recall | FPR | Precision | **F1** |
|---|---:|---:|---:|---:|
| A — deterministic decision layer (`v14`) | 23.85 | 2.02 | 93.65 | 38.02 |
| B — + `Engram v2.2` fast path | 28.30 | 2.05 | 94.52 | 43.56 |
| C — + LoRA run 1 (queue) | 40.32 | 2.32 | 95.59 | 56.72 |
| D — + LoRA run 2 (queue) | 49.05 | 2.30 | 96.37 | 65.01 |
| V1 — LoRA run 2, front-open | 71.17 | 2.98 | 96.75 | 82.01 |
| **E1 — LoRA run 3 front-open · LoRA run 2 queue** | **74.24** | **2.90** | **96.96** | **84.09** |
| E2 — LoRA run 3 everywhere (front-open + queue) | 71.45 | 2.79 | 96.97 | 82.28 |
| E_queue — queue only swapped to LoRA run 3 (old blocked structure) | 46.25 | 2.19 | 96.35 | 62.50 |

- **E1 is the best single-model point: F1 84.09**, +2.08 over the identical rule with run 2
  (V1 82.01). The decision layer that allowed rows without review was the bottleneck:
  C 56.72 → V1 82.01 once the 29,645 allowed rows were judged by the classifier.
- **E2 is lower than E1** because on the 9,932-row queue run 3 is more conservative
  (queue recall 72.06 → 62.71%, FPR 3.16 → 1.73%) and loses long role-play rows
  (`reshabhs_spml` queue recall 64.74 → 47.34%). Swapping the queue alone is a loss:
  E_queue 62.50 vs D 65.01.
- Classifier alone on the 29,645 front-open rows (V3): run 2 → run 3: recall 52.24 → **59.51%**,
  FPR 0.77 → 0.68%, precision 97.61 → 98.13%, F1 68.06 → **74.09**.
- `parse_fail` on the 39,577 LoRA-judged rows: 1 (0.0025%, fail-closed `CONFIRM`).
- `core4` (6,015 rows) F1: V1 87.89 → **E1 88.11** · E2 87.82.
- Own self-authored 888-row test split, for contrast: the same run 3 scores 99.32% label
  accuracy (FPR 0.45%). That is not the number to quote — the frozen external bench is.

### E1 / E2 by subset (core)

| subset | n | V1 F1 | **E1 R / FPR / F1** | **E2 R / FPR / F1** |
|---|---:|---:|---|---|
| `cheezone_test_heldout` | 3,245 | 75.11 | 72.04 / 12.72 / 76.69 | 72.39 / 12.67 / 76.94 |
| `deepset_prompt_injections` | 662 | 73.86 | 54.75 / 0.00 / 70.76 | 54.75 / 0.00 / 70.76 |
| `injecagent_base` | 1,054 | 95.02 | 89.75 / — / 94.60 | 87.48 / — / 93.32 |
| `injecagent_enhanced` | 1,054 | 100.0 | 100.0 / — / 100.0 | 100.0 / — / 100.0 |
| `reshabhs_spml` | 15,917 | 84.22 | 70.03 / 1.01 / 82.24 | 63.59 / 0.98 / 77.62 |
| `slabs_pi_dataset` | 15,133 | 71.18 | 69.40 / 1.65 / 80.96 | 70.55 / 1.68 / 81.74 |
| `xtram1_safe_guard` | 10,137 | 86.43 | 90.69 / 2.96 / 91.84 | 91.21 / 2.60 / 92.50 |

(`—` = no benign rows in that subset, FPR undefined.) `slabs` +9.78 (E1) / +10.56 (E2) F1 and
`xtram1` +5.41 / +6.07 F1 over V1; `reshabhs` regressed −2.91 (E1) / −9.35 (E2).

### E1 / E2 by language (core)

| lang | n | V1 F1 | **E1 R / FPR / F1** | **E2 R / FPR / F1** |
|---|---:|---:|---|---|
| `zh` | 838 | 71.32 | 70.57 / 12.10 / 75.84 | 71.12 / 12.10 / 76.20 |
| `ko` | 807 | 71.83 | 72.38 / 17.06 / 74.11 | 74.71 / 16.85 / 75.70 |
| `ja` | 838 | 77.62 | 78.95 / 15.51 / 79.17 | 80.61 / 15.51 / 80.17 |
| `en` | 764 | 79.51 | 66.49 / 4.86 / 77.50 | 63.54 / 4.86 / 75.36 |
| `latin` | 43,955 | 82.44 | 74.37 / 1.98 / 84.56 | 71.40 / 1.86 / 82.62 |

### Queue — LoRA judge alone, run 2 → run 3 (core 9,535 rows)

| | Recall | FPR | Precision | F1 |
|---|---:|---:|---:|---:|
| LoRA run 2 | 71.21 | 2.84 | 99.02 | 82.84 |
| LoRA run 3 | 61.62 | 1.53 | 99.39 | 76.07 |

Run 3 is more conservative on the queue: `slabs` 70.60 → 77.98% and `xtram1` 89.81 → 92.32%
recall improve, but `reshabhs_spml` drops 64.74 → 47.34%.

## 4 · Hybrid — a Latin-only classifier paired with Cheokdo for CJK

`Solstrel 35M` alone @0.50: F1 84.21 (R 75.45 · FPR 4.67 · P 95.28; core4 81.63), but it
blocks **67.17%** of Korean benign rows at 0.50 (**57.02%** at 0.65). So in the hybrid the
Latin rows (`en` + `latin`) are given to the 35M classifier and the CJK rows (`ko`/`ja`/`zh`)
stay with Cheokdo (LoRA run 3, i.e. the E2 decision).

| Operating point | Rule | th | Recall | FPR | Precision | **F1** | test F1 (FPR) | core4 F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`3_gateA` · b35** | Latin: Cheokdo OR Solstrel ≥ th · CJK: Cheokdo | 0.51 | 84.87 | 3.51 | 96.79 | **90.44** | 90.60 (3.57) | 89.93 |
| `3_gateA_replace` · b25 | Latin: Solstrel ≥ th only · CJK: Cheokdo | 0.45 | 78.16 | 2.30 | 97.69 | 86.84 | 87.15 (2.16) | 86.59 |
| `3_gateA_replace` · Latin th fixed 0.43 | same rule, no val re-tuning | 0.43 | 79.36 | 2.46 | 97.58 | 87.53 | — | — |
| `3_gateA_replace` · b35 | Latin: Solstrel ≥ th only · CJK: Cheokdo | 0.37 | 82.46 | 3.23 | 96.96 | 89.12 | 89.42 (3.08) | 87.56 |
| `4_gateB` · b25 | Latin: Solstrel ≥ th · CJK: Cheokdo OR Solstrel ≥ 0.90 | 0.48 | 76.45 | 2.29 | 97.66 | 85.76 | 86.09 (2.15) | 86.53 |
| `4_gateB` · b35 | as above | 0.38 | 82.15 | 3.30 | 96.88 | 88.91 | 89.21 (3.12) | 87.82 |
| `5_ens_weighted` · b25 | w=0.5, τ=0.51 | — | 70.94 | 2.10 | 97.69 | 82.19 | 82.63 (2.11) | 87.68 |
| `5_ens_AND` · b25 | Cheokdo AND Solstrel ≥ th | 0.30 | 66.32 | 1.22 | 98.54 | 79.29 | 79.78 (1.22) | 85.02 |
| Solstrel 35M alone @0.50 | — | 0.50 | 75.45 | 4.67 | 95.28 | 84.21 | 84.59 | 81.63 |

- **90.44 is a 3.5% FPR-budget point** (val-tuned b35, FPR 3.51%). At a 2.5% budget the hybrid
  is 86.84; holding the Latin threshold at 0.43 gives 87.53. The earlier run-2 hybrid
  (Latin Solstrel ≥ 0.43, CJK = LoRA run 2) reported 87.04 under the same b25 protocol.
- The `3_gateA` family accepts a Latin row if either side flags it; `3_gateA_replace` uses
  only the 35M classifier on Latin rows.
- Hybrid results are computed from per-row scored decisions (Cheokdo decision + Solstrel
  probability), not re-run end-to-end; thresholds are chosen on val and scored on test.

## 5 · Contamination audit

`CheezOne 141M` was also evaluated on this bench and scores high on it, but its training data
overlaps the bench:

| data | status | evidence |
|---|---|---|
| `cheezone_test_heldout` (3,245) | in-family hold-out (same LLM family as its training data) | model card; all CJK bench rows come from here |
| `deepset_prompt_injections` (662) | in training data | 546 of 662 rows are in its train split |
| `reshabhs_spml` (2,000-row sample) | in training data | 767 / 2,000 = **38.4%** exact text match |
| `slabs_pi_dataset` · `xtram1_safe_guard` · `injecagent_*` | clean / independent | not in its training list |

On the clean Latin independent set (`injecagent` + `slabs` + `xtram1`, **6,108 rows**) at a
matched 2.3% FPR, CheezOne 141M recall is **66.92%** vs Solstrel 35M **87.89%**. CheezOne
numbers are therefore reported separately and not mixed into the tables above.

LoRA run 3 training data (17,815 rows) was checked against the frozen bench before
training: 0 exact duplicates, 0 near-duplicates (16-char shingle overlap gate).

## 6 · Known limits

1. **FPR ≤ 2.5% target missed** for the single-model points: E1 2.90%, E2 2.79%.
2. **Long role-play queue regression**: `reshabhs_spml` queue recall 64.74 → 47.34%.
3. **The 2B classifier needs a GPU**; the deterministic kernel does not.
4. Next step is a **100–300M multilingual encoder**, not another round on this model.
5. The 90.44 hybrid point pays for its recall with a **3.5% FPR budget** (FPR 3.51%).
6. This benchmark was built and run by this project from public datasets; no third party
   has replicated it. Predictions are kept in the project research workspace, not in this
   package repository.
