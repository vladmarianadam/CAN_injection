# R4 — Final Thesis Folder

Working materials for the R4 (final Master's thesis) milestone.

## Files

| File | Purpose | Read first if you... |
|---|---|---|
| [`R4_writing_plan.md`](R4_writing_plan.md) | The plan: structure, differences vs R3, writing order, deliverables checklist | ...want the strategy and timeline |
| [`R4_dossier.md`](R4_dossier.md) | Information dossier: all real numbers, references, code snippets, figures, engineering lessons | ...are about to write any chapter |
| [`R4_chapter_map.md`](R4_chapter_map.md) | Per-chapter mapping to source files in the repo | ...are starting a specific chapter and want to know exactly which files to lift from |

## Quick orientation

R3 (`../R3/`) was a 19-page paper with placeholder tables. R4 is a 70-100 page Master's thesis that:
- Fills in the R3 placeholders with **real measurements**
- Adds a chapter on the engineering pathologies discovered and resolved
- Adds a chapter on the training-data duration sweep (5 min / 30 min / 2 h)
- Reframes the Snort/Suricata/Zeek comparison from "active evaluation" to "historical R2/R3 background"

## Reading order

1. Skim **R4_writing_plan.md** first (~10 min) — understand the goal and structure.
2. Open **R4_dossier.md** in a second window — refer to it as you write each chapter.
3. Use **R4_chapter_map.md** when starting each chapter — tells you exactly which files to lift from.

## Key facts to remember

- Author: Marian-Vlăduț ADAM
- Advisor: Prof. Dr. Ing. Adrian Răzvan DEACONESCU; Doc. Ing. Jan Alexandru VĂDUVA
- Canonical benchmark run: `logs/benchmark/20260516_084606/`
- Canonical headline numbers:
  - **0.019 % cumulative live FPR** (over ~3 h gateway uptime)
  - **5.5× FPR reduction at 2 h training vs 30 min**
  - All six attack classes detected; rules → 99–100 % on high-rate attacks, stats catches masquerade (~88 % mean), replay remains hard (~24 % mean)
- 34 unit tests pass
- 35 references consolidated in `R4_dossier.md` §10

## Open decisions (record in `R4_dossier.md` §11)

- Language: English (default) or Romanian
- Department LaTeX template
- Include MCC?
- Snort/Suricata/Zeek scope
- Real-vehicle (ROAD/CAN-MIRGU) eval before or after defence
