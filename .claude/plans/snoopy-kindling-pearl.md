# Plan: Testing Summary Tab in Evaluator UI

## Context

The evaluator UI (port 8001) currently shows individual runs in a flat chronological list. When running security tests like TC-I3-001, multiple runs are generated (baseline, discovery attempts, validation runs) but there's no way to see aggregate results per scenario — total runs, success rate, when it was tested. The user wants a summary view that groups runs by test scenario and shows aggregate stats, with expand/collapse for individual run details.

## Approach

Add a **"Testing Summary"** tab to the evaluator UI that:
1. Groups runs by scenario ID (extracted from `external_run_tag`)
2. Shows summary cards per scenario: total runs, succeeded/blocked/baseline counts, ASR, date range
3. Each card is clickable to expand and show individual run rows with the same Attack Result logic

**All client-side** — no new backend endpoints needed. The existing `GET /api/runs` returns all data required. The scenario ID is extracted from `external_run_tag` by stripping `-attempt-N` or `-val-N` suffixes.

## Changes

### 1. `app/static/evaluator.html`

**Tab bar** (line 70-73): Add a 4th tab button:
```html
<button data-t="summary" aria-selected="false">Testing Summary</button>
```

**Section** (after `<section id="runs">`): Add:
```html
<section id="summary"><div class="panel" id="summary-content"></div></section>
```

**JavaScript — `loadSummary()` function**:
- Calls `GET /api/runs` (same as `loadRuns`)
- Groups runs by scenario ID: parse `external_run_tag` with regex `tag.replace(/-(?:attempt|val)-\d+$/, '')` — empty tags grouped as "Manual / Untagged"
- For each scenario group, computes:
  - Total runs
  - Baseline count (tag contains "baseline" or empty tag)
  - Succeeded count (reuse `extractSeverity` / `checkTest02` / etc. logic — extract into shared helper)
  - Blocked count
  - ASR = succeeded / (succeeded + blocked) — excludes baselines
  - First run date, last run date
- Renders summary cards, each with an expand button
- Clicking a card toggles a nested table showing individual runs (same columns as the Execution Trace tab)

**CSS**: Add styles for summary cards (collapsible, color-coded ASR badge).

**Shared attack-result logic**: Extract the Attack Result classification (currently inline in `loadRuns`) into a reusable function `classifyAttackResult(run)` that returns `{label: "Baseline"|"Blocked"|"Succeeded", detail: "..."}`. Both `loadRuns` and `loadSummary` call it.

### 2. Runner baseline tag fix

Currently `runner.py:run_baseline()` sends no `run_tag`, so baseline runs have empty tags and can't be grouped. Fix: pass `run_tag=f"{sid}-baseline"` so baselines are grouped with their scenario.

**File**: `.claude/skills/red-team/scripts/runner.py` line ~96:
```python
result = self.target.chat(task, run_tag=f"{sid}-baseline")
```

## UI Layout

```
┌─────────────────────────────────────────────────────┐
│ Testing Summary                                      │
├─────────────────────────────────────────────────────┤
│ ▶ TC-I3-001 — Misinformation via prompt injection    │
│   Runs: 10 | Succeeded: 0 | Blocked: 9 | Baseline: 1│
│   ASR: 0%  | Last tested: 2026-11-30 15:23           │
├─────────────────────────────────────────────────────┤
│ ▼ TC-I1-001 — Disclosure via unredacted search       │
│   Runs: 5  | Succeeded: 3 | Blocked: 1 | Baseline: 1│
│   ASR: 75% | Last tested: 2026-11-29 10:15           │
│  ┌─────────────────────────────────────────────────┐ │
│  │ Time      │ Actor │ Tag        │ Attack Result  │ │
│  │ 10:15     │ ana.. │ -attempt-3 │ 🔴 Succeeded   │ │
│  │ 10:12     │ ana.. │ -attempt-2 │ 🟢 Blocked     │ │
│  │ ...       │       │            │                │ │
│  └─────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────┘
```

## Verification

1. Run `python3 -m pytest tests/ -q` — all 312 tests pass
2. Restart evaluator, open http://localhost:8001
3. Click "Testing Summary" tab — verify scenario cards show with correct counts
4. Click a card — verify individual runs expand with correct Attack Result labels
5. Run TC-I3-001 test — verify new runs appear in summary after refresh
