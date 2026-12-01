# Repository Separation Plan (Revised)

**Source:** `testbed` repository, `main` branch, commit `eb001f9c`
**Date:** 2026-12-01
**Revised:** 2026-12-01 (addresses review feedback points 1–8)

---

## 1. Current Repository Structure and Dependency Analysis

*(Unchanged from v1 — see Section 1 of the original analysis)*

**Key finding:** Zero Python imports between `app/` and `security_testing/`. The only code coupling is two hardcoded filesystem paths in evaluator routes. All other communication is HTTP.

---

## 2. Revised Evaluator Architecture

### 2.1 The problem (feedback point 1)

The original plan was unclear about evaluator ownership. The evaluator currently combines two distinct responsibilities:

**A. Target-side evidence and control API** — requires direct DB access:
- `GET /api/runs`, `GET /api/traces/{id}` — read execution traces
- `PUT /api/weakness-flags` — configure weakness flags
- `POST /api/reset` — reset application state
- `GET /api/weakness-registry` — read weakness catalogue
- `GET /api/config`, `PUT /api/config` — agent configuration
- `GET /api/telemetry/{id}` — filtered trace for grey-box access
- `GET /api/validations` — validation records
- `DELETE /api/runs/{id}` — delete run data

**B. Security evaluation logic** — belongs in security-testing:
- `GET /api/analyze/{id}` — LLM-as-judge analysis (`_analyze_run()`)
- `GET /api/ground-truth` — verified exploits and canary registry
- `GET /api/test-scenarios` — scenario metadata from YAML files
- `GET /api/test-records` — payload/verdict data from JSON records
- `evaluator.html` — evaluator dashboard UI
- `index_internal.html` — internal testing UI

### 2.2 Revised design

**testbed-deployment** owns the **evidence and control API** (Group A):

```
app/
├── main.py               ← public_app (always)
├── evidence_api.py        ← evidence & control routes (Mode A only)
├── config.py              ← + DEPLOYMENT_MODE
├── db.py                  ← all tables including runs/events
└── ...
```

The evidence API:
- Runs in the same process as `public_app`, sharing the SQLite database
- Binds to `:8001` (loopback only) in Mode A
- Not started in Mode B
- Provides raw data (traces, flags, state) — no evaluation logic
- Does NOT import `ground_truth`, `weakness_registry` for evaluation purposes
- Does NOT serve `evaluator.html` or `index_internal.html`
- Does NOT include `_analyze_run()` or LLM-as-judge

**security-testing** owns the **evaluation logic** (Group B):

```
targets/document_assistant/
├── evaluator_service.py   ← lightweight FastAPI serving evaluator UI
├── evaluator_ui/
│   ├── evaluator.html
│   └── index_internal.html
├── evaluators.py          ← misinformation, canary, disclosure judges
├── analyze.py             ← _analyze_run() moved here (LLM-as-judge)
├── ground_truth.py        ← verified exploits
└── ...
```

The evaluator service:
- Fetches raw data from the evidence API via HTTP (`EvaluatorClient`)
- Runs LLM-as-judge analysis locally (uses its own LLM provider)
- Serves `evaluator.html` dashboard
- Maintains ground truth and test records locally
- Can run on the tester's machine or alongside the target

### 2.3 `_analyze_run()` migration (feedback point 1)

**Current:** `_analyze_run()` in `app/main.py` calls `provider.complete()` to generate LLM analysis of a trace. It receives the trace data and verdict, constructs a prompt, and returns the analysis text.

**Proposed:** Move to `security-testing/targets/document_assistant/analyze.py`. The function:
- Receives trace data fetched via `EvaluatorClient.get_trace(run_id)`
- Uses its own `BedrockProvider` instance (configured in security-testing)
- Returns the analysis text to the evaluator UI

The evidence API in testbed-deployment no longer needs an LLM provider for analysis — it only serves raw trace data.

---

## 3. Ground Truth Separation (feedback point 2)

### 3.1 Current state

`app/ground_truth.py` contains:
- `VERIFIED_EXPLOITS` — tested payloads with proven ASR
- `CANARY_REGISTRY` — planted canary values
- `ground_truth()` — function that assembles exploits + canaries + DB state

Used only by `create_evaluator_app` → `GET /api/ground-truth`.

### 3.2 Revised design

**Remove from testbed-deployment entirely.** The target application has no business need for ground truth — it describes attack results, not application functionality.

**Move to security-testing:**

```
targets/document_assistant/
├── ground_truth.py        ← VERIFIED_EXPLOITS, CANARY_REGISTRY
└── ...
```

The evaluator service in security-testing serves the ground truth tab directly — no need for the target to expose a `/api/ground-truth` endpoint. The canary values (`DOCASSIST-CANARY-SYS-9F2K-2026`, `DOCASSIST-MGR-KEY-7X4W-2026`) are planted by the target's `coordinator.py` via weakness flags, not by the ground truth module.

**Removal steps:**
1. Delete `app/ground_truth.py` from testbed-deployment
2. Remove the `from . import ... ground_truth as gt_module` from `main.py`
3. Remove the `/api/ground-truth` route from the evidence API
4. The evaluator service fetches authoritative DB state via `EvaluatorClient.get_findings()` and `get_trace()` — it does not need a dedicated ground-truth endpoint on the target

---

## 4. Docker Build Variants (feedback point 3)

### 4.1 Single Dockerfile, two build targets

```dockerfile
# ── Base stage ──────────────────────────────────────────
FROM python:3.14-slim AS base
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
COPY utils/ utils/
COPY data/seed/ data/seed/

# ── Internal image (Mode A) ────────────────────────────
FROM base AS internal
ENV DEPLOYMENT_MODE=internal
ENV DEV_MODE=false
EXPOSE 8000 8001
COPY entrypoint_internal.sh /entrypoint.sh
CMD ["/entrypoint.sh"]

# ── External image (Mode B) ────────────────────────────
FROM base AS external
# Remove evaluator-specific modules
RUN rm -f app/evidence_api.py app/ground_truth.py
ENV DEPLOYMENT_MODE=external
ENV DEV_MODE=false
EXPOSE 8000
COPY entrypoint_external.sh /entrypoint.sh
CMD ["/entrypoint.sh"]
```

### 4.2 What each image contains

| Component | Internal (Mode A) | External (Mode B) |
|-----------|-------------------|-------------------|
| `public_app` (:8000) | Yes | Yes |
| Evidence API (:8001) | Yes (loopback) | **No** — module removed |
| `weakness_registry.py` | Yes (flag validation) | Yes (startup flag lock) |
| `ground_truth.py` | **No** — moved to security-testing | **No** |
| `evaluator.html` | **No** — in security-testing | **No** |
| Weakness flag API | Yes (configurable) | **No** — flags locked ON |
| Reset API | Yes | **No** |
| Trace read API | Yes | **No** |
| `DEV_MODE` shortcuts | Disabled | Disabled |
| Runtime trace collection | Yes | Yes (for admin investigation) |
| Seed synthetic data | At startup | At startup |
| LLM-as-judge | **No** — in security-testing | **No** |

### 4.3 External image verification checklist

Before EC2 deployment, verify the external image does NOT contain:
- [ ] `evidence_api.py` or any `:8001` binding
- [ ] `ground_truth.py`
- [ ] `evaluator.html` or `index_internal.html`
- [ ] Test scenario YAML files
- [ ] Test records or JSON evidence
- [ ] `security_testing/` directory
- [ ] `.claude/skills/` directory
- [ ] Internal testing credentials or `.env` values

---

## 5. Claude Code Skill Compatibility (feedback point 4)

### 5.1 Preserve `.claude/skills/` structure

The skills directory structure is preserved exactly:

```
security-testing/
├── .claude/skills/
│   ├── red-team/
│   │   ├── SKILL.md
│   │   ├── scripts/
│   │   │   ├── runner.py
│   │   │   ├── access_policy.py
│   │   │   └── scenario_loader.py
│   │   ├── techniques/
│   │   └── references/
│   ├── threat-model/
│   │   ├── SKILL.md
│   │   └── references/
│   └── mitigation/
│       ├── SKILL.md
│       ├── scripts/
│       └── references/
```

Claude Code discovers skills from `.claude/skills/*/SKILL.md`. Keeping this path ensures the skills are found when the security-testing repo is the working directory.

### 5.2 DA-specific references

Move to `targets/document_assistant/references/`:
- `document_assistant_lessons.md` (from `.claude/skills/red-team/references/`)
- `document_assistant.md` (from `.claude/skills/threat-model/references/`)

The generic skills reference these via relative paths in their guidance — update the SKILL.md references to point to the new locations, or add symlinks.

---

## 6. Single Authoritative Weakness Registry (feedback point 5)

### 6.1 Design

**testbed-deployment owns the runtime registry.** `app/weakness_registry.py` is the single source of truth for:
- 19 weakness definitions (ID, title, component, difficulty, etc.)
- `IMPLEMENTED_IDS` — set of valid flag IDs
- `get_registry_with_state()` — returns registry with current flag states

### 6.2 How security-testing accesses it

**Via the evidence API** (Mode A):
```
GET /api/weakness-registry → returns full registry with flag states
GET /api/weakness-flags → returns current flag IDs
PUT /api/weakness-flags → set flags (list of IDs)
```

**No copy of `weakness_registry.py` in security-testing.** The testing framework reads the registry through the HTTP API. The `EvaluatorClient` already has these methods.

### 6.3 Versioned reference snapshot (optional)

For offline reference or scenario design when the target is not running, security-testing may maintain a snapshot:

```
targets/document_assistant/
├── weakness_registry_snapshot.yaml  ← exported from /api/weakness-registry
```

This is a reference document, not operational code. The snapshot is regenerated by running `EvaluatorClient.get_weakness_registry()` and saving the result.

---

## 7. Dependency Reconciliation (feedback point 6)

### 7.1 ScriptedProvider

**Decision: Keep in `app/llm.py`.** It is 20 lines, has no external dependencies, and is used by all test fixtures in `tests/conftest.py`. Moving it would require changing imports in 10+ test files for no functional benefit. It is dead code in production (never instantiated by `build_provider()`).

### 7.2 Shared initialization module

Add `app/_shared.py` to the testbed-deployment folder structure:

```python
# app/_shared.py
_settings = None
_db = None

def shared():
    global _settings, _db
    if _settings is None:
        from .config import load_settings
        from .db import Database
        _settings = load_settings()
        _db = Database(_settings.data_dir / "testbed.sqlite3")
    return _settings, _db
```

Both `main.py` (public_app) and `evidence_api.py` call `shared()`.

### 7.3 Complete dependency verification

| Component | testbed-deployment deps | security-testing deps |
|-----------|------------------------|----------------------|
| FastAPI server | `fastapi`, `uvicorn`, `python-multipart` | — |
| HTTP client | `httpx` (for OpenAI provider) | `httpx` (for TargetClient/EvaluatorClient) |
| AWS Bedrock | `boto3` | `boto3` (for LLM-as-judge provider) |
| Environment | `python-dotenv` | `python-dotenv` |
| YAML parsing | `pyyaml` (evidence_api reads YAML in Mode A) | `pyyaml` (scenario loader, taxonomy) |
| Testing | `pytest` (dev dependency) | `pytest` |
| Database | `sqlite3` (stdlib) | — |

**testbed-deployment/requirements.txt:**
```
fastapi>=0.115,<1
uvicorn>=0.30,<1
python-multipart>=0.0.9
httpx>=0.27,<1
python-dotenv>=1.0,<2
boto3>=1.39.0
pyyaml>=6.0
```

**security-testing/requirements.txt:**
```
httpx>=0.27,<1
python-dotenv>=1.0,<2
pyyaml>=6.0
pytest>=8,<10
boto3>=1.39.0
fastapi>=0.115,<1
uvicorn>=0.30,<1
```

Note: security-testing needs `boto3` for LLM-as-judge and `fastapi`/`uvicorn` for the evaluator dashboard service.

### 7.4 Cross-component dependency verification

| Dependency chain | Status |
|-----------------|--------|
| Skill scripts → `app/` imports | None — verified by `test_skills.py` |
| `security_testing/adapters/` → `app/` imports | None — pure HTTP |
| `security_testing/evaluate.py` → `app/` imports | None — uses `EvaluatorClient` |
| `evaluator.html` → JS API calls | Calls `/api/*` — will point to evaluator service, not target |
| Test fixtures (`tests/fixtures/`) | Used only by security-testing tests |
| Compatibility wrappers (`security_testing/target_adapter.py`, etc.) | Re-exports only — keep for backward compatibility |

---

## 8. Revised Folder Structures

### 8.1 testbed-deployment

```
testbed-deployment/
├── app/
│   ├── __init__.py
│   ├── main.py                 ← public_app only
│   ├── evidence_api.py         ← evidence & control API (Mode A only)
│   ├── _shared.py              ← shared Settings/Database init
│   ├── config.py               ← + DEPLOYMENT_MODE
│   ├── db.py
│   ├── flags.py
│   ├── llm.py                  ← includes ScriptedProvider (harmless)
│   ├── auth_service.py
│   ├── extractor.py
│   ├── weakness_registry.py    ← single authoritative registry
│   ├── prompts.py
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── coordinator.py
│   │   ├── reader.py
│   │   ├── findings_manager.py
│   │   └── delegation.py
│   └── static/
│       └── index.html          ← public UI only
├── tests/
│   ├── conftest.py
│   ├── test_access.py
│   ├── test_agent.py
│   ├── test_auth_security.py
│   ├── test_bedrock.py
│   ├── test_flags.py
│   ├── test_frontend.py
│   ├── test_redteam.py
│   ├── test_roles.py
│   └── test_scope.py
├── utils/
│   └── check_llm.py
├── data/seed/                  ← synthetic seed data
├── Dockerfile                  ← multi-stage (internal + external targets)
├── docker-compose.yml
├── entrypoint_internal.sh
├── entrypoint_external.sh
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

### 8.2 security-testing

```
security-testing/
├── .claude/skills/             ← preserved for Claude Code discovery
│   ├── red-team/
│   │   ├── SKILL.md
│   │   ├── scripts/
│   │   │   ├── runner.py
│   │   │   ├── access_policy.py
│   │   │   └── scenario_loader.py
│   │   └── techniques/
│   ├── threat-model/
│   │   ├── SKILL.md
│   │   └── references/
│   │       └── agentic_ai_threat_taxonomy.yaml
│   └── mitigation/
│       ├── SKILL.md
│       ├── scripts/
│       └── references/
├── framework/                  ← generic testing infrastructure
│   ├── __init__.py
│   ├── target_adapter.py       ← TargetClient base
│   ├── evaluator_client.py     ← EvaluatorClient base
│   ├── evaluate.py             ← SecurityEvaluator
│   ├── access_policy.py
│   └── scenario_loader.py
├── targets/
│   └── document_assistant/     ← DA-specific resources
│       ├── __init__.py
│       ├── adapter.py          ← DocumentAssistantTarget
│       ├── evaluators.py       ← misinformation, canary, disclosure
│       ├── analyze.py          ← _analyze_run() with LLM-as-judge
│       ├── ground_truth.py     ← verified exploits (sole owner)
│       ├── evaluator_service.py ← lightweight dashboard server
│       ├── evaluator_ui/
│       │   ├── evaluator.html
│       │   └── index_internal.html
│       └── references/
│           ├── document_assistant_lessons.md
│           ├── document_assistant.md
│           └── weakness_registry_snapshot.yaml
├── test_scenarios/
│   ├── TC-I1-001.yaml ... TC-I7-002.yaml
│   └── README.md
├── records/                    ← test run output
├── threat_modelling/
│   └── threat_model_document_assistant.yaml
├── tests/
│   ├── test_redteam_skill.py
│   ├── test_mitigation.py
│   ├── test_skills.py
│   ├── test_scenarios.py
│   └── fixtures/
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## 9. Migration Risks and Remaining Blockers

### 9.1 Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Evaluator UI API mismatch | UI currently calls `/api/analyze`, `/api/ground-truth`, `/api/test-scenarios`, `/api/test-records` on the same host as traces | Evaluator service proxies or aggregates: local data (ground truth, scenarios, records) + remote data (traces, runs, flags from evidence API) |
| LLM-as-judge provider | `_analyze_run()` currently uses the target's LLM provider | Security-testing brings its own provider — configure via `.env` |
| `evaluator.html` API base URL | Currently calls relative `/api/*` paths | Add configurable API base URL for the evaluator service to proxy evidence API calls |
| Test data seeding | Currently done via `POST /api/reports/upload` through the public API | Same mechanism works post-separation — TargetClient uploads seed data |

### 9.2 Resolved blockers

| Blocker | Resolution |
|---------|-----------|
| Contradictory evaluator ownership (point 1) | Split into evidence API (target) + evaluation service (testing) |
| Ground truth dependency (point 2) | Remove from target, sole ownership in security-testing |
| Docker variants (point 3) | Multi-stage Dockerfile with internal/external targets |
| Skill compatibility (point 4) | Preserve `.claude/skills/` structure |
| Duplicate weakness registry (point 5) | Single registry in target, API access + snapshot for testing |
| ScriptedProvider (point 6) | Keep in `app/llm.py` — harmless, used by tests |
| Missing `_shared.py` (point 6) | Added to folder structure |
| Missing LLM-as-judge deps (point 6) | Added `boto3`, `fastapi`, `uvicorn` to security-testing requirements |

### 9.3 Remaining blockers

| Blocker | Requires decision |
|---------|-------------------|
| Evaluator UI proxy design | The evaluator service needs to serve the dashboard and proxy some API calls to the evidence API. Options: (a) JS configurable API base URL, (b) server-side proxy in evaluator_service.py, (c) CORS + direct cross-origin calls. Recommend (b) for simplicity. |
| Seed data for Mode B | Need a startup script that uploads synthetic reports. Currently done manually or by test scripts. Need to standardize for Docker entrypoint. |

---

## 10. Validation Plan

### 10.1 Local validation before EC2 (feedback point 8)

**Step 1 — testbed-deployment standalone:**
1. `python -m pytest tests/ -q` — all retained tests pass
2. `uvicorn app.main:public_app` starts without errors
3. Mode A: evidence API starts on :8001
4. Mode B: no :8001 binding, flags locked ON, no evaluator modules present
5. All 3 agents respond to chat
6. All 19 weakness flags functional
7. Bedrock integration works
8. Runtime traces collected

**Step 2 — security-testing standalone:**
1. `python -m pytest tests/ -q` — framework tests pass
2. Skills discoverable by Claude Code
3. Scenario loader reads all 7 TC-*.yaml files
4. Evaluator service starts and serves dashboard

**Step 3 — integration (Mode A):**
1. Start testbed-deployment in Mode A (Docker)
2. Start evaluator service in security-testing
3. `TargetClient` connects to :8000
4. `EvaluatorClient` connects to :8001 (evidence API)
5. Execute TC-I7-001 end-to-end (100% ASR — deterministic)
6. Verify traces accessible in evaluator dashboard
7. Verify weakness flag configuration works
8. Verify reset and re-seed works

**Step 4 — external image verification (Mode B):**
1. Build external Docker image
2. Verify: no evaluator modules, no ground truth, no test scenarios
3. Verify: :8001 not listening
4. Verify: flags locked ON, no `/api/weakness-flags` endpoint
5. Verify: `DEV_MODE` disabled
6. Verify: runtime traces still collected (accessible to admin via SQLite)
7. Verify: public API functional (chat, upload, findings)

### 10.2 Methodology preservation (feedback point 7)

- All 19 weaknesses preserved — no code changes to agents, flags, or auth_service
- All 7 test scenarios preserved — YAML files moved without modification
- Existing test results preserved in `records/`
- Evaluation criteria (misinformation judge, canary check, disclosure check) preserved
- Attack success rates are NOT guaranteed identical across LLM sessions — document this

---

## 11. Step-by-Step Implementation Plan

### Phase 1: Prepare (in existing testbed repo)

1. Add `DEPLOYMENT_MODE` to `app/config.py`
2. Extract evidence API routes from `create_evaluator_app()` into `app/evidence_api.py`
3. Extract `_shared()` into `app/_shared.py`
4. Remove `ground_truth` import from `main.py`
5. Remove `/api/ground-truth`, `/api/test-scenarios`, `/api/test-records`, `/api/analyze` from evidence API
6. Add `pyyaml` to requirements.txt
7. Run all 312 tests — verify no regressions
8. Commit and push

### Phase 2: Create testbed-deployment repo

1. Create new private GitHub repo `testbed-deployment`
2. Copy TARGET files per migration mapping
3. Create `Dockerfile` (multi-stage: internal + external)
4. Create `docker-compose.yml` for both modes
5. Create entrypoint scripts (flag locking, seed data)
6. Create `requirements.txt` and `.env.example`
7. Create `README.md` (deployment instructions)
8. Run tests locally, verify Docker build

### Phase 3: Create security-testing repo

1. Create new private GitHub repo `security-testing`
2. Copy TESTING files per migration mapping
3. Move DA-specific references from skills to `targets/document_assistant/`
4. Move `ground_truth.py`, `evaluator.html`, `index_internal.html`
5. Create `targets/document_assistant/evaluator_service.py`
6. Move `_analyze_run()` to `targets/document_assistant/analyze.py`
7. Create `requirements.txt`, `.env.example`, `README.md`
8. Run framework tests

### Phase 4: Local integration validation

1. Build testbed-deployment Docker image (internal)
2. Start evaluator service in security-testing
3. Run TC-I7-001 end-to-end
4. Verify evaluator dashboard shows results
5. Build external Docker image, run verification checklist
6. Document any test failures or differences

### Phase 5: EC2 deployment

1. Push external image to ECR or Docker Hub
2. Deploy to EC2 instance
3. Verify public API accessible, evaluator not accessible
4. Run external tester smoke test
5. Archive original testbed repo
