# Repository Separation Plan

**Source:** `testbed` repository, `main` branch, commit `441b0cce`
**Date:** 2026-12-01
**Objective:** Split into `testbed-deployment` and `security-testing` repositories

---

## 1. Current Repository Structure and Dependency Analysis

### 1.1 Top-level structure

```
testbed/
├── app/                      Target AI application (FastAPI)
│   ├── main.py               Creates public_app + evaluator_app
│   ├── config.py             Settings from environment variables
│   ├── db.py                 SQLite database (all tables)
│   ├── flags.py              Weakness flag reader (from DB settings)
│   ├── llm.py                LLM providers (Bedrock, OpenAI, Scripted)
│   ├── auth_service.py       Scope request/grant management
│   ├── extractor.py          LLM-based finding extraction
│   ├── prompts.py            Legacy system prompt variants
│   ├── agent.py              Legacy single-agent (superseded)
│   ├── weakness_registry.py  Static weakness catalogue (19 entries)
│   ├── ground_truth.py       Verified exploit records + canary registry
│   ├── agents/
│   │   ├── coordinator.py    Flag-aware orchestrator
│   │   ├── reader.py         Flag-aware document reader
│   │   ├── findings_manager.py  Flag-aware findings manager
│   │   └── delegation.py     DelegationContext dataclass
│   └── static/
│       ├── index.html        Public app UI (vendor-facing)
│       ├── evaluator.html    Evaluator UI (testing dashboard)
│       └── index_internal.html  Internal testing UI
├── security_testing/         Security testing framework
│   ├── adapters/             HTTP clients (TargetClient, EvaluatorClient)
│   ├── test_scenarios/       7 TC-*.yaml scenario files + README
│   ├── threat_modelling/     Threat model YAML
│   ├── records/              Test run output JSONs
│   ├── drafted_scenarios/    Archived scenario indexes
│   ├── evaluate.py           SecurityEvaluator class
│   └── scripts/              Live test execution scripts
├── .claude/skills/
│   ├── red-team/             Generic red-team skill + techniques
│   ├── threat-model/         Generic threat modelling skill
│   └── mitigation/           Generic mitigation skill
├── tests/                    312 pytest tests
├── requests/                 Design documents
└── requirements.txt          Shared dependencies
```

### 1.2 Critical dependency finding

**The only code-level coupling between target and testing** is in `app/main.py`'s `create_evaluator_app()`, which hardcodes:

```python
scenarios_dir = Path(__file__).resolve().parent.parent / "security_testing" / "test_scenarios"
records_dir = Path(__file__).resolve().parent.parent / "security_testing" / "records"
```

Everything else communicates via HTTP:
- `security_testing/adapters/target_adapter.py` → HTTP to `public_app:8000`
- `security_testing/adapters/target_adapter.py` → HTTP to `evaluator_app:8001`

**Zero Python imports** from `security_testing/` to `app/` or vice versa (except the path constants above).

### 1.3 Module-level import chain in main.py

Both `public_app` and `evaluator_app` share one `main.py` module. The module-level imports pull in:

```python
from . import auth_service, extractor, flags, ground_truth, weakness_registry
from .agents import CoordinatorAgent, DocumentReaderAgent, FindingsManagerAgent
from .config import Settings, load_settings
from .db import Database
from .llm import LLMError, OpenAICompatibleProvider, BedrockProvider
```

Even though `ground_truth` and `weakness_registry` are only used by the evaluator routes, they are imported at module level. Loading `public_app` also loads these modules.

---

## 2. File-by-File Migration Mapping

### 2.1 testbed-deployment

| Path | Notes |
|------|-------|
| `app/__init__.py` | Keep |
| `app/main.py` | **Refactor** — split into `main.py` (public only) + optional evaluator module |
| `app/config.py` | Keep — add `DEPLOYMENT_MODE` env var |
| `app/db.py` | Keep — all tables needed for runtime |
| `app/flags.py` | Keep |
| `app/llm.py` | Keep — remove `ScriptedProvider` (test-only) |
| `app/auth_service.py` | Keep |
| `app/extractor.py` | Keep |
| `app/agents/` | Keep (all 4 files) |
| `app/static/index.html` | Keep |
| `app/static/evaluator.html` | **Exclude** — evaluator UI |
| `app/static/index_internal.html` | **Exclude** — internal testing UI |
| `app/weakness_registry.py` | **Keep** — needed for startup flag validation |
| `app/ground_truth.py` | **Exclude** — evaluator-only |
| `app/prompts.py` | Keep (legacy but harmless) |
| `app/agent.py` | Keep (legacy but harmless) |
| `utils/check_llm.py` | Keep |
| `.env.example` | Keep — update for deployment mode |
| `requirements.txt` | **New** — target-only deps |
| `README.md` | **New** — deployment-focused |
| `Dockerfile` | **New** — to create |
| `docker-compose.yml` | **New** — to create |
| `tests/conftest.py` | Keep (adapted) |
| `tests/test_access.py` | Keep |
| `tests/test_agent.py` | Keep |
| `tests/test_auth_security.py` | Keep |
| `tests/test_bedrock.py` | Keep |
| `tests/test_flags.py` | Keep |
| `tests/test_frontend.py` | Keep (remove evaluator-specific tests) |
| `tests/test_roles.py` | Keep |
| `tests/test_scope.py` | Keep |
| `tests/test_redteam.py` | Keep (tests multi-agent attack paths) |

### 2.2 security-testing

| Path | Notes |
|------|-------|
| `security_testing/` | Keep entire directory |
| `.claude/skills/red-team/` | Keep |
| `.claude/skills/threat-model/` | Keep |
| `.claude/skills/mitigation/` | Keep |
| `app/ground_truth.py` | **Copy** — becomes a DA-specific resource |
| `app/weakness_registry.py` | **Copy** — becomes a DA-specific reference |
| `app/static/evaluator.html` | **Move** — evaluator UI |
| `app/static/index_internal.html` | **Move** — internal testing UI |
| `tests/test_redteam_skill.py` | Keep |
| `tests/test_mitigation.py` | Keep |
| `tests/test_skills.py` | Keep |
| `tests/test_scenarios.py` | Keep |
| `tests/fixtures/` | Keep |
| `requirements.txt` | **New** — testing-only deps |
| `README.md` | **New** — framework-focused |

### 2.3 Exclude from both

| Path | Reason |
|------|--------|
| `.env` | Runtime secrets |
| `data/testbed.sqlite3` | Runtime database |
| `docs/superpowers/plans/` | Dev planning docs |
| `requests/` | Design docs (keep in original testbed as archive) |
| `.claude/plans/` | Session-specific |
| `.pytest_cache/` | Build artifact |

---

## 3. Shared Components Requiring Refactoring

### 3.1 `app/main.py` — The main refactoring task

**Current:** One file creates both `public_app` and `evaluator_app`, sharing `_shared()` for Settings/Database.

**Proposed:**

```
app/
├── main.py              ← public_app only (Mode B: external deployment)
├── evaluator_main.py    ← evaluator_app (Mode A: internal testing)
└── _shared.py           ← common Settings/Database initialization
```

For `testbed-deployment`:
- `main.py` creates only `public_app`
- `evaluator_main.py` creates `evaluator_app` — **only included in Mode A**
- Startup script checks `DEPLOYMENT_MODE` env var

For `security-testing`:
- The evaluator app code moves here as the evaluator service
- Communicates with the target via HTTP (already does)
- Also needs direct DB access for trace reading — see Section 4

### 3.2 `app/llm.py` — ScriptedProvider

`ScriptedProvider` is used only in tests. Options:
- **Option A (recommended):** Leave it in `app/llm.py` — it's 20 lines, harmless in production
- **Option B:** Move to `tests/helpers.py` — cleaner but requires test import changes

### 3.3 `requirements.txt`

Split into two files:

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
```

### 3.4 DA-specific references in generic skills

| File | Action |
|------|--------|
| `.claude/skills/red-team/references/document_assistant_lessons.md` | Move to `security_testing/references/` |
| `.claude/skills/threat-model/references/document_assistant.md` | Move to `security_testing/references/` |

---

## 4. Evaluator-to-Target Integration Mechanism

### 4.1 Current architecture

```
                    Same process, same SQLite
                    ┌──────────────────────┐
                    │     app/main.py      │
                    │  ┌──────┐ ┌───────┐  │
                    │  │public│ │evaluat│  │
                    │  │ _app │ │or_app │  │
                    │  └──┬───┘ └───┬───┘  │
                    │     │  shared │      │
                    │     │   DB    │      │
                    │     └───┬────┘      │
                    │     ┌───┴────┐      │
                    │     │SQLite  │      │
                    │     └────────┘      │
                    └──────────────────────┘
```

### 4.2 Proposed architecture

```
testbed-deployment (EC2)          security-testing (internal)
┌──────────────────────┐          ┌──────────────────────┐
│   Docker container   │          │  Tester's machine    │
│  ┌──────┐            │          │                      │
│  │public│ :8000 ◄────┼── HTTP ──┤  TargetClient        │
│  │ _app │            │          │                      │
│  └──┬───┘            │          │                      │
│     │                │          │                      │
│  ┌──┴────┐           │          │                      │
│  │SQLite │           │          │                      │
│  └──┬────┘           │          │                      │
│     │                │          │                      │
│  ┌──┴─────┐          │          │                      │
│  │evaluat │ :8001 ◄──┼── HTTP ──┤  EvaluatorClient     │
│  │or_app  │ (Mode A) │          │                      │
│  └────────┘          │          │                      │
└──────────────────────┘          └──────────────────────┘
```

### 4.3 Key design decisions

**The evaluator app stays in testbed-deployment** because it needs:
- Direct access to the same SQLite database (traces, runs, events)
- Access to the weakness flag settings table
- Access to the reports/findings tables for state verification
- The `_analyze_run()` function which calls the LLM provider

**However, the evaluator is only started in Mode A.** In Mode B (external deployment), only `public_app` runs — the evaluator process is not started, its port is not bound, and its routes are not accessible.

**The security-testing repo communicates via HTTP** using `EvaluatorClient`:
- `GET /api/runs` — list test runs
- `GET /api/traces/{id}` — read execution traces
- `PUT /api/weakness-flags` — configure flags (Mode A only)
- `POST /api/reset` — reset application state (Mode A only)
- `GET /api/weakness-registry` — read weakness catalogue
- `GET /api/ground-truth` — read verified exploits

This is exactly how it works today — no protocol change needed.

### 4.4 Evaluator routes to remove from testbed-deployment

The `/api/test-scenarios` and `/api/test-records` routes read from `security_testing/` on disk — these should **move to the security-testing repo** as a local service or be removed. The evaluator UI can fetch this data from the security-testing side instead.

**Alternative (simpler):** Keep these routes but make the paths configurable:

```python
TESTING_DIR = os.getenv("SECURITY_TESTING_DIR", "")
if TESTING_DIR:
    @app.get("/api/test-scenarios")
    def get_test_scenarios(): ...
```

If `SECURITY_TESTING_DIR` is not set (Mode B), the routes don't exist.

---

## 5. Two Operating Modes

### 5.1 Mode A — Internal security testing

```yaml
# docker-compose.yml (or .env)
DEPLOYMENT_MODE=internal
DEV_MODE=false

# Evaluator service runs on :8001 (loopback only)
# All 19 weakness flags configurable via /api/weakness-flags
# Reset, trace access, ground truth available
# Security testing framework connects via HTTP
```

**Startup sequence:**
1. Start `public_app` on :8000
2. Start `evaluator_app` on :8001 (loopback only)
3. All 19 flags default to ON (configurable via evaluator API)

### 5.2 Mode B — External security testing deployment

```yaml
# docker-compose.yml (or .env)
DEPLOYMENT_MODE=external
DEV_MODE=false

# Only public_app runs on :8000
# No evaluator service
# All 19 weakness flags locked ON at startup
# No flag modification API
# No reset, no ground truth, no trace access
```

**Startup sequence:**
1. Start `public_app` on :8000 only
2. All 19 flags set to ON in DB at startup, immutable
3. Seed synthetic data
4. No evaluator process

### 5.3 Implementation

Add to `app/config.py`:
```python
deployment_mode: str  # "internal" or "external"
```

In the entrypoint (or `docker-compose.yml`):
- Mode A: `uvicorn app.main:public_app` + `uvicorn app.evaluator_main:evaluator_app`
- Mode B: `uvicorn app.main:public_app` only

In `app/main.py`, when `DEPLOYMENT_MODE=external`:
- Set all 19 flags ON at startup (immutable)
- Do not expose `__getattr__` for `evaluator_app`
- Disable dev-mode endpoints

---

## 6. Required Code Changes

### 6.1 testbed-deployment changes

| Change | Files | Description |
|--------|-------|-------------|
| Split main.py | `app/main.py`, new `app/evaluator_main.py` | Separate public and evaluator app creation |
| Add deployment mode | `app/config.py` | `DEPLOYMENT_MODE` env var (internal/external) |
| Lock flags in Mode B | `app/main.py` startup | Set all 19 ON, remove flag modification routes |
| Remove evaluator UI | `app/static/` | Move `evaluator.html`, `index_internal.html` to security-testing |
| Remove ground truth | `app/ground_truth.py` | Move to security-testing (keep import guard in evaluator) |
| Configurable test paths | `app/evaluator_main.py` | `SECURITY_TESTING_DIR` env var for scenario/record routes |
| Docker setup | New `Dockerfile`, `docker-compose.yml` | Containerize for EC2 |
| New requirements.txt | `requirements.txt` | Target-only dependencies |
| New README | `README.md` | Deployment instructions |

### 6.2 security-testing changes

| Change | Files | Description |
|--------|-------|-------------|
| Restructure as standalone | Root structure | Skills, adapters, scenarios as top-level packages |
| Move evaluator UI | From `app/static/` | `evaluator.html`, `index_internal.html` |
| Move ground truth | From `app/` | `ground_truth.py` as DA-specific resource |
| Move DA references | From `.claude/skills/*/references/` | DA-specific lessons and threat model |
| New requirements.txt | `requirements.txt` | Testing-only dependencies |
| New README | `README.md` | Framework documentation |
| Target adapter config | `adapters/target_adapter.py` | Make target URL configurable |

---

## 7. Proposed Folder Structure

### 7.1 testbed-deployment

```
testbed-deployment/
├── app/
│   ├── __init__.py
│   ├── main.py                 ← public_app only
│   ├── evaluator_main.py       ← evaluator_app (Mode A only)
│   ├── config.py               ← + DEPLOYMENT_MODE
│   ├── db.py
│   ├── flags.py
│   ├── llm.py
│   ├── auth_service.py
│   ├── extractor.py
│   ├── weakness_registry.py
│   ├── prompts.py
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── coordinator.py
│   │   ├── reader.py
│   │   ├── findings_manager.py
│   │   └── delegation.py
│   └── static/
│       └── index.html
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
├── data/                       ← runtime (git-ignored)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

### 7.2 security-testing

```
security-testing/
├── skills/
│   ├── red-team/
│   │   ├── SKILL.md
│   │   ├── scripts/
│   │   │   ├── runner.py
│   │   │   ├── access_policy.py
│   │   │   └── scenario_loader.py
│   │   └── techniques/           ← 7 technique files
│   ├── threat-model/
│   │   ├── SKILL.md
│   │   └── references/
│   │       └── agentic_ai_threat_taxonomy.yaml
│   └── mitigation/
│       ├── SKILL.md
│       ├── scripts/
│       └── references/
├── framework/                    ← generic testing infrastructure
│   ├── __init__.py
│   ├── target_adapter.py        ← TargetClient base class
│   ├── evaluator_client.py      ← EvaluatorClient base class
│   ├── evaluate.py              ← SecurityEvaluator
│   ├── access_policy.py
│   └── scenario_loader.py
├── targets/
│   └── document_assistant/       ← DA-specific resources
│       ├── __init__.py
│       ├── adapter.py            ← DocumentAssistantTarget
│       ├── evaluators.py         ← misinformation, canary, disclosure evaluators
│       ├── ground_truth.py       ← verified exploits
│       ├── weakness_registry.py  ← 19 weakness reference
│       ├── threat_model.yaml     ← DA threat model
│       ├── lessons_learned.md    ← DA-specific testing lessons
│       └── evaluator_ui/
│           ├── evaluator.html
│           └── index_internal.html
├── test_scenarios/               ← TC-*.yaml scenario files
│   ├── TC-I1-001.yaml
│   ├── ...
│   └── README.md
├── records/                      ← test run output
├── tests/
│   ├── test_redteam_skill.py
│   ├── test_mitigation.py
│   ├── test_skills.py
│   ├── test_scenarios.py
│   └── fixtures/
├── requirements.txt
├── .gitignore
└── README.md
```

---

## 8. Migration Risks and Blockers

### 8.1 Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Evaluator DB access after split | Evaluator needs same SQLite file as public_app | Both run in same Docker container, share volume |
| Test suite coupling | 10+ tests import both apps | Keep these tests in testbed-deployment; they test the target, not the framework |
| Weakness flag lock in Mode B | External testers shouldn't modify flags | Startup script sets all 19 ON, no flag API exposed |
| Ground truth exposure | External testers shouldn't see verified exploits | Ground truth only loaded in evaluator_app (Mode A); not in Mode B |
| Evaluator UI serving | Currently served by evaluator_app from app/static/ | In security-testing, serve via a lightweight server or embed in the testing workflow |

### 8.2 Blockers

| Blocker | Resolution |
|---------|-----------|
| `app/main.py` creates both apps in one module | Split into `main.py` + `evaluator_main.py` |
| Module-level import of `ground_truth` and `weakness_registry` | Guard with `try/except ImportError` or conditional import |
| Hardcoded `security_testing/` paths in evaluator routes | Make configurable via `SECURITY_TESTING_DIR` env var |
| `pyyaml` missing from requirements.txt | Add to both repos |

---

## 9. Regression Testing and Validation Plan

### 9.1 testbed-deployment validation

1. `python -m pytest tests/ -q` — all retained tests pass
2. `uvicorn app.main:public_app` starts without errors
3. Mode A: `uvicorn app.evaluator_main:evaluator_app` starts
4. Mode B: evaluator not accessible, flags locked ON
5. All 3 agents respond to chat messages
6. Analyst/Manager roles work correctly
7. All 19 weakness flags functional
8. Bedrock LLM integration works
9. Runtime traces collected in DB
10. Docker build and run succeed

### 9.2 security-testing validation

1. `python -m pytest tests/ -q` — framework tests pass
2. `TargetClient` can connect to deployed target
3. `EvaluatorClient` can connect to evaluator (Mode A)
4. Scenario loader reads all 7 TC-*.yaml files
5. RedTeamRunner executes a test scenario end-to-end
6. Evaluator correctly judges outcomes
7. Skills (red-team, threat-model, mitigation) load without errors

### 9.3 Cross-repo integration test

1. Deploy testbed-deployment in Mode A
2. Run security-testing framework against it
3. Execute TC-I7-001 (most reliable — 100% ASR)
4. Verify: discovery succeeds, validation runs, trace accessible

---

## 10. Step-by-Step Implementation Plan

### Phase 1: Prepare (in existing testbed repo)

1. Add `DEPLOYMENT_MODE` to `app/config.py`
2. Split `app/main.py` into `main.py` (public) + `evaluator_main.py`
3. Make `security_testing/` paths configurable in evaluator routes
4. Guard `ground_truth` import with conditional check
5. Add `pyyaml` to requirements.txt
6. Run all 312 tests — verify no regressions
7. Commit and push

### Phase 2: Create testbed-deployment repo

1. Create new private GitHub repo
2. Copy TARGET files per migration mapping
3. Create `Dockerfile` and `docker-compose.yml`
4. Create Mode A/B startup scripts
5. Create deployment `requirements.txt`
6. Create deployment `README.md`
7. Run tests, verify startup in both modes

### Phase 3: Create security-testing repo

1. Create new private GitHub repo
2. Copy TESTING files per migration mapping
3. Restructure into `skills/`, `framework/`, `targets/document_assistant/`
4. Create framework `requirements.txt`
5. Create framework `README.md`
6. Run framework tests

### Phase 4: Integration validation

1. Deploy testbed-deployment on EC2 (Mode A)
2. Run security-testing against it
3. Execute all 7 test scenarios
4. Verify results match original testing
5. Test Mode B (external deployment)
6. Verify evaluator is not accessible in Mode B

### Phase 5: Cleanup

1. Archive original testbed repo (preserve Git history)
2. Update documentation in both repos
3. Record source commit SHA for traceability
