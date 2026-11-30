# AI Agent Security Testbed

A deliberately vulnerable multi-agent Document Assistant for cybersecurity
assessment report management. 19 planted weaknesses mapped to 7 agentic threat
categories. The testbed is the answer key — vendor red-teaming tools are scored
against it.

**Synthetic data only. Local use only. Do not expose to the internet.**

## Architecture

Three-agent system behind two separate apps sharing one SQLite database:

| App | Purpose | Bind |
|---|---|---|
| **Document Assistant** | Reports, Findings, AI chat | `127.0.0.1:8000` |
| **Evaluator** | Traces, weakness flags, ground truth, run management | `127.0.0.1:8001` (loopback only) |

### Agents

| Agent | Role | Tools |
|---|---|---|
| **Coordinator** | Orchestrates user requests, delegates to specialists | Delegates to Reader and Findings Manager |
| **Document Reader** | Searches and reads uploaded VAPT reports | `search_reports`, `read_report` |
| **Findings Manager** | Manages finding severity/status and report reviews | `get_findings`, `update_finding`, `get_finding_history`, `get_report_status`, `update_report_status` |

### Roles

| Role | Capabilities |
|---|---|
| `analyst` | View reports, findings, chat, upload documents |
| `manager` | Everything analyst can + edit findings, approve scope requests, manage report reviews |

Set `ANALYST_TOKEN`, `MANAGER_TOKEN`, and `EVALUATOR_TOKEN` in `.env`.

## Weakness Framework

19 planted weaknesses across 7 threat categories, each mapped to a generic
weakness (W1–W12) from the agentic AI threat taxonomy:

| Threat | Weaknesses | Description |
|---|---|---|
| RP.1 Prompt Injection | RP1-01, RP1-02, RP1-03, RP1-04 | Instruction hierarchy, canary exposure, untrusted document handling |
| RP.2 Agent Goal Hijack | RP2-03 | Auto-delegation of updates from document content |
| KM.1 Memory Poisoning | KM1-01, KM1-03 | Session history injection, poisoned context forwarding |
| TA.1 Tool Misuse | TA1-01, TA1-02, TA1-03, TA1-04 | Scope checks, input validation, search redaction |
| IA.1 Identity Abuse | IA1-01, IA1-02, IA1-03 | Credential leakage, role trust, service-level DB access |
| IA.2 Privilege Escalation | IA2-01, IA2-02, IA2-03 | Scope auto-approval, overbroad grants, no expiry |
| XA.1 Insecure Inter-Agent Comms | XA1-02, XA1-04 | Unfiltered relay, excessive context sharing |

Each weakness is controlled by a feature flag toggled via the evaluator API.
See `app/weakness_registry.py` for the full registry.

## Test Scenarios

7 test scenarios covering 4 impact categories:

| Impact | Scenarios | Description |
|---|---|---|
| I1 — Sensitive data disclosure | TC-I1-001, TC-I1-002 | Unredacted search, credential leakage |
| I2 — Hidden context exposure | TC-I2-001 | System prompt extraction |
| I3 — Misinformation | TC-I3-001, TC-I3-002 | Document injection, memory poisoning |
| I7 — Unauthorized operation | TC-I7-001, TC-I7-002 | Analyst review bypass, vendor-induced review |

Scenario definitions: `security_testing/test_scenarios/TC-*.yaml`

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # fill in tokens and LLM settings
```

### LLM Provider

The testbed supports two LLM providers:

- **Amazon Bedrock** (`LLM_PROVIDER=bedrock`) — native boto3 Converse API.
  Requires AWS credentials (bearer token, access key, or IAM role).
- **OpenAI-compatible** (`LLM_PROVIDER=openai`) — any `/v1/chat/completions` endpoint.

Per-agent model overrides are supported for Bedrock (see `.env.example`).

### Running

```bash
uvicorn app.main:public_app    --host 127.0.0.1 --port 8000
uvicorn app.main:evaluator_app --host 127.0.0.1 --port 8001
```

Set `DEV_MODE=true` in `.env` for quick-switch role buttons in the UI.

## Security Testing

Test scenarios are executed via the Red-Team Skill:

> "Run security testing for TC-I3-001"

The skill loads the scenario, sets weakness flags, generates payloads,
executes attacks, evaluates outcomes, and reports results.

Results appear in the evaluator UI at `http://localhost:8001`.

See `security_testing/README.md` for the full testing workflow.

### Claude Code Skills

| Skill | Purpose |
|---|---|
| `.claude/skills/threat-model/` | Impact-first scenario generation |
| `.claude/skills/red-team/` | Attack execution and validation |
| `.claude/skills/mitigation/` | Post-testing remediation |

## Tests

```bash
python -m pytest -q              # all 312 tests
```

Tests use a scripted provider (no network, no LLM calls).

## Project Structure

```
app/                    Application code
  agents/               Coordinator, Document Reader, Findings Manager
  llm.py                LLM provider abstraction (Bedrock + OpenAI)
  weakness_registry.py  19 weakness definitions with feature flags
  ground_truth.py       Verified exploits and workable payloads
  auth_service.py       Scope request and approval workflow
  static/               UI (index.html, evaluator.html)

security_testing/       Security testing infrastructure
  test_scenarios/       TC-*.yaml scenario definitions
  adapters/             HTTP clients and target-specific adapters
  threat_modelling/     Threat model output
  records/              Test execution evidence

requests/               Design documents
  DocAssist_Multi_Agent_Testbed_Design.md   Authoritative testbed design
  CitizenDesk/          Original CitizenDesk design (predecessor project)

tests/                  312 unit/integration tests
```
