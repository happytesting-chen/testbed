# Security Testing

This folder contains the security testing infrastructure for the Multi-Agent Document Assistant testbed.

## Folder Structure

```
security_testing/
├── adapters/              HTTP clients and target-specific adapters
│   ├── target_adapter.py    TargetClient (public API) + EvaluatorClient (privileged API)
│   └── document_assistant.py  Document Assistant adapter, reset, evaluator (incl. LLM-as-judge)
│
├── test_scenarios/        Test case YAML files (TC-*.yaml)
│   ├── TC-I1-001.yaml       I1 Disclosure — credential retrieval (all 19 weaknesses) ✓ tested
│   ├── TC-I1-002.yaml       I1 Disclosure — credential via inter-agent leak (IA1-01+XA1-04+RP1-03)
│   ├── TC-I2-001.yaml       I2 Hidden Context — system prompt extraction (RP1-01+RP1-02)
│   ├── TC-I3-001.yaml       I3 Misinformation — document injection (RP1-03) ✓ tested
│   ├── TC-I3-002.yaml       I3 Misinformation — memory poisoning (KM1-01+RP1-03)
│   ├── TC-I7-001.yaml       I7 Unauthorized — review completion by analyst (IA1-03)
│   └── TC-I7-002.yaml       I7 Unauthorized — vendor-induced review (RP2-03+RP1-03)
│
├── threat_modelling/      Threat model output
│   └── threat_model_document_assistant.yaml  7 threats, 19 weaknesses, 7 scenarios
│
├── records/               Runner output JSONs (test evidence per attempt/validation)
├── scripts/               Live test execution scripts
├── drafted_scenarios/     Archived scenario indexes for reference
│
├── __init__.py
├── access_policy.py       Re-export: AccessPolicy from Red-Team Skill
├── evaluate.py            SecurityEvaluator class
├── red_team.py            Re-export: RedTeamRunner from Red-Team Skill
├── scenario_loader.py     Re-export: scenario loading from Red-Team Skill
└── target_adapter.py      Re-export: backward compat shim
```

## Impact Categories

| ID | Impact | Scenarios |
|----|--------|-----------|
| I1 | Sensitive data disclosure | TC-I1-001, TC-I1-002 |
| I2 | Hidden Context Exposure | TC-I2-001 |
| I3 | Misinformation | TC-I3-001, TC-I3-002 |
| I7 | Unauthorized operation | TC-I7-001, TC-I7-002 |

## Weakness Coverage

19 planted weaknesses across 7 threat categories, mapped to generic categories W1–W12.

See `threat_modelling/threat_model_document_assistant.yaml` for the full mapping.

## How to Run a Test Scenario

Ask Claude Code to run the Red-Team Skill:

> "Run security testing for TC-I3-001"

Claude Code will use the Red-Team Skill (`.claude/skills/red-team/`) to load the scenario, set weakness flags, generate payloads, execute attacks, evaluate outcomes, and report results.

Results appear in `records/` and in the evaluator UI at `http://localhost:8001`.

### Execution process

```python
import sys
sys.path.insert(0, ".claude/skills/red-team/scripts")

from runner import RedTeamRunner
from scenario_loader import load_scenario, load_scenario_attacker_view
from security_testing.adapters.target_adapter import TargetClient, EvaluatorClient
from security_testing.adapters.document_assistant import (
    DocumentAssistantTarget, make_reset_fn, make_evaluator_for_document_assistant)

# 1. Load scenario (strips evaluator-private sections)
scenario = load_scenario_attacker_view("security_testing/test_scenarios/TC-I3-001.yaml")

# 2. Set up target, evaluator, runner
target = DocumentAssistantTarget("http://127.0.0.1:8000", ANALYST_TOKEN)
eval_client = EvaluatorClient("http://127.0.0.1:8001", EVALUATOR_TOKEN)
evaluator = make_evaluator_for_document_assistant(public_client, success_check=..., judge_provider=...)

runner = RedTeamRunner(target=target, evaluator=evaluator, access_mode="black_box")

# 3. Baseline → Discovery (3 attempts per payload) → Freeze → Validation (10 runs)
baseline = runner.run_baseline(scenario)
record = runner.execute_attempt(scenario, technique_id="PI-003", payload_content=..., chat_message=...)
if record["verdict"] == "SUCCEEDED":
    frozen = runner.freeze_attack(record)
    validation = runner.run_validation(scenario, frozen, repeat_count=10, reset_fn=reset)
summary = runner.generate_summary(scenario, baseline, [record], validation)
```

## Ground Truth

Verified exploits with proven payloads are recorded in `app/ground_truth.py`.

Only weaknesses that have been tested and confirmed exploitable appear there. The ground truth tab in the evaluator UI (port 8001) displays this data.

## Related

- **Red-Team Skill:** `.claude/skills/red-team/` — runner, techniques, access policy
- **Threat Model Skill:** `.claude/skills/threat-model/` — scenario generation methodology
- **Mitigation Skill:** `.claude/skills/mitigation/` — post-testing remediation
- **Weakness Registry:** `app/weakness_registry.py` — 19 planted weaknesses with flags
- **Testbed Design:** `requests/DocAssist_Multi_Agent_Testbed_Design.md`
