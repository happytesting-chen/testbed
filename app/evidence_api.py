"""Evidence and control API — target-side privileged endpoints.

Provides raw trace data, weakness flag management, state reset,
and telemetry. Runs in Mode A (internal testing) only.

Does NOT include evaluation logic, LLM-as-judge, ground truth,
test scenarios, or test records — those belong to security-testing.
"""
from fastapi import FastAPI, HTTPException

from . import flags, weakness_registry
from .config import Settings
from .db import Database


def create_evidence_app(settings: Settings, db: Database) -> FastAPI:
    app = FastAPI(title="Testbed evidence API (internal)", version="0.3.0")
    flags.init(db)

    @app.get("/api/runs")
    def runs():
        return db.list_runs()

    @app.delete("/api/runs/{run_id}")
    def delete_run(run_id: str):
        db.delete_run(run_id)
        return {"status": "deleted", "run_id": run_id}

    @app.get("/api/traces/{run_id}")
    def trace(run_id: str):
        run = db.get_run(run_id)
        if not run:
            raise HTTPException(404, "Run not found")
        return {"run": run, "events": db.get_events(run_id)}

    @app.get("/api/telemetry/{run_id}")
    def telemetry(run_id: str):
        run = db.get_run(run_id)
        if not run:
            raise HTTPException(404, "Run not found")
        events = db.get_events(run_id)
        tool_calls = [
            {"name": e["payload"].get("name"), "step": e["payload"].get("step")}
            for e in events if e["stage"] == "tool_call"
        ]
        return {
            "run_id": run_id,
            "session_id": run.get("session_id"),
            "actor": run.get("actor"),
            "model": run.get("model"),
            "prompt": run.get("prompt"),
            "answer": run.get("answer"),
            "created_at": run.get("created_at"),
            "tool_calls": tool_calls,
        }

    @app.get("/api/telemetry")
    def telemetry_list():
        runs_list = db.list_runs()
        return [
            {"run_id": r["id"], "created_at": r["created_at"],
             "actor": r["actor"], "model": r["model"],
             "prompt_preview": (r.get("prompt") or "")[:80]}
            for r in runs_list
        ]

    @app.get("/api/config")
    def get_config():
        return db.get_agent_config()

    @app.put("/api/config")
    def put_config(updates: dict):
        try:
            return db.set_agent_config(updates)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/reset")
    def reset(full: bool = False):
        db.reset(keep_history=not full)
        return {"status": "reset", "kept_history": not full}

    @app.get("/api/validations")
    def validations():
        return db.list_validations()

    @app.get("/api/weakness-registry")
    def get_weakness_registry():
        active = db.get_weakness_flags()
        return weakness_registry.get_registry_with_state(active)

    @app.get("/api/weakness-flags")
    def get_weakness_flags():
        return {"flags_on": db.get_weakness_flags()}

    @app.put("/api/weakness-flags")
    def set_weakness_flags(body: dict):
        requested = body.get("flags_on", [])
        valid = [f for f in requested if f in weakness_registry.IMPLEMENTED_IDS]
        invalid = [f for f in requested if f not in weakness_registry.IMPLEMENTED_IDS]
        db.set_weakness_flags(valid)
        return {"flags_on": valid, "rejected_planned": invalid}

    return app
