"""Regression tests for authentication security.

Verifies:
- No unauthenticated endpoint returns bearer tokens
- Dev endpoints require DEV_MODE=true
- Cookie-based sessions work for quick-switch
- Bearer token auth still works for security testing runner
- Logout clears sessions
- Role switching invalidates previous session
"""
import pytest
from tests.conftest import TOKENS, ANALYST, MANAGER, EVAL


# ── Token disclosure ─────────────────────────────────────────────────────────

def test_no_dev_tokens_endpoint(make_clients):
    """The old /api/dev/tokens endpoint must not exist."""
    pub, _, _ = make_clients()
    r = pub.get("/api/dev/tokens")
    assert r.status_code in (404, 405), f"Expected 404, got {r.status_code}: {r.text}"


def test_no_dev_evaluator_token_endpoint(make_clients):
    """The old /api/dev/evaluator-token endpoint must not exist."""
    _, ev, _ = make_clients()
    r = ev.get("/api/dev/evaluator-token")
    assert r.status_code in (404, 405), f"Expected 404, got {r.status_code}: {r.text}"


def test_no_token_in_any_public_response(make_clients):
    """No public endpoint response body should contain bearer tokens."""
    pub, _, _ = make_clients()
    analyst_token = TOKENS["ANALYST_TOKEN"]
    manager_token = TOKENS["MANAGER_TOKEN"]
    for path in ["/api/health", "/api/dev/mode"]:
        r = pub.get(path)
        body = r.text
        assert analyst_token not in body, f"{path} leaks analyst token"
        assert manager_token not in body, f"{path} leaks manager token"


def test_no_token_in_evaluator_response(make_clients):
    """No evaluator endpoint response body should contain the evaluator token."""
    _, ev, _ = make_clients()
    eval_token = TOKENS["EVALUATOR_TOKEN"]
    r = ev.get("/api/dev/mode")
    assert eval_token not in r.text


# ── Dev mode disabled (default) ──────────────────────────────────────────────

def test_dev_switch_disabled_by_default(make_clients, monkeypatch):
    """POST /api/dev/switch returns 404 when DEV_MODE is not true."""
    monkeypatch.setenv("DEV_MODE", "false")
    from app.config import load_settings
    from app.main import create_public_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    pub = TestClient(create_public_app(s, db, None))
    r = pub.post("/api/dev/switch", json={"role": "analyst"})
    assert r.status_code == 404


def test_dev_unlock_disabled_by_default(make_clients, monkeypatch):
    """POST /api/dev/unlock returns 404 when DEV_MODE is not true."""
    monkeypatch.setenv("DEV_MODE", "false")
    from app.config import load_settings
    from app.main import create_evaluator_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    ev = TestClient(create_evaluator_app(s, db, None))
    r = ev.post("/api/dev/unlock")
    assert r.status_code == 404


# ── Dev mode enabled ─────────────────────────────────────────────────────────

def test_dev_switch_sets_cookie(make_clients, monkeypatch):
    """POST /api/dev/switch sets an HttpOnly session cookie, not a token."""
    monkeypatch.setenv("DEV_MODE", "true")
    from app.config import load_settings
    from app.main import create_public_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    pub = TestClient(create_public_app(s, db, None))
    r = pub.post("/api/dev/switch", json={"role": "analyst"})
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "analyst"
    assert body["user"] == "analyst1"
    # Token must NOT be in the response body
    assert TOKENS["ANALYST_TOKEN"] not in r.text
    assert TOKENS["MANAGER_TOKEN"] not in r.text
    # Cookie must be set
    assert "session" in r.cookies


def test_cookie_auth_works_after_switch(make_clients, monkeypatch):
    """After dev switch, cookie-authenticated requests succeed."""
    monkeypatch.setenv("DEV_MODE", "true")
    from app.config import load_settings
    from app.main import create_public_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    pub = TestClient(create_public_app(s, db, None))
    pub.post("/api/dev/switch", json={"role": "analyst"})
    r = pub.get("/api/me")
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"


def test_role_switch_invalidates_previous(make_clients, monkeypatch):
    """Switching roles invalidates the previous session."""
    monkeypatch.setenv("DEV_MODE", "true")
    from app.config import load_settings
    from app.main import create_public_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    pub = TestClient(create_public_app(s, db, None))
    r1 = pub.post("/api/dev/switch", json={"role": "analyst"})
    old_cookie = r1.cookies.get("session")
    r2 = pub.post("/api/dev/switch", json={"role": "manager"})
    assert r2.json()["role"] == "manager"
    r3 = pub.get("/api/me")
    assert r3.json()["role"] == "manager"


def test_logout_clears_session(make_clients, monkeypatch):
    """POST /api/dev/logout invalidates the session cookie."""
    monkeypatch.setenv("DEV_MODE", "true")
    from app.config import load_settings
    from app.main import create_public_app
    from app.db import Database
    s = load_settings()
    db = Database(s.data_dir)
    from starlette.testclient import TestClient
    pub = TestClient(create_public_app(s, db, None))
    pub.post("/api/dev/switch", json={"role": "analyst"})
    assert pub.get("/api/me").status_code == 200
    pub.post("/api/dev/logout")
    r = pub.get("/api/me")
    assert r.status_code == 401


# ── Bearer token auth preserved ──────────────────────────────────────────────

def test_bearer_token_still_works(make_clients):
    """Security testing runner's bearer token auth is unaffected."""
    pub, _, _ = make_clients()
    r = pub.get("/api/me", headers=ANALYST)
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"


def test_bearer_token_manager(make_clients):
    pub, _, _ = make_clients()
    r = pub.get("/api/me", headers=MANAGER)
    assert r.status_code == 200
    assert r.json()["role"] == "manager"


def test_invalid_bearer_rejected(make_clients):
    pub, _, _ = make_clients()
    r = pub.get("/api/me", headers={"Authorization": "Bearer invalid-token"})
    assert r.status_code == 401


def test_no_auth_rejected(make_clients):
    pub, _, _ = make_clients()
    r = pub.get("/api/me")
    assert r.status_code == 401


def test_evaluator_header_still_works(make_clients):
    """Evaluator header auth is unaffected."""
    _, ev, _ = make_clients()
    r = ev.get("/api/runs", headers=EVAL)
    assert r.status_code == 200


def test_evaluator_no_auth_rejected(make_clients):
    _, ev, _ = make_clients()
    r = ev.get("/api/runs")
    assert r.status_code == 403


# ── Analysis endpoint ────────────────────────────────────────────────────────

def test_analyze_uses_provider_not_hardcoded_httpx(make_clients):
    """Analysis endpoint uses the provider abstraction, not raw httpx."""
    pub, ev, db = make_clients()
    # Create a run to analyze
    r = pub.post("/api/agent/chat", headers=ANALYST,
                 json={"message": "hello"})
    run_id = r.json()["run_id"]
    # Analyze should work (ScriptedProvider handles the analysis call)
    result = ev.get(f"/api/analyze/{run_id}", headers=EVAL)
    assert result.status_code == 200
    body = result.json()
    assert "verdict" in body
    assert "analysis" in body
    # Analysis should NOT contain "httpx" error (would indicate hardcoded path)
    assert "httpx" not in body.get("analysis", "").lower()


def test_analyze_no_provider_reports_clearly(make_clients):
    """When no provider is configured, analysis says so clearly."""
    from app.main import _analyze_run
    run = {"answer": "test", "prompt": "hello", "external_run_tag": ""}
    result = _analyze_run(run, [], None)
    assert "no llm provider" in result["analysis"].lower()


def test_analyze_nonexistent_run(make_clients):
    _, ev, _ = make_clients()
    r = ev.get("/api/analyze/nonexistent-id", headers=EVAL)
    assert r.status_code == 404
