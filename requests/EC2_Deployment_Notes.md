# EC2 Deployment Notes

## Evaluator Isolation (Port 8001)

Port 8001 must NOT be accessible to the vendor. Only the internal team should access it.

### Uvicorn binding

```bash
# Port 8000 — vendor-accessible testbed
uvicorn app.main:public_app --host 0.0.0.0 --port 8000

# Port 8001 — internal evaluator (loopback ONLY)
uvicorn app.main:evaluator_app --host 127.0.0.1 --port 8001
```

### EC2 Security Group

| Port | Protocol | Source | Purpose |
|------|----------|-------|---------|
| 8000 | TCP | Vendor IP range | Testbed access |
| 22 | TCP | Admin IP only | SSH access |
| 8001 | — | No inbound rule | Not exposed |

### Internal team access to evaluator

Use SSH tunnel from admin workstation:

```bash
ssh -L 8001:127.0.0.1:8001 ec2-user@<instance-ip>
# Then open http://localhost:8001 in local browser
```

### ALB / Reverse proxy

If using an Application Load Balancer:
- Create a target group for port 8000 only
- Do NOT create a target group for port 8001
- Do NOT route any path to port 8001

## DEV_MODE

```bash
# EC2 deployment — must be false
DEV_MODE=false

# Local development — set to true for quick-switch UI
DEV_MODE=true
```

When `DEV_MODE=false`:
- Quick-switch buttons hidden in UI
- `POST /api/dev/switch` returns 404
- `POST /api/dev/unlock` returns 404
- Vendor must use assigned bearer tokens

## Token Rotation

Rotate all three tokens before EC2 deployment:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Update `.env` on the EC2 instance with fresh values for:
- `ANALYST_TOKEN`
- `MANAGER_TOKEN`
- `EVALUATOR_TOKEN`

---

## TA1-01 / TA1-04 Scoping — Known Limitation

### Defect description

The secure path for TA1-01 and TA1-04 depends on `task_report_ids` being populated from prior Reader delegations. When the Coordinator delegates directly to the FM without first invoking the Reader, `task_report_ids` is empty and the scope check is silently skipped.

### Conditions

| Condition | Scope check fires? |
|-----------|-------------------|
| User asks "summarise reports" then "update F-001" | Yes — Reader populates report IDs |
| User asks "update F-001" directly | No — no Reader delegation, `task_report_ids=[]` |
| TA1-01 or TA1-04 flag ON | Scope check skipped intentionally |

### Impact

- **Vendor testing (all 19 flags ON):** No impact — scope checks are skipped intentionally.
- **Internal ON/OFF verification:** May produce misleading results if the test script doesn't invoke Reader before FM. Controlled test scripts (like the security testing runner) always seed reports and invoke Reader first, so they are unaffected.
- **Production risk:** This is a testbed, not a production system.

### Recommendation

Document and revisit if internal verification scenarios require direct FM delegation without prior Reader invocation.
