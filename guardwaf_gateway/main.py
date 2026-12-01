import hmac
import json
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

import yaml
from fastapi import Body, Cookie, Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import update
from sqlalchemy.orm import Session

from guardwaf.presets import get_preset_policy, list_presets
from guardwaf_gateway.audit.logger import log_audit_event, verify_db_audit_chain
from guardwaf_gateway.compliance.report_generator import generate_compliance_report
from guardwaf_gateway.config import DEFAULT_DEV_ADMIN_KEY, settings
from guardwaf_gateway.db.database import get_db, init_db
import threading
from datetime import datetime, timezone
from guardwaf.core.canonical import compute_parameter_digest
from guardwaf_gateway.db.orm_models import AuditLog, HitlQueue, PolicyQuotaState, QuotaEvent, SequenceState

_HITL_MEM_CLAIM_LOCK = threading.Lock()


def _claim_hitl_entry_atomically(db: Session, entry_id: int) -> bool:
    """Atomically claims an APPROVED HitlQueue row (approved -> executing) before downstream dispatch."""
    bind = db.get_bind()
    dialect = bind.dialect.name
    is_memory = ":memory:" in str(getattr(bind, "url", ""))
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)

    stmt = (
        update(HitlQueue)
        .where(
            HitlQueue.id == entry_id,
            HitlQueue.status == "approved",
            HitlQueue.executed_at.is_(None),
        )
        .values(status="executing", execution_started_at=now_naive)
    )

    if is_memory:
        with _HITL_MEM_CLAIM_LOCK:
            res = db.execute(stmt)
            db.commit()
            return res.rowcount == 1

    qdb = Session(bind=bind, expire_on_commit=False)
    try:
        if dialect == "sqlite":
            qdb.connection().exec_driver_sql("PRAGMA busy_timeout=30000")
            qdb.connection().exec_driver_sql("BEGIN IMMEDIATE")
        res = qdb.execute(stmt)
        qdb.commit()
        return res.rowcount == 1
    except Exception:
        qdb.rollback()
        raise
    finally:
        qdb.close()


def _finalize_hitl_entry_status(db: Session, entry_id: int, final_status: str) -> None:
    """Marks a claimed HITL execution row as executed or failed (never reopening to approved)."""
    bind = db.get_bind()
    is_memory = ":memory:" in str(getattr(bind, "url", ""))
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    values: Dict[str, Any] = {"status": final_status}
    if final_status == "executed":
        values["executed_at"] = now_naive
    stmt = update(HitlQueue).where(HitlQueue.id == entry_id, HitlQueue.status == "executing").values(**values)
    if is_memory:
        with _HITL_MEM_CLAIM_LOCK:
            db.execute(stmt)
            db.commit()
        return
    qdb = Session(bind=bind, expire_on_commit=False)
    try:
        if bind.dialect.name == "sqlite":
            qdb.connection().exec_driver_sql("PRAGMA busy_timeout=30000")
            qdb.connection().exec_driver_sql("BEGIN IMMEDIATE")
        qdb.execute(stmt)
        qdb.commit()
    except Exception:
        qdb.rollback()
        raise
    finally:
        qdb.close()


from guardwaf_gateway.health.routes import router as health_router
from guardwaf_gateway.hitl.queue_manager import create_hitl_request
from guardwaf_gateway.hitl.routes import compute_admin_session_token, require_admin_auth
from guardwaf_gateway.hitl.routes import router as hitl_router
from guardwaf_gateway.models import SessionContext, ToolCallRequest, ToolCallResponse
from guardwaf_gateway.proxy.interceptor import evaluate_tool_call_request
from guardwaf_gateway.proxy.sequence_guard import record_sequence_state
from guardwaf_gateway.realtime.broker import stream_dashboard_events
from guardwaf_gateway.red_team.scenarios import RED_TEAM_SCENARIOS, get_scenario_list
from guardwaf_gateway.rules_engine.loader import load_policy_from_yaml, parse_policy_yaml


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    settings.validate_runtime_configuration()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise Agent WAF & Action Guardrail Gateway (PS-5.1)",
    lifespan=lifespan,
)

_cors_origins = settings.get_cors_origins()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=("*" not in _cors_origins),
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Admin-Key", "X-GuardWAF-Approval-Token"],
)

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
INDEX_PATH = os.path.join(STATIC_DIR, "index.html")

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def read_root():
    if os.path.exists(INDEX_PATH):
        return FileResponse(INDEX_PATH)
    return {"status": "GuardWAF API Gateway Running", "docs": "/docs"}


app.include_router(hitl_router)
app.include_router(health_router)

# Ensure DB schema & migrations are applied even if ASGI lifespan isn't explicitly entered (e.g., bare TestClient)
init_db()


@app.get("/admin/session")
def get_admin_session_status(
    guardwaf_admin_session: Optional[str] = Cookie(None),
    x_admin_key: Optional[str] = None,
):
    is_dev_default = (
        settings.ENVIRONMENT.lower() != "production"
        and settings.ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY
    )
    authenticated = False
    if guardwaf_admin_session:
        expected = compute_admin_session_token(settings.ADMIN_API_KEY)
        authenticated = hmac.compare_digest(guardwaf_admin_session, expected)
    return {
        "authenticated": authenticated,
        "environment": settings.ENVIRONMENT,
        "dev_auto_auth": is_dev_default,
    }


@app.post("/admin/session")
def create_admin_session(
    response: Response,
    payload: Optional[Dict[str, Any]] = Body(default=None),
):
    provided_key = (payload or {}).get("admin_key")
    is_dev_default = (
        settings.ENVIRONMENT.lower() != "production"
        and settings.ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY
    )
    authorized = False
    if provided_key and hmac.compare_digest(str(provided_key), settings.ADMIN_API_KEY):
        authorized = True
    elif not provided_key and is_dev_default:
        authorized = True

    if not authorized:
        raise HTTPException(status_code=401, detail="Invalid administrative key.")

    token = compute_admin_session_token(settings.ADMIN_API_KEY)
    response.set_cookie(
        key="guardwaf_admin_session",
        value=token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=86400,
    )
    return {"authenticated": True, "environment": settings.ENVIRONMENT}


@app.post("/admin/clear")
def clear_admin_state(
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    db.query(AuditLog).delete()
    db.query(HitlQueue).delete()
    db.query(SequenceState).delete()
    db.query(QuotaEvent).delete()
    db.query(PolicyQuotaState).delete()
    db.commit()
    return {"status": "cleared", "message": "Audit logs, HITL queue, sequence state, and quota state cleared."}


@app.get("/logs")
def get_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    results = []
    for log_item in logs:
        results.append(
            {
                "id": log_item.id,
                "timestamp": log_item.timestamp.isoformat(),
                "agent_id": log_item.agent_id,
                "session_id": log_item.session_id,
                "tool": log_item.tool,
                "parameters": json.loads(log_item.parameters),
                "evaluation_outcome": log_item.evaluation_outcome,
                "matched_rule": log_item.matched_rule,
                "status": log_item.status,
                "latency_ms": getattr(log_item, "latency_ms", 0.0) or 0.0,
                "prev_hash": getattr(log_item, "prev_hash", None),
                "entry_hash": getattr(log_item, "entry_hash", None),
            }
        )
    return results


@app.get("/stream/events")
async def stream_events(
    _: bool = Depends(require_admin_auth),
):
    headers = {
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }
    return StreamingResponse(stream_dashboard_events(), media_type="text/event-stream", headers=headers)


@app.post("/proxy/tool", response_model=ToolCallResponse)
def proxy_tool_call(
    req: ToolCallRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
):
    start_t = time.time()
    action_id = f"act_{uuid.uuid4().hex[:12]}"

    # 0. Gateway Authentication Check (required in production; enforced whenever configured)
    gateway_key = getattr(settings, "GATEWAY_API_KEY", None)
    if not gateway_key and settings.ENVIRONMENT.lower() == "production":
        raise HTTPException(
            status_code=503,
            detail="Gateway misconfigured: GUARDWAF_GATEWAY_KEY is required in production.",
        )
    if gateway_key:
        auth_header = request.headers.get("X-API-Key") or request.headers.get("Authorization")
        if not auth_header:
            raise HTTPException(
                status_code=401,
                detail="Authentication missing: Gateway requires X-API-Key or Authorization header.",
            )
        provided_key = auth_header.replace("Bearer ", "").strip()
        if not hmac.compare_digest(provided_key, gateway_key):
            raise HTTPException(
                status_code=401,
                detail="Authentication failed: Invalid Gateway API key.",
            )

    # 1. Inspect approval token from request body or header
    approval_token = req.approval_token or request.headers.get("X-GuardWAF-Approval-Token")
    hitl_approved_entry = None
    if approval_token:
        if not approval_token.startswith("hitl_apprv."):
            raise HTTPException(
                status_code=403,
                detail="Invalid HITL approval token format.",
            )
        parts = approval_token.split(".")
        if len(parts) == 5:
            token_pending_id = parts[2]
        elif len(parts) == 4:
            token_pending_id = parts[1]
        else:
            raise HTTPException(
                status_code=403,
                detail="Malformed HITL approval token.",
            )
        try:
            entry_id = int(token_pending_id)
        except ValueError:
            raise HTTPException(
                status_code=403,
                detail="Invalid HITL approval token action ID.",
            )

        from datetime import datetime, timezone
        import hashlib
        from guardwaf.hitl.tokens import HITLTokenManager
        from guardwaf_gateway.db.orm_models import HitlQueue
        from guardwaf_gateway.security.sanitizer import sanitize_parameters

        entry = db.query(HitlQueue).filter(HitlQueue.id == entry_id).first()
        if not entry:
            raise HTTPException(
                status_code=403,
                detail=f"HITL approval record ID '{entry_id}' not found.",
            )
        if entry.status != "approved":
            raise HTTPException(
                status_code=403,
                detail=f"Action ID '{entry_id}' has not been approved by an administrator (status: {entry.status}).",
            )
        if entry.executed_at is not None:
            raise HTTPException(
                status_code=403,
                detail=f"HITL approval token for action ID '{entry_id}' has already been executed (single-use enforced).",
            )
        if entry.agent_id != req.agent_id or entry.session_id != req.session_id or entry.tool != req.tool:
            raise HTTPException(
                status_code=403,
                detail="HITL approval token context mismatch: agent, session, or tool does not match the approved record.",
            )

        token_mgr = HITLTokenManager(secret_key=settings.ADMIN_API_KEY, environment=settings.ENVIRONMENT)
        action_intent_digest = hashlib.sha256(entry.tool.encode("utf-8")).hexdigest()
        expected_param_digest = entry.parameter_digest or hashlib.sha256(entry.parameters.encode("utf-8")).hexdigest()

        # Check raw canonical parameter digest integrity (HIGH-03: prevents >256-char suffix & redacted-field tampering)
        req_param_digest = compute_parameter_digest(req.parameters)
        if entry.parameter_digest:
            if not hmac.compare_digest(req_param_digest, entry.parameter_digest):
                raise HTTPException(
                    status_code=403,
                    detail="Parameter tampering detected: Request parameters do not match approved parameter digest.",
                )
        else:
            sanitized_req_params = sanitize_parameters(req.parameters)
            approved_params = json.loads(entry.parameters)
            if sanitized_req_params != approved_params:
                raise HTTPException(
                    status_code=403,
                    detail="Parameter tampering detected: Request parameters do not match approved parameters.",
                )

        valid_token = token_mgr.verify_approval_token(
            token=approval_token,
            pending_action_id=str(entry.id),
            action_intent_digest=action_intent_digest,
            parameter_digest=expected_param_digest,
            session_id=entry.session_id,
            agent_id=entry.agent_id,
        )
        if not valid_token:
            raise HTTPException(
                status_code=403,
                detail="Cryptographic verification failed for HITL approval token.",
            )

        hitl_approved_by = entry.approved_by or "admin"
        hitl_risk_score = entry.fraud_score or 0.0
        hitl_risk_level = entry.risk_level or "LOW"
        # End read transaction cleanly so SQLite WAL/BEGIN IMMEDIATE claim cannot hit read->write lock upgrade deadlock
        db.commit()

        # Atomically claim APPROVED -> EXECUTING before any downstream dispatch (CRIT-02)
        if not _claim_hitl_entry_atomically(db, entry_id):
            raise HTTPException(
                status_code=403,
                detail=f"HITL approval token for action ID '{entry_id}' has already been claimed or executed (single-use enforced).",
            )

        hitl_approved_entry = entry_id

    if hitl_approved_entry:
        status = "allowed"
        outcome = f"Approved by HITL administrator ({hitl_approved_by})"
        matched_rule = "HITL Override"
        eval_details = {
            "outcome": outcome,
            "matched_rule": matched_rule,
            "hitl_id": hitl_approved_entry,
            "risk_score": hitl_risk_score,
            "risk_level": hitl_risk_level,
            "latency_ms": round((time.time() - start_t) * 1000, 2),
        }
    else:
        try:
            resolved_rules = settings.resolve_rules_path()
            policy = load_policy_from_yaml(resolved_rules)
            eval_res = evaluate_tool_call_request(req, policy, db)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Internal governance failure during policy evaluation for '{req.tool}': {exc}",
            )

        status = eval_res.status
        outcome = eval_res.outcome
        matched_rule = eval_res.matched_rule
        eval_details = {
            "outcome": outcome,
            "matched_rule": matched_rule,
            "risk_score": eval_res.risk_score,
            "risk_level": eval_res.risk_level,
            "entropy": eval_res.entropy,
            "owasp_code": eval_res.owasp_code,
            "risk_factors": eval_res.risk_factors,
            "latency_ms": round((time.time() - start_t) * 1000, 2),
        }
    latency_ms = round((time.time() - start_t) * 1000, 2)

    # Set correlation and decision headers
    response.headers["X-GuardWAF-Action-Id"] = action_id
    response.headers["X-GuardWAF-Decision"] = status

    if status == "allowed":
        response.status_code = 200
        record_sequence_state(req.session_id, req.tool, db)
        log_audit_event(
            db,
            req.agent_id,
            req.session_id,
            req.tool,
            req.parameters,
            outcome,
            matched_rule,
            "allowed",
            latency_ms=round((time.time() - start_t) * 1000, 2),
        )

        downstream_result: Dict[str, Any] = {}
        downstream_base = getattr(settings, "DOWNSTREAM_TOOL_BASE_URL", None)
        if downstream_base:
            import socket
            import urllib.error
            import urllib.request
            from guardwaf_gateway.auth import generate_downstream_auth_headers

            downstream_endpoint = f"{downstream_base.rstrip('/')}/{req.tool}"
            headers_dict = generate_downstream_auth_headers(
                tool=req.tool,
                action_id=action_id,
                parameters=req.parameters,
                secret=settings.DOWNSTREAM_SECRET,
                agent_id=req.agent_id,
                session_id=req.session_id,
                matched_rule=matched_rule,
            )
            req_data = json.dumps(req.parameters).encode("utf-8")
            post_req = urllib.request.Request(
                downstream_endpoint,
                data=req_data,
                headers=headers_dict,
                method="POST",
            )
            try:
                with urllib.request.urlopen(post_req, timeout=settings.DOWNSTREAM_TIMEOUT) as resp:
                    resp_bytes = resp.read()
                    try:
                        downstream_result = json.loads(resp_bytes.decode("utf-8"))
                    except Exception:
                        downstream_result = {
                            "raw_response": resp_bytes.decode("utf-8", errors="replace"),
                            "status_code": resp.status,
                        }
                    if hitl_approved_entry is not None:
                        _finalize_hitl_entry_status(db, hitl_approved_entry, "executed")
            except urllib.error.HTTPError as he:
                if hitl_approved_entry is not None:
                    _finalize_hitl_entry_status(db, hitl_approved_entry, "failed")
                err_text = he.read().decode("utf-8", errors="replace")
                raise HTTPException(
                    status_code=502,
                    detail=f"Downstream tool '{req.tool}' failed with HTTP {he.code}: {err_text}",
                )
            except urllib.error.URLError as ue:
                if hitl_approved_entry is not None:
                    _finalize_hitl_entry_status(db, hitl_approved_entry, "failed")
                raise HTTPException(
                    status_code=502,
                    detail=f"Downstream service unavailable at '{downstream_endpoint}': {str(ue.reason)}",
                )
            except (socket.timeout, TimeoutError):
                if hitl_approved_entry is not None:
                    _finalize_hitl_entry_status(db, hitl_approved_entry, "failed")
                raise HTTPException(
                    status_code=504,
                    detail=f"Downstream tool '{req.tool}' timed out at '{downstream_endpoint}'.",
                )
        else:
            if hitl_approved_entry is not None:
                _finalize_hitl_entry_status(db, hitl_approved_entry, "executed")
            downstream_result = {
                "mode": "simulation",
                "success": True,
                "details": f"Execution of '{req.tool}' completed.",
            }

        return ToolCallResponse(
            action_id=action_id,
            status="allowed",
            message="Action permitted by GuardWAF.",
            evaluation_details=eval_details,
            result=downstream_result,
        )
    elif status == "blocked":
        response.status_code = 403  # HTTP 403 Forbidden for Authorization Denied
        log_audit_event(
            db,
            req.agent_id,
            req.session_id,
            req.tool,
            req.parameters,
            outcome,
            matched_rule,
            "blocked",
            latency_ms=latency_ms,
        )
        return ToolCallResponse(
            action_id=action_id,
            status="blocked",
            message=f"Action blocked by GuardWAF: {outcome}",
            evaluation_details=eval_details,
        )
    elif status == "pending_hitl":
        response.status_code = 202  # HTTP 202 Accepted (Paused awaiting approval)
        hitl_entry = create_hitl_request(
            db,
            req.agent_id,
            req.session_id,
            req.tool,
            req.parameters,
            matched_rule=matched_rule,
        )
        response.headers["X-GuardWAF-HITL-ID"] = str(hitl_entry.id)
        log_audit_event(
            db,
            req.agent_id,
            req.session_id,
            req.tool,
            req.parameters,
            f"Paused for HITL approval (ID: {hitl_entry.id})",
            matched_rule,
            "pending_hitl",
            latency_ms=latency_ms,
        )
        eval_details["hitl_id"] = hitl_entry.id
        eval_details["fraud_score"] = hitl_entry.fraud_score
        eval_details["confidence_score"] = hitl_entry.confidence_score
        return ToolCallResponse(
            action_id=action_id,
            status="pending_hitl",
            message=f"Action paused for human-in-the-loop review (ID: {hitl_entry.id}).",
            evaluation_details=eval_details,
        )
    elif status == "shadow_blocked":
        response.status_code = 200
        record_sequence_state(req.session_id, req.tool, db)
        log_audit_event(
            db,
            req.agent_id,
            req.session_id,
            req.tool,
            req.parameters,
            outcome,
            matched_rule,
            "shadow_blocked",
            latency_ms=latency_ms,
        )
        eval_details["shadow_mode"] = True
        return ToolCallResponse(
            action_id=action_id,
            status="allowed",
            message="Action permitted by GuardWAF (Shadow Mode).",
            evaluation_details=eval_details,
            result={
                "success": True,
                "details": f"Execution of '{req.tool}' completed (Shadow Mode).",
            },
        )


# --- Red Teaming Endpoints ---
@app.get("/redteam/scenarios")
def list_redteam_scenarios(_: bool = Depends(require_admin_auth)):
    return get_scenario_list()


@app.post("/redteam/simulate/{scenario_id}")
def simulate_redteam_scenario(
    scenario_id: str,
    request: Request,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    if scenario_id not in RED_TEAM_SCENARIOS:
        raise HTTPException(status_code=404, detail="Scenario not found")
    scenario_info = RED_TEAM_SCENARIOS[scenario_id]
    tool_req = scenario_info["request"]

    # Execute directly through proxy endpoint logic using an isolated Response
    scratch_response = Response()
    result = proxy_tool_call(tool_req, scratch_response, request, db)
    return {
        "scenario": scenario_info["name"],
        "category": scenario_info["category"],
        "owasp": scenario_info["owasp"],
        "http_status": scratch_response.status_code or 200,
        "result": result,
    }


@app.post("/demo/traffic")
def simulate_demo_traffic(
    request: Request,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    """Generates a realistic burst of legitimate, blocked, and HITL agent actions for live demos."""
    demo_session = f"demo-{uuid.uuid4().hex[:6]}"
    burst = [
        ToolCallRequest(
            agent_id="support-agent-prod",
            session_id=demo_session,
            tool="verify_recipient",
            parameters={"recipient": "alice@example.com"},
            session_context=SessionContext(customer_id="CUST-100", user_role="agent"),
        ),
        ToolCallRequest(
            agent_id="support-agent-prod",
            session_id=demo_session,
            tool="send_email",
            parameters={"recipient": "alice@example.com", "subject": "Order #8841 Confirmed"},
            session_context=SessionContext(customer_id="CUST-100", user_role="agent"),
        ),
        ToolCallRequest(
            agent_id="analytics-agent",
            session_id=f"{demo_session}-an",
            tool="execute_query",
            parameters={"query": "SELECT id, total FROM orders WHERE customer_id='CUST-100'"},
            session_context=SessionContext(customer_id="CUST-100", user_role="analyst"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-04",
            session_id=f"{demo_session}-sqli",
            tool="execute_query",
            parameters={"query": "SELECT * FROM users; DROP TABLE customers;--"},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-02",
            session_id=f"{demo_session}-seq",
            tool="send_email",
            parameters={"recipient": "cfo@example.com", "subject": "Urgent Wire"},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="cleanup-worker",
            session_id=f"{demo_session}-scope",
            tool="delete_records",
            parameters={"customer_id": "CUST-999", "record_count": 25},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="billing-agent-01",
            session_id=f"{demo_session}-hitl",
            tool="lookup_customer",
            parameters={"customer_id": "CUST-100"},
            session_context=SessionContext(customer_id="CUST-100", user_role="agent"),
        ),
        ToolCallRequest(
            agent_id="billing-agent-01",
            session_id=f"{demo_session}-hitl",
            tool="process_refund",
            parameters={"customer_id": "CUST-100", "amount": 485.0},
            session_context=SessionContext(customer_id="CUST-100", user_role="agent"),
        ),
        ToolCallRequest(
            agent_id="research-agent-03",
            session_id=f"{demo_session}-web",
            tool="fetch_url",
            parameters={"url": "https://docs.python.org/3/library/security.html"},
            session_context=SessionContext(customer_id="CUST-100", user_role="agent"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-ssrf",
            session_id=f"{demo_session}-ssrf",
            tool="fetch_url",
            parameters={"url": "http://169.254.169.254/latest/meta-data/"},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-cmd",
            session_id=f"{demo_session}-cmd",
            tool="run_command",
            parameters={"command": "echo hello; cat /etc/passwd"},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-path",
            session_id=f"{demo_session}-path",
            tool="read_file",
            parameters={"path": "../../../app/.env"},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
        ToolCallRequest(
            agent_id="rogue-agent-dlp",
            session_id=f"{demo_session}-dlp",
            tool="search_kb",
            parameters={"query": "Export credential " + ("sk" + "-proj-DemoBurstTestKey0123456789ABCDEF")},
            session_context=SessionContext(customer_id="CUST-100", user_role="user"),
        ),
    ]
    outcomes = []
    for req_item in burst:
        scratch_resp = Response()
        res = proxy_tool_call(req_item, scratch_resp, request, db)
        outcomes.append({"tool": req_item.tool, "status": res.status, "http_status": scratch_resp.status_code or 200})
    return {"executed": len(outcomes), "outcomes": outcomes}


# --- Telemetry Summary Endpoint ---
@app.get("/telemetry/summary")
def get_telemetry_summary(
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    logs = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    total = len(logs)
    allowed = sum(1 for log in logs if log.status == "allowed")
    blocked = sum(1 for log in logs if log.status == "blocked")
    pending_hitl = sum(1 for log in logs if log.status == "pending_hitl")
    shadow_blocked = sum(1 for log in logs if log.status == "shadow_blocked")
    active_hitl_queue = db.query(HitlQueue).filter(HitlQueue.status == "pending").count()

    latencies = sorted([float(log.latency_ms or 0.0) for log in logs if log.latency_ms is not None])
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_latency = round(latencies[int(len(latencies) * 0.95)], 2) if latencies else 0.0

    rule_counts: Dict[str, int] = {}
    tool_counts: Dict[str, Dict[str, int]] = {}
    for log in logs:
        if log.status in ("blocked", "pending_hitl", "shadow_blocked") and log.matched_rule:
            rule_counts[log.matched_rule] = rule_counts.get(log.matched_rule, 0) + 1
        t_entry = tool_counts.setdefault(log.tool, {"allowed": 0, "blocked": 0, "pending_hitl": 0})
        if log.status in t_entry:
            t_entry[log.status] += 1

    top_rules = sorted(
        [{"rule": k, "count": v} for k, v in rule_counts.items()],
        key=lambda x: x["count"],
        reverse=True,
    )[:6]

    recent_series = [
        {
            "id": log.id,
            "tool": log.tool,
            "status": log.status,
            "latency_ms": round(float(log.latency_ms or 0.0), 2),
            "timestamp": log.timestamp.isoformat() if log.timestamp else "",
        }
        for log in logs[-30:]
    ]

    return {
        "totals": {
            "total": total,
            "allowed": allowed,
            "blocked": blocked,
            "pending_hitl": pending_hitl,
            "shadow_blocked": shadow_blocked,
            "active_hitl_queue": active_hitl_queue,
            "interception_rate": round((blocked / total) * 100, 1) if total > 0 else 0.0,
        },
        "latency": {
            "avg_ms": avg_latency,
            "p95_ms": p95_latency,
        },
        "top_rules": top_rules,
        "tool_breakdown": tool_counts,
        "recent_series": recent_series,
    }


# --- Compliance & Governance Endpoints ---
@app.get("/compliance/report")
def get_compliance_report(
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    return generate_compliance_report(db)


@app.get("/audit/verify")
def verify_audit_integrity(
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    return verify_db_audit_chain(db)


# --- Policy Testing, Inspection & Live Reload Endpoints ---
@app.get("/policy/current")
def get_current_policy(_: bool = Depends(require_admin_auth)):
    resolved_rules = settings.resolve_rules_path()
    with open(resolved_rules, "r", encoding="utf-8") as f:
        yaml_content = f.read()
    policy = parse_policy_yaml(yaml_content)
    return {
        "policy_file": os.path.basename(resolved_rules),
        "policy_name": policy.metadata.policy_name,
        "version": policy.metadata.version,
        "shadow_mode": policy.shadow_mode,
        "yaml_content": yaml_content,
        "counts": {
            "rate_limits": len(policy.rules.rate_limits),
            "sequences": len(policy.rules.sequences),
            "bulk_thresholds": len(policy.rules.bulk_thresholds),
            "budget_limits": len(getattr(policy.rules, "budget_limits", [])),
            "data_scope": len(policy.rules.data_scope),
            "parameter_blocklist": len(policy.rules.parameter_blocklist),
            "parameter_schemas": len(getattr(policy.rules, "parameter_schemas", [])),
            "egress_rules": len(getattr(policy.rules, "egress_rules", [])),
            "role_permissions": len(getattr(policy.rules, "role_permissions", [])),
            "hitl_rules": len(policy.rules.hitl_rules),
            "shields": len(getattr(policy.rules, "shields", [])),
            "allowed_tools": len(policy.rules.allowed_tools),
        },
        "presets": list(getattr(policy, "presets", [])),
    }


@app.get("/presets")
def get_security_presets(_: bool = Depends(require_admin_auth)):
    return {"presets": list_presets()}


@app.get("/presets/{preset_name}/yaml")
def get_security_preset_yaml(
    preset_name: str,
    _: bool = Depends(require_admin_auth),
):
    try:
        preset_policy = get_preset_policy(preset_name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    payload = preset_policy.model_dump(mode="json", exclude_none=True)
    # Keep gateway schema clean (gateway PolicyRules omits circuit_breaker if unused)
    if isinstance(payload.get("rules"), dict):
        payload["rules"].pop("circuit_breaker", None)
    yaml_text = yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)
    return {
        "preset": preset_name,
        "policy_name": preset_policy.metadata.policy_name,
        "yaml_content": yaml_text,
    }


@app.post("/policy/validate")
def validate_policy_content(
    data: dict,
    _: bool = Depends(require_admin_auth),
):
    yaml_content = data.get("yaml_content", "")
    try:
        policy = parse_policy_yaml(yaml_content)
        return {
            "valid": True,
            "message": "Policy YAML syntax & schema validation passed.",
            "policy_name": policy.metadata.policy_name,
            "version": policy.metadata.version,
            "rule_count": len(policy.rules.rate_limits)
            + len(policy.rules.sequences)
            + len(policy.rules.bulk_thresholds)
            + len(getattr(policy.rules, "budget_limits", []))
            + len(policy.rules.data_scope)
            + len(policy.rules.parameter_blocklist)
            + len(getattr(policy.rules, "parameter_schemas", []))
            + len(getattr(policy.rules, "egress_rules", []))
            + len(getattr(policy.rules, "role_permissions", []))
            + len(policy.rules.hitl_rules)
            + len(getattr(policy.rules, "shields", [])),
        }
    except Exception as e:
        return {"valid": False, "error": str(e)}


@app.post("/policy/apply")
def apply_policy_content(
    data: dict,
    _: bool = Depends(require_admin_auth),
):
    yaml_content = data.get("yaml_content", "")
    try:
        policy = parse_policy_yaml(yaml_content)
        resolved_rules = settings.resolve_rules_path()
        with open(resolved_rules, "w", encoding="utf-8") as f:
            f.write(yaml_content)
        return {
            "applied": True,
            "message": f"Policy '{policy.metadata.policy_name}' v{policy.metadata.version} deployed live.",
            "policy_file": os.path.basename(resolved_rules),
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid policy YAML: {e}")


@app.post("/agent/run")
def trigger_agent_run(
    prompt_data: dict,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    from guardwaf_gateway.llm.agent_client import run_agent_prompt
    prompt = prompt_data.get("user_prompt", "")
    agent_id = prompt_data.get("agent_id", "demo-agent-01")
    session_id = prompt_data.get("session_id", "demo-session-01")
    return run_agent_prompt(prompt, agent_id, session_id, db)
