import hashlib
import hmac
import os
from typing import Optional

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from guardwaf_gateway.config import settings
from guardwaf_gateway.db.database import get_db
from guardwaf_gateway.hitl.queue_manager import get_pending_hitl_requests, process_hitl_decision
from guardwaf_gateway.models import HITLDecision

router = APIRouter(prefix="/hitl", tags=["Human in the Loop"])


def compute_admin_session_token(admin_key: str) -> str:
    return hmac.new(
        admin_key.encode("utf-8"),
        b"guardwaf_admin_session_v1",
        hashlib.sha256,
    ).hexdigest()


def require_admin_auth(
    authorization: Optional[str] = Header(None),
    x_admin_key: Optional[str] = Header(None),
    guardwaf_admin_session: Optional[str] = Cookie(None),
):
    admin_key = settings.ADMIN_API_KEY
    if x_admin_key and hmac.compare_digest(x_admin_key, admin_key):
        return True
    if authorization:
        token = authorization.replace("Bearer ", "").strip()
        if hmac.compare_digest(token, admin_key):
            return True
    if guardwaf_admin_session:
        expected_cookie = compute_admin_session_token(admin_key)
        if hmac.compare_digest(guardwaf_admin_session, expected_cookie):
            return True
    raise HTTPException(status_code=401, detail="Unauthorized: Administrative credentials required.")


@router.get("/pending")
@router.get("/queue")
def list_pending(
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    return get_pending_hitl_requests(db)


@router.post("/decide/{request_id}")
def decide_request(
    request_id: int,
    decision: HITLDecision,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin_auth),
):
    if decision.decision not in ["approve", "reject"]:
        raise HTTPException(status_code=400, detail="Decision must be 'approve' or 'reject'")
    res = process_hitl_decision(db, request_id, decision.decision, decision.reason)
    if not res:
        raise HTTPException(status_code=404, detail="HITL request not found")
    resp_data = {
        "status": "success",
        "message": f"HITL request {request_id} marked as {res.status}",
    }
    if res.approval_token:
        resp_data["approval_token"] = res.approval_token
    return resp_data
