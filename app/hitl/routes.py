import os
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.hitl.queue_manager import get_pending_hitl_requests, process_hitl_decision
from app.models import HITLDecision

router = APIRouter(prefix="/hitl", tags=["Human in the Loop"])

ADMIN_KEY = os.getenv("GUARDWAF_ADMIN_KEY", "guardwaf_admin_secret_key_v2")


def require_admin_auth(
    authorization: Optional[str] = Header(None),
    x_admin_key: Optional[str] = Header(None),
):
    if x_admin_key and x_admin_key == ADMIN_KEY:
        return True
    if authorization and (authorization.startswith("Bearer ") or authorization == ADMIN_KEY):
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
    return {
        "status": "success",
        "message": f"HITL request {request_id} marked as {res.status}",
    }
