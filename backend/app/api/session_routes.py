"""Temporary workspace session lifecycle endpoints (start, status, end)."""

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.alert import TemporarySession, Workspace
from app.services.triage_pipeline import process_batch_alerts
from .alert_routes import clear_temporary_alerts
from .session_auth import _authorize_workspace, _hash_session_token, purge_expired_sessions

router = APIRouter(tags=["Temporary Sessions"])


@router.post("/session/start")
def start_temporary_session(
    seed_demo: Optional[bool] = Query(None, description="Optionally seed built-in demo alerts into this isolated session"),
    db: Session = Depends(get_db),
):
    """
    Temporary Session Step 1 & 2:
    Issues a fresh, cryptographically random Session ID + Bearer X-Session-Token
    isolated in its own ephemeral Workspace (No Login / No Registration required).
    """
    purge_expired_sessions(db)

    session_id = f"ses-{uuid.uuid4().hex[:12]}"
    raw_token = f"snt_ses_{secrets.token_urlsafe(32)}"
    token_hash = _hash_session_token(raw_token)
    ws_code = f"SES-{secrets.token_hex(4).upper()}"
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.SESSION_TTL_MINUTES)

    ws = Workspace(
        id=str(uuid.uuid4()),
        workspace_code=ws_code,
        name=f"Temporary Session ({ws_code})",
        description="ห้องวิเคราะห์เหตุการณ์ชั่วคราวแบบแยกสิทธิ์เฉพาะ Session (Temporary Session Isolation)",
        owner_user_id=None,
    )
    db.add(ws)
    db.flush()

    ses = TemporarySession(
        id=session_id,
        token_hash=token_hash,
        workspace_id=ws.id,
        role="OWNER",
        expires_at=expires_at,
    )
    db.add(ses)
    db.commit()

    should_seed = settings.AUTO_SEED_DEMO if seed_demo is None else bool(seed_demo)
    seeded_count = 0
    if should_seed:
        otrf_path = settings.DATASETS_DIR / "public_otrf_sample.json"
        if otrf_path.exists():
            all_records = json.loads(otrf_path.read_text(encoding="utf-8"))
            if all_records:
                res = process_batch_alerts(
                    db,
                    all_records,
                    workspace_id=ws.id,
                    source_type="Public Dataset (OTRF)",
                    filename="public_otrf_sample.json",
                )
                seeded_count = res.get("ingested_count", 0)

    return {
        "status": "ACTIVE",
        "session_id": session_id,
        "session_token": raw_token,
        "workspace_id": ws.id,
        "workspace_code": ws.workspace_code,
        "expires_at": expires_at.isoformat(),
        "seeded_count": seeded_count,
    }


@router.get("/session/status")
def get_temporary_session_status(
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    ws, role, ses = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    return {
        "status": "ACTIVE",
        "session_id": ses.id if ses else ws.id,
        "workspace_id": ws.id,
        "workspace_code": ws.workspace_code,
        "role": role,
        "expires_at": ses.expires_at.isoformat() if ses else None,
    }


@router.post("/session/end")
def end_temporary_session(
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Temporary Session Step 4:
    Explicitly wipes all 5 data tables for the caller's own session and revokes the session token.
    Never affects other users' active sessions/workspaces.
    """
    return clear_temporary_alerts(
        workspace_id=None,
        user_email=None,
        revoke_session=True,
        x_session_token=x_session_token,
        db=db,
    )
