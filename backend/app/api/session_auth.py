"""Session authentication, token hashing, expiration cleanup, and workspace RBAC helpers."""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.alert import (
    TemporarySession,
    User,
    Workspace,
    WorkspaceMember,
)
from app.services.triage_pipeline import (
    DEFAULT_WORKSPACE_ID,
    ensure_default_workspaces,
)


def _get_or_create_user_by_email(
    db: Session,
    email: str,
    display_name: Optional[str] = None,
) -> User:
    clean_email = email.strip().lower()
    user = db.query(User).filter(User.email == clean_email).first()
    if not user:
        default_name = (display_name or "").strip() or clean_email.split("@")[0].capitalize()
        user = User(
            id=str(uuid.uuid4()),
            email=clean_email,
            display_name=default_name,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    elif display_name and display_name.strip():
        user.display_name = display_name.strip()
        db.commit()
        db.refresh(user)
    return user


def _resolve_workspace(db: Session, workspace_id: Optional[str]) -> Workspace:
    """
    Rule: Every API that reads or modifies data must verify the Workspace ID
    and filter data by that ID to prevent cross-workspace leakage.
    """
    ensure_default_workspaces(db)
    target_id = (workspace_id or DEFAULT_WORKSPACE_ID).strip()
    ws = (
        db.query(Workspace)
        .filter((Workspace.id == target_id) | (Workspace.workspace_code == target_id))
        .first()
    )
    if not ws:
        raise HTTPException(
            status_code=404,
            detail=f"ไม่พบ Workspace ID '{target_id}' ในระบบ (Workspace not found)",
        )
    return ws


def _check_member_role(
    db: Session,
    ws: Workspace,
    user_email: Optional[str],
    allowed_roles: Tuple[str, ...] = ("OWNER", "ANALYST", "VIEWER"),
    require_identity: bool = False,
) -> str:
    """
    Verifies the user's membership and role inside the target Workspace.
    When STRICT_RBAC=True or require_identity=True, anonymous callers without user_email
    are rejected (403) instead of failing open to OWNER.
    """
    if not user_email or not user_email.strip():
        if settings.STRICT_RBAC or require_identity:
            raise HTTPException(
                status_code=403,
                detail="ต้องระบุตัวตนสมาชิก (user_email) ที่ได้รับอนุญาตใน Workspace ก่อนเข้าถึงข้อมูล",
            )
        return "OWNER"

    clean_email = user_email.strip().lower()
    user = db.query(User).filter(User.email == clean_email).first()
    if not user:
        raise HTTPException(
            status_code=403,
            detail=f"ผู้ใช้ '{clean_email}' ไม่ได้เป็นสมาชิกของห้อง {ws.name} ({ws.workspace_code})",
        )

    mem = (
        db.query(WorkspaceMember)
        .filter(
            WorkspaceMember.workspace_id == ws.id,
            WorkspaceMember.user_id == user.id,
        )
        .first()
    )
    if not mem:
        raise HTTPException(
            status_code=403,
            detail=f"ถูกปฏิเสธการเข้าถึง: บัญชี '{clean_email}' ไม่ได้เป็นสมาชิกในห้อง {ws.name} ({ws.workspace_code})",
        )
    if mem.status != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail=f"สิทธิ์ของ '{clean_email}' ในห้องนี้ถูกระงับชั่วคราว (SUSPENDED)",
        )
    if mem.role not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail=f"สิทธิ์ไม่เพียงพอ: บทบาทของคุณคือ '{mem.role}' แต่การดำเนินการนี้ต้องการสิทธิ์ {', '.join(allowed_roles)}",
        )
    return mem.role


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def purge_expired_sessions(db: Session) -> int:
    """
    Removes expired TemporarySession records and deletes their isolated ephemeral
    Workspaces (cascading to alerts, analyses, reviews, audit_logs, import_history).
    """
    now = datetime.now(timezone.utc)
    expired = (
        db.query(TemporarySession)
        .filter(TemporarySession.expires_at < now)
        .all()
    )
    if not expired:
        return 0

    ws_ids = [s.workspace_id for s in expired]
    for ses in expired:
        db.delete(ses)
    db.flush()

    ephemeral_workspaces = (
        db.query(Workspace)
        .filter(
            Workspace.id.in_(ws_ids),
            Workspace.workspace_code.like("SES-%"),
        )
        .all()
    )
    for ws in ephemeral_workspaces:
        db.delete(ws)
    db.commit()
    return len(expired)


def _authorize_workspace(
    db: Session,
    x_session_token: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user_email: Optional[str] = None,
    allowed_roles: Tuple[str, ...] = ("OWNER", "ANALYST", "VIEWER"),
) -> Tuple[Workspace, str, Optional[TemporarySession]]:
    """
    Unified Zero-Trust Workspace Authorization:
    1. Primary (Temporary Session Architecture): Validates cryptographic X-Session-Token,
       verifies expiration, and binds all data strictly to session.workspace_id.
    2. Legacy unit-test mode (ALLOW_LEGACY_EMAIL_RBAC=True only): Allows legacy multi-member
       workspace RBAC checks during unit tests; disabled by default in production/runtime so
       arbitrary user_email strings can never spoof identities or impersonate members.
    """
    if x_session_token and x_session_token.strip():
        token_hash = _hash_session_token(x_session_token)
        ses = (
            db.query(TemporarySession)
            .filter(TemporarySession.token_hash == token_hash)
            .first()
        )
        if not ses:
            raise HTTPException(
                status_code=401,
                detail="Session Token ไม่ถูกต้องหรือถูกสิ้นสุด Session แล้ว (Invalid or revoked session token)",
            )
        now = datetime.now(timezone.utc)
        exp = ses.expires_at if ses.expires_at.tzinfo else ses.expires_at.replace(tzinfo=timezone.utc)
        if exp < now:
            ws_to_drop = (
                db.query(Workspace)
                .filter(Workspace.id == ses.workspace_id, Workspace.workspace_code.like("SES-%"))
                .first()
            )
            db.delete(ses)
            if ws_to_drop:
                db.delete(ws_to_drop)
            db.commit()
            raise HTTPException(
                status_code=401,
                detail="Session หมดอายุแล้ว กรุณาเริ่ม Session ใหม่ (Temporary session expired)",
            )

        ws = db.query(Workspace).filter(Workspace.id == ses.workspace_id).first()
        if not ws:
            raise HTTPException(status_code=401, detail="ไม่พบ Workspace ของ Session ปัจจุบัน")

        if workspace_id and workspace_id.strip():
            req_id = workspace_id.strip()
            if req_id not in (ws.id, ws.workspace_code):
                raise HTTPException(
                    status_code=403,
                    detail="ถูกปฏิเสธการเข้าถึง: Session Token นี้ไม่มีสิทธิ์เข้าถึง Workspace อื่น",
                )

        if ses.role not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"สิทธิ์ไม่เพียงพอสำหรับ Session นี้ ({ses.role})",
            )

        ses.last_seen_at = now
        return ws, ses.role, ses

    if not settings.ALLOW_LEGACY_EMAIL_RBAC:
        raise HTTPException(
            status_code=401,
            detail="ต้องส่ง Header X-Session-Token ที่ถูกต้องเพื่อเข้าใช้งาน (ไม่อนุญาต Anonymous หรือการอ้างอีเมลโดยไม่มี Token)",
        )

    ws = _resolve_workspace(db, workspace_id)
    role = _check_member_role(db, ws, user_email, allowed_roles=allowed_roles)
    return ws, role, None
