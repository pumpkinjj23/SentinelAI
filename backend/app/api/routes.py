import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, Union
from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db
from app.models.alert import (
    AlertAnalysis,
    AnalystReviewRecord,
    AuditLog,
    ImportHistory,
    SecurityAlert,
    TemporarySession,
    User,
    Workspace,
    WorkspaceInvitation,
    WorkspaceMember,
)
from app.models.schemas import (
    AnalystDecisionRequest,
    AuditLogSchema,
    EvidenceImageUploadRequest,
    ImportHistorySchema,
    IngestResponseSchema,
    PasswordlessAccessRequest,
    SecurityAlertSchema,
    UserSchema,
    WorkspaceCreateRequest,
    WorkspaceInvitationAcceptRequest,
    WorkspaceInvitationCreateRequest,
    WorkspaceInvitationSchema,
    WorkspaceMemberSchema,
    WorkspaceMemberUpdateRequest,
    WorkspaceSchema,
)
from app.ai_engine.analyzer import format_ai_mode_label, is_live_llm_provider, probe_ai_provider
from app.services.ioc_enrichment import enrich_alert_iocs
from app.mitre_mapping.mapper import map_alert_to_mitre
from app.rule_engine.evaluator import evaluate_alert_risk
from app.services.normalizer import AlertValidationError, normalize_alert_payload, parse_csv_content
from app.services.triage_pipeline import (
    DEFAULT_OWNER_EMAIL,
    DEFAULT_WORKSPACE_ID,
    ensure_default_workspaces,
    process_and_store_alert,
    process_batch_alerts,
)

router = APIRouter(prefix="/api", tags=["SentinelAI API"])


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
        all_records: List[Dict[str, Any]] = []
        wazuh_path = settings.DATASETS_DIR / "sample_wazuh_alerts.json"
        csv_path = settings.DATASETS_DIR / "sample_security_logs.csv"
        if wazuh_path.exists():
            all_records.extend(json.loads(wazuh_path.read_text(encoding="utf-8")))
        if csv_path.exists():
            all_records.extend(parse_csv_content(csv_path.read_bytes()))
        if all_records:
            res = process_batch_alerts(
                db,
                all_records,
                workspace_id=ws.id,
                source_type="Standard Dataset",
                filename="sample_wazuh_alerts.json + sample_security_logs.csv",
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


@router.post("/access/verify-email")
def verify_passwordless_email(
    payload: PasswordlessAccessRequest,
    db: Session = Depends(get_db),
):
    """
    Disabled for security: Unverified email assertions cannot prove email ownership
    or grant access to another user's Workspace. Use POST /api/session/start instead.
    """
    raise HTTPException(
        status_code=403,
        detail="ปิดใช้งานการยืนยันด้วยอีเมลที่ไม่มีระบบพิสูจน์ตัวตน — ระบบใช้ Temporary Session Token (/api/session/start) แทน",
    )


@router.get("/users", response_model=List[UserSchema])
def list_known_users(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified OWNER email required"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Returns members belonging to the authorized caller's Workspace only.
    Blocks anonymous and unauthenticated callers to prevent email enumeration.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER",),
    )
    if not x_session_token and (not user_email or not user_email.strip()):
        raise HTTPException(status_code=403, detail="ต้องระบุตัวตน OWNER เพื่อดูรายชื่อสมาชิก")
    member_user_ids = [
        m.user_id
        for m in db.query(WorkspaceMember).filter(WorkspaceMember.workspace_id == ws.id).all()
    ]
    if not member_user_ids:
        return []
    return (
        db.query(User)
        .filter(User.id.in_(member_user_ids))
        .order_by(User.created_at.asc())
        .all()
    )


@router.get("/workspaces", response_model=List[WorkspaceSchema])
def list_workspaces(
    user_email: Optional[str] = Query(None, description="Current verified user email"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Lists only the caller's authorized Temporary Session Workspace (when X-Session-Token is used),
    or membership-scoped workspaces in legacy unit-test mode.
    """
    if x_session_token or not settings.ALLOW_LEGACY_EMAIL_RBAC:
        ws, role, _ = _authorize_workspace(
            db,
            x_session_token=x_session_token,
            user_email=user_email,
            allowed_roles=("OWNER", "ANALYST", "VIEWER"),
        )
        total_cnt = db.query(SecurityAlert).filter(SecurityAlert.workspace_id == ws.id).count()
        pending_cnt = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.workspace_id == ws.id, SecurityAlert.status == "PENDING_REVIEW")
            .count()
        )
        return [
            {
                "id": ws.id,
                "workspace_code": ws.workspace_code,
                "name": ws.name,
                "description": ws.description or "",
                "owner_email": "temporary-session@sentinelai.local",
                "owner_name": "Temporary Session Operator",
                "current_user_role": role,
                "members_count": 1,
                "pending_invites_count": 0,
                "alerts_count": total_cnt,
                "pending_count": pending_cnt,
                "created_at": ws.created_at,
                "updated_at": ws.updated_at,
            }
        ]

    ensure_default_workspaces(db)
    workspaces = db.query(Workspace).order_by(Workspace.created_at.asc()).all()
    clean_email = (user_email or DEFAULT_OWNER_EMAIL).strip().lower()
    active_user = db.query(User).filter(User.email == clean_email).first()

    out: List[Dict[str, Any]] = []
    for ws in workspaces:
        total_cnt = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.workspace_id == ws.id)
            .count()
        )
        pending_cnt = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.workspace_id == ws.id,
                SecurityAlert.status == "PENDING_REVIEW",
            )
            .count()
        )
        members_cnt = (
            db.query(WorkspaceMember)
            .filter(WorkspaceMember.workspace_id == ws.id)
            .count()
        )
        invites_cnt = (
            db.query(WorkspaceInvitation)
            .filter(
                WorkspaceInvitation.workspace_id == ws.id,
                WorkspaceInvitation.status == "PENDING",
            )
            .count()
        )
        owner_user = (
            db.query(User).filter(User.id == ws.owner_user_id).first()
            if ws.owner_user_id
            else None
        )
        user_role = "NOT_MEMBER"
        if active_user:
            mem = (
                db.query(WorkspaceMember)
                .filter(
                    WorkspaceMember.workspace_id == ws.id,
                    WorkspaceMember.user_id == active_user.id,
                )
                .first()
            )
            if mem:
                user_role = mem.role

        is_member = user_role != "NOT_MEMBER"
        out.append(
            {
                "id": ws.id if is_member else ws.workspace_code,
                "workspace_code": ws.workspace_code,
                "name": ws.name,
                "description": (ws.description or "")
                if is_member
                else "ห้องทำงานส่วนตัว (จำกัดการเข้าถึงเฉพาะสมาชิกที่ได้รับเชิญเท่านั้น)",
                "owner_email": (owner_user.email if owner_user else DEFAULT_OWNER_EMAIL)
                if is_member
                else "ไม่เปิดเผย (Private Room)",
                "owner_name": (owner_user.display_name if owner_user else "Somchai (Workspace Owner)")
                if is_member
                else "จำกัดเฉพาะสมาชิก",
                "current_user_role": user_role,
                "members_count": members_cnt if is_member else 0,
                "pending_invites_count": invites_cnt if is_member else 0,
                "alerts_count": total_cnt if is_member else 0,
                "pending_count": pending_cnt if is_member else 0,
                "created_at": ws.created_at,
                "updated_at": ws.updated_at,
            }
        )
    return out


@router.post("/workspaces", response_model=WorkspaceSchema)
def create_workspace(
    payload: WorkspaceCreateRequest,
    db: Session = Depends(get_db),
):
    """
    Page 2: Creates a new isolated Workspace and assigns the creator as OWNER.
    """
    ensure_default_workspaces(db)
    owner = _get_or_create_user_by_email(
        db,
        payload.owner_email or DEFAULT_OWNER_EMAIL,
        payload.owner_name,
    )

    count = db.query(Workspace).count()
    next_code = f"SNT-WS-{count + 1:03d}"
    while db.query(Workspace).filter(Workspace.workspace_code == next_code).first():
        count += 1
        next_code = f"SNT-WS-{count + 1:03d}"

    new_ws = Workspace(
        id=str(uuid.uuid4()),
        workspace_code=next_code,
        name=payload.name.strip(),
        description=(payload.description or "").strip()
        or "พื้นที่ทำงานของทีม SOC สำหรับวิเคราะห์และจัดการ Security Alerts ร่วมกัน",
        owner_user_id=owner.id,
    )
    db.add(new_ws)
    db.flush()

    db.add(
        WorkspaceMember(
            workspace_id=new_ws.id,
            user_id=owner.id,
            role="OWNER",
            status="ACTIVE",
        )
    )

    audit_entry = AuditLog(
        workspace_id=new_ws.id,
        alert_id=None,
        alert_code=new_ws.workspace_code,
        analyst_name=f"{owner.display_name} ({owner.email})",
        action="CREATE_WORKSPACE",
        previous_status="NONE",
        new_status="OWNER",
        comment=f"สร้างห้อง Workspace ใหม่ '{new_ws.name}' ({new_ws.workspace_code}) และกำหนดเจ้าของห้องเป็น {owner.email}",
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(new_ws)

    return {
        "id": new_ws.id,
        "workspace_code": new_ws.workspace_code,
        "name": new_ws.name,
        "description": new_ws.description or "",
        "owner_email": owner.email,
        "owner_name": owner.display_name,
        "current_user_role": "OWNER",
        "members_count": 1,
        "pending_invites_count": 0,
        "alerts_count": 0,
        "pending_count": 0,
        "created_at": new_ws.created_at,
        "updated_at": new_ws.updated_at,
    }


@router.delete("/workspaces/{workspace_id}")
def delete_workspace(
    workspace_id: str,
    user_email: Optional[str] = Query(None, description="Email of caller (must be OWNER)"),
    db: Session = Depends(get_db),
):
    """
    Page 2: Deletes a Workspace (restricted to Workspace OWNER).
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER",))

    total_ws = db.query(Workspace).count()
    if total_ws <= 1:
        raise HTTPException(
            status_code=400,
            detail="ไม่สามารถลบ Workspace สุดท้ายของระบบได้ (ต้องมีอย่างน้อย 1 Workspace)",
        )

    code = ws.workspace_code
    name = ws.name
    db.delete(ws)
    db.commit()
    return {
        "status": "DELETED",
        "workspace_code": code,
        "name": name,
    }


@router.get("/workspaces/{workspace_id}/members", response_model=List[WorkspaceMemberSchema])
def list_workspace_members(
    workspace_id: str,
    user_email: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """
    Page 8: Member Management — Lists all members and their roles (OWNER / ANALYST / VIEWER) in the workspace.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER", "ANALYST", "VIEWER"))

    members = (
        db.query(WorkspaceMember)
        .filter(WorkspaceMember.workspace_id == ws.id)
        .order_by(WorkspaceMember.joined_at.asc())
        .all()
    )
    result: List[Dict[str, Any]] = []
    for m in members:
        u = db.query(User).filter(User.id == m.user_id).first()
        if u:
            result.append(
                {
                    "id": m.id,
                    "workspace_id": ws.id,
                    "user_id": u.id,
                    "email": u.email,
                    "display_name": u.display_name,
                    "role": m.role,
                    "status": m.status,
                    "joined_at": m.joined_at,
                }
            )
    return result


@router.patch("/workspaces/{workspace_id}/members/{member_id}", response_model=WorkspaceMemberSchema)
def update_workspace_member(
    workspace_id: str,
    member_id: int,
    payload: WorkspaceMemberUpdateRequest,
    user_email: Optional[str] = Query(None, description="Must be Workspace OWNER"),
    db: Session = Depends(get_db),
):
    """
    Page 8: Member Management — Allows Workspace OWNER to change a member's role or suspend/activate them.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER",))

    mem = (
        db.query(WorkspaceMember)
        .filter(
            WorkspaceMember.id == member_id,
            WorkspaceMember.workspace_id == ws.id,
        )
        .first()
    )
    if not mem:
        raise HTTPException(status_code=404, detail="ไม่พบข้อมูลสมาชิกในห้องนี้")

    target_user = db.query(User).filter(User.id == mem.user_id).first()
    prev_val = f"{mem.role} ({mem.status})"

    if payload.role:
        mem.role = payload.role
    if payload.status:
        mem.status = payload.status

    new_val = f"{mem.role} ({mem.status})"
    db.add(
        AuditLog(
            workspace_id=ws.id,
            alert_id=None,
            alert_code=ws.workspace_code,
            analyst_name=user_email or DEFAULT_OWNER_EMAIL,
            action="UPDATE_MEMBER_ROLE",
            previous_status=prev_val,
            new_status=new_val,
            comment=f"ปรับเปลี่ยนสิทธิ์สมาชิก {target_user.email if target_user else member_id} จาก {prev_val} เป็น {new_val}",
        )
    )
    db.commit()
    db.refresh(mem)

    return {
        "id": mem.id,
        "workspace_id": ws.id,
        "user_id": mem.user_id,
        "email": target_user.email if target_user else "unknown",
        "display_name": target_user.display_name if target_user else "Unknown",
        "role": mem.role,
        "status": mem.status,
        "joined_at": mem.joined_at,
    }


@router.delete("/workspaces/{workspace_id}/members/{member_id}")
def remove_workspace_member(
    workspace_id: str,
    member_id: int,
    user_email: Optional[str] = Query(None, description="Must be Workspace OWNER"),
    db: Session = Depends(get_db),
):
    """
    Page 8: Member Management — Allows Workspace OWNER to remove a member from the workspace.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER",))

    mem = (
        db.query(WorkspaceMember)
        .filter(
            WorkspaceMember.id == member_id,
            WorkspaceMember.workspace_id == ws.id,
        )
        .first()
    )
    if not mem:
        raise HTTPException(status_code=404, detail="ไม่พบสมาชิกที่ต้องการลบ")

    if mem.role == "OWNER":
        owners_cnt = (
            db.query(WorkspaceMember)
            .filter(
                WorkspaceMember.workspace_id == ws.id,
                WorkspaceMember.role == "OWNER",
            )
            .count()
        )
        if owners_cnt <= 1:
            raise HTTPException(
                status_code=400,
                detail="ไม่สามารถนำเจ้าของห้อง (Owner) คนสุดท้ายออกจาก Workspace ได้",
            )

    target_user = db.query(User).filter(User.id == mem.user_id).first()
    removed_email = target_user.email if target_user else str(member_id)
    prev_role = mem.role

    db.delete(mem)
    db.add(
        AuditLog(
            workspace_id=ws.id,
            alert_id=None,
            alert_code=ws.workspace_code,
            analyst_name=user_email or DEFAULT_OWNER_EMAIL,
            action="REMOVE_MEMBER",
            previous_status=prev_role,
            new_status="REMOVED",
            comment=f"นำสมาชิก '{removed_email}' ออกจากห้อง {ws.name} ({ws.workspace_code})",
        )
    )
    db.commit()
    return {"status": "REMOVED", "email": removed_email}


@router.get("/my-invitations", response_model=List[WorkspaceInvitationSchema])
def list_my_pending_invitations(
    user_email: Optional[str] = Query(None, description="Email of current user"),
    db: Session = Depends(get_db),
):
    """
    Returns all PENDING invitations addressed to user_email across all workspaces
    (Slack / GitHub / Notion style 'Invitations Waiting for You' inbox).
    """
    ensure_default_workspaces(db)
    clean_email = (user_email or DEFAULT_OWNER_EMAIL).strip().lower()
    invs = (
        db.query(WorkspaceInvitation)
        .filter(
            WorkspaceInvitation.invited_email == clean_email,
            WorkspaceInvitation.status == "PENDING",
        )
        .order_by(WorkspaceInvitation.created_at.desc())
        .all()
    )
    now = datetime.now(timezone.utc)
    out: List[Dict[str, Any]] = []
    for inv in invs:
        exp = (
            inv.expires_at
            if inv.expires_at.tzinfo
            else inv.expires_at.replace(tzinfo=timezone.utc)
        )
        if exp < now:
            inv.status = "EXPIRED"
            db.commit()
            continue

        ws = db.query(Workspace).filter(Workspace.id == inv.workspace_id).first()
        if not ws:
            continue
        out.append(
            {
                "id": inv.id,
                "invite_code": inv.invite_code,
                "workspace_id": ws.id,
                "workspace_code": ws.workspace_code,
                "workspace_name": ws.name,
                "invited_email": inv.invited_email,
                "role": inv.role,
                "token": inv.token,
                "invite_link": f"?invite_token={inv.token}",
                "status": inv.status,
                "invited_by_email": inv.invited_by_email,
                "expires_at": inv.expires_at,
                "created_at": inv.created_at,
                "accepted_at": inv.accepted_at,
            }
        )
    return out


@router.get("/workspaces/{workspace_id}/invitations", response_model=List[WorkspaceInvitationSchema])
def list_workspace_invitations(
    workspace_id: str,
    user_email: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """
    Page 9: Invitation Management — Lists all invitations for the workspace.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER", "ANALYST", "VIEWER"))

    invs = (
        db.query(WorkspaceInvitation)
        .filter(WorkspaceInvitation.workspace_id == ws.id)
        .order_by(WorkspaceInvitation.created_at.desc())
        .all()
    )
    now = datetime.now(timezone.utc)
    out: List[Dict[str, Any]] = []
    for inv in invs:
        exp = (
            inv.expires_at
            if inv.expires_at.tzinfo
            else inv.expires_at.replace(tzinfo=timezone.utc)
        )
        if inv.status == "PENDING" and exp < now:
            inv.status = "EXPIRED"
            db.commit()

        out.append(
            {
                "id": inv.id,
                "invite_code": inv.invite_code,
                "workspace_id": ws.id,
                "workspace_code": ws.workspace_code,
                "workspace_name": ws.name,
                "invited_email": inv.invited_email,
                "role": inv.role,
                "token": inv.token,
                "invite_link": f"?invite_token={inv.token}",
                "status": inv.status,
                "invited_by_email": inv.invited_by_email,
                "expires_at": inv.expires_at,
                "created_at": inv.created_at,
                "accepted_at": inv.accepted_at,
            }
        )
    return out


@router.post("/workspaces/{workspace_id}/invitations", response_model=WorkspaceInvitationSchema)
def create_workspace_invitation(
    workspace_id: str,
    payload: WorkspaceInvitationCreateRequest,
    user_email: Optional[str] = Query(None, description="Must be Workspace OWNER"),
    db: Session = Depends(get_db),
):
    """
    Page 9: Invitation Management — Owner generates a single-use, time-limited invitation token & link.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER",))

    last_inv = db.query(WorkspaceInvitation).order_by(WorkspaceInvitation.id.desc()).first()
    next_num = (last_inv.id + 1) if last_inv else 1
    invite_code = f"INV-{next_num:04d}"

    token = f"snt_inv_{secrets.token_urlsafe(20)}"
    expires_at = datetime.now(timezone.utc) + timedelta(hours=payload.expires_in_hours)
    inviter = (user_email or DEFAULT_OWNER_EMAIL).strip().lower()

    inv = WorkspaceInvitation(
        invite_code=invite_code,
        workspace_id=ws.id,
        invited_email=payload.invited_email.strip().lower(),
        role=payload.role,
        token=token,
        status="PENDING",
        invited_by_email=inviter,
        expires_at=expires_at,
    )
    db.add(inv)
    db.add(
        AuditLog(
            workspace_id=ws.id,
            alert_id=None,
            alert_code=ws.workspace_code,
            analyst_name=inviter,
            action="INVITE_MEMBER",
            previous_status="NONE",
            new_status=f"PENDING ({payload.role})",
            comment=f"สร้างคำเชิญ {invite_code} สำหรับ '{inv.invited_email}' ในบทบาท {payload.role} (หมดอายุใน {payload.expires_in_hours} ชม.)",
        )
    )
    db.commit()
    db.refresh(inv)

    return {
        "id": inv.id,
        "invite_code": inv.invite_code,
        "workspace_id": ws.id,
        "workspace_code": ws.workspace_code,
        "workspace_name": ws.name,
        "invited_email": inv.invited_email,
        "role": inv.role,
        "token": inv.token,
        "invite_link": f"?invite_token={inv.token}",
        "status": inv.status,
        "invited_by_email": inv.invited_by_email,
        "expires_at": inv.expires_at,
        "created_at": inv.created_at,
        "accepted_at": inv.accepted_at,
    }


@router.post("/invitations/accept")
def accept_workspace_invitation(
    payload: WorkspaceInvitationAcceptRequest,
    db: Session = Depends(get_db),
):
    """
    Page 1 & Page 9: Member opens invitation link / token, verifies identity, and joins the Workspace.
    Single-use token is marked ACCEPTED and cannot be reused.
    """
    ensure_default_workspaces(db)
    token_clean = payload.token.strip()
    inv = (
        db.query(WorkspaceInvitation)
        .filter(
            (WorkspaceInvitation.token == token_clean)
            | (WorkspaceInvitation.invite_code == token_clean.upper())
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="ไม่พบรหัสคำเชิญ (Invalid Invitation Token)")

    if inv.status == "ACCEPTED":
        raise HTTPException(
            status_code=400,
            detail="ลิงก์คำเชิญนี้ถูกใช้งานไปแล้ว (Single-use token already accepted)",
        )
    if inv.status == "REVOKED":
        raise HTTPException(status_code=400, detail="คำเชิญนี้ถูกเจ้าของห้องยกเลิกแล้ว (Revoked)")

    now = datetime.now(timezone.utc)
    exp = (
        inv.expires_at
        if inv.expires_at.tzinfo
        else inv.expires_at.replace(tzinfo=timezone.utc)
    )
    if exp < now:
        inv.status = "EXPIRED"
        db.commit()
        raise HTTPException(status_code=400, detail="ลิงก์คำเชิญนี้หมดอายุแล้ว (Expired)")

    ws = _resolve_workspace(db, inv.workspace_id)
    target_email = (payload.email or inv.invited_email).strip().lower()
    user = _get_or_create_user_by_email(db, target_email, payload.display_name)

    existing_mem = (
        db.query(WorkspaceMember)
        .filter(
            WorkspaceMember.workspace_id == ws.id,
            WorkspaceMember.user_id == user.id,
        )
        .first()
    )
    if existing_mem:
        existing_mem.role = inv.role
        existing_mem.status = "ACTIVE"
    else:
        db.add(
            WorkspaceMember(
                workspace_id=ws.id,
                user_id=user.id,
                role=inv.role,
                status="ACTIVE",
            )
        )

    inv.status = "ACCEPTED"
    inv.accepted_at = now

    db.add(
        AuditLog(
            workspace_id=ws.id,
            alert_id=None,
            alert_code=ws.workspace_code,
            analyst_name=f"{user.display_name} ({user.email})",
            action="ACCEPT_INVITATION",
            previous_status="INVITED",
            new_status=inv.role,
            comment=f"สมาชิก '{user.email}' ตอบรับคำเชิญ {inv.invite_code} และเข้าร่วมห้อง '{ws.name}' ในบทบาท {inv.role}",
        )
    )
    db.commit()

    return {
        "status": "ACCEPTED",
        "workspace_id": ws.id,
        "workspace_code": ws.workspace_code,
        "workspace_name": ws.name,
        "role": inv.role,
        "user": {
            "id": user.id,
            "email": user.email,
            "display_name": user.display_name,
        },
    }


@router.delete("/workspaces/{workspace_id}/invitations/{invitation_id}")
def revoke_workspace_invitation(
    workspace_id: str,
    invitation_id: int,
    user_email: Optional[str] = Query(None, description="Must be Workspace OWNER"),
    db: Session = Depends(get_db),
):
    """
    Page 9: Invitation Management — Owner revokes a pending invitation link.
    """
    ws = _resolve_workspace(db, workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER",))

    inv = (
        db.query(WorkspaceInvitation)
        .filter(
            WorkspaceInvitation.id == invitation_id,
            WorkspaceInvitation.workspace_id == ws.id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="ไม่พบคำเชิญที่ต้องการยกเลิก")

    inv.status = "REVOKED"
    db.add(
        AuditLog(
            workspace_id=ws.id,
            alert_id=None,
            alert_code=ws.workspace_code,
            analyst_name=user_email or DEFAULT_OWNER_EMAIL,
            action="REVOKE_INVITATION",
            previous_status="PENDING",
            new_status="REVOKED",
            comment=f"ยกเลิกคำเชิญ {inv.invite_code} ของ '{inv.invited_email}'",
        )
    )
    db.commit()
    return {"status": "REVOKED", "invite_code": inv.invite_code}


def _read_bounded_csv_upload(file: UploadFile) -> bytes:
    """
    Validates uploaded filename/content-type and reads up to MAX_UPLOAD_BYTES
    to prevent oversized or non-CSV uploads from exhausting backend memory.
    """
    fname = (file.filename or "").strip()
    if not fname.lower().endswith(".csv"):
        raise HTTPException(
            status_code=415,
            detail="รองรับเฉพาะไฟล์นามสกุล .csv เท่านั้น (Unsupported file type)",
        )
    allowed_mimes = {
        "",
        "text/csv",
        "application/csv",
        "application/vnd.ms-excel",
        "text/plain",
        "application/octet-stream",
    }
    ctype = (file.content_type or "").split(";")[0].strip().lower()
    if ctype not in allowed_mimes:
        raise HTTPException(
            status_code=415,
            detail=f"ชนิดไฟล์ '{ctype}' ไม่ถูกต้อง กรุณาอัปโหลดไฟล์ CSV เท่านั้น",
        )

    max_bytes = settings.MAX_UPLOAD_BYTES
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = file.file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"ขนาดไฟล์เกินขีดจำกัดที่กำหนด ({max_bytes // (1024 * 1024)} MB)",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.get("/import-history", response_model=List[ImportHistorySchema])
def list_import_history(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Lists Import History records filtered strictly by authorized session/workspace_id.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    return (
        db.query(ImportHistory)
        .filter(ImportHistory.workspace_id == ws.id)
        .order_by(ImportHistory.created_at.desc())
        .all()
    )


@router.post("/alerts/ingest/json", response_model=IngestResponseSchema)
def ingest_json_alerts(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    filename: Optional[str] = Query("Manual JSON Payload", description="Source filename"),
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    TC01, TC03, TC04: Ingest one or multiple JSON security alerts scoped to the authorized session/workspace.
    Enforces payload size and record count limits.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    items = payload if isinstance(payload, list) else [payload]
    if not items:
        raise HTTPException(status_code=422, detail="Alert payload list cannot be empty.")
    if len(items) > settings.MAX_INGEST_RECORDS:
        raise HTTPException(
            status_code=422,
            detail=f"จำนวนรายการเกินขีดจำกัดต่อครั้ง (สูงสุด {settings.MAX_INGEST_RECORDS} รายการ)",
        )
    raw_bytes = len(json.dumps(items, ensure_ascii=False).encode("utf-8"))
    if raw_bytes > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"ขนาดข้อมูล JSON เกินขีดจำกัด ({settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB)",
        )

    try:
        result = process_batch_alerts(
            db,
            items,
            workspace_id=ws.id,
            source_type="JSON Upload",
            filename=(filename or "Manual JSON Payload")[:200],
        )
        return result
    except AlertValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/alerts/ingest/csv", response_model=IngestResponseSchema)
def ingest_csv_alerts(
    file: UploadFile = File(...),
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    TC02: Ingest security alerts from an uploaded CSV log file scoped to the authorized session/workspace.
    Enforces file extension (.csv), MIME validation, size limit, and max row limit.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    content = _read_bounded_csv_upload(file)
    if not content:
        raise HTTPException(status_code=422, detail="Uploaded CSV file is empty.")

    try:
        records = parse_csv_content(content)
        if len(records) > settings.MAX_INGEST_RECORDS:
            raise HTTPException(
                status_code=422,
                detail=f"จำนวนแถว CSV เกินขีดจำกัดต่อครั้ง (สูงสุด {settings.MAX_INGEST_RECORDS} รายการ)",
            )
        result = process_batch_alerts(
            db,
            records,
            workspace_id=ws.id,
            source_type="CSV Upload",
            filename=(file.filename or "uploaded_logs.csv")[:200],
        )
        return result
    except AlertValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/alerts/seed-demo", response_model=IngestResponseSchema)
def seed_demo_datasets(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Loads the built-in Wazuh JSON and CSV security datasets from /datasets into the active Session Workspace.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    all_records: List[Dict[str, Any]] = []
    wazuh_path = settings.DATASETS_DIR / "sample_wazuh_alerts.json"
    csv_path = settings.DATASETS_DIR / "sample_security_logs.csv"

    if wazuh_path.exists():
        all_records.extend(json.loads(wazuh_path.read_text(encoding="utf-8")))
    if csv_path.exists():
        all_records.extend(parse_csv_content(csv_path.read_bytes()))

    if not all_records:
        raise HTTPException(status_code=404, detail="Demo dataset files not found.")

    return process_batch_alerts(
        db,
        all_records,
        workspace_id=ws.id,
        source_type="Standard Dataset",
        filename="sample_wazuh_alerts.json + sample_security_logs.csv",
    )


@router.delete("/alerts/clear-temporary")
def clear_temporary_alerts(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    revoke_session: bool = Query(False, description="When true, also revokes the session token and ephemeral workspace"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Ends the current temporary analysis session and wipes ONLY the caller's own session/workspace
    data across all 5 temporary tables (AuditLog, AnalystReviewRecord, AlertAnalysis, SecurityAlert,
    ImportHistory) so another user's session is never affected.
    """
    ws, _, ses = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )

    deleted_audit_cnt = (
        db.query(AuditLog)
        .filter(AuditLog.workspace_id == ws.id)
        .delete(synchronize_session=False)
    )
    deleted_reviews_cnt = (
        db.query(AnalystReviewRecord)
        .filter(AnalystReviewRecord.workspace_id == ws.id)
        .delete(synchronize_session=False)
    )
    deleted_analyses_cnt = (
        db.query(AlertAnalysis)
        .filter(AlertAnalysis.workspace_id == ws.id)
        .delete(synchronize_session=False)
    )
    deleted_alerts_cnt = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.workspace_id == ws.id)
        .delete(synchronize_session=False)
    )
    deleted_imports_cnt = (
        db.query(ImportHistory)
        .filter(ImportHistory.workspace_id == ws.id)
        .delete(synchronize_session=False)
    )

    if revoke_session and ses is not None:
        db.delete(ses)
        if ws.workspace_code.startswith("SES-"):
            db.flush()
            db.delete(ws)

    db.commit()
    return {
        "status": "CLEARED",
        "scope": ws.workspace_code,
        "deleted_count": deleted_alerts_cnt,
        "deleted_audit_logs": deleted_audit_cnt,
        "deleted_reviews": deleted_reviews_cnt,
        "deleted_analyses": deleted_analyses_cnt,
        "deleted_imports": deleted_imports_cnt,
        "session_revoked": bool(revoke_session and ses is not None),
    }


@router.get("/alerts", response_model=List[SecurityAlertSchema])
def list_alerts(
    workspace_id: Optional[str] = Query(None, description="Filter by Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email"),
    severity: Optional[str] = Query(None, description="Filter by CRITICAL, HIGH, MEDIUM, LOW"),
    status: Optional[str] = Query(None, description="Filter by PENDING_REVIEW, APPROVED, REJECTED, FALSE_POSITIVE, ESCALATED"),
    search: Optional[str] = Query(None, description="Search description, hostname, IP, or alert_code"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Returns alerts for the authorized Session Workspace prioritized by Risk Score (highest first), then timestamp.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    query = (
        db.query(SecurityAlert)
        .outerjoin(AlertAnalysis)
        .filter(SecurityAlert.workspace_id == ws.id)
    )

    if severity:
        query = query.filter(AlertAnalysis.severity == severity.upper())
    if status:
        query = query.filter(SecurityAlert.status == status.upper())
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(
            (SecurityAlert.description.ilike(pattern))
            | (SecurityAlert.hostname.ilike(pattern))
            | (SecurityAlert.src_ip.ilike(pattern))
            | (SecurityAlert.alert_code.ilike(pattern))
            | (SecurityAlert.username.ilike(pattern))
        )

    alerts = query.order_by(AlertAnalysis.risk_score.desc(), SecurityAlert.timestamp.desc()).all()
    return alerts


@router.get("/alerts/{alert_id}", response_model=SecurityAlertSchema)
def get_alert_detail(
    alert_id: int,
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.workspace_id == ws.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found in this session/workspace.")
    return alert


@router.post("/alerts/{alert_id}/decision", response_model=SecurityAlertSchema)
def submit_analyst_decision(
    alert_id: int,
    decision_req: AnalystDecisionRequest,
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    TC10 & TC11: Module 6 Human-in-the-loop approval/rejection workflow and immutable Audit Trail.
    Restricted to the authorized session/workspace (OWNER or ANALYST).
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.workspace_id == ws.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found in this session/workspace.")

    normalized_action = decision_req.action.replace("_ALERT", "")
    action_label_map = {
        "APPROVE": "APPROVE_ALERT",
        "REJECT": "REJECT_ALERT",
        "FALSE_POSITIVE": "FALSE_POSITIVE_ALERT",
        "ESCALATE": "ESCALATE_ALERT",
        "NEEDS_REANALYSIS": "RE_ANALYSIS",
        "RE_ANALYSIS": "RE_ANALYSIS",
        "UPDATE_RISK": "UPDATE_RISK",
    }
    action_audit_label = action_label_map.get(normalized_action, f"{normalized_action}_ALERT")
    status_map = {
        "APPROVE": "APPROVED",
        "REJECT": "REJECTED",
        "FALSE_POSITIVE": "FALSE_POSITIVE",
        "ESCALATE": "ESCALATED",
        "NEEDS_REANALYSIS": "NEEDS_REANALYSIS",
        "RE_ANALYSIS": "NEEDS_REANALYSIS",
        "UPDATE_RISK": alert.status,
    }
    prev_status = alert.status
    new_status = status_map[normalized_action]
    alert.status = new_status

    prev_sev = alert.analysis.severity if alert.analysis else "UNKNOWN"
    prev_score = alert.analysis.risk_score if alert.analysis else 0
    new_sev = prev_sev
    new_score = prev_score

    if (
        decision_req.adjusted_severity
        and decision_req.adjusted_severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        and alert.analysis
    ):
        new_sev = decision_req.adjusted_severity.upper()
        alert.analysis.severity = new_sev

    if decision_req.adjusted_risk_score is not None and alert.analysis:
        new_score = int(decision_req.adjusted_risk_score)
        alert.analysis.risk_score = new_score

    if new_sev != prev_sev or new_score != prev_score:
        sev_note = f"[Risk Score: {prev_score} ({prev_sev}) -> {new_score} ({new_sev})] "
    else:
        sev_note = f"[Risk Score: {new_score} ({new_sev})] "

    actor_name = decision_req.analyst_name.strip() or (user_email or "Local Operator")

    # If an evidence image was attached during review decision, append it to raw_payload["evidence_images"]
    if decision_req.evidence_image_data and decision_req.evidence_image_data.strip():
        payload_dict = dict(alert.raw_payload) if isinstance(alert.raw_payload, dict) else {}
        images_list = list(payload_dict.get("evidence_images", []))
        images_list.insert(
            0,
            {
                "id": f"IMG-{secrets.token_hex(3).upper()}",
                "title": (decision_req.evidence_image_title or f"หลักฐานยืนยันจุดน่าสงสัย ({action_audit_label})").strip(),
                "image_data": decision_req.evidence_image_data.strip(),
                "uploaded_by": actor_name,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        payload_dict["evidence_images"] = images_list
        alert.raw_payload = payload_dict

    # Record into analyst_reviews table
    review_rec = AnalystReviewRecord(
        workspace_id=alert.workspace_id,
        alert_id=alert.id,
        reviewer_email=user_email or DEFAULT_OWNER_EMAIL,
        reviewer_name=actor_name,
        decision=action_audit_label,
        previous_status=prev_status,
        new_status=new_status,
        adjusted_severity=new_sev,
        adjusted_risk_score=new_score,
        comment=decision_req.comment.strip(),
    )
    db.add(review_rec)

    snapshot = alert.analysis.recommendations if alert.analysis else []
    audit_entry = AuditLog(
        workspace_id=alert.workspace_id,
        alert_id=alert.id,
        alert_code=alert.alert_code,
        analyst_name=actor_name,
        action=action_audit_label,
        previous_status=prev_status,
        new_status=new_status,
        comment=f"{sev_note}{decision_req.comment.strip()}",
        ai_recommendation_snapshot=snapshot,
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/alerts/{alert_id}/evidence-images", response_model=SecurityAlertSchema)
def add_alert_evidence_image(
    alert_id: int,
    payload: EvidenceImageUploadRequest,
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    db: Session = Depends(get_db),
):
    """
    Attaches a screenshot / evidence image highlighting a suspicious point to an alert
    and records the action in Audit Logs.
    """
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found.")

    ws = _resolve_workspace(db, alert.workspace_id)
    role = _check_member_role(db, ws, user_email, allowed_roles=("OWNER", "ANALYST"))
    actor_label = f"{user_email or DEFAULT_OWNER_EMAIL} ({role})"

    payload_dict = dict(alert.raw_payload) if isinstance(alert.raw_payload, dict) else {}
    images_list = list(payload_dict.get("evidence_images", []))
    img_id = f"IMG-{secrets.token_hex(3).upper()}"
    images_list.insert(
        0,
        {
            "id": img_id,
            "title": payload.title.strip(),
            "image_data": payload.image_data.strip(),
            "uploaded_by": actor_label,
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    payload_dict["evidence_images"] = images_list
    alert.raw_payload = payload_dict

    db.add(
        AuditLog(
            workspace_id=alert.workspace_id,
            alert_id=alert.id,
            alert_code=alert.alert_code,
            analyst_name=actor_label,
            action="ATTACH_EVIDENCE_IMAGE",
            previous_status=alert.status,
            new_status=alert.status,
            comment=f"แนบรูปภาพยืนยันจุดน่าสงสัย ({img_id}): {payload.title.strip()}",
        )
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.delete("/alerts/{alert_id}/evidence-images/{image_id}", response_model=SecurityAlertSchema)
def delete_alert_evidence_image(
    alert_id: int,
    image_id: str,
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    db: Session = Depends(get_db),
):
    """
    Removes an attached evidence image from an alert.
    """
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found.")

    ws = _resolve_workspace(db, alert.workspace_id)
    _check_member_role(db, ws, user_email, allowed_roles=("OWNER", "ANALYST"))

    payload_dict = dict(alert.raw_payload) if isinstance(alert.raw_payload, dict) else {}
    images_list = [
        img
        for img in payload_dict.get("evidence_images", [])
        if isinstance(img, dict) and img.get("id") != image_id
    ]
    payload_dict["evidence_images"] = images_list
    alert.raw_payload = payload_dict
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/alerts/{alert_id}/reanalyze", response_model=SecurityAlertSchema)
def reanalyze_alert(
    alert_id: int,
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    Re-runs the SentinelAI IOC, MITRE ATT&CK, Rule Engine, and AI Triage Analysis on an existing alert.
    Scoped to the authorized session/workspace.
    """
    import time
    from app.services.normalizer import normalize_alert_payload
    from app.services.ioc_enrichment import enrich_alert_iocs
    from app.mitre_mapping.mapper import map_alert_to_mitre
    from app.rule_engine.evaluator import evaluate_alert_risk
    from app.ai_engine.analyzer import analyze_alert_with_ai

    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.workspace_id == ws.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found in this session/workspace.")

    start_ts = time.perf_counter()
    raw_payload = alert.raw_payload if isinstance(alert.raw_payload, dict) and alert.raw_payload else {
        "id": alert.external_id,
        "source": alert.source,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "description": alert.description,
        "hostname": alert.hostname,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "username": alert.username,
        "process_name": alert.process_name,
        "command_line": alert.command_line,
        "domain": alert.domain,
        "file_hash": alert.file_hash,
        "protocol": alert.protocol,
        "raw_log": alert.raw_log,
    }
    normalized = normalize_alert_payload(raw_payload)
    ioc_results = enrich_alert_iocs(normalized)
    mitre_mappings = map_alert_to_mitre(normalized)
    risk_eval = evaluate_alert_risk(normalized, ioc_results, mitre_mappings)
    ai_output = analyze_alert_with_ai(normalized, risk_eval, ioc_results, mitre_mappings)
    elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)

    prev_status = alert.status
    if alert.analysis:
        alert.analysis.risk_score = risk_eval["risk_score"]
        alert.analysis.severity = risk_eval["severity"]
        alert.analysis.incident_type = risk_eval["incident_type"]
        alert.analysis.scoring_breakdown = risk_eval["scoring_breakdown"]
        alert.analysis.ioc_results = ioc_results
        alert.analysis.mitre_mapping = mitre_mappings
        alert.analysis.ai_provider = ai_output["ai_provider"]
        alert.analysis.ai_summary = ai_output["ai_summary"]
        alert.analysis.behavior_analysis = ai_output["behavior_analysis"]
        alert.analysis.risk_justification = ai_output["risk_justification"]
        alert.analysis.evidence_citations = ai_output["evidence_citations"]
        alert.analysis.recommendations = ai_output["recommendations"]
        alert.analysis.analysis_duration_ms = elapsed_ms

    alert.status = "PENDING_REVIEW"
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/alerts/{alert_id}/report")
def generate_incident_report(
    alert_id: int,
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    TC12: Generates a comprehensive Incident Triage Report with separated Raw Evidence,
    AI Analysis (5 Questions), IOC Enrichment, MITRE ATT&CK Mappings, and Analyst Audit Trail.
    Enforces Session Token / Workspace isolation and RBAC membership verification.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.workspace_id == ws.id)
        .first()
    )
    if not alert or not alert.analysis:
        raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} or its analysis not found.")

    an = alert.analysis
    mitre_lines = "\n".join(
        f"- **{m['technique_id']} - {m['name']}** (Tactic: `{m['tactic']}`, Confidence: `{m['confidence']}`)\n  - Evidence: {m['evidence']}"
        for m in an.mitre_mapping
    )
    ioc_lines = "\n".join(
        f"- **{i['indicator_type'].upper()}**: `{i['value']}` | Reputation: **{i['reputation']}** ({i['confidence_score']}%) | Source: {i['source']}\n  - Details: {i['details']}"
        for i in an.ioc_results
    ) or "- No IOC indicators were provided in the source alert. External IOC validation was not performed."

    scoring_lines = "\n".join(
        f"  - `{b.get('factor', 'Factor')}`: **{int(b.get('points', 0)):+d} pts** — {b.get('reason', '')}"
        for b in (an.scoring_breakdown or [])
    ) or "  - No scoring breakdown recorded"
    rec_heading = (
        "## 5. แนวทางแก้ไขที่ผ่านการอนุมัติแล้ว (Approved Remediation & Action Plan)"
        if alert.status == "APPROVED"
        else "## 5. ขั้นตอนการตรวจสอบและแนวทางแก้ไขแนะนำ (Recommended Investigation & Remediation Actions)"
    )

    rec_lines = "\n".join(f"- {r}" for r in an.recommendations)
    cite_lines = "\n".join(f"- {c}" for c in an.evidence_citations)
    audit_lines = (
        "\n".join(
            f"- `[{a.created_at.isoformat()}]` **{a.analyst_name}** -> **{a.action}** (`{a.previous_status}` -> `{a.new_status}`): {a.comment}"
            for a in alert.audit_logs
        )
        if alert.audit_logs
        else "- Pending SOC Analyst Review (No human decision recorded yet)"
    )

    raw_payload = alert.raw_payload if isinstance(alert.raw_payload, dict) else {}
    raw_source_ts = raw_payload.get("timestamp") or raw_payload.get("@timestamp")
    agent_obj = raw_payload.get("agent") if isinstance(raw_payload.get("agent"), dict) else {}
    data_obj = raw_payload.get("data") if isinstance(raw_payload.get("data"), dict) else {}
    win_system = (data_obj.get("win") or {}).get("system") if isinstance(data_obj.get("win"), dict) else {}
    agent_label = (
        f"{agent_obj.get('name')} (ID: {agent_obj.get('id') or 'N/A'}, Agent IP: {agent_obj.get('ip') or 'N/A'})"
        if agent_obj
        else "N/A"
    )
    event_id_label = str(win_system.get("eventID") or "N/A") if isinstance(win_system, dict) else "N/A"
    network_flow_label = (
        f"`{alert.src_ip or 'N/A'}` -> `{alert.dst_ip or 'N/A'}` ({alert.protocol or 'N/A'})"
        if (alert.src_ip or alert.dst_ip)
        else f"Endpoint Telemetry Only (`{alert.protocol or 'Host Log'}`)"
    )
    ts_display = (
        f"`{raw_source_ts}` (UTC: `{alert.timestamp.isoformat()}`)"
        if raw_source_ts
        else f"`{alert.timestamp.isoformat()}`"
    )

    ai_mode_label = format_ai_mode_label(an.ai_provider)
    markdown_report = f"""# SentinelAI Security Incident Triage Report
> **Report Standard:** Every Report Must Be Evidence-Based, Traceable, and Analyst-Reviewed

**Alert Code:** `{alert.alert_code}` | **External ID:** `{alert.external_id or 'N/A'}`
**Current Status:** `{alert.status}` | **Source:** `{alert.source}`
**AI Execution Mode:** `{ai_mode_label}`
**Rule ID / Level:** `#{alert.rule_id}` (`Level {alert.rule_level}/16`) | **Windows Event ID:** `{event_id_label}`
**Event Timestamp:** {ts_display}
**Target Host:** `{alert.hostname}` | **Agent:** `{agent_label}` | **User:** `{alert.username or 'N/A'}`
**Network Flow:** {network_flow_label}

---

## 1. เกิดเหตุการณ์อะไรขึ้น? (AI Executive Summary)
{an.ai_summary}

### การวิเคราะห์พฤติกรรมเชิงเทคนิค (Behavioral Analysis)
{an.behavior_analysis}

---

## 2. ระดับความเสี่ยง และ 3. เหตุผลประกอบ (SentinelAI Internal Risk Score & Justification)
- **Severity:** `{an.severity}`
- **SentinelAI Internal Risk Score:** `{an.risk_score} / 100` *(Computed by SentinelAI Rule Engine — not a native Wazuh score)*
- **Incident Category:** `{an.incident_type}`
- **เกณฑ์การคำนวณคะแนน (Scoring Breakdown):**
{scoring_lines}
- **คำอธิบายประกอบ:** {an.risk_justification}

---

## 4. เทคนิคการโจมตี MITRE ATT&CK ที่เกี่ยวข้อง
{mitre_lines}

---

{rec_heading}
{rec_lines}

---

## 6. ผลการตรวจสอบ Threat Intelligence (IOC Enrichment)
{ioc_lines}

---

## 7. หลักฐานต้นทางที่ใช้อ้างอิง (Source Evidence & Raw Log)
{cite_lines}

```text
{alert.raw_log}
```

---

## 8. ประวัติการตรวจสอบและอนุมัติโดยมนุษย์ (Human-in-the-Loop Audit Trail)
{audit_lines}
"""

    return {
        "alert_code": alert.alert_code,
        "external_id": alert.external_id,
        "status": alert.status,
        "severity": an.severity,
        "risk_score": an.risk_score,
        "incident_type": an.incident_type,
        "five_questions": {
            "q1_what_happened": an.ai_summary,
            "q2_risk_level": f"{an.severity} (SentinelAI Internal Risk Score: {an.risk_score}/100)",
            "q3_why_this_risk": an.risk_justification,
            "q4_mitre_techniques": an.mitre_mapping,
            "q5_next_investigation_steps": an.recommendations,
        },
        "raw_evidence": {
            "raw_log": alert.raw_log,
            "evidence_citations": an.evidence_citations,
        },
        "audit_trail": [
            {
                "analyst_name": a.analyst_name,
                "action": a.action,
                "new_status": a.new_status,
                "comment": a.comment,
                "created_at": a.created_at.isoformat(),
            }
            for a in alert.audit_logs
        ],
        "markdown": markdown_report,
    }


def _evaluate_predictions_against_gt(
    records: List[Dict[str, Any]],
    gt_map: Dict[str, Dict[str, Any]],
    dataset_name: str,
) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    sev_correct = 0
    mitre_correct = 0
    mitre_applicable = 0
    matched_total = 0
    live_llm_count = 0
    fallback_count = 0
    false_positives: List[str] = []
    false_negatives: List[str] = []

    for rec in records:
        ext_id = rec.get("external_id")
        if not ext_id or ext_id not in gt_map:
            continue
        matched_total += 1
        gt = gt_map[ext_id]
        predicted_malicious = bool(rec.get("is_suspicious"))
        actual_malicious = bool(gt["expected_is_malicious"])

        if predicted_malicious and actual_malicious:
            tp += 1
        elif predicted_malicious and not actual_malicious:
            fp += 1
            false_positives.append(ext_id)
        elif not predicted_malicious and not actual_malicious:
            tn += 1
        else:
            fn += 1
            false_negatives.append(ext_id)

        if rec.get("severity") == gt["expected_severity"]:
            sev_correct += 1

        exp_mitre_ids = set(gt.get("expected_mitre_ids", []))
        pred_mitre_ids = set(rec.get("mitre_ids", []))
        if exp_mitre_ids:
            mitre_applicable += 1
            if exp_mitre_ids.issubset(pred_mitre_ids):
                mitre_correct += 1

        if is_live_llm_provider(rec.get("ai_provider")):
            live_llm_count += 1
        else:
            fallback_count += 1

    if matched_total == 0:
        return {"available": False, "matched_samples": 0}

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / matched_total

    if live_llm_count > 0 and fallback_count == 0:
        engine_label = f"Hybrid Deterministic Rule Engine + Live LLM ({live_llm_count}/{matched_total} alerts)"
    elif live_llm_count > 0:
        engine_label = f"Mixed Live LLM ({live_llm_count}) & Deterministic Fallback ({fallback_count})"
    else:
        engine_label = "Deterministic Rule + IOC + MITRE Engine (Non-LLM Fallback)"

    return {
        "available": True,
        "dataset_name": dataset_name,
        "matched_samples": matched_total,
        "accuracy": round(accuracy * 100, 1),
        "precision": round(precision * 100, 1),
        "recall": round(recall * 100, 1),
        "f1_score": round(f1_score * 100, 1),
        "false_positive_rate": round(fpr * 100, 1),
        "severity_accuracy": round((sev_correct / matched_total) * 100, 1),
        "mitre_mapping_accuracy": round((mitre_correct / max(1, mitre_applicable)) * 100, 1),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "false_positive_ids": false_positives,
        "false_negative_ids": false_negatives,
        "live_llm_analyzed_count": live_llm_count,
        "fallback_analyzed_count": fallback_count,
        "evaluation_engine_label": engine_label,
    }


def _compute_evaluation_metrics(alerts: List[SecurityAlert]) -> Dict[str, Any]:
    """
    Computes empirical evaluation metrics against ground truth datasets
    (extended_ground_truth.json & ground_truth_eval.json) with full Confusion Matrix
    and transparent Rule Engine vs Live LLM breakdown.
    """
    gt_map: Dict[str, Dict[str, Any]] = {}
    ext_path = settings.DATASETS_DIR / "extended_ground_truth.json"
    base_path = settings.DATASETS_DIR / "ground_truth_eval.json"

    if base_path.exists():
        for item in json.loads(base_path.read_text(encoding="utf-8")):
            if "external_id" in item:
                gt_map[item["external_id"]] = item
    if ext_path.exists():
        for item in json.loads(ext_path.read_text(encoding="utf-8")):
            if "external_id" in item:
                gt_map[item["external_id"]] = item

    if not gt_map:
        return {"available": False}

    records = [
        {
            "external_id": a.external_id,
            "is_suspicious": a.analysis.is_suspicious,
            "severity": a.analysis.severity,
            "mitre_ids": [m["technique_id"] for m in a.analysis.mitre_mapping],
            "ai_provider": a.analysis.ai_provider,
        }
        for a in alerts
        if a.external_id and a.external_id in gt_map and a.analysis
    ]

    dataset_name = (
        "extended_ground_truth.json"
        if any(str(r["external_id"]).startswith("bench-") for r in records)
        else "ground_truth_eval.json"
    )
    return _evaluate_predictions_against_gt(records, gt_map, dataset_name)


@router.get("/system/capabilities")
def get_system_capabilities():
    """
    Reports active backend runtime modes honestly so users and evaluators know
    whether Live LLM, Live Threat Intel APIs, Strict RBAC, and Rate Limiting are enabled.
    """
    provider = (settings.AI_PROVIDER or "mock").lower().strip()
    has_live_ai_creds = (
        (provider == "openai" and bool(settings.OPENAI_API_KEY))
        or (provider == "gemini" and bool(settings.GEMINI_API_KEY))
        or provider == "ollama"
    )
    return {
        "ai_provider": provider,
        "ai_execution_mode": "LIVE_LLM_CONFIGURED" if has_live_ai_creds and provider != "mock" else "DETERMINISTIC_FALLBACK",
        "ioc_mode": (settings.IOC_MODE or "mock").lower().strip(),
        "live_ioc_feeds_configured": {
            "abuseipdb": bool(settings.ABUSEIPDB_API_KEY),
            "virustotal": bool(settings.VIRUSTOTAL_API_KEY),
        },
        "auth_mode": "EPHEMERAL_SESSION_TOKEN" if settings.STRICT_RBAC else "LEGACY_EMAIL_OR_SESSION",
        "strict_rbac": settings.STRICT_RBAC,
        "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
    }


@router.get("/system/test-ai")
def test_ai_provider_endpoint():
    """
    Probes the configured LLM provider (OpenAI / Gemini / Ollama) and returns
    its exact reachability status without mislabeling mock mode as a live LLM.
    """
    return probe_ai_provider()


@router.post("/evaluation/run-benchmark")
def run_extended_benchmark():
    """
    Evaluates the deterministic Rule Engine + IOC + MITRE pipeline across the 32-alert
    extended benchmark dataset (including gray-zone benign admin scripts, Event 7040,
    SCA compliance checks, unverified TLDs, and internal scanners).
    Does NOT alter database state or claim LLM accuracy when running deterministic rules.
    """
    bench_path = settings.DATASETS_DIR / "extended_benchmark_alerts.json"
    gt_path = settings.DATASETS_DIR / "extended_ground_truth.json"
    if not bench_path.exists() or not gt_path.exists():
        raise HTTPException(status_code=404, detail="Extended benchmark dataset files not found.")

    raw_alerts = json.loads(bench_path.read_text(encoding="utf-8"))
    gt_list = json.loads(gt_path.read_text(encoding="utf-8"))
    gt_map = {item["external_id"]: item for item in gt_list if "external_id" in item}

    eval_records: List[Dict[str, Any]] = []
    for raw in raw_alerts:
        norm = normalize_alert_payload(raw)
        iocs = enrich_alert_iocs(norm)
        mitre = map_alert_to_mitre(norm)
        risk = evaluate_alert_risk(norm, iocs, mitre)
        is_non_attack_config = (
            (risk["incident_type"].startswith("System Configuration Change") or risk["incident_type"] == "Security Misconfiguration")
            and not any(i.get("reputation") in ("MALICIOUS", "SUSPICIOUS") for i in iocs)
            and risk["risk_score"] < 45
        )
        is_suspicious = False if is_non_attack_config else (risk["risk_score"] >= 45)
        eval_records.append(
            {
                "external_id": norm["external_id"],
                "is_suspicious": is_suspicious,
                "severity": risk["severity"],
                "mitre_ids": [m["technique_id"] for m in mitre],
                "ai_provider": "mock-evidence-engine",
            }
        )

    metrics = _evaluate_predictions_against_gt(
        eval_records,
        gt_map,
        dataset_name="extended_benchmark_alerts.json (32 cases incl. gray-zone FP/FN)",
    )
    return metrics


@router.get("/dashboard/summary")
def get_dashboard_summary(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    """
    TC09: Provides aggregated SOC statistics, Risk Distribution, MITRE ATT&CK tactic counts,
    Incident Timeline, and Ground-Truth Evaluation Metrics scoped to the authorized session/workspace.
    """
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST", "VIEWER"),
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.workspace_id == ws.id)
        .order_by(SecurityAlert.timestamp.asc())
        .all()
    )
    total_alerts = len(alerts)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    status_counts = {
        "PENDING_REVIEW": 0,
        "APPROVED": 0,
        "REJECTED": 0,
        "FALSE_POSITIVE": 0,
        "ESCALATED": 0,
    }
    tactic_counts: Dict[str, int] = {}
    timeline_data: List[Dict[str, Any]] = []
    durations: List[float] = []
    evidence_backed_count = 0

    for a in alerts:
        status_counts[a.status] = status_counts.get(a.status, 0) + 1
        if a.analysis:
            sev = a.analysis.severity
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            durations.append(a.analysis.analysis_duration_ms)
            if a.analysis.evidence_citations and len(a.analysis.evidence_citations) > 0:
                evidence_backed_count += 1
            for m in a.analysis.mitre_mapping:
                tactic = m.get("tactic", "Other")
                tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

            timeline_data.append(
                {
                    "id": a.id,
                    "alert_code": a.alert_code,
                    "timestamp": a.timestamp.strftime("%H:%M:%S"),
                    "full_timestamp": a.timestamp.isoformat(),
                    "hostname": a.hostname,
                    "incident_type": a.analysis.incident_type,
                    "risk_score": a.analysis.risk_score,
                    "severity": a.analysis.severity,
                    "status": a.status,
                }
            )

    avg_duration_ms = round(sum(durations) / len(durations), 2) if durations else 0.0
    evidence_rate = round((evidence_backed_count / total_alerts) * 100, 1) if total_alerts > 0 else 100.0
    reviewed_count = total_alerts - status_counts.get("PENDING_REVIEW", 0)

    return {
        "total_alerts": total_alerts,
        "pending_review_count": status_counts.get("PENDING_REVIEW", 0),
        "reviewed_count": reviewed_count,
        "avg_analysis_duration_ms": avg_duration_ms,
        "evidence_backed_rate": evidence_rate,
        "severity_distribution": [
            {"name": "CRITICAL", "value": severity_counts["CRITICAL"], "color": "#ef4444"},
            {"name": "HIGH", "value": severity_counts["HIGH"], "color": "#f97316"},
            {"name": "MEDIUM", "value": severity_counts["MEDIUM"], "color": "#eab308"},
            {"name": "LOW", "value": severity_counts["LOW"], "color": "#22c55e"},
        ],
        "status_distribution": status_counts,
        "mitre_tactic_distribution": [
            {"tactic": k, "count": v}
            for k, v in sorted(tactic_counts.items(), key=lambda x: x[1], reverse=True)
        ],
        "incident_timeline": timeline_data,
        "evaluation_metrics": _compute_evaluation_metrics(alerts),
    }


@router.get("/audit-logs", response_model=List[AuditLogSchema])
def list_audit_logs(
    workspace_id: Optional[str] = Query(None, description="Workspace UUID or code"),
    user_email: Optional[str] = Query(None, description="Verified member email (OWNER or ANALYST)"),
    x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    db: Session = Depends(get_db),
):
    ws, _, _ = _authorize_workspace(
        db,
        x_session_token=x_session_token,
        workspace_id=workspace_id,
        user_email=user_email,
        allowed_roles=("OWNER", "ANALYST"),
    )
    return (
        db.query(AuditLog)
        .filter(AuditLog.workspace_id == ws.id)
        .order_by(AuditLog.created_at.desc())
        .all()
    )
