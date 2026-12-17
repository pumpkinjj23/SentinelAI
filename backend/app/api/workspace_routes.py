"""Workspace, membership, invitation, and access-control endpoints."""

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.alert import (
    AuditLog,
    SecurityAlert,
    User,
    Workspace,
    WorkspaceInvitation,
    WorkspaceMember,
)
from app.models.schemas import (
    PasswordlessAccessRequest,
    UserSchema,
    WorkspaceCreateRequest,
    WorkspaceInvitationAcceptRequest,
    WorkspaceInvitationCreateRequest,
    WorkspaceInvitationSchema,
    WorkspaceMemberSchema,
    WorkspaceMemberUpdateRequest,
    WorkspaceSchema,
)
from app.services.triage_pipeline import DEFAULT_OWNER_EMAIL, ensure_default_workspaces
from .session_auth import (
    _authorize_workspace,
    _check_member_role,
    _get_or_create_user_by_email,
    _resolve_workspace,
)

router = APIRouter(tags=["Workspaces & Access"])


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
