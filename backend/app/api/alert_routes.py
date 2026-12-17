"""Alert ingestion, listing, analyst decision review, re-analysis, report export, and audit logs."""

import json
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.ai_engine.analyzer import format_ai_mode_label
from app.core.config import settings
from app.core.database import get_db
from app.models.alert import (
    AlertAnalysis,
    AnalystReviewRecord,
    AuditLog,
    ImportHistory,
    SecurityAlert,
)
from app.models.schemas import (
    AnalystDecisionRequest,
    AuditLogSchema,
    EvidenceImageUploadRequest,
    ImportHistorySchema,
    IngestResponseSchema,
    SecurityAlertSchema,
)
from app.services.normalizer import AlertValidationError, normalize_alert_payload, parse_csv_content
from app.services.triage_pipeline import (
    DEFAULT_OWNER_EMAIL,
    process_batch_alerts,
)
from .session_auth import _authorize_workspace, _check_member_role, _resolve_workspace

router = APIRouter(tags=["Alerts, Ingestion & Audit"])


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
    otrf_path = settings.DATASETS_DIR / "public_otrf_sample.json"
    if not otrf_path.exists():
        raise HTTPException(status_code=404, detail="Public OTRF demo dataset file not found.")

    all_records = json.loads(otrf_path.read_text(encoding="utf-8"))
    if not all_records:
        raise HTTPException(status_code=404, detail="Public OTRF demo dataset is empty.")

    return process_batch_alerts(
        db,
        all_records,
        workspace_id=ws.id,
        source_type="Public Dataset (OTRF)",
        filename="public_otrf_sample.json",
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
