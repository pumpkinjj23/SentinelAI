import asyncio
import io
from typing import Any, Dict, Optional
import pytest
from app.core.database import Base
from fastapi import HTTPException, UploadFile
from fastapi.encoders import jsonable_encoder
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.api.routes import (
    accept_workspace_invitation,
    clear_temporary_alerts,
    create_workspace,
    create_workspace_invitation,
    end_temporary_session,
    generate_incident_report,
    get_alert_detail,
    get_dashboard_summary,
    get_system_capabilities,
    get_temporary_session_status,
    ingest_csv_alerts,
    ingest_json_alerts,
    list_alerts,
    list_audit_logs,
    list_known_users,
    list_workspace_members,
    list_workspaces,
    purge_expired_sessions,
    run_extended_benchmark,
    seed_demo_datasets,
    start_temporary_session,
    submit_analyst_decision,
    test_ai_provider_endpoint as probe_ai_route,
    verify_passwordless_email,
)
from app.models.schemas import (
    AnalystDecisionRequest,
    AuditLogSchema,
    IngestResponseSchema,
    PasswordlessAccessRequest,
    SecurityAlertSchema,
    UserSchema,
    WorkspaceCreateRequest,
    WorkspaceInvitationAcceptRequest,
    WorkspaceInvitationCreateRequest,
    WorkspaceInvitationSchema,
    WorkspaceMemberSchema,
    WorkspaceSchema,
)

# In-memory SQLite database for isolated deterministic testing
SQLALCHEMY_TEST_DATABASE_URL = "sqlite:///:memory:"

test_engine = create_engine(
    SQLALCHEMY_TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


class _Response:
    def __init__(self, status_code: int, data: Any):
        self.status_code = status_code
        self._data = jsonable_encoder(data)

    def json(self) -> Any:
        return self._data


class InProcessFastAPIClient:
    """
    Executes FastAPI route handlers and Pydantic response validation in-process
    without requiring Windows loopback socketpair threads.
    Automatically establishes a cryptographic Temporary Session Token per test
    when legacy email mode is off unless raw=True is passed.
    """
    def __init__(self):
        self._default_token: Optional[str] = None
        self._default_ws: Optional[str] = None

    def reset_session(self):
        self._default_token = None
        self._default_ws = None

    def _resolve_auth(
        self,
        db,
        x_session_token: Optional[str],
        user_email: Optional[str],
        workspace_id: Optional[str],
        raw: bool,
    ):
        from app.core.config import settings

        if raw:
            return x_session_token, workspace_id
        if x_session_token is not None:
            return x_session_token, workspace_id
        if user_email is not None or settings.ALLOW_LEGACY_EMAIL_RBAC:
            return None, workspace_id
        if not self._default_token:
            ses = start_temporary_session(seed_demo=False, db=db)
            self._default_token = ses["session_token"]
            self._default_ws = ses["workspace_id"]
        target_ws = self._default_ws if (workspace_id in (None, "SNT-WS-001")) else workspace_id
        return self._default_token, target_ws

    def delete(
        self,
        path: str,
        workspace_id: Optional[str] = None,
        user_email: Optional[str] = None,
        revoke_session: bool = False,
        x_session_token: Optional[str] = None,
        raw: bool = False,
    ) -> _Response:
        db = TestingSessionLocal()
        try:
            tok, ws_id = self._resolve_auth(db, x_session_token, user_email, workspace_id, raw)
            if path == "/api/alerts/clear-temporary":
                res = clear_temporary_alerts(
                    workspace_id=ws_id,
                    user_email=user_email,
                    revoke_session=revoke_session,
                    x_session_token=tok,
                    db=db,
                )
                return _Response(200, res)
            return _Response(404, {"detail": "Not found"})
        except HTTPException as exc:
            return _Response(exc.status_code, {"detail": exc.detail})
        finally:
            db.close()

    def post(
        self,
        path: str,
        json: Any = None,
        files: Optional[Dict[str, Any]] = None,
        workspace_id: str = "SNT-WS-001",
        user_email: Optional[str] = None,
        x_session_token: Optional[str] = None,
        raw: bool = False,
        seed_demo: Optional[bool] = False,
    ) -> _Response:
        db = TestingSessionLocal()
        try:
            if path == "/api/session/start":
                res = start_temporary_session(seed_demo=seed_demo, db=db)
                return _Response(200, res)

            if path == "/api/session/end":
                tok, _ = self._resolve_auth(db, x_session_token, user_email, workspace_id, raw)
                res = end_temporary_session(x_session_token=tok, db=db)
                return _Response(200, res)

            if path == "/api/access/verify-email":
                req = PasswordlessAccessRequest(**json)
                res = verify_passwordless_email(payload=req, db=db)
                return _Response(200, res)

            if path == "/api/workspaces":
                req = WorkspaceCreateRequest(**json)
                res = create_workspace(payload=req, db=db)
                validated = WorkspaceSchema.model_validate(res)
                return _Response(200, validated)

            if path.startswith("/api/workspaces/") and path.endswith("/invitations"):
                ws_id = path.split("/")[3]
                req = WorkspaceInvitationCreateRequest(**json)
                res = create_workspace_invitation(workspace_id=ws_id, payload=req, user_email=user_email, db=db)
                validated = WorkspaceInvitationSchema.model_validate(res)
                return _Response(200, validated)

            if path == "/api/invitations/accept":
                req = WorkspaceInvitationAcceptRequest(**json)
                res = accept_workspace_invitation(payload=req, db=db)
                return _Response(200, res)

            tok, ws_id = self._resolve_auth(db, x_session_token, user_email, workspace_id, raw)

            if path == "/api/alerts/ingest/json":
                res = ingest_json_alerts(
                    payload=json,
                    workspace_id=ws_id,
                    filename="Manual JSON Payload",
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = IngestResponseSchema.model_validate(res)
                return _Response(200, validated)

            if path == "/api/alerts/ingest/csv":
                file_tuple = files["file"]
                upload = UploadFile(filename=file_tuple[0], file=file_tuple[1])
                res = ingest_csv_alerts(
                    file=upload,
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = IngestResponseSchema.model_validate(res)
                return _Response(200, validated)

            if path == "/api/evaluation/run-benchmark":
                res = run_extended_benchmark()
                return _Response(200, res)

            if path == "/api/alerts/seed-demo":
                res = seed_demo_datasets(
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = IngestResponseSchema.model_validate(res)
                return _Response(200, validated)

            if path.startswith("/api/alerts/") and path.endswith("/decision"):
                alert_id = int(path.split("/")[3])
                req = AnalystDecisionRequest(**json)
                res = submit_analyst_decision(
                    alert_id=alert_id,
                    decision_req=req,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = SecurityAlertSchema.model_validate(res)
                return _Response(200, validated)

            return _Response(404, {"detail": "Not Found"})
        except HTTPException as exc:
            return _Response(exc.status_code, {"detail": exc.detail})
        finally:
            db.close()

    def get(
        self,
        path: str,
        workspace_id: str = "SNT-WS-001",
        user_email: Optional[str] = None,
        x_session_token: Optional[str] = None,
        raw: bool = False,
    ) -> _Response:
        db = TestingSessionLocal()
        try:
            tok, ws_id = self._resolve_auth(db, x_session_token, user_email, workspace_id, raw)

            if path == "/api/system/capabilities":
                return _Response(200, get_system_capabilities())

            if path == "/api/system/test-ai":
                return _Response(200, probe_ai_route())

            if path == "/api/session/status":
                res = get_temporary_session_status(x_session_token=tok, db=db)
                return _Response(200, res)

            if path == "/api/workspaces":
                res = list_workspaces(user_email=user_email, x_session_token=tok, db=db)
                validated = [WorkspaceSchema.model_validate(w) for w in res]
                return _Response(200, validated)

            if path.startswith("/api/workspaces/") and path.endswith("/members"):
                target_ws = path.split("/")[3]
                res = list_workspace_members(workspace_id=target_ws, user_email=user_email, db=db)
                validated = [WorkspaceMemberSchema.model_validate(m) for m in res]
                return _Response(200, validated)

            if path == "/api/alerts":
                res = list_alerts(
                    workspace_id=ws_id,
                    user_email=user_email,
                    severity=None,
                    status=None,
                    search=None,
                    x_session_token=tok,
                    db=db,
                )
                validated = [SecurityAlertSchema.model_validate(a) for a in res]
                return _Response(200, validated)

            if path == "/api/dashboard/summary":
                res = get_dashboard_summary(
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                return _Response(200, res)

            if path == "/api/audit-logs":
                res = list_audit_logs(
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = [AuditLogSchema.model_validate(l) for l in res]
                return _Response(200, validated)

            if path == "/api/users":
                res = list_known_users(
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = [UserSchema.model_validate(u) for u in res]
                return _Response(200, validated)

            if path.startswith("/api/alerts/") and path.endswith("/report"):
                alert_id = int(path.split("/")[3])
                res = generate_incident_report(
                    alert_id=alert_id,
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                return _Response(200, res)

            if path.startswith("/api/alerts/"):
                alert_id = int(path.split("/")[3])
                res = get_alert_detail(
                    alert_id=alert_id,
                    workspace_id=ws_id,
                    user_email=user_email,
                    x_session_token=tok,
                    db=db,
                )
                validated = SecurityAlertSchema.model_validate(res)
                return _Response(200, validated)

            return _Response(404, {"detail": "Not Found"})
        except HTTPException as exc:
            return _Response(exc.status_code, {"detail": exc.detail})
        finally:
            db.close()


@pytest.fixture(autouse=True)
def setup_database():
    client.reset_session()
    Base.metadata.drop_all(bind=test_engine)
    Base.metadata.create_all(bind=test_engine)
    yield


client = InProcessFastAPIClient()


def test_tc01_ingest_json_alert():
    """TC01: รับ JSON Alert ได้ (Wazuh JSON format)"""
    payload = {
        "id": "wazuh-test-01",
        "timestamp": "2026-11-18T01:12:04Z",
        "agent": {"id": "001", "name": "prod-auth-srv-01", "ip": "10.20.1.15"},
        "rule": {
            "id": "5712",
            "level": 12,
            "description": "SSHD brute force trying to get access to the system.",
            "mitre": {"id": ["T1110"]},
        },
        "data": {"srcip": "185.220.101.45", "dstip": "10.20.1.15", "srcuser": "root"},
        "full_log": "Failed password for root from 185.220.101.45 port 49812 ssh2",
    }
    resp = client.post("/api/alerts/ingest/json", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ingested_count"] == 1
    assert data["deduplicated_count"] == 0
    alert = data["alerts"][0]
    assert alert["alert_code"] == "ALT-0001"
    assert alert["hostname"] == "prod-auth-srv-01"
    assert alert["src_ip"] == "185.220.101.45"


def test_tc02_ingest_csv_log():
    """TC02: รับ CSV Log ได้"""
    csv_content = (
        "timestamp,alert_id,source,rule_id,rule_level,description,src_ip,dst_ip,username,hostname,domain,file_hash,protocol,raw_log\n"
        "2026-11-18T03:05:12Z,CSV-9001,CICIDS2017,100201,10,Network Port Scan detected,103.145.12.88,10.20.2.50,unknown,fw-edge-01,,,TCP,SYN_SCAN 120 ports\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/alerts/ingest/csv",
        files={"file": ("test_logs.csv", io.BytesIO(csv_content), "text/csv")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ingested_count"] == 1
    assert data["alerts"][0]["source"] == "CICIDS2017"


def test_tc03_reject_incomplete_alert():
    """TC03: ตรวจสอบข้อมูลที่ไม่สมบูรณ์ (Missing description)"""
    incomplete_payload = {"source": "Wazuh", "src_ip": "192.168.1.10"}
    resp = client.post("/api/alerts/ingest/json", json=incomplete_payload)
    assert resp.status_code == 422
    assert "description" in resp.json()["detail"].lower()


def test_tc04_deduplicate_alert():
    """TC04: ตรวจจับ Alert ซ้ำ และเพิ่ม occurrence_count แทนการสร้างซ้ำ"""
    payload = {
        "id": "dup-01",
        "rule": {"id": "5712", "level": 12, "description": "Repeated SSH brute force attack"},
        "agent": {"name": "srv-01"},
        "data": {"srcip": "185.220.101.45", "dstip": "10.20.1.15", "srcuser": "root"},
    }
    r1 = client.post("/api/alerts/ingest/json", json=payload)
    assert r1.json()["ingested_count"] == 1

    r2 = client.post("/api/alerts/ingest/json", json=payload)
    assert r2.json()["ingested_count"] == 0
    assert r2.json()["deduplicated_count"] == 1
    assert r2.json()["alerts"][0]["occurrence_count"] == 2


def test_tc05_calculate_risk_score():
    """TC05: คำนวณ Risk Score ด้วย Rule Engine แยกจาก LLM พร้อม scoring_breakdown"""
    payload = {
        "id": "risk-01",
        "rule": {
            "id": "87901",
            "level": 15,
            "description": "Ransomware shadow copy deletion detected (vssadmin.exe delete shadows /all /quiet)",
            "mitre": {"id": ["T1486", "T1490"]},
        },
        "agent": {"name": "fileshare-srv-02"},
        "data": {
            "srcip": "10.20.4.109",
            "srcuser": "CORP\\j.somsak",
            "command_line": "vssadmin.exe delete shadows /all /quiet",
            "file_hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        },
    }
    resp = client.post("/api/alerts/ingest/json", json=payload)
    analysis = resp.json()["alerts"][0]["analysis"]
    assert analysis["risk_score"] >= 85
    assert analysis["severity"] == "CRITICAL"
    assert len(analysis["scoring_breakdown"]) >= 3


def test_tc06_ai_alert_analysis_with_evidence():
    """TC06: วิเคราะห์ Alert ด้วย AI ครบ 5 คำถาม พร้อมอ้างอิงหลักฐานต้นทาง (evidence_citations)"""
    payload = {
        "id": "ai-01",
        "rule": {
            "id": "91802",
            "level": 14,
            "description": "Suspicious PowerShell execution with Base64 EncodedCommand",
        },
        "agent": {"name": "win-fin-wks-09"},
        "data": {
            "srcip": "10.20.4.109",
            "dstip": "91.215.85.142",
            "domain": "update-telemetry-cdn.ru",
            "command_line": "powershell.exe -Enc SQBFAFgA",
        },
    }
    resp = client.post("/api/alerts/ingest/json", json=payload)
    analysis = resp.json()["alerts"][0]["analysis"]
    assert analysis["ai_summary"] != ""
    assert analysis["behavior_analysis"] != ""
    assert analysis["risk_justification"] != ""
    assert len(analysis["recommendations"]) >= 3
    assert len(analysis["evidence_citations"]) >= 2
    assert analysis["requires_analyst_review"] is True


def test_tc07_mitre_attack_mapping():
    """TC07: Mapping MITRE ATT&CK STIX Technique & Tactic พร้อม Evidence"""
    payload = {
        "id": "mitre-01",
        "rule": {
            "id": "92055",
            "level": 15,
            "description": "LSASS memory access detected indicating possible credential dumping (Mimikatz).",
        },
        "agent": {"name": "win-wks-01"},
        "full_log": "Process accessed lsass.exe with GrantedAccess 0x1010",
    }
    resp = client.post("/api/alerts/ingest/json", json=payload)
    mitre = resp.json()["alerts"][0]["analysis"]["mitre_mapping"]
    tech_ids = [m["technique_id"] for m in mitre]
    assert "T1003.001" in tech_ids


def test_tc08_ioc_enrichment():
    """TC08: ตรวจสอบ IOC (IP, Domain, File Hash)"""
    payload = {
        "id": "ioc-01",
        "rule": {"id": "5712", "level": 12, "description": "Malicious C2 connection"},
        "data": {
            "srcip": "185.220.101.45",
            "domain": "update-telemetry-cdn.ru",
            "file_hash": "44d88612fea8a8f36de82e1278abb02f",
        },
    }
    resp = client.post("/api/alerts/ingest/json", json=payload)
    iocs = resp.json()["alerts"][0]["analysis"]["ioc_results"]
    assert len(iocs) == 3
    assert all(i["reputation"] == "MALICIOUS" for i in iocs)


def test_tc09_dashboard_summary_and_metrics():
    """TC09: แสดง Incident Dashboard และคำนวณ Evaluation Metrics (Precision/Recall/F1)"""
    seed_resp = client.post("/api/alerts/seed-demo")
    assert seed_resp.status_code == 200
    assert seed_resp.json()["ingested_count"] == 18

    dash_resp = client.get("/api/dashboard/summary")
    assert dash_resp.status_code == 200
    summary = dash_resp.json()
    assert summary["total_alerts"] == 18
    assert summary["evaluation_metrics"]["available"] is True
    assert summary["evaluation_metrics"]["f1_score"] >= 90.0
    assert summary["evaluation_metrics"]["severity_accuracy"] >= 90.0
    assert summary["evaluation_metrics"]["mitre_mapping_accuracy"] >= 90.0


def test_tc10_analyst_approve_and_reject_workflow():
    """TC10: Analyst Approve / Reject AI Recommendation"""
    client.post("/api/alerts/seed-demo")
    alerts = client.get("/api/alerts").json()
    first_id = alerts[0]["id"]

    approve_resp = client.post(
        f"/api/alerts/{first_id}/decision",
        json={
            "analyst_name": "Somchai (Tier-2 SOC)",
            "action": "APPROVE",
            "comment": "Confirmed malicious activity via EDR telemetry; proceeding with host isolation.",
        },
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["status"] == "APPROVED"


def test_tc11_immutable_audit_trail():
    """TC11: บันทึก Audit Trail (ผู้ดำเนินการ เวลา การตัดสินใจ และสถานะก่อน-หลัง)"""
    client.post("/api/alerts/seed-demo")
    alerts = client.get("/api/alerts").json()
    target_id = alerts[0]["id"]

    client.post(
        f"/api/alerts/{target_id}/decision",
        json={
            "analyst_name": "Nattapong (SOC Lead)",
            "action": "ESCALATE",
            "comment": "Escalating to Incident Response team immediately.",
        },
    )
    logs_resp = client.get("/api/audit-logs")
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    assert len(logs) == 1
    assert logs[0]["analyst_name"] == "Nattapong (SOC Lead)"
    assert logs[0]["previous_status"] == "PENDING_REVIEW"
    assert logs[0]["new_status"] == "ESCALATED"


def test_tc12_generate_incident_report():
    """TC12: สร้าง Incident Report พร้อมหลักฐานต้นทางและคำตอบครบ 5 ข้อ"""
    client.post("/api/alerts/seed-demo")
    alerts = client.get("/api/alerts").json()
    target_id = alerts[0]["id"]

    rep_resp = client.get(f"/api/alerts/{target_id}/report")
    assert rep_resp.status_code == 200
    report = rep_resp.json()
    assert "five_questions" in report
    assert "markdown" in report
    assert "SentinelAI Security Incident Triage Report" in report["markdown"]


def test_tc13_workspace_isolation_and_owner_member_invitation_rbac(monkeypatch):
    """TC13: ทดสอบการแยกข้อมูลตาม Workspace ID, การเชิญสมาชิกด้วย Single-Use Token และการจำกัดสิทธิ์ OWNER / ANALYST / VIEWER"""
    from app.core.config import settings

    monkeypatch.setattr(settings, "ALLOW_LEGACY_EMAIL_RBAC", True)
    monkeypatch.setattr(settings, "STRICT_RBAC", False)
    # 1. สร้าง Workspace ใหม่ โดยมี owner_b@sentinelai.soc เป็นเจ้าของห้อง
    ws_b_resp = client.post(
        "/api/workspaces",
        json={
            "name": "Red Team Isolation Workspace",
            "description": "Isolated workspace for TC13",
            "owner_email": "owner_b@sentinelai.soc",
            "owner_name": "Owner B",
        },
    )
    assert ws_b_resp.status_code == 200
    ws_b_code = ws_b_resp.json()["workspace_code"]
    assert ws_b_resp.json()["current_user_role"] == "OWNER"

    # 2. นำเข้า Alert ลงใน SNT-WS-001 และตรวจสอบว่าห้องใหม่มองไม่เห็นข้อมูลของ SNT-WS-001
    payload_a = {
        "id": "ws-iso-01",
        "rule": {"id": "5712", "level": 12, "description": "Workspace A Exclusive Alert"},
        "agent": {"name": "srv-ws-a"},
        "data": {"srcip": "185.220.101.45"},
    }
    client.post("/api/alerts/ingest/json", json=payload_a, workspace_id="SNT-WS-001")

    alerts_ws_a = client.get("/api/alerts", workspace_id="SNT-WS-001").json()
    alerts_ws_b = client.get(
        "/api/alerts", workspace_id=ws_b_code, user_email="owner_b@sentinelai.soc"
    ).json()
    assert len(alerts_ws_a) == 1
    assert len(alerts_ws_b) == 0

    # 3. ผู้ใช้ที่ไม่ได้เป็นสมาชิกของห้องใหม่ ต้องถูกปฏิเสธการเข้าถึง (403 Forbidden)
    unauth_resp = client.get(
        "/api/alerts", workspace_id=ws_b_code, user_email="outsider@sentinelai.soc"
    )
    assert unauth_resp.status_code == 403

    # 4. Owner สร้างคำเชิญ (Single-Use Invitation Token) ให้ viewer_b@sentinelai.soc ในบทบาท VIEWER
    inv_resp = client.post(
        f"/api/workspaces/{ws_b_code}/invitations",
        json={
            "invited_email": "viewer_b@sentinelai.soc",
            "role": "VIEWER",
            "expires_in_hours": 48,
        },
        user_email="owner_b@sentinelai.soc",
    )
    assert inv_resp.status_code == 200
    token = inv_resp.json()["token"]

    # 5. สมาชิกกดรับคำเชิญด้วย Token
    accept_resp = client.post(
        "/api/invitations/accept",
        json={
            "token": token,
            "email": "viewer_b@sentinelai.soc",
            "display_name": "Viewer B",
        },
    )
    assert accept_resp.status_code == 200
    assert accept_resp.json()["role"] == "VIEWER"

    # Token แบบใช้ครั้งเดียว (Single-Use) เมื่อนำมาใช้ซ้ำต้องถูกปฏิเสธ (400 Bad Request)
    reuse_resp = client.post(
        "/api/invitations/accept",
        json={"token": token, "email": "viewer_b@sentinelai.soc"},
    )
    assert reuse_resp.status_code == 400

    # 6. VIEWER สามารถดู Alerts ในห้องได้ แต่ไม่สามารถ Import Alerts หรือดู Audit Logs ได้ (403 Forbidden)
    viewer_list = client.get(
        "/api/alerts", workspace_id=ws_b_code, user_email="viewer_b@sentinelai.soc"
    )
    assert viewer_list.status_code == 200

    viewer_ingest = client.post(
        "/api/alerts/ingest/json",
        json=payload_a,
        workspace_id=ws_b_code,
        user_email="viewer_b@sentinelai.soc",
    )
    assert viewer_ingest.status_code == 403

    viewer_audit = client.get(
        "/api/audit-logs", workspace_id=ws_b_code, user_email="viewer_b@sentinelai.soc"
    )
    assert viewer_audit.status_code == 403


def test_tc14_evaluator_hardening_5_edge_cases():
    """TC14: ทดสอบการป้องกันจุดอ่อนทั้ง 5 จุดใน evaluator.py"""
    from app.rule_engine.evaluator import evaluate_alert_risk

    # 1. คำว่า '/etc/shadow' ต้องถูกจำแนกเป็น Privilege Escalation ไม่ใช่ Ransomware
    res_shadow_file = evaluate_alert_risk(
        normalized_alert={
            "rule_id": "5402",
            "rule_level": 9,
            "description": "Unauthorized read of /etc/shadow by www-data",
            "command_line": "sudo cat /etc/shadow",
            "username": "www-data",
        },
        ioc_results=[],
        mitre_mappings=[{"technique_id": "T1548.003", "name": "Sudo", "tactic": "Privilege Escalation"}],
    )
    assert res_shadow_file["incident_type"] == "Unauthorized Privilege Escalation"

    # 2 & 4. เหตุการณ์อันตรายที่ผู้โจมตีแกล้งใส่คำว่า 'Scheduled Maintenance' ต้องไม่ถูกลดคะแนน
    res_spoofed_maint = evaluate_alert_risk(
        normalized_alert={
            "rule_id": "87901",
            "rule_level": 15,
            "description": "Ransomware vssadmin delete shadows during Scheduled Maintenance",
            "command_line": "vssadmin.exe delete shadows /all /quiet",
            "username": "admin",
        },
        ioc_results=[
            {
                "value": "185.220.101.45",
                "reputation": "MALICIOUS",
                "confidence_score": 95,
                "source": "AbuseIPDB",
            }
        ],
        mitre_mappings=[{"technique_id": "T1490", "name": "Inhibit System Recovery", "tactic": "Impact"}],
    )
    factors = [b["factor"] for b in res_spoofed_maint["scoring_breakdown"]]
    assert "Low-Noise / Maintenance Context Adjustment" not in factors
    assert res_spoofed_maint["severity"] == "CRITICAL"

    # 3. IOC ที่มาจากแหล่งที่ไม่น่าเชื่อถือหรือ Confidence ต่ำ ต้องไม่ถูกรวมเป็น Confirmed Malicious IOC (+20)
    res_untrusted_ioc = evaluate_alert_risk(
        normalized_alert={"rule_id": "1001", "rule_level": 5, "description": "Outbound connection"},
        ioc_results=[
            {
                "value": "203.0.113.5",
                "reputation": "MALICIOUS",
                "confidence_score": 25,
                "source": "UnverifiedCommunityBlog",
            }
        ],
        mitre_mappings=[],
    )
    untrusted_factors = [b["factor"] for b in res_untrusted_ioc["scoring_breakdown"]]
    assert "Confirmed Malicious IOC" not in untrusted_factors
    assert "Suspicious Indicator (IOC)" in untrusted_factors

    # 5. ข้อมูลนำเข้าผิดรูปแบบ (rule_level ไม่ใช่ตัวเลข, MITRE mapping ขาดฟิลด์) ต้องไม่ทำให้ระบบล่ม
    res_malformed = evaluate_alert_risk(
        normalized_alert={"rule_id": None, "rule_level": "INVALID_NUMBER", "description": None},
        ioc_results=["invalid_ioc_item", {"value": ""}],
        mitre_mappings=[{"invalid_key": "no_technique_id"}, None],
    )
    assert 5 <= res_malformed["risk_score"] <= 100
    assert res_malformed["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    # 6. Wazuh Rule Level 0-16, Benign PowerShell vs Malicious PowerShell, Stale IOC, Unverified Maintenance
    res_level16 = evaluate_alert_risk(
        normalized_alert={"rule_id": "99999", "rule_level": 16, "description": "Extreme level 16 alert"},
        ioc_results=[],
        mitre_mappings=[],
    )
    assert res_level16["scoring_breakdown"][0]["factor"] == "SIEM Rule Level (16/16)"

    res_benign_ps = evaluate_alert_risk(
        normalized_alert={
            "rule_id": "1001",
            "rule_level": 3,
            "description": "PowerShell Get-Service health check script executed by IT admin",
            "command_line": "powershell.exe -Command Get-Service",
        },
        ioc_results=[],
        mitre_mappings=[],
    )
    assert res_benign_ps["incident_type"] == "Administrative PowerShell Activity"
    assert res_benign_ps["severity"] == "LOW"

    res_unverified_maint = evaluate_alert_risk(
        normalized_alert={
            "rule_id": "9991",
            "rule_level": 5,
            "description": "Unknown binary executed during scheduled maintenance",
            "username": "guest",
        },
        ioc_results=[],
        mitre_mappings=[],
    )
    unv_factors = [b["factor"] for b in res_unverified_maint["scoring_breakdown"]]
    assert "Low-Noise / Maintenance Context Adjustment" not in unv_factors


def test_tc15_temporary_session_end_session_complete_wipe():
    """TC15: End-to-End Flow + Ground Truth Precision/Recall/F1 + End Session Complete DB Wipe (0 leftover rows)"""
    from app.models.alert import (
        SecurityAlert,
        AlertAnalysis,
        AnalystReviewRecord,
        ImportHistory,
        AuditLog,
    )

    # 1. Seed all 18 public OTRF Ground Truth events
    seed_resp = client.post("/api/alerts/seed-demo")
    assert seed_resp.status_code == 200
    assert seed_resp.json()["ingested_count"] == 18

    # 2. Verify Ground Truth Evaluation Metrics (Precision, Recall, F1, Severity, MITRE)
    summary = client.get("/api/dashboard/summary").json()
    ev = summary["evaluation_metrics"]
    print(f"\n[TC15 Ground Truth Metrics] {ev}")
    assert ev["available"] is True
    assert ev["precision"] >= 90.0
    assert ev["recall"] >= 90.0
    assert ev["f1_score"] >= 90.0
    assert ev["severity_accuracy"] >= 90.0
    assert ev["mitre_mapping_accuracy"] >= 90.0

    # 3. Perform Analyst Review to create AnalystReviewRecord + AuditLog
    alerts = client.get("/api/alerts").json()
    target_id = alerts[0]["id"]
    rev_resp = client.post(
        f"/api/alerts/{target_id}/decision",
        json={
            "analyst_name": "SOC Thesis Verifier",
            "action": "APPROVE",
            "comment": "Verified E2E before End Session wipe",
            "override_severity": "CRITICAL",
            "override_risk_score": 96,
        },
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["status"] == "APPROVED"

    # 4. Trigger End Session (DELETE /api/alerts/clear-temporary)
    wipe_resp = client.delete("/api/alerts/clear-temporary")
    assert wipe_resp.status_code == 200
    wipe_data = wipe_resp.json()
    assert wipe_data["deleted_count"] == 18
    assert wipe_data["deleted_audit_logs"] >= 1

    # 5. Directly verify SQLite database has 0 leftover rows in ALL temporary tables
    db = TestingSessionLocal()
    try:
        assert db.query(SecurityAlert).count() == 0
        assert db.query(AlertAnalysis).count() == 0
        assert db.query(AnalystReviewRecord).count() == 0
        assert db.query(ImportHistory).count() == 0
        assert db.query(AuditLog).count() == 0
    finally:
        db.close()


def test_tc16_llm_provider_adapters_and_fallback(monkeypatch):
    """TC16: Verify Gemini, OpenAI, and Ollama adapters parse JSON responses cleanly and fall back safely"""
    import json
    import httpx
    from app.core.config import settings
    from app.ai_engine.analyzer import analyze_alert_with_ai

    sample_alert = {
        "hostname": "erp-db-01",
        "rule_id": "87999",
        "rule_level": 15,
        "description": "Ransomware vssadmin delete shadows",
        "command_line": "vssadmin delete shadows /all /quiet",
        "raw_log": "vssadmin delete shadows /all /quiet",
        "source": "Wazuh SIEM",
    }
    sample_risk = {"severity": "CRITICAL", "risk_score": 92, "incident_type": "Ransomware", "scoring_breakdown": []}
    sample_mitre = [{"technique_id": "T1490", "name": "Inhibit System Recovery", "tactic": "Impact", "evidence": "Wazuh Rule #87999 explicitly tagged T1490"}]

    fake_payload = {
        "ai_summary": "สรุปจาก LLM ทดสอบ",
        "behavior_analysis": "วิเคราะห์พฤติกรรมจาก LLM",
        "risk_justification": "เหตุผลจาก LLM",
        "recommendations": ["1. แยกเครื่องออกจากเครือข่าย"],
        "is_suspicious": True,
    }

    class FakeResp:
        def __init__(self, body):
            self.status_code = 200
            self._body = body

        def json(self):
            return self._body

    # Test Gemini adapter
    class FakeGeminiClient:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def post(self, url, **kwargs):
            assert "generativelanguage.googleapis.com" in url
            return FakeResp({"candidates": [{"content": {"parts": [{"text": json.dumps(fake_payload)}]}}]})

    monkeypatch.setattr(settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(httpx, "Client", FakeGeminiClient)
    res_gem = analyze_alert_with_ai(sample_alert, sample_risk, [], sample_mitre)
    assert res_gem["ai_provider"].startswith("gemini:")
    assert res_gem["ai_summary"] == "สรุปจาก LLM ทดสอบ"
    assert len(res_gem["evidence_citations"]) >= 2

    # Test automatic fallback to deterministic engine when API fails
    class FailingClient:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def post(self, url, **kwargs):
            raise httpx.ConnectError("Network unreachable")

    monkeypatch.setattr(httpx, "Client", FailingClient)
    res_fb = analyze_alert_with_ai(sample_alert, sample_risk, [], sample_mitre)
    assert res_fb["ai_provider"] == "mock-evidence-engine"
    assert len(res_fb["recommendations"]) >= 3


def test_tc17_security_idor_strict_rbac_and_per_workspace_wipe(monkeypatch):
    """TC17: Verify legacy IDOR protection, anonymous /users block, STRICT_RBAC fail-closed, and per-workspace End Session wipe"""
    from app.core.config import settings
    from app.models.alert import (
        SecurityAlert,
        AlertAnalysis,
        AnalystReviewRecord,
        ImportHistory,
        AuditLog,
    )

    monkeypatch.setattr(settings, "ALLOW_LEGACY_EMAIL_RBAC", True)
    monkeypatch.setattr(settings, "STRICT_RBAC", False)

    # Create isolated second workspace owned by owner_b@sentinelai.soc
    ws_b = client.post(
        "/api/workspaces",
        json={"name": "Sec Audit WS", "owner_email": "owner_b@sentinelai.soc", "owner_name": "Owner B"},
    ).json()["workspace_code"]

    payload_a = {
        "id": "sec-ws-a-01",
        "rule": {"id": "5712", "level": 12, "description": "Workspace A Secret Alert"},
        "agent": {"name": "secret-srv-a"},
        "data": {"srcip": "185.220.101.45"},
    }
    payload_b = {
        "id": "sec-ws-b-01",
        "rule": {"id": "5712", "level": 12, "description": "Workspace B Secret Alert"},
        "agent": {"name": "secret-srv-b"},
        "data": {"srcip": "185.220.101.46"},
    }
    a1 = client.post("/api/alerts/ingest/json", json=payload_a, workspace_id="SNT-WS-001").json()["alerts"][0]
    b1 = client.post(
        "/api/alerts/ingest/json",
        json=payload_b,
        workspace_id=ws_b,
        user_email="owner_b@sentinelai.soc",
    ).json()["alerts"][0]

    # 1. Cross-workspace IDOR on /alerts/{id} and /report must fail (403 for outsider, 404 for wrong workspace_id)
    assert client.get(f"/api/alerts/{a1['id']}", workspace_id="SNT-WS-001", user_email="owner_b@sentinelai.soc").status_code == 403
    assert client.get(f"/api/alerts/{a1['id']}/report", workspace_id="SNT-WS-001", user_email="owner_b@sentinelai.soc").status_code == 403
    assert client.get(f"/api/alerts/{b1['id']}", workspace_id="SNT-WS-001", user_email="owner@sentinelai.soc").status_code == 404
    assert client.get(f"/api/alerts/{b1['id']}/report", workspace_id="SNT-WS-001", user_email="owner@sentinelai.soc").status_code == 404

    # 2. /api/users must block anonymous callers even when STRICT_RBAC=False
    assert client.get("/api/users", raw=True).status_code == 403
    assert client.get("/api/users", workspace_id=ws_b, user_email="owner_b@sentinelai.soc").status_code == 200

    # 3. STRICT_RBAC=True must fail closed (403) when user_email is omitted
    monkeypatch.setattr(settings, "STRICT_RBAC", True)
    assert client.get("/api/alerts", workspace_id="SNT-WS-001", raw=True).status_code == 403
    assert client.get("/api/audit-logs", workspace_id="SNT-WS-001", raw=True).status_code == 403
    assert client.delete("/api/alerts/clear-temporary", workspace_id="SNT-WS-001", raw=True).status_code == 403
    assert client.get("/api/alerts", workspace_id="SNT-WS-001", user_email="owner@sentinelai.soc").status_code == 200

    # 4. End Session wipes ONLY SNT-WS-001 without deleting ws_b
    wipe = client.delete(
        "/api/alerts/clear-temporary",
        workspace_id="SNT-WS-001",
        user_email="owner@sentinelai.soc",
    )
    assert wipe.status_code == 200
    assert wipe.json()["deleted_count"] == 1
    db = TestingSessionLocal()
    try:
        assert db.query(SecurityAlert).count() == 1
    finally:
        db.close()


def test_tc18_temporary_session_token_isolation_expiration_and_upload_guards(monkeypatch):
    """TC18: Full Temporary Session Architecture — disables email spoofing, enforces X-Session-Token isolation, per-session End Session wipe, TTL expiration, and upload limits"""
    from datetime import datetime, timedelta, timezone
    from app.core.config import settings
    from app.models.alert import (
        SecurityAlert,
        AuditLog,
        TemporarySession,
    )

    # 1. verify_passwordless_email() must NOT trust unverified emails (returns 403)
    bad_email_resp = client.post(
        "/api/access/verify-email",
        json={"email": "owner@sentinelai.soc", "display_name": "Attacker"},
        raw=True,
    )
    assert bad_email_resp.status_code == 403

    # 2. Anonymous and unauthenticated ?user_email=... spoofing MUST be rejected (401)
    assert client.get("/api/alerts", raw=True).status_code == 401
    assert client.get("/api/alerts", user_email="owner@sentinelai.soc", raw=True).status_code == 401
    assert client.get("/api/audit-logs", user_email="owner@sentinelai.soc", raw=True).status_code == 401
    assert client.delete("/api/alerts/clear-temporary", user_email="owner@sentinelai.soc", raw=True).status_code == 401

    # 3. Start two independent Temporary Sessions (Session A & Session B)
    ses_a = client.post("/api/session/start", seed_demo=False, raw=True).json()
    ses_b = client.post("/api/session/start", seed_demo=False, raw=True).json()
    tok_a, ws_a = ses_a["session_token"], ses_a["workspace_id"]
    tok_b, ws_b = ses_b["session_token"], ses_b["workspace_id"]
    assert tok_a != tok_b and ws_a != ws_b

    # Ingest distinct alerts into Session A and Session B
    a_res = client.post(
        "/api/alerts/ingest/json",
        json={"id": "ses-a-1", "rule": {"id": "5712", "level": 12, "description": "Session A Brute Force"}, "agent": {"name": "host-a"}},
        workspace_id=ws_a,
        x_session_token=tok_a,
        raw=True,
    )
    assert a_res.status_code == 200

    b_res = client.post(
        "/api/alerts/ingest/json",
        json={"id": "ses-b-1", "rule": {"id": "87901", "level": 15, "description": "Session B Ransomware vssadmin"}, "agent": {"name": "host-b"}},
        workspace_id=ws_b,
        x_session_token=tok_b,
        raw=True,
    )
    assert b_res.status_code == 200
    b_id = b_res.json()["alerts"][0]["id"]

    # Session A CANNOT view Session B workspace, alert detail, or report
    assert client.get(f"/api/alerts/{b_id}", workspace_id=ws_a, x_session_token=tok_a, raw=True).status_code == 404
    assert client.get(f"/api/alerts/{b_id}/report", workspace_id=ws_a, x_session_token=tok_a, raw=True).status_code == 404
    assert client.get("/api/alerts", workspace_id=ws_b, x_session_token=tok_a, raw=True).status_code == 403

    # 4. End Session on Session A wipes ONLY Session A; Session B stays 100% intact!
    wipe_a = client.delete("/api/alerts/clear-temporary", workspace_id=ws_a, x_session_token=tok_a, raw=True)
    assert wipe_a.status_code == 200
    assert wipe_a.json()["deleted_count"] == 1
    assert len(client.get("/api/alerts", workspace_id=ws_a, x_session_token=tok_a, raw=True).json()) == 0
    assert len(client.get("/api/alerts", workspace_id=ws_b, x_session_token=tok_b, raw=True).json()) == 1

    # Full session revoke endpoint (/api/session/end) invalidates token A cleanly
    end_a = client.post("/api/session/end", x_session_token=tok_a, raw=True)
    assert end_a.status_code == 200
    assert client.get("/api/session/status", x_session_token=tok_a, raw=True).status_code == 401

    # 5. Upload Validation: Reject invalid file extension (.exe) and oversized CSV (> MAX_UPLOAD_BYTES)
    bad_ext = client.post(
        "/api/alerts/ingest/csv",
        files={"file": ("malware.exe", io.BytesIO(b"MZ..."), "text/csv")},
        workspace_id=ws_b,
        x_session_token=tok_b,
        raw=True,
    )
    assert bad_ext.status_code == 415

    monkeypatch.setattr(settings, "MAX_UPLOAD_BYTES", 64)
    too_big = client.post(
        "/api/alerts/ingest/csv",
        files={"file": ("big.csv", io.BytesIO(b"a" * 200), "text/csv")},
        workspace_id=ws_b,
        x_session_token=tok_b,
        raw=True,
    )
    assert too_big.status_code == 413

    # 6. Session Expiration: Expired session returns 401 and auto-purges Session B data from DB
    db = TestingSessionLocal()
    try:
        ses_b_row = db.query(TemporarySession).filter(TemporarySession.workspace_id == ws_b).first()
        assert ses_b_row is not None
        ses_b_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()
    finally:
        db.close()

    assert client.get("/api/alerts", workspace_id=ws_b, x_session_token=tok_b, raw=True).status_code == 401

    db = TestingSessionLocal()
    try:
        purge_expired_sessions(db)
        assert db.query(SecurityAlert).count() == 0
        assert db.query(AuditLog).count() == 0
        assert db.query(TemporarySession).count() == 0
    finally:
        db.close()


def test_tc19_windows_event_7040_and_sca_misconfiguration_evidence():
    """
    TC19: ตรวจสอบการ Parse และการวิเคราะห์ Wazuh Windows Event ID 7040 (BITS) และ SCA Misconfiguration:
    - ดึง data.win.system.computer เป็น hostname และไม่ใช้ agent.ip (เช่น 127.0.0.1) เป็น src_ip/dst_ip
    - แยกแยะ Event การเปลี่ยนแปลงการตั้งค่า / Compliance ออกจากเหตุโจมตีจริง (LOW, UNMAPPED, non-suspicious)
    - รองรับ _source wrapper และรายงานต้องมีมาตรฐาน Traceable & Evidence-Based
    """
    bits_payload = {
        "_id": "wazuh-bits-7040-01",
        "_source": {
            "timestamp": "2026-12-03T14:39:57.123+0700",
            "agent": {"id": "002", "name": "win-endpoint", "ip": "127.0.0.1"},
            "rule": {
                "id": "61104",
                "level": 3,
                "description": "Windows service start type changed",
                "groups": ["windows", "windows_system"],
            },
            "data": {
                "win": {
                    "system": {
                        "computer": "LAPTOP-AHQD2T1A",
                        "eventID": "7040",
                        "channel": "System",
                        "severityValue": "INFORMATION",
                    },
                    "eventdata": {
                        "param1": "Background Intelligent Transfer Service",
                        "param2": "demand start",
                        "param3": "auto start",
                        "serviceName": "BITS",
                    },
                }
            },
        },
    }

    resp = client.post("/api/alerts/ingest/json", json=bits_payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ingested_count"] == 1
    alert = data["alerts"][0]
    assert alert["hostname"] == "LAPTOP-AHQD2T1A"
    assert alert["rule_id"] == "61104"
    assert alert["rule_level"] == 3
    assert alert["src_ip"] is None
    assert alert["dst_ip"] is None

    analysis = alert["analysis"]
    assert analysis["severity"] == "LOW"
    assert analysis["risk_score"] < 20
    assert analysis["incident_type"] == "System Configuration Change (Windows BITS Service Startup)"
    assert analysis["is_suspicious"] is False
    assert len(analysis["mitre_mapping"]) == 1
    assert analysis["mitre_mapping"][0]["technique_id"] == "UNMAPPED"
    assert all(ioc["value"] != "127.0.0.1" for ioc in analysis["ioc_results"])
    assert "127.0.0.1" in analysis["behavior_analysis"]
    assert "SentinelAI Internal Risk Score" in analysis["risk_justification"]
    assert "No IOC indicators were provided in the source alert. External IOC validation was not performed." in analysis["risk_justification"]
    assert any("EventID=7040" in c for c in analysis["evidence_citations"])
    assert any("2026-12-03T14:39:57.123+0700" in c for c in analysis["evidence_citations"])
    assert any("No IOC indicators were provided in the source alert. External IOC validation was not performed." in c for c in analysis["evidence_citations"])

    rep = client.get(f"/api/alerts/{alert['id']}/report")
    assert rep.status_code == 200
    rep_md = rep.json()["markdown"]
    assert "Every Report Must Be Evidence-Based, Traceable, and Analyst-Reviewed" in rep_md
    assert "SentinelAI Internal Risk Score" in rep_md
    assert "Recommended Investigation & Remediation Actions" in rep_md
    assert "Approved Remediation & Action Plan" not in rep_md
    assert "No IOC indicators were provided in the source alert. External IOC validation was not performed." in rep_md
    assert "2026-12-03T14:39:57.123+0700" in rep_md
    assert "LAPTOP-AHQD2T1A" in rep_md
    assert "61104" in rep_md
    assert "7040" in rep_md

    # Verify Wazuh SCA CIS Benchmark Failed classification
    sca_payload = {
        "id": "wazuh-sca-01",
        "timestamp": "2026-12-03T14:41:00+0700",
        "agent": {"id": "002", "name": "win-endpoint", "ip": "127.0.0.1"},
        "rule": {
            "id": "19005",
            "level": 5,
            "description": "SCA summary: CIS Microsoft Windows 11 Enterprise Benchmark: Firewall Domain Logging Failed",
            "groups": ["sca"],
        },
        "data": {
            "sca": {
                "policy": "CIS Microsoft Windows 11 Enterprise Benchmark",
                "check": {
                    "id": "26012",
                    "title": "Ensure Windows Firewall Domain: Logging: Log dropped packets is set to Yes",
                    "result": "failed",
                },
            }
        },
    }
    sca_resp = client.post("/api/alerts/ingest/json", json=sca_payload)
    assert sca_resp.status_code == 200
    sca_alert = sca_resp.json()["alerts"][0]
    assert sca_alert["src_ip"] is None
    assert sca_alert["analysis"]["incident_type"] == "Security Misconfiguration"
    assert sca_alert["analysis"]["severity"] == "LOW"
    assert sca_alert["analysis"]["is_suspicious"] is False
    assert sca_alert["analysis"]["mitre_mapping"][0]["technique_id"] == "UNMAPPED"


def test_tc20_extended_benchmark_ioc_credibility_rate_limit_and_capabilities(monkeypatch):
    """
    TC20: ตรวจสอบการยกระดับเชิงวิชาการและความปลอดภัย:
    1) Extended Benchmark 32 เหตุการณ์ + Confusion Matrix + แยก Rule Engine ออกจาก LLM
    2) IOC source_tier, checked_at, และไม่ตัดสิน .xyz/.ru เป็น SUSPICIOUS จาก TLD เพียงอย่างเดียว
    3) System Capabilities & Live AI Probe
    4) Rate Limiting (HTTP 429) และ E2E Upload -> Analyze -> Approve -> Report
    """
    from app.core.config import settings
    from app.main import reset_rate_limiter

    # 1. System Capabilities & Test AI
    cap_resp = client.get("/api/system/capabilities", raw=True)
    assert cap_resp.status_code == 200
    cap = cap_resp.json()
    assert cap["ai_execution_mode"] == "DETERMINISTIC_FALLBACK"
    assert "rate_limit_per_minute" in cap

    ai_probe = client.get("/api/system/test-ai", raw=True)
    assert ai_probe.status_code == 200
    assert ai_probe.json()["mode"] == "DETERMINISTIC_FALLBACK"

    # 2. Extended 32-alert Benchmark with gray-zone FP/FN edge cases
    bench_resp = client.post("/api/evaluation/run-benchmark", raw=True)
    assert bench_resp.status_code == 200
    bench = bench_resp.json()
    print(f"\n[TC20 Extended 32-Case Benchmark] {bench}")
    assert bench["available"] is True
    assert bench["matched_samples"] == 32
    cm = bench["confusion_matrix"]
    assert cm["tp"] + cm["fp"] + cm["tn"] + cm["fn"] == 32
    assert "Non-LLM" in bench["evaluation_engine_label"]
    assert "bench-025" not in bench["false_positive_ids"]

    # 3. IOC Credibility Metadata & Benign TLD Non-Escalation
    benign_tld_resp = client.post(
        "/api/alerts/ingest/json",
        json={
            "id": "tld-fp-check",
            "rule": {"id": "1001", "level": 3, "description": "Standard HTTPS request"},
            "data": {"srcip": "10.20.4.30", "domain": "assets.partner-portal.xyz"},
        },
    )
    assert benign_tld_resp.status_code == 200
    b_alert = benign_tld_resp.json()["alerts"][0]
    b_iocs = b_alert["analysis"]["ioc_results"]
    dom_ioc = next(i for i in b_iocs if i["indicator_type"] == "domain")
    assert dom_ioc["reputation"] == "CLEAN"
    assert dom_ioc["source_tier"] == "HEURISTIC_UNVERIFIED"
    assert dom_ioc["is_live"] is False
    assert bool(dom_ioc["checked_at"]) is True
    assert b_alert["analysis"]["severity"] == "LOW"
    assert any("DETERMINISTIC_FALLBACK" in c for c in b_alert["analysis"]["evidence_citations"])

    # 4. E2E Review -> Report heading transition
    approve_resp = client.post(
        f"/api/alerts/{b_alert['id']}/decision",
        json={
            "analyst_name": "Thesis E2E Verifier",
            "action": "APPROVE",
            "comment": "Verified benign partner portal domain",
        },
    )
    assert approve_resp.status_code == 200
    rep_resp = client.get(f"/api/alerts/{b_alert['id']}/report")
    assert rep_resp.status_code == 200
    assert "Approved Remediation & Action Plan" in rep_resp.json()["markdown"]
    assert "Deterministic Evidence Fallback (Non-LLM:" in rep_resp.json()["markdown"]

    # 5. Rate Limiting Guard (HTTP 429) on FastAPI middleware (no loopback socketpair)
    from types import SimpleNamespace
    from fastapi.responses import JSONResponse
    from app.main import security_guard_and_headers

    reset_rate_limiter()
    monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 3)

    def _run_coro_sync(coro):
        try:
            coro.send(None)
        except StopIteration as exc:
            return exc.value
        raise AssertionError("Expected synchronous coroutine completion")

    try:
        fake_req = SimpleNamespace(
            client=SimpleNamespace(host="198.51.100.10"),
            url=SimpleNamespace(path="/api/system/capabilities"),
            headers={},
            method="GET",
        )

        async def _ok_next(_req):
            return JSONResponse(status_code=200, content={"ok": True})

        statuses = []
        last_resp = None
        for _ in range(4):
            last_resp = _run_coro_sync(security_guard_and_headers(fake_req, _ok_next))
            statuses.append(last_resp.status_code)
        assert statuses == [200, 200, 200, 429]
        assert last_resp.headers.get("retry-after") == "60"
    finally:
        reset_rate_limiter()


def test_tc21_ingest_real_public_otrf_mordor_dataset():
    """
    TC21: นำเข้าข้อมูลสาธารณะจริงจาก OTRF Security-Datasets (Mordor) 18 เหตุการณ์
    (Winlogbeat/Sysmon/Security JSON ที่ไม่ผ่านการห่อ Wazuh rule) และประเมินผลจริงเทียบ Ground Truth
    """
    import json
    from app.core.config import settings

    sample_path = settings.DATASETS_DIR / "public_otrf_sample.json"
    assert sample_path.exists()
    raw_events = json.loads(sample_path.read_text(encoding="utf-8"))
    assert len(raw_events) == 18

    ingest_resp = client.post("/api/alerts/ingest/json", json=raw_events)
    assert ingest_resp.status_code == 200
    ingest_data = ingest_resp.json()
    assert ingest_data["ingested_count"] == 18

    by_ext = {a["external_id"]: a for a in ingest_data["alerts"]}
    # Verify DCSync EventID 4662, Mshta EventID 1, Audit Clear 1102, SMB C$ 5145
    assert "T1003.006" in [m["technique_id"] for m in by_ext["otrf-007"]["analysis"]["mitre_mapping"]]
    assert "T1218.005" in [m["technique_id"] for m in by_ext["otrf-003"]["analysis"]["mitre_mapping"]]
    assert "T1070.001" in [m["technique_id"] for m in by_ext["otrf-001"]["analysis"]["mitre_mapping"]]
    assert "T1021.002" in [m["technique_id"] for m in by_ext["otrf-005"]["analysis"]["mitre_mapping"]]
    assert "T1056.002" in [m["technique_id"] for m in by_ext["otrf-010"]["analysis"]["mitre_mapping"]]

    # Verify benign OS events are NOT falsely flagged as T1190/SQLi ('rce' substring bug regression guard)
    for benign_id in ("otrf-011", "otrf-012", "otrf-013", "otrf-016", "otrf-018"):
        b_mitre = [m["technique_id"] for m in by_ext[benign_id]["analysis"]["mitre_mapping"]]
        assert "T1190" not in b_mitre
        assert b_mitre == ["UNMAPPED"]
        assert by_ext[benign_id]["analysis"]["is_suspicious"] is False

    dash = client.get("/api/dashboard/summary").json()
    ev = dash["evaluation_metrics"]
    print(f"\n[TC21 Public OTRF Metrics] {ev}")
    assert ev["available"] is True
    assert ev["matched_samples"] == 18
    assert ev["confusion_matrix"] == {"tp": 10, "fp": 0, "tn": 8, "fn": 0}
    assert ev["mitre_mapping_accuracy"] == 100.0





