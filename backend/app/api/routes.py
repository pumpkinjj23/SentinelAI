"""SentinelAI API router aggregator and backwards-compatible public endpoint exports."""

from fastapi import APIRouter

from .alert_routes import (
    add_alert_evidence_image,
    clear_temporary_alerts,
    delete_alert_evidence_image,
    generate_incident_report,
    get_alert_detail,
    ingest_csv_alerts,
    ingest_json_alerts,
    list_alerts,
    list_audit_logs,
    list_import_history,
    reanalyze_alert,
    router as alert_router,
    seed_demo_datasets,
    submit_analyst_decision,
)
from .evaluation_routes import (
    get_dashboard_summary,
    get_system_capabilities,
    router as evaluation_router,
    run_extended_benchmark,
    test_ai_provider_endpoint,
)
from .session_auth import purge_expired_sessions
from .session_routes import (
    end_temporary_session,
    get_temporary_session_status,
    router as session_router,
    start_temporary_session,
)
from .workspace_routes import (
    accept_workspace_invitation,
    create_workspace,
    create_workspace_invitation,
    delete_workspace,
    list_known_users,
    list_my_pending_invitations,
    list_workspace_invitations,
    list_workspace_members,
    list_workspaces,
    remove_workspace_member,
    revoke_workspace_invitation,
    router as workspace_router,
    update_workspace_member,
    verify_passwordless_email,
)

router = APIRouter(prefix="/api", tags=["SentinelAI API"])
router.include_router(session_router)
router.include_router(workspace_router)
router.include_router(alert_router)
router.include_router(evaluation_router)

__all__ = [
    "router",
    "purge_expired_sessions",
    "start_temporary_session",
    "get_temporary_session_status",
    "end_temporary_session",
    "verify_passwordless_email",
    "list_known_users",
    "list_workspaces",
    "create_workspace",
    "delete_workspace",
    "list_workspace_members",
    "update_workspace_member",
    "remove_workspace_member",
    "list_my_pending_invitations",
    "list_workspace_invitations",
    "create_workspace_invitation",
    "accept_workspace_invitation",
    "revoke_workspace_invitation",
    "list_import_history",
    "ingest_json_alerts",
    "ingest_csv_alerts",
    "seed_demo_datasets",
    "clear_temporary_alerts",
    "list_alerts",
    "get_alert_detail",
    "submit_analyst_decision",
    "add_alert_evidence_image",
    "delete_alert_evidence_image",
    "reanalyze_alert",
    "generate_incident_report",
    "get_system_capabilities",
    "test_ai_provider_endpoint",
    "run_extended_benchmark",
    "get_dashboard_summary",
    "list_audit_logs",
]
