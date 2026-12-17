"""System capabilities, AI provider probes, benchmark evaluation, and dashboard metrics endpoints."""

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.orm import Session

from app.ai_engine.analyzer import is_live_llm_provider, probe_ai_provider
from app.core.config import settings
from app.core.database import get_db
from app.mitre_mapping.mapper import map_alert_to_mitre
from app.models.alert import SecurityAlert
from app.rule_engine.evaluator import evaluate_alert_risk
from app.services.ioc_enrichment import enrich_alert_iocs
from app.services.normalizer import normalize_alert_payload
from .session_auth import _authorize_workspace

router = APIRouter(tags=["System, Evaluation & Dashboard"])


def _evaluate_predictions_against_gt(
    records: List[Dict[str, Any]],
    gt_map: Dict[str, Dict[str, Any]],
    dataset_name: str,
) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    sev_correct = 0
    sev_applicable = 0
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

        if gt.get("expected_severity"):
            sev_applicable += 1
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
        "severity_accuracy": round((sev_correct / sev_applicable) * 100, 1) if sev_applicable > 0 else 100.0,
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
    (public_otrf_ground_truth.json & extended_ground_truth.json) with full Confusion Matrix
    and transparent Rule Engine vs Live LLM breakdown.
    """
    gt_map: Dict[str, Dict[str, Any]] = {}
    ext_path = settings.DATASETS_DIR / "extended_ground_truth.json"
    otrf_path = settings.DATASETS_DIR / "public_otrf_ground_truth.json"

    if ext_path.exists():
        for item in json.loads(ext_path.read_text(encoding="utf-8")):
            if "external_id" in item:
                gt_map[item["external_id"]] = item
    if otrf_path.exists():
        for item in json.loads(otrf_path.read_text(encoding="utf-8")):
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

    if any(str(r["external_id"]).startswith("otrf-") for r in records):
        dataset_name = "public_otrf_ground_truth.json (OTRF/Mordor Public Windows Logs)"
    elif any(str(r["external_id"]).startswith("bench-") for r in records):
        dataset_name = "extended_ground_truth.json"
    else:
        dataset_name = "public_otrf_ground_truth.json"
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
