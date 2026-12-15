import csv
import hashlib
import io
from datetime import datetime, timezone
from typing import Any, Dict, List

try:
    import pandas as pd
except ImportError:
    pd = None


class AlertValidationError(ValueError):
    """Raised when an incoming alert payload lacks mandatory fields."""
    pass


def parse_timestamp(ts_val: Any) -> datetime:
    if not ts_val:
        return datetime.now(timezone.utc)
    if isinstance(ts_val, datetime):
        return ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
    try:
        ts_str = str(ts_val).strip()
        if ts_str.endswith("Z"):
            ts_str = ts_str[:-1] + "+00:00"
        dt = datetime.fromisoformat(ts_str)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def compute_dedup_hash(
    source: str,
    rule_id: str,
    hostname: str,
    src_ip: str,
    dst_ip: str,
    username: str,
    description: str,
) -> str:
    """
    Computes a deterministic SHA-256 fingerprint for deduplicating repeated alerts.
    """
    key = "|".join(
        [
            str(source or "").lower().strip(),
            str(rule_id or "").lower().strip(),
            str(hostname or "").lower().strip(),
            str(src_ip or "").lower().strip(),
            str(dst_ip or "").lower().strip(),
            str(username or "").lower().strip(),
            str(description or "").lower().strip(),
        ]
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def normalize_alert_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalizes either a Wazuh JSON alert or a flat/generic JSON/CSV alert row
    into SentinelAI's canonical alert format.
    """
    if not isinstance(payload, dict) or not payload:
        raise AlertValidationError("Alert payload must be a non-empty JSON object.")

    outer_id = payload.get("_id")
    if isinstance(payload.get("_source"), dict) and "rule" not in payload and "agent" not in payload:
        payload = dict(payload["_source"])
        if outer_id and not payload.get("id") and not payload.get("external_id"):
            payload["id"] = outer_id

    # Detect Wazuh structured format vs raw Winlogbeat/OTRF/Sysmon format vs flat format
    rule_obj = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}
    agent_obj = payload.get("agent") if isinstance(payload.get("agent"), dict) else {}
    data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    win_obj = data_obj.get("win") if isinstance(data_obj.get("win"), dict) else {}
    win_system = win_obj.get("system") if isinstance(win_obj.get("system"), dict) else {}
    win_eventdata = win_obj.get("eventdata") if isinstance(win_obj.get("eventdata"), dict) else {}
    sca_obj = data_obj.get("sca") if isinstance(data_obj.get("sca"), dict) else {}
    sca_check = sca_obj.get("check") if isinstance(sca_obj.get("check"), dict) else {}
    host_obj = payload.get("host") if isinstance(payload.get("host"), dict) else {}

    raw_event_id = win_system.get("eventID") or payload.get("EventID")
    raw_channel = win_system.get("channel") or payload.get("Channel")
    raw_message = str(payload.get("Message") or "").strip()
    is_raw_winlog = raw_event_id is not None or bool(raw_channel)

    description = (
        rule_obj.get("description")
        or sca_check.get("title")
        or payload.get("description")
        or payload.get("message")
        or payload.get("title")
    )
    if (not description or not str(description).strip()) and is_raw_winlog:
        first_line = next((ln.strip().rstrip(":") for ln in raw_message.splitlines() if ln.strip()), "")
        proc_hint = (
            payload.get("Image")
            or payload.get("NewProcessName")
            or payload.get("SourceImage")
            or payload.get("ShareName")
            or payload.get("Application")
        )
        detail_hint = payload.get("RelativeTargetName") or payload.get("TargetFilename") or payload.get("TargetImage")
        parts = [f"Windows EventID {raw_event_id}" if raw_event_id is not None else "Windows Telemetry"]
        if first_line:
            parts.append(first_line)
        if proc_hint:
            parts.append(str(proc_hint))
        if detail_hint:
            parts.append(str(detail_hint))
        description = " — ".join(parts)

    if not description or not str(description).strip() or str(description).strip().lower() == "nan":
        raise AlertValidationError("Missing mandatory alert 'description' or 'rule.description'.")

    description = str(description).strip()

    external_id = (
        payload.get("id")
        or payload.get("event_id")
        or payload.get("alert_id")
        or payload.get("external_id")
    )
    external_id = str(external_id).strip() if external_id and str(external_id).lower() != "nan" else None

    source = payload.get("source") or (
        "Wazuh"
        if rule_obj or agent_obj
        else ("Winlogbeat/OTRF" if is_raw_winlog else "Custom-JSON")
    )
    rule_id = str(
        rule_obj.get("id")
        or payload.get("rule_id")
        or (f"WIN-EID-{raw_event_id}" if raw_event_id is not None else "RULE-GEN")
    )

    default_level = 3 if (is_raw_winlog and rule_obj.get("level") is None and payload.get("rule_level") is None) else 6
    raw_level = rule_obj.get("level") if rule_obj.get("level") is not None else payload.get("rule_level", default_level)
    try:
        rule_level = max(0, min(16, int(float(raw_level))))
    except (ValueError, TypeError):
        rule_level = default_level

    hostname = (
        win_system.get("computer")
        or payload.get("Hostname")
        or payload.get("hostname")
        or data_obj.get("hostname")
        or agent_obj.get("name")
        or host_obj.get("name")
        or (payload.get("host") if isinstance(payload.get("host"), str) else None)
        or "unknown-host"
    )
    # Never fall back to agent.ip (e.g. 127.0.0.1) as src_ip or dst_ip:
    # agent.ip identifies the Wazuh agent transport address, not an attack network flow.
    src_ip = (
        data_obj.get("srcip")
        or data_obj.get("src_ip")
        or win_eventdata.get("ipAddress")
        or payload.get("SourceIp")
        or payload.get("IpAddress")
        or payload.get("SourceAddress")
        or payload.get("src_ip")
        or payload.get("srcip")
    )
    dst_ip = (
        data_obj.get("dstip")
        or data_obj.get("dst_ip")
        or payload.get("DestinationIp")
        or payload.get("DestAddress")
        or payload.get("dst_ip")
        or payload.get("dstip")
    )
    username = (
        data_obj.get("srcuser")
        or data_obj.get("dstuser")
        or win_eventdata.get("targetUserName")
        or win_eventdata.get("subjectUserName")
        or payload.get("User")
        or payload.get("SubjectUserName")
        or payload.get("AccountName")
        or payload.get("username")
        or payload.get("user")
    )
    process_name = (
        data_obj.get("process")
        or win_eventdata.get("image")
        or payload.get("Image")
        or payload.get("NewProcessName")
        or payload.get("SourceImage")
        or payload.get("Application")
        or payload.get("process_name")
        or payload.get("process")
    )
    command_line = (
        data_obj.get("command_line")
        or win_eventdata.get("commandLine")
        or data_obj.get("url")
        or payload.get("CommandLine")
        or payload.get("ScriptBlockText")
        or payload.get("TargetFilename")
        or payload.get("RelativeTargetName")
        or payload.get("command_line")
    )
    domain = data_obj.get("domain") or payload.get("domain") or payload.get("QueryName")
    file_hash = data_obj.get("file_hash") or payload.get("file_hash")
    if not file_hash and isinstance(payload.get("Hashes"), str):
        for token in payload["Hashes"].split(","):
            k, _, v = token.strip().partition("=")
            if k.upper() == "SHA256" and v:
                file_hash = v.strip()
                break
            if k.upper() == "MD5" and v and not file_hash:
                file_hash = v.strip()
    protocol = (
        data_obj.get("protocol")
        or payload.get("Protocol")
        or payload.get("protocol")
        or raw_channel
    )

    raw_log = payload.get("full_log") or payload.get("raw_log") or raw_message or None
    if not raw_log and win_system:
        win_parts = [
            f"Computer={win_system.get('computer')}" if win_system.get("computer") else None,
            f"EventID={win_system.get('eventID')}" if win_system.get("eventID") else None,
            f"Channel={win_system.get('channel')}" if win_system.get("channel") else None,
            f"Severity={win_system.get('severityValue')}" if win_system.get("severityValue") else None,
            f"Service={win_eventdata.get('param1') or win_eventdata.get('serviceName')}"
            if (win_eventdata.get("param1") or win_eventdata.get("serviceName"))
            else None,
            f"PreviousStart={win_eventdata.get('param2')}" if win_eventdata.get("param2") else None,
            f"NewStart={win_eventdata.get('param3')}" if win_eventdata.get("param3") else None,
            f"BinaryPath={win_eventdata.get('param4')}" if win_eventdata.get("param4") else None,
        ]
        win_detail = ", ".join(p for p in win_parts if p)
        raw_log = f"{description} ({win_detail})" if win_detail else description
    elif not raw_log and sca_obj:
        sca_parts = [
            f"Policy={sca_obj.get('policy')}" if sca_obj.get("policy") else None,
            f"Check={sca_check.get('title')}" if sca_check.get("title") else None,
            f"Result={sca_check.get('result')}" if sca_check.get("result") else None,
        ]
        sca_detail = ", ".join(p for p in sca_parts if p)
        raw_log = f"{description} ({sca_detail})" if sca_detail else description
    if not raw_log:
        raw_log = description

    def clean_opt(val: Any) -> str | None:
        if val is None:
            return None
        s = str(val).strip()
        if not s or s.lower() in ("nan", "none", "null"):
            return None
        return s

    hostname = clean_opt(hostname) or "unknown-host"
    src_ip = clean_opt(src_ip)
    dst_ip = clean_opt(dst_ip)
    username = clean_opt(username)
    process_name = clean_opt(process_name)
    command_line = clean_opt(command_line)
    domain = clean_opt(domain)
    file_hash = clean_opt(file_hash)
    protocol = clean_opt(protocol)
    raw_log = clean_opt(raw_log) or description

    dedup_hash = compute_dedup_hash(
        source=str(source),
        rule_id=rule_id,
        hostname=hostname,
        src_ip=src_ip or "",
        dst_ip=dst_ip or "",
        username=username or "",
        description=description,
    )

    return {
        "external_id": external_id,
        "dedup_hash": dedup_hash,
        "source": str(source).strip(),
        "timestamp": parse_timestamp(payload.get("timestamp") or payload.get("@timestamp") or payload.get("TimeCreated")),
        "rule_id": rule_id,
        "rule_level": rule_level,
        "description": description,
        "hostname": hostname,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "username": username,
        "process_name": process_name,
        "command_line": command_line,
        "domain": domain,
        "file_hash": file_hash,
        "protocol": protocol,
        "raw_log": raw_log,
        "raw_payload": payload,
    }


def parse_csv_content(csv_bytes: bytes) -> List[Dict[str, Any]]:
    """
    Uses Pandas (with standard library csv.DictReader fallback) to parse CSV security log files
    into a list of raw dictionary payloads.
    """
    if pd is not None:
        try:
            df = pd.read_csv(io.BytesIO(csv_bytes)).fillna("")
            if df.empty:
                raise AlertValidationError("Uploaded CSV file contains no rows.")
            return df.to_dict(orient="records")
        except AlertValidationError:
            raise
        except Exception as exc:
            raise AlertValidationError(f"Invalid CSV file format: {exc}") from exc

    try:
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        records = [dict(row) for row in reader]
    except Exception as exc:
        raise AlertValidationError(f"Invalid CSV file format: {exc}") from exc

    if not records:
        raise AlertValidationError("Uploaded CSV file contains no rows.")

    return records
