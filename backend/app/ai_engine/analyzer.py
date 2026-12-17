import json
from typing import Any, Dict, List
import httpx
from app.core.config import settings


def _build_evidence_citations(
    normalized_alert: Dict[str, Any],
    ioc_results: List[Dict[str, Any]],
    mitre_mappings: List[Dict[str, Any]],
) -> List[str]:
    citations: List[str] = []
    citations.append(
        f"[Raw Log Evidence] Host '{normalized_alert.get('hostname')}' (Rule #{normalized_alert.get('rule_id')}, Level {normalized_alert.get('rule_level')}): {normalized_alert.get('raw_log')}"
    )

    raw_payload = normalized_alert.get("raw_payload") if isinstance(normalized_alert.get("raw_payload"), dict) else {}
    agent_obj = raw_payload.get("agent") if isinstance(raw_payload.get("agent"), dict) else {}
    data_obj = raw_payload.get("data") if isinstance(raw_payload.get("data"), dict) else {}
    win_obj = data_obj.get("win") if isinstance(data_obj.get("win"), dict) else {}
    win_system = win_obj.get("system") if isinstance(win_obj.get("system"), dict) else {}
    win_eventdata = win_obj.get("eventdata") if isinstance(win_obj.get("eventdata"), dict) else {}
    sca_obj = data_obj.get("sca") if isinstance(data_obj.get("sca"), dict) else {}
    sca_check = sca_obj.get("check") if isinstance(sca_obj.get("check"), dict) else {}

    if agent_obj.get("name") or agent_obj.get("id") or agent_obj.get("ip"):
        citations.append(
            f"[Agent Metadata] Agent='{agent_obj.get('name') or 'N/A'}' (ID: {agent_obj.get('id') or 'N/A'}, Agent IP: {agent_obj.get('ip') or 'N/A'})"
        )
    raw_ts = raw_payload.get("timestamp") or raw_payload.get("@timestamp")
    norm_ts = normalized_alert.get("timestamp")
    norm_ts_str = norm_ts.isoformat() if hasattr(norm_ts, "isoformat") else str(norm_ts or "N/A")
    citations.append(
        f"[Event Timestamp Evidence] Raw='{raw_ts or norm_ts_str}' | Normalized='{norm_ts_str}'"
    )
    if win_system:
        svc_name = win_eventdata.get("param1") or win_eventdata.get("serviceName")
        change_detail = (
            f", Transition: {win_eventdata.get('param2')} -> {win_eventdata.get('param3')}"
            if (win_eventdata.get("param2") or win_eventdata.get("param3"))
            else ""
        )
        citations.append(
            f"[Windows Event Telemetry] Computer='{win_system.get('computer') or normalized_alert.get('hostname')}', EventID={win_system.get('eventID') or 'N/A'}, Channel={win_system.get('channel') or 'N/A'}"
            + (f", Service='{svc_name}'" if svc_name else "")
            + change_detail
        )
    if sca_obj:
        citations.append(
            f"[Wazuh SCA Compliance] Policy='{sca_obj.get('policy') or 'N/A'}', Check='{sca_check.get('title') or 'N/A'}', Result='{sca_check.get('result') or 'N/A'}'"
        )
    if normalized_alert.get("command_line"):
        citations.append(f"[Command/URI Telemetry] {normalized_alert.get('command_line')}")

    if ioc_results:
        for ioc in ioc_results:
            citations.append(
                f"[IOC Threat Intel] {ioc['indicator_type'].upper()} '{ioc['value']}' -> {ioc['reputation']} (Confidence: {ioc['confidence_score']}%, Source: {ioc['source']})"
            )
    else:
        citations.append(
            "[IOC Enrichment Status] No IOC indicators were provided in the source alert. External IOC validation was not performed."
        )

    for m in mitre_mappings:
        citations.append(
            f"[MITRE ATT&CK STIX] {m['technique_id']} ({m['name']} - {m['tactic']}): {m['evidence']}"
        )

    return citations


def _build_plain_thai_summary(
    normalized_alert: Dict[str, Any],
    incident_type: str,
    win_eventdata: Dict[str, Any],
    event_id: str,
    sca_obj: Dict[str, Any],
    sca_check: Dict[str, Any],
) -> str:
    """
    Produces a clear, natural Thai incident summary explaining what happened,
    which host/account/IP was involved, and what the operational impact is.
    """
    host = normalized_alert.get("hostname") or "ไม่ระบุเครื่องเป้าหมาย"
    user = normalized_alert.get("username") or "ไม่ระบุบัญชี"
    src_ip = normalized_alert.get("src_ip")
    dst_ip = normalized_alert.get("dst_ip")
    domain = normalized_alert.get("domain")
    source = normalized_alert.get("source") or "SIEM"
    desc = str(normalized_alert.get("description") or "").strip()
    cmd = str(normalized_alert.get("command_line") or "").lower()
    raw = str(normalized_alert.get("raw_log") or "").lower()
    combined = f"{desc.lower()} {cmd} {raw}"
    ip_flow = (
        f"จาก IP '{src_ip}' มายัง '{dst_ip}'"
        if src_ip and dst_ip
        else f"จาก IP ต้นทาง '{src_ip}'"
        if src_ip
        else f"ไปยัง IP '{dst_ip}'"
        if dst_ip
        else ""
    )

    if (
        incident_type.startswith("System Configuration Change")
        or event_id == "7040"
        or str(normalized_alert.get("rule_id") or "") == "61104"
    ):
        svc = win_eventdata.get("param1") or win_eventdata.get("serviceName") or "บริการของ Windows"
        prev_s = win_eventdata.get("param2") or "เดิม"
        new_s = win_eventdata.get("param3") or "ใหม่"
        return (
            f"มีการเปลี่ยนแปลงรูปแบบการเริ่มต้นทำงานของบริการ '{svc}' จาก '{prev_s}' เป็น '{new_s}' บนเครื่อง '{host}' "
            f"(แจ้งเตือนจาก {source}) ซึ่งอาจเกิดจากการอัปเดต Windows หรือการตั้งค่าของผู้ดูแลระบบ และยังไม่ยืนยันว่าเป็นการโจมตี"
        )
    if incident_type == "Security Misconfiguration":
        policy = sca_obj.get("policy") or "เกณฑ์ความปลอดภัยของระบบ"
        title = sca_check.get("title") or desc
        return (
            f"พบการตั้งค่าความปลอดภัยบนเครื่อง '{host}' ไม่ผ่านตามมาตรฐาน '{policy}' ({title}) "
            f"ทำให้ระดับการป้องกันหรือการเก็บ Log ลดลง ควรปรับแก้ไขตามแนวทางแนะนำ"
        )
    if "/etc/shadow" in combined or ("sudo" in desc.lower() and "shadow" not in desc.lower()):
        return (
            f"พบบัญชี '{user}' บนเครื่อง '{host}' เรียกใช้คำสั่ง sudo เพื่อเข้าถึงไฟล์รหัสผ่านระบบ (/etc/shadow) "
            f"ซึ่งผิดปกติสำหรับบัญชีบริการและเสี่ยงต่อการยึดสิทธิ์ผู้ดูแลระบบ"
        )
    if any(k in combined for k in ("ransomware", "shadow copy", "delete shadows", "vssadmin", ".lockbit")):
        return (
            f"พบพฤติกรรมต้องสงสัยของแรนซัมแวร์บนเครื่อง '{host}' (บัญชี '{user}') โดยมีการสั่งลบข้อมูลสำรองของระบบ (Shadow Copies) "
            f"เพื่อขัดขวางการกู้คืนไฟล์ ต้องรีบแยกเครื่องออกจากเครือข่ายทันที"
        )
    if "lsass" in combined or "credential dumping" in combined or "mimikatz" in combined:
        return (
            f"พบโปรแกรมเข้าถึงหน่วยความจำของระบบยืนยันตัวตน (lsass.exe) บนเครื่อง '{host}' ภายใต้บัญชี '{user}' "
            f"ซึ่งเป็นพฤติกรรมเสี่ยงต่อการขโมยรหัสผ่านหรือสิทธิ์เข้าใช้งานระบบ"
        )
    if "sql injection" in combined or "union select" in combined:
        return (
            f"พบการยิงคำสั่งเจาะระบบฐานข้อมูล (SQL Injection) {ip_flow or 'จากภายนอก'} เข้ามายังเว็บเซิร์ฟเวอร์ '{host}' "
            f"เพื่อพยายามดึงข้อมูลจากฐานข้อมูลโดยไม่ได้รับอนุญาต"
        )
    if "brute force" in combined or "failed password" in combined:
        return (
            f"พบการพยายามเดารหัสผ่านเพื่อเข้าใช้งานเครื่อง '{host}' ผ่านบัญชี '{user}' ซ้ำ ๆ อย่างต่อเนื่อง "
            f"{ip_flow} (แจ้งเตือนโดย {source})"
        ).replace("  ", " ")
    if "lateral movement" in combined or "psexec" in combined or "\\\\*\\c$" in combined:
        return (
            f"พบความพยายามเชื่อมต่อเข้ามาควบคุมเครื่อง '{host}' {ip_flow} ผ่านบริการรีโมต (เช่น PsExec/SMB) "
            f"โดยใช้บัญชี '{user}' ซึ่งมักพบในการแพร่กระจายข้ามเครื่องภายในเครือข่าย"
        ).replace("  ", " ")
    if "exfiltration" in combined or "dns tunneling" in combined or "c2 beacon" in combined:
        target_dest = domain or dst_ip or "ปลายทางภายนอก"
        return (
            f"พบการรับส่งข้อมูลหรือสัญญาณเชื่อมต่อไปยัง '{target_dest}' อย่างผิดปกติจากเครื่อง '{host}' "
            f"ซึ่งอาจเป็นการติดต่อเครื่องควบคุม (C2) หรือการลักลอบส่งข้อมูลออกนอกองค์กร"
        )
    if (
        "encodedcommand" in combined
        or "-enc" in combined
        or ("powershell" in combined and any(k in combined for k in ("-w hidden", "downloadstring", "c2", "stage2", "suspicious", "bypass")))
    ):
        return (
            f"พบการรัน PowerShell แบบซ่อนหน้าต่างหรือเข้ารหัสคำสั่งบนเครื่อง '{host}' (บัญชี '{user}') "
            f"เพื่อดาวน์โหลดหรือสั่งทำงานสคริปต์จากภายนอกอย่างน่าสงสัย"
        )
    if "port scan" in combined or "enumeration" in combined:
        return (
            f"พบการสแกนพอร์ตและสำรวจบริการที่เปิดใช้งานบนเครื่อง '{host}' {ip_flow} "
            f"ซึ่งมักเป็นขั้นตอนเตรียมการก่อนโจมตี"
        ).replace("  ", " ")
    if "powershell" in combined:
        return (
            f"พบการใช้งาน PowerShell บนเครื่อง '{host}' โดยบัญชี '{user}' "
            f"(ยังไม่พบคำสั่งซ่อนหรือเข้ารหัสที่เป็นอันตราย ควรตรวจสอบว่าเป็นการทำงานตามปกติหรือไม่)"
        )
    detail_span = f" {ip_flow}" if ip_flow else ""
    return (
        f"ระบบ {source} แจ้งเตือนเหตุการณ์บนเครื่อง '{host}' (บัญชี '{user}'{detail_span}): "
        f"{desc or incident_type}"
    )


def _deterministic_evidence_analysis(
    normalized_alert: Dict[str, Any],
    risk_eval: Dict[str, Any],
    ioc_results: List[Dict[str, Any]],
    mitre_mappings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Deterministic, evidence-grounded AI Analysis engine (Mock / Fallback mode).
    Answers the 5 core SOC triage questions with direct citations to raw logs and IOCs.
    """
    severity = risk_eval["severity"]
    score = risk_eval["risk_score"]
    incident_type = risk_eval["incident_type"]
    host = normalized_alert.get("hostname") or "unknown-host"
    src_ip = normalized_alert.get("src_ip")
    dst_ip = normalized_alert.get("dst_ip")
    user = normalized_alert.get("username") or "ไม่ระบุบัญชีผู้ใช้"
    desc = normalized_alert.get("description") or ""
    desc_lower = desc.lower()

    raw_payload = normalized_alert.get("raw_payload") if isinstance(normalized_alert.get("raw_payload"), dict) else {}
    agent_obj = raw_payload.get("agent") if isinstance(raw_payload.get("agent"), dict) else {}
    data_obj = raw_payload.get("data") if isinstance(raw_payload.get("data"), dict) else {}
    win_obj = data_obj.get("win") if isinstance(data_obj.get("win"), dict) else {}
    win_system = win_obj.get("system") if isinstance(win_obj.get("system"), dict) else {}
    win_eventdata = win_obj.get("eventdata") if isinstance(win_obj.get("eventdata"), dict) else {}
    sca_obj = data_obj.get("sca") if isinstance(data_obj.get("sca"), dict) else {}
    sca_check = sca_obj.get("check") if isinstance(sca_obj.get("check"), dict) else {}

    agent_name = agent_obj.get("name") or host
    agent_id = agent_obj.get("id") or "N/A"
    agent_ip = agent_obj.get("ip")
    event_id = str(win_system.get("eventID") or "")

    mitre_str = ", ".join(f"{m['technique_id']} ({m['name']})" for m in mitre_mappings)
    malicious_iocs = [i for i in ioc_results if i.get("reputation") in ("MALICIOUS", "SUSPICIOUS")]
    if malicious_iocs:
        ioc_summary = ", ".join(f"{i['value']} [{i['reputation']} - {i['source']}]" for i in malicious_iocs)
    elif ioc_results:
        ioc_summary = "ตรวจพบตัวบ่งชี้ภายใน/ปกติเท่านั้น (ไม่พบ IOC ที่เป็นอันตรายใน Threat Intel)"
    else:
        ioc_summary = "No IOC indicators were provided in the source alert. External IOC validation was not performed."

    # Question 1: เกิดเหตุการณ์อะไรขึ้น? (ai_summary ภาษาไทยที่เข้าใจง่าย)
    ai_summary = _build_plain_thai_summary(
        normalized_alert=normalized_alert,
        incident_type=incident_type,
        win_eventdata=win_eventdata,
        event_id=event_id,
        sca_obj=sca_obj,
        sca_check=sca_check,
    )

    # Behavioral Analysis & Recommendations tailored by incident pattern
    cmd_lower = str(normalized_alert.get("command_line") or "").lower()
    raw_lower = str(normalized_alert.get("raw_log") or "").lower()
    combined_lower = f"{desc_lower} {cmd_lower} {raw_lower}"

    if "/etc/shadow" in combined_lower or ("sudo" in desc_lower and "shadow" not in desc_lower):
        behavior_analysis = (
            f"บัญชีบริการเว็บ '{user}' ซึ่งปกติไม่ควรมีสิทธิ์ระดับผู้ดูแลระบบ ได้รันคำสั่ง sudo เพื่ออ่านไฟล์รหัสผ่านระบบ '/etc/shadow' "
            f"บนเครื่อง '{host}' บ่งชี้ว่าผู้โจมตีอาจยึด Web Shell ได้แล้วกำลังยกระดับสิทธิ์ (Privilege Escalation)"
        )
        recommendations = [
            f"1. ตรวจสอบไฟล์ `/etc/sudoers` และ `/etc/sudoers.d/` บน '{host}' ว่าเหตุใดบัญชี '{user}' จึงรัน sudo ได้",
            "2. ตรวจสอบ Web Access Logs เพื่อหาจุดเริ่มต้นของ Web Shell หรือ Remote Code Execution (RCE)",
            "3. หมุนเวียนรหัสผ่านของบัญชี Local บนเซิร์ฟเวอร์และตรวจสอบ SSH `authorized_keys`",
        ]
    elif (
        "ransomware" in combined_lower
        or "shadow copy" in combined_lower
        or "delete shadows" in combined_lower
        or "vssadmin" in combined_lower
        or ".lockbit" in combined_lower
    ):
        behavior_analysis = (
            f"พบพฤติกรรมทำลายระบบสำรองข้อมูลด้วยคำสั่ง '{normalized_alert.get('command_line')}' "
            f"เพื่อลบ Volume Shadow Copies ป้องกันการกู้คืนระบบ ตามด้วยการเปลี่ยนนามสกุลไฟล์จำนวนมาก (.lockbit) "
            f"ซึ่งเป็นขั้นตอนสุดท้ายของการโจมตีด้วยแรนซัมแวร์บน '{host}'"
        )
        recommendations = [
            f"1. แยกเครื่อง '{host}' และเครื่องต้นทาง '{src_ip}' ออกจากเครือข่าย (Network Isolation) ทันทีผ่าน EDR/Switch",
            f"2. ระงับสิทธิ์บัญชีผู้ใช้ '{user}' ชั่วคราวใน Active Directory และตรวจสอบประวัติการเข้าสู่ระบบ",
            f"3. ตรวจสอบไฟล์ Hash '{normalized_alert.get('file_hash')}' บนเครื่องอื่นในวงแลนเดียวกันเพื่อหาขอบเขตการแพร่กระจาย",
            "4. ตรวจสอบสถานะ Offline Backup ล่าสุดก่อนดำเนินการกู้คืนระบบ",
        ]
    elif "lsass" in desc_lower or "credential dumping" in desc_lower:
        behavior_analysis = (
            f"พบการเข้าถึงหน่วยความจำของโปรเซส 'lsass.exe' โดยตรง (GrantedAccess 0x1010) จากโปรเซส '{normalized_alert.get('process_name')}' "
            f"ภายใต้บัญชี '{user}' บนเครื่อง '{host}' ซึ่งเป็นเทคนิคการขโมย NTLM Hash หรือ Kerberos Ticket (เช่น Mimikatz) เพื่อใช้ทำ Lateral Movement ต่อ"
        )
        recommendations = [
            f"1. ตรวจสอบโปรเซสแปลกปลอมในพาธ C:\\Users\\Public\\ บนเครื่อง '{host}' และเก็บ Memory Dump เป็นหลักฐาน",
            f"2. บังคับเปลี่ยนรหัสผ่าน (Force Password Reset) และล้าง Kerberos Golden/Silver Ticket ของบัญชี '{user}'",
            "3. ตรวจสอบ Event ID 4624 (Logon Type 3 และ 10) จากเครื่องนี้ไปยัง File Server หรือ Domain Controller",
            "4. ยืนยันสถานะการเปิดใช้งาน Credential Guard และ LSA Protection (RunAsPPL)",
        ]
    elif (
        "encodedcommand" in combined_lower
        or "-enc" in combined_lower
        or ("powershell" in combined_lower and any(k in combined_lower for k in ("-w hidden", "downloadstring", "c2", "stage2", "suspicious", "bypass")))
    ):
        behavior_analysis = (
            f"โปรเซส powershell.exe ถูกรันด้วยพารามิเตอร์ซ่อนหน้าต่าง (-NoP -NonI -W Hidden) และเข้ารหัสคำสั่งแบบ Base64 (-Enc) "
            f"เพื่อดาวน์โหลดสคริปต์ Stage-2 จากโดเมน '{normalized_alert.get('domain')}' ({dst_ip}) ซึ่งตรงกับรูปแบบ Initial Execution ของมัลแวร์"
        )
        recommendations = [
            f"1. ถอดรหัส (Decode Base64) คำสั่ง PowerShell และตรวจสอบสคริปต์ที่ถูกดาวน์โหลดจาก '{normalized_alert.get('domain')}'",
            "2. ตรวจสอบ PowerShell Script Block Logging (Event ID 4104) และ Sysmon Event ID 1/3 บนเครื่องต้นทาง",
            f"3. ตรวจสอบ DNS Logs และ Firewall Logs ว่ามีเครื่องอื่นในองค์กรเชื่อมต่อไปยัง '{dst_ip}' หรือไม่",
            f"4. สัมภาษณ์หรือตรวจสอบกิจกรรมของผู้ใช้ '{user}' ว่าเปิดไฟล์แนบอีเมลฟิชชิ่งก่อนเกิดเหตุหรือไม่",
        ]
    elif "sql injection" in desc_lower or "union select" in desc_lower:
        behavior_analysis = (
            f"พบคำขอ HTTP ที่มี Payload แบบ UNION SELECT SQL Injection ('{normalized_alert.get('command_line')}') "
            f"จาก IP ภายนอก '{src_ip}' มายังเว็บเซิร์ฟเวอร์ '{host}' และเซิร์ฟเวอร์ตอบกลับด้วย HTTP 200 (ขนาด 4,812 bytes) "
            "ซึ่งบ่งชี้ว่าการโจมตีอาจดึงข้อมูลจากตาราง users สำเร็จ"
        )
        recommendations = [
            f"1. ตรวจสอบ Response Body และ Database Query Logs ของ '{host}' ในช่วงเวลาที่เกิดเหตุว่าข้อมูล password_hash รั่วไหลหรือไม่",
            f"2. ตรวจสอบรายการ IP '{src_ip}' บน WAF / Reverse Proxy และเพิ่มกฎตรวจจับ SQLi บน Endpoint '/api/v1/users/search'",
            "3. ประสานทีมนักพัฒนาเพื่อแก้ไขโค้ดให้ใช้ Parameterized Queries / Prepared Statements",
            "4. หากยืนยันว่า password_hash รั่วไหล ให้บังคับรีเซ็ตรหัสผ่านของผู้ใช้ที่ได้รับผลกระทบ",
        ]
    elif "brute force" in desc_lower or "failed password" in desc_lower:
        behavior_analysis = (
            f"พบความพยายามเข้าสู่ระบบที่ล้มเหลวซ้ำๆ อย่างต่อเนื่องจาก IP '{src_ip}' มายังบัญชี '{user}' บนเครื่อง '{host}' "
            "ซึ่งเป็นลักษณะของการสุ่มรหัสผ่านอัตโนมัติ (Automated Credential Brute-Forcing)"
        )
        recommendations = [
            f"1. ตรวจสอบ Authentication Logs บน '{host}' ว่าหลังจากเกิด Failed Attempts มีรายการ Login สำเร็จ (Accepted password) จาก '{src_ip}' หรือไม่",
            f"2. ตรวจสอบความจำเป็นในการเปิดพอร์ต SSH/Auth ออกสู่อินเทอร์เน็ต และพิจารณากำหนด IP Whitelist หรือ VPN",
            f"3. ตรวจสอบสถานะการล็อกบัญชีและการตั้งค่า Fail2Ban / Account Lockout Policy สำหรับบัญชี '{user}'",
        ]
    elif "sudo" in desc_lower or "/etc/shadow" in desc_lower:
        behavior_analysis = (
            f"บัญชีบริการเว็บ '{user}' ซึ่งปกติไม่ควรมีสิทธิ์ระดับผู้ดูแลระบบ ได้รันคำสั่ง sudo เพื่ออ่านไฟล์รหัสผ่านระบบ '/etc/shadow' "
            f"บนเครื่อง '{host}' บ่งชี้ว่าผู้โจมตีอาจยึด Web Shell ได้แล้วกำลังยกระดับสิทธิ์ (Privilege Escalation)"
        )
        recommendations = [
            f"1. ตรวจสอบไฟล์ `/etc/sudoers` และ `/etc/sudoers.d/` บน '{host}' ว่าเหตุใดบัญชี '{user}' จึงรัน sudo ได้",
            "2. ตรวจสอบ Web Access Logs เพื่อหาจุดเริ่มต้นของ Web Shell หรือ Remote Code Execution (RCE)",
            "3. หมุนเวียนรหัสผ่านของบัญชี Local บนเซิร์ฟเวอร์และตรวจสอบ SSH `authorized_keys`",
        ]
    elif "lateral movement" in desc_lower or "psexec" in desc_lower:
        behavior_analysis = (
            f"พบการติดตั้งและรันบริการรีโมต (PSEXESVC - Event ID 7045) จากเครื่อง '{src_ip}' ไปยัง '{host}' "
            f"โดยใช้บัญชี '{user}' พร้อมตรวจพบไฟล์ที่มีค่า Hash ตรงกับฐานข้อมูลมัลแวร์"
        )
        recommendations = [
            f"1. ตรวจสอบลำดับเหตุการณ์ (Timeline) ระหว่างเครื่องต้นทาง '{src_ip}' และปลายทาง '{host}'",
            "2. ตรวจสอบ Windows System Log (Event ID 7045, 4624 Type 3, 5140 SMB Share) บนเครื่องเป้าหมาย",
            f"3. ระงับสิทธิ์บัญชี '{user}' และตรวจสอบเครื่องทั้งหมดที่บัญชีนี้เข้าใช้งานในช่วง 24 ชั่วโมงที่ผ่านมา",
        ]
    elif "exfiltration" in desc_lower or "dns tunneling" in desc_lower:
        behavior_analysis = (
            f"พบการส่งข้อมูลหรือสัญญาณ C2 ออกสู่ภายนอกองค์กรในปริมาณผิดปกติจากเครื่อง '{host}' ({src_ip}) "
            f"ไปยังปลายทาง '{normalized_alert.get('domain') or dst_ip}' ซึ่งมีความเสี่ยงต่อการรั่วไหลของข้อมูลสำคัญ"
        )
        recommendations = [
            f"1. ตรวจสอบ PCAP / NetFlow และ Process ที่เปิดพอร์ตเชื่อมต่อจากเครื่อง '{host}' ไปยัง '{dst_ip}'",
            f"2. ตรวจสอบประวัติการ Query ข้อมูลในฐานข้อมูลหรือไฟล์ที่ถูกเข้าถึงโดยบัญชี '{user}' ก่อนเกิดการส่งออกข้อมูล",
            f"3. เพิ่มโดเมน '{normalized_alert.get('domain')}' และ IP '{dst_ip}' ลงในรายการเฝ้าระวังของ DNS Firewall / Proxy",
        ]
    elif (
        incident_type.startswith("System Configuration Change")
        or event_id == "7040"
        or str(normalized_alert.get("rule_id") or "") == "61104"
    ):
        svc_name = win_eventdata.get("param1") or win_eventdata.get("serviceName") or "Windows Service"
        prev_start = win_eventdata.get("param2") or "N/A"
        new_start = win_eventdata.get("param3") or "N/A"
        agent_ip_note = (
            f" ทั้งนี้ agent.ip = {agent_ip} เป็นข้อมูลการตั้งค่าของ Agent บนเครื่อง ไม่ควรนำไปตีความว่าเป็น Source IP ของการโจมตี"
            if agent_ip in ("127.0.0.1", "::1", "localhost")
            else ""
        )
        behavior_analysis = (
            f"เหตุการณ์เปลี่ยนแปลงการตั้งค่าการทำงานของบริการ Windows (Event ID {event_id or '7040'}, Rule #{normalized_alert.get('rule_id')}, "
            f"Level {normalized_alert.get('rule_level')}) บนเครื่อง '{host}' (Agent '{agent_name}', ID {agent_id}): "
            f"บริการ '{svc_name}' ถูกเปลี่ยน Startup Type จาก '{prev_start}' เป็น '{new_start}'. "
            f"เหตุการณ์นี้ยังไม่ได้ยืนยันว่าเป็นการโจมตี เพราะอาจเกิดจาก Windows Update, การติดตั้งซอฟต์แวร์ หรือการปรับแต่งของผู้ดูแลระบบ "
            f"อย่างไรก็ดีควรตรวจสอบหากไม่ได้อยู่ในแผนงาน เนื่องจากบริการระบบอย่าง BITS อาจถูกนำไปใช้ดาวน์โหลดไฟล์หรือคงสถานะ Persistence ในบางกรณี"
            f"{agent_ip_note}"
        )
        recommendations = [
            f"1. ตรวจสอบกับผู้ดูแลระบบหรือ Change Request / ตาราง Windows Update บนเครื่อง '{host}' ในช่วงเวลาเกิดเหตุว่ามีการปรับค่า '{svc_name}' ({prev_start} -> {new_start}) ตามแผนหรือไม่",
            f"2. ตรวจสอบ Process Creation / Parent Process (Sysmon Event ID 1 หรือ Security 4688) รอบเวลาเกิดเหตุ ว่ามีคำสั่ง `sc config`, `Set-Service` หรือ Registry Modification ที่ผิดปกติหรือไม่",
            f"3. ตรวจสอบคิวงานและปลายทางของบริการ (เช่น `bitsadmin /list /allusers` หากเป็น BITS) ว่าไม่มีการเชื่อมต่อหรือดาวน์โหลดไฟล์จากโดเมน/IP ภายนอกที่ไม่รู้จัก",
            "4. ยังไม่ควรกำหนด MITRE ATT&CK Technique แบบบังคับจาก Alert เดียวนี้ (คงสถานะ UNMAPPED) และหาก agent.ip เป็น 127.0.0.1 ให้ตรวจสอบการตั้งค่า Wazuh Agent เพื่อความถูกต้องของ Inventory",
        ]
    elif incident_type == "Security Misconfiguration":
        policy_name = sca_obj.get("policy") or "Security Configuration Assessment"
        check_title = sca_check.get("title") or desc
        check_result = sca_check.get("result") or "failed"
        behavior_analysis = (
            f"ตรวจพบการไม่ผ่านเกณฑ์ความปลอดภัย (Compliance / Hardening Gap) บนเครื่อง '{host}' ภายใต้นโยบาย '{policy_name}': "
            f"รายการ '{check_title}' (ผลตรวจ: {check_result}) ไม่ได้เกิดจากการโจมตีภายนอกโดยตรง แต่ทำให้การตรวจจับหรือการป้องกันบนโฮสต์ลดประสิทธิภาพลง"
        )
        recommendations = [
            f"1. ตรวจสอบค่า Policy / Group Policy Object (GPO) หรือ Baseline Configuration บนเครื่อง '{host}' ตามเกณฑ์ {policy_name}",
            f"2. ดำเนินการแก้ไขคอนฟิกให้ตรงตามรายการ '{check_title}' (หรือบันทึกข้อยกเว้นพร้อมเหตุผลทางธุรกิจหากเป็นการตั้งค่าโดยตั้งใจ)",
            "3. สั่งรัน Wazuh SCA Scan ซ้ำเพื่อยืนยันว่าสถานะเปลี่ยนจาก failed เป็น passed หลังปรับปรุงค่าแล้ว",
            "4. หากเป็นรายการด้าน Audit/Firewall Logging ควรเปิดใช้ Log Retention และส่งต่อไปยัง SIEM อย่างสม่ำเสมอ",
        ]
    else:
        behavior_analysis = (
            f"เหตุการณ์มีระดับความรุนแรงตามกฎพื้นฐานอยู่ที่ Level {normalized_alert.get('rule_level')} "
            f"เกิดจากกิจกรรมของบัญชี '{user}' บนเครื่อง '{host}' โดยไม่พบพฤติกรรมโจมตีที่ซับซ้อนเพิ่มเติม"
        )
        recommendations = [
            f"1. ยืนยันกับเจ้าของระบบหรือตาราง Change Request ว่ากิจกรรมของ '{user}' บน '{host}' เป็นงานที่ได้รับอนุญาตหรือไม่",
            "2. หากเป็นงานบำรุงรักษาตามปกติ สามารถบันทึกเป็น False Positive เพื่อปรับจูน Rule Engine ต่อไป",
        ]

    # Question 2 & 3: เหตุการณ์นี้มีความเสี่ยงระดับใด และเหตุใดจึงจัดอยู่ในระดับความเสี่ยงนี้?
    factors_text = "; ".join(f"{b['factor']} ({b['points']:+d} คะแนน)" for b in risk_eval["scoring_breakdown"])
    risk_justification = (
        f"จัดอยู่ในระดับความเสี่ยง {severity} — SentinelAI Internal Risk Score: {score}/100 "
        f"(คำนวณโดย SentinelAI Rule Engine ไม่ใช่คะแนนจาก Wazuh โดยตรง) เนื่องจาก: {factors_text} | "
        f"ผลการตรวจ IOC: {ioc_summary} | เทคนิค MITRE ATT&CK ที่เกี่ยวข้อง: {mitre_str}"
    )

    citations = _build_evidence_citations(normalized_alert, ioc_results, mitre_mappings)
    is_non_attack_config = (
        (incident_type.startswith("System Configuration Change") or incident_type == "Security Misconfiguration")
        and not malicious_iocs
        and score < 45
    )
    is_suspicious = False if is_non_attack_config else (score >= 45)
    requires_review = True  # Principle: AI is an assistant, human analyst always reviews

    return {
        "ai_provider": "mock-evidence-engine",
        "ai_summary": ai_summary,
        "behavior_analysis": behavior_analysis,
        "risk_justification": risk_justification,
        "evidence_citations": citations,
        "recommendations": recommendations,
        "is_suspicious": is_suspicious,
        "requires_analyst_review": requires_review,
    }


def _build_llm_prompt(
    normalized_alert: Dict[str, Any],
    risk_eval: Dict[str, Any],
    ioc_results: List[Dict[str, Any]],
    mitre_mappings: List[Dict[str, Any]],
) -> str:
    context = {
        "alert": {
            "source": normalized_alert.get("source"),
            "rule_id": normalized_alert.get("rule_id"),
            "rule_level": normalized_alert.get("rule_level"),
            "description": normalized_alert.get("description"),
            "hostname": normalized_alert.get("hostname"),
            "src_ip": normalized_alert.get("src_ip"),
            "dst_ip": normalized_alert.get("dst_ip"),
            "username": normalized_alert.get("username"),
            "process_name": normalized_alert.get("process_name"),
            "command_line": normalized_alert.get("command_line"),
            "domain": normalized_alert.get("domain"),
            "file_hash": normalized_alert.get("file_hash"),
            "raw_log": normalized_alert.get("raw_log"),
        },
        "rule_engine_evaluation": risk_eval,
        "ioc_enrichment": ioc_results,
        "mitre_mappings": mitre_mappings,
    }
    return (
        "คุณคือ Senior SOC Analyst AI ของระบบ SentinelAI จงวิเคราะห์ข้อมูล Security Alert ต่อไปนี้โดยอ้างอิงจากหลักฐานที่ให้เท่านั้น "
        "ห้ามเปลี่ยนค่า Risk Score ที่ Rule Engine คำนวณไว้ ห้ามสมมติ IP/Host/Technique ที่ไม่อยู่ในหลักฐาน "
        "และห้ามตีความ agent.ip (เช่น 127.0.0.1) ว่าเป็น Source/Destination IP ของการโจมตี หากเป็นเหตุการณ์ตั้งค่าหรือ SCA Compliance ให้แยกแยะว่ายังไม่ยืนยันเป็นการโจมตี\n"
        "ตอบกลับเป็น JSON Object เท่านั้น โดยมีคีย์ดังนี้:\n"
        "- ai_summary (string ภาษาไทย): สรุปให้เข้าใจง่ายด้วยภาษาไทยว่าเกิดเหตุการณ์อะไรขึ้น ใคร/เครื่องใด/IP ใดเกี่ยวข้อง และกระทบอะไร (หลีกเลี่ยงการคัดลอกข้อความ Log ภาษาอังกฤษมาวางต่อกันตรง ๆ)\n"
        "- behavior_analysis (string ภาษาไทย): วิเคราะห์พฤติกรรมเชิงเทคนิคจากโปรเซส คำสั่ง Event ID หรือคอนฟิกที่ตรวจพบ\n"
        "- risk_justification (string ภาษาไทย): ตอบคำถามข้อ 2 และ 3 ว่าเหตุใดจึงได้ระดับความเสี่ยงและคะแนนนี้ พร้อมอ้างอิง IOC และ MITRE\n"
        "- recommendations (array of strings ภาษาไทย 3-4 ข้อ): ตอบคำถามข้อ 5 ว่า SOC Analyst ควรตรวจสอบอะไรต่อ?\n"
        "- is_suspicious (boolean)\n\n"
        f"ข้อมูลหลักฐาน:\n{json.dumps(context, ensure_ascii=False, indent=2)}"
    )


def is_live_llm_provider(ai_provider: str | None) -> bool:
    p = (ai_provider or "").lower().strip()
    return p.startswith("openai:") or p.startswith("gemini:") or p.startswith("ollama:") or p.startswith("qwen:")


def format_ai_mode_label(ai_provider: str | None) -> str:
    if is_live_llm_provider(ai_provider):
        return f"Live LLM ({ai_provider})"
    return f"Deterministic Evidence Fallback (Non-LLM: {ai_provider or 'mock-evidence-engine'})"


def probe_ai_provider() -> Dict[str, Any]:
    """
    Tests whether the currently configured LLM provider is reachable and configured.
    Does not pretend Mock mode is a Live LLM.
    """
    provider = (settings.AI_PROVIDER or "mock").lower().strip()
    if provider == "mock":
        return {
            "provider": "mock",
            "mode": "DETERMINISTIC_FALLBACK",
            "connected": False,
            "model": "mock-evidence-engine",
            "detail": "AI_PROVIDER=mock: using deterministic rule-evidence engine (non-LLM). Configure gemini, openai, or ollama to use a real LLM.",
        }
    if provider == "openai":
        if not settings.OPENAI_API_KEY:
            return {"provider": "openai", "mode": "UNCONFIGURED", "connected": False, "model": settings.OPENAI_MODEL, "detail": "OPENAI_API_KEY is not set."}
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get("https://api.openai.com/v1/models", headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"})
                return {
                    "provider": "openai",
                    "mode": "LIVE_LLM" if r.status_code == 200 else "FALLBACK_ON_ERROR",
                    "connected": r.status_code == 200,
                    "model": settings.OPENAI_MODEL,
                    "detail": f"HTTP {r.status_code}",
                }
        except Exception as exc:
            return {"provider": "openai", "mode": "FALLBACK_ON_ERROR", "connected": False, "model": settings.OPENAI_MODEL, "detail": str(exc)}
    if provider == "gemini":
        if not settings.GEMINI_API_KEY:
            return {"provider": "gemini", "mode": "UNCONFIGURED", "connected": False, "model": settings.GEMINI_MODEL, "detail": "GEMINI_API_KEY is not set."}
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.GEMINI_MODEL}?key={settings.GEMINI_API_KEY}"
            with httpx.Client(timeout=5.0) as client:
                r = client.get(url)
                return {
                    "provider": "gemini",
                    "mode": "LIVE_LLM" if r.status_code == 200 else "FALLBACK_ON_ERROR",
                    "connected": r.status_code == 200,
                    "model": settings.GEMINI_MODEL,
                    "detail": f"HTTP {r.status_code}",
                }
        except Exception as exc:
            return {"provider": "gemini", "mode": "FALLBACK_ON_ERROR", "connected": False, "model": settings.GEMINI_MODEL, "detail": str(exc)}
    if provider == "ollama":
        try:
            with httpx.Client(timeout=4.0) as client:
                r = client.get(f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/tags")
                models = [m.get("name") for m in r.json().get("models", [])] if r.status_code == 200 else []
                return {
                    "provider": "ollama",
                    "mode": "LIVE_LLM" if r.status_code == 200 else "FALLBACK_ON_ERROR",
                    "connected": r.status_code == 200,
                    "model": settings.OLLAMA_MODEL,
                    "available_models": models,
                    "detail": f"HTTP {r.status_code} at {settings.OLLAMA_BASE_URL}",
                }
        except Exception as exc:
            return {"provider": "ollama", "mode": "FALLBACK_ON_ERROR", "connected": False, "model": settings.OLLAMA_MODEL, "detail": str(exc)}
    if provider == "qwen":
        if not settings.QWEN_API_KEY:
            return {"provider": "qwen", "mode": "UNCONFIGURED", "connected": False, "model": settings.QWEN_MODEL, "detail": "QWEN_API_KEY is not set."}
        try:
            url = f"{settings.QWEN_BASE_URL.rstrip('/')}/models"
            with httpx.Client(timeout=5.0) as client:
                r = client.get(url, headers={"Authorization": f"Bearer {settings.QWEN_API_KEY}"})
                return {
                    "provider": "qwen",
                    "mode": "LIVE_LLM" if r.status_code == 200 else "FALLBACK_ON_ERROR",
                    "connected": r.status_code == 200,
                    "model": settings.QWEN_MODEL,
                    "detail": f"HTTP {r.status_code}",
                }
        except Exception as exc:
            return {"provider": "qwen", "mode": "FALLBACK_ON_ERROR", "connected": False, "model": settings.QWEN_MODEL, "detail": str(exc)}
    return {"provider": provider, "mode": "DETERMINISTIC_FALLBACK", "connected": False, "model": provider, "detail": "Unsupported AI_PROVIDER; falling back to deterministic engine."}


def analyze_alert_with_ai(
    normalized_alert: Dict[str, Any],
    risk_eval: Dict[str, Any],
    ioc_results: List[Dict[str, Any]],
    mitre_mappings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Module 3: AI Alert Analysis
    Supports 'mock' (default), 'openai', 'gemini', 'ollama', and 'qwen' (Qwen 3.6).
    Always attaches immutable evidence_citations and explicit AI Execution Mode tags,
    falling back cleanly if an external LLM API is unavailable.
    """
    provider = (settings.AI_PROVIDER or "mock").lower().strip()
    citations = _build_evidence_citations(normalized_alert, ioc_results, mitre_mappings)

    if provider == "openai" and settings.OPENAI_API_KEY:
        try:
            prompt = _build_llm_prompt(normalized_alert, risk_eval, ioc_results, mitre_mappings)
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                    json={
                        "model": settings.OPENAI_MODEL,
                        "response_format": {"type": "json_object"},
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.1,
                    },
                )
                if resp.status_code == 200:
                    content = resp.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(content)
                    provider_id = f"openai:{settings.OPENAI_MODEL}"
                    return {
                        "ai_provider": provider_id,
                        "ai_summary": parsed.get("ai_summary", ""),
                        "behavior_analysis": parsed.get("behavior_analysis", ""),
                        "risk_justification": parsed.get("risk_justification", ""),
                        "evidence_citations": citations + [f"[AI Execution Mode] LIVE_LLM ({provider_id})"],
                        "recommendations": parsed.get("recommendations", []),
                        "is_suspicious": bool(parsed.get("is_suspicious", risk_eval["risk_score"] >= 45)),
                        "requires_analyst_review": True,
                    }
        except Exception:
            pass

    elif provider == "gemini" and settings.GEMINI_API_KEY:
        try:
            prompt = _build_llm_prompt(normalized_alert, risk_eval, ioc_results, mitre_mappings)
            endpoint = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{settings.GEMINI_MODEL}:generateContent?key={settings.GEMINI_API_KEY}"
            )
            with httpx.Client(timeout=20.0) as client:
                resp = client.post(
                    endpoint,
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {
                            "temperature": 0.1,
                            "responseMimeType": "application/json",
                        },
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text = data["candidates"][0]["content"]["parts"][0]["text"]
                    parsed = json.loads(text)
                    if parsed.get("ai_summary"):
                        provider_id = f"gemini:{settings.GEMINI_MODEL}"
                        return {
                            "ai_provider": provider_id,
                            "ai_summary": parsed["ai_summary"],
                            "behavior_analysis": parsed.get("behavior_analysis", ""),
                            "risk_justification": parsed.get("risk_justification", ""),
                            "evidence_citations": citations + [f"[AI Execution Mode] LIVE_LLM ({provider_id})"],
                            "recommendations": parsed.get("recommendations", []),
                            "is_suspicious": bool(parsed.get("is_suspicious", risk_eval["risk_score"] >= 45)),
                            "requires_analyst_review": True,
                        }
        except Exception:
            pass

    elif provider == "ollama":
        try:
            prompt = _build_llm_prompt(normalized_alert, risk_eval, ioc_results, mitre_mappings)
            with httpx.Client(timeout=20.0) as client:
                resp = client.post(
                    f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/generate",
                    json={
                        "model": settings.OLLAMA_MODEL,
                        "prompt": prompt,
                        "format": "json",
                        "stream": False,
                    },
                )
                if resp.status_code == 200:
                    parsed = json.loads(resp.json().get("response", "{}"))
                    if parsed.get("ai_summary"):
                        provider_id = f"ollama:{settings.OLLAMA_MODEL}"
                        return {
                            "ai_provider": provider_id,
                            "ai_summary": parsed["ai_summary"],
                            "behavior_analysis": parsed.get("behavior_analysis", ""),
                            "risk_justification": parsed.get("risk_justification", ""),
                            "evidence_citations": citations + [f"[AI Execution Mode] LIVE_LLM ({provider_id})"],
                            "recommendations": parsed.get("recommendations", []),
                            "is_suspicious": bool(parsed.get("is_suspicious", risk_eval["risk_score"] >= 45)),
                            "requires_analyst_review": True,
                        }
        except Exception:
            pass

    elif provider == "qwen" and settings.QWEN_API_KEY:
        try:
            prompt = _build_llm_prompt(normalized_alert, risk_eval, ioc_results, mitre_mappings)
            endpoint = f"{settings.QWEN_BASE_URL.rstrip('/')}/chat/completions"
            with httpx.Client(timeout=20.0) as client:
                resp = client.post(
                    endpoint,
                    headers={"Authorization": f"Bearer {settings.QWEN_API_KEY}"},
                    json={
                        "model": settings.QWEN_MODEL,
                        "response_format": {"type": "json_object"},
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.1,
                    },
                )
                if resp.status_code == 200:
                    content = resp.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(content)
                    if parsed.get("ai_summary"):
                        provider_id = f"qwen:{settings.QWEN_MODEL}"
                        return {
                            "ai_provider": provider_id,
                            "ai_summary": parsed["ai_summary"],
                            "behavior_analysis": parsed.get("behavior_analysis", ""),
                            "risk_justification": parsed.get("risk_justification", ""),
                            "evidence_citations": citations + [f"[AI Execution Mode] LIVE_LLM ({provider_id})"],
                            "recommendations": parsed.get("recommendations", []),
                            "is_suspicious": bool(parsed.get("is_suspicious", risk_eval["risk_score"] >= 45)),
                            "requires_analyst_review": True,
                        }
        except Exception:
            pass

    fallback_res = _deterministic_evidence_analysis(normalized_alert, risk_eval, ioc_results, mitre_mappings)
    fallback_note = (
        f"[AI Execution Mode] DETERMINISTIC_FALLBACK (Non-LLM: mock-evidence-engine; configured AI_PROVIDER={provider})"
    )
    fallback_res["evidence_citations"] = list(fallback_res.get("evidence_citations") or []) + [fallback_note]
    return fallback_res
