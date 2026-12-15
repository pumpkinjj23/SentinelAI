# Test Cases & Empirical Evaluation Report — SentinelAI

เอกสารฉบับนี้สรุปผลการทดสอบระบบ **SentinelAI** ทั้ง **21 กรณีทดสอบอัตโนมัติ (TC01–TC21)** ด้วย `python -m pytest -v` (`backend/tests/test_sentinel.py`) รวมถึงผลการวัดประสิทธิภาพเชิงประจักษ์บนชุดข้อมูลสาธารณะจริง OTRF Security-Datasets (18 เหตุการณ์) และชุดข้อมูล Extended Benchmark ที่มีกรณี Gray-zone / False Positive / False Negative (32 เหตุการณ์)

> **ข้อชี้แจงความโปร่งใสของผลวัด (Evaluation Transparency):**
> ตัวเลข Precision, Recall, F1-Score, False Positive Rate และ Confusion Matrix ด้านล่างเป็นผลวัดจาก **Deterministic Rule + IOC + MITRE Engine (Non-LLM)** ไม่ใช่คะแนนที่อ้างว่ามาจาก Generative LLM โดยในส่วนของ LLM Adapter (`openai`, `gemini`, `ollama`) ทดสอบการเชื่อมต่อและ Fallback แยกไว้ใน `TC16` และ Endpoint `/api/system/test-ai`

---

## 1. ตารางผลการทดสอบฟังก์ชันและความปลอดภัย (Test Cases TC01–TC21)

| รหัสทดสอบ | สิ่งที่ต้องการทดสอบ | วิธีการทดสอบ (Test Method) | ผลลัพธ์ที่คาดหวัง | สถานะ |
| :--- | :--- | :--- | :--- | :--- |
| **TC01** | รับ JSON Alert ได้ | ส่งข้อมูล Wazuh JSON ไปยัง `POST /api/alerts/ingest/json` | ระบบรับข้อมูล สร้างรหัส `ALT-0001` และ Normalize ฟิลด์สำเร็จ | **PASS** |
| **TC02** | รับ CSV Log ได้ | อัปโหลดไฟล์ CSV ไปยัง `POST /api/alerts/ingest/csv` | ระบบอ่านข้อมูลด้วย Pandas และนำเข้า Alert สำเร็จ | **PASS** |
| **TC03** | ตรวจสอบข้อมูลที่ไม่สมบูรณ์ | ส่ง JSON ที่ไม่มีฟิลด์ `description` | ระบบปฏิเสธด้วย HTTP `422 Unprocessable Entity` | **PASS** |
| **TC04** | ตรวจจับ Alert ซ้ำ | ส่ง Alert เดิมซ้ำ 2 ครั้งติดต่อกัน | ครั้งที่ 2 ระบบไม่สร้างแถวใหม่ แต่เพิ่ม `occurrence_count = 2` | **PASS** |
| **TC05** | คำนวณ Risk Score | ส่ง Alert Ransomware Level 15 พร้อม IOC อันตราย | Rule Engine คำนวณ `risk_score >= 85` (`CRITICAL`) พร้อม `scoring_breakdown` | **PASS** |
| **TC06** | วิเคราะห์ Alert ด้วยหลักฐาน | ตรวจสอบผลลัพธ์ใน `analysis` | มีคำตอบครบทั้ง 5 คำถาม พร้อม `evidence_citations` อ้างอิง Log ต้นทาง | **PASS** |
| **TC07** | Mapping MITRE ATT&CK | ส่ง Alert การเข้าถึง LSASS Memory (`lsass.exe`) | ระบบจับคู่เทคนิค `T1003.001` (OS Credential Dumping: LSASS Memory) พร้อมระบุหลักฐาน | **PASS** |
| **TC08** | ตรวจสอบ IOC | ส่ง Alert ที่มี IP, Domain และ File Hash อันตราย | ระบบคืนผลลัพธ์ IOC ทั้ง 3 รายการพร้อมสถานะ `MALICIOUS` และแหล่งอ้างอิง | **PASS** |
| **TC09** | แสดง Incident Dashboard | เรียก `GET /api/dashboard/summary` หลังโหลดชุดข้อมูล OTRF 18 รายการ | คืนค่าสถิติสัดส่วนความเสี่ยง, MITRE Tactics, Timeline และ Evaluation Metrics ครบถ้วน | **PASS** |
| **TC10** | Analyst Approve / Reject | ส่งคำสั่ง `APPROVE` ไปยัง `POST /api/alerts/{id}/decision` | สถานะของ Alert เปลี่ยนจาก `PENDING_REVIEW` เป็น `APPROVED` | **PASS** |
| **TC11** | บันทึก Audit Trail | เรียก `GET /api/audit-logs` หลัง Analyst ตัดสินใจ | พบรายการบันทึกชื่อผู้ตรวจ เวลา สถานะก่อน-หลัง และความคิดเห็นครบถ้วน | **PASS** |
| **TC12** | สร้าง Incident Report | เรียก `GET /api/alerts/{id}/report` | ระบบสร้างรายงานทั้งรูปแบบ JSON และ Markdown ที่มีคำตอบครบ 5 ข้อและหลักฐานต้นทาง | **PASS** |
| **TC13** | Workspace Isolation & RBAC | ทดสอบแยกข้อมูลระหว่าง Workspace, Single-Use Invitation Token และสิทธิ์ `OWNER` / `ANALYST` / `VIEWER` | บล็อกการเข้าถึงข้ามห้อง (`403`) และจำกัด `VIEWER` ไม่ให้แก้ไข Alert | **PASS** |
| **TC14** | Rule Engine Hardening 6 ข้อ | ทดสอบ `/etc/shadow` vs `Ransomware`, `Level 0–16`, `Benign PowerShell`, `IOC Credibility & Freshness`, `Maintenance Guard`, `Malformed Input` | คำนวณคะแนนถูกต้อง ไม่ลดคะแนนหลอก และไม่ล่มเมื่อ Input ผิดรูปแบบ | **PASS** |
| **TC15** | E2E + End Session Complete Wipe | โหลด 18 Alerts -> Approve -> เรียก `DELETE /api/alerts/clear-temporary` | ลบข้อมูลครบ 0 แถวตกค้างในตาราง Alert, Analysis, Review, Import และ AuditLog | **PASS** |
| **TC16** | Multi-Provider AI Adapter & Fallback | Mock OpenAI / Gemini / Ollama HTTP responses และกรณี Timeout/Error | เรียก Live Adapter สำเร็จ (`openai:`, `gemini:`, `ollama:`) และ Fallback เป็น `mock-evidence-engine` เมื่อล้มเหลว | **PASS** |
| **TC17** | Security IDOR, Strict RBAC & CORS | ทดสอบเข้าถึง Alert/Report ข้าม Workspace, `STRICT_RBAC=true`, และ `GET /api/users` แบบไม่ระบุตัวตน | ปฏิเสธ IDOR ด้วย `404/403` และบล็อกการดึงรายชื่ออีเมลแบบ Anonymous | **PASS** |
| **TC18** | Ephemeral Session Token & Upload Guards | ทดสอบ Session A vs Session B, หมดอายุ (`401`), นามสกุลไฟล์ผิด (`.exe` -> `415`), ไฟล์เกินขนาด (`413`), ปิด email spoofing (`403`) | แยก Session สมบูรณ์, ล้าง Session หมดอายุอัตโนมัติ และจำกัดไฟล์อัปโหลด | **PASS** |
| **TC19** | Wazuh Event ID 7040 & SCA Compliance | ส่ง JSON จริงของ Windows Event `7040` (BITS, `agent.ip=127.0.0.1`, `LAPTOP-AHQD2T1A`) และ SCA Benchmark Failed | ไม่ใช้ `127.0.0.1` เป็น `src_ip`, จัดเป็น `LOW` + `UNMAPPED`, แสดงเวลาเต็มและ `SentinelAI Internal Risk Score` | **PASS** |
| **TC20** | Extended Benchmark, IOC Credibility & Rate Limit | เรียก `/api/evaluation/run-benchmark` (32 เคส), ตรวจ `source_tier` / `.xyz` TLD non-escalation, `/api/system/capabilities`, `/api/system/test-ai`, และ Rate Limit (`429`) | Benchmark 32 เคสคืน Confusion Matrix จริง, ไม่ Flag `.xyz` จาก TLD เดี่ยว, และ Middleware บล็อก `429` | **PASS** |
| **TC21** | Public OTRF (Mordor) Telemetry Ingestion & Eval | นำเข้า `datasets/public_otrf_sample.json` (18 เหตุการณ์จริงจาก OTRF: DCSync 4662, Mshta 1/4688, SMB C$ 5145, Audit Cleared 1102, PowerShell `credui.dll`, และเหตุการณ์ปกติของ Windows) | Parse Raw Winlogbeat/Sysmon JSON โดยตรงได้ครบ 18/18, ไม่เกิด T1190/SQLi False Positive และ Confusion Matrix เป็น `TP=10, TN=8, FP=0, FN=0` | **PASS** |

---

## 2. ผลการวัดประสิทธิภาพเชิงประจักษ์ (Empirical Evaluation Metrics)

### ก) ชุดข้อมูลสาธารณะจริง OTRF Security-Datasets / Mordor 18 เหตุการณ์ (`datasets/public_otrf_sample.json`)
สกัดจากไฟล์จับเหตุการณ์จริง 4 ชุดบน GitHub (`OTRF/Security-Datasets`: `cmd_mshta_vbscript_execute_psh.zip`, `psh_input_capture_promptforcreds.zip`, `covenant_copy_smb_CreateRequest.zip`, `covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip`) ด้วยสคริปต์ `datasets/convert_otrf_to_sentinelai.py` และใช้เป็นชุดข้อมูลเริ่มต้นของระบบแทนข้อมูลจำลองเดิม

- **Matched Samples:** `18` (พฤติกรรมโจมตี/หลังเจาะระบบจริง `10`, เหตุการณ์ OS พื้นหลังปกติ `8` จากไฟล์จับเดียวกัน)
- **Engine:** `Deterministic Rule + IOC + MITRE Engine (Non-LLM Fallback)`
- **Accuracy:** `100.0%` | **Precision:** `100.0%` | **Recall:** `100.0%` | **F1-Score:** `100.0%` | **FPR:** `0.0%`
- **Confusion Matrix:** `TP = 10`, `TN = 8`, `FP = 0`, `FN = 0`
- **MITRE Mapping Accuracy:** `100.0%` (`T1003.006` DCSync, `T1218.005` Mshta, `T1070.001` Audit Clear 1102, `T1021.002` SMB `C$`, `T1056.002` `credui.dll`, `T1105` `GruntHTTP.exe`)
- **ข้อค้นพบจากการทดสอบข้อมูลสาธารณะจริง:** ก่อนปรับแก้ พบ False Positive ในตัวจับคู่ MITRE (`T1190`) เนื่องจากคำว่า `"rce"` ไปตรงกับคำว่า `"SourceName"` / `"SourceIp"` ใน Windows Event จริง และได้แก้ไขคำค้นใน `mapper.py` พร้อมรองรับ Raw Winlogbeat/Sysmon JSON โดยตรงแล้ว

### ข) ชุดข้อมูล Extended Benchmark 32 เหตุการณ์ (`datasets/extended_benchmark_alerts.json`)
เพิ่มกรณีทดสอบที่ท้าทายความสมจริง ได้แก่ Benign Admin PowerShell, Windows Event `7040` (BITS / WinDefend), Wazuh SCA CIS Benchmark Failed, โดเมน `.xyz` ที่ไม่มี Threat Intel (ทดสอบไม่ให้เกิด TLD False Positive), Internal Vulnerability Scanner, IT PowerShell `-ExecutionPolicy Bypass` และ Gray-zone Stealth Attack (`Rule Level 6–7` ที่ไม่มี External IOC)

- **Matched Samples:** `32` (ภัยคุกคามจริง `18`, เหตุการณ์ปกติ/ตั้งค่า/Compliance `14`)
- **Engine:** `Deterministic Rule + IOC + MITRE Engine (Non-LLM Fallback)`
- **Accuracy:** `93.8%`
- **Precision:** `100.0%` | **Recall:** `88.9%` | **F1-Score:** `94.1%`
- **False Positive Rate (FPR):** `0.0%`
- **Confusion Matrix:** `TP = 16`, `TN = 14`, `FP = 0`, `FN = 2` *(กรณีหลุดรอดในโหมดกฎล้วนคือ `bench-017` และ `bench-018` ซึ่งเป็น Low-Level Stealth/Boundary Alert ที่ต้องอาศัย Live Threat Intel หรือ Correlation เพิ่มเติม)*
- **Severity Accuracy:** `90.6%` | **MITRE Mapping Accuracy:** `100.0%`
