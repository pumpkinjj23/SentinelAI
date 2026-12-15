# SentinelAI — AI-Assisted Security Alert Analysis and Rule-Based Risk Prioritization
**แพลตฟอร์มวิเคราะห์การแจ้งเตือนภัยคุกคามทางไซเบอร์ด้วย AI และจัดลำดับความเสี่ยงตามกฎอย่างตรวจสอบได้ (AI-Assisted Security Alert Analysis and Rule-Based Risk Prioritization) แบบใช้งานง่าย ไม่ต้อง Login หรือสมัครสมาชิก และจัดการข้อมูลแบบ Temporary Session**

**SentinelAI** เป็นแพลตฟอร์ม AI สำหรับช่วยวิเคราะห์และจัดลำดับความสำคัญของการแจ้งเตือนภัยคุกคามทางไซเบอร์ (Security Alerts) โดยผู้ใช้งานสามารถนำเข้าไฟล์แจ้งเตือนจาก **Wazuh** (JSON หรือ CSV) หรือกรอกข้อมูล Alert ด้วยตนเอง ให้ระบบประเมินความเสี่ยง วิเคราะห์เหตุการณ์ และแสดงผลเพื่อช่วยให้ผู้ดูแลระบบตัดสินใจตรวจสอบได้ง่ายขึ้น โดยเน้นหลักการ **Human-in-the-Loop** (AI ทำหน้าที่เป็นเครื่องมือช่วยวิเคราะห์ แต่การตัดสินใจสุดท้ายยังเป็นของผู้ใช้งาน)

ระบบออกแบบในรูปแบบ **4 หน้าหลัก** ใช้งานแบบเต็มหน้าจอ (**Full-Width Workspace**) ควบคุมการนำทางด้วย **Floating MagnificationDock** ด้านล่าง ไม่ต้องเข้าสู่ระบบหรือสมัครสมาชิก และจัดเก็บข้อมูลเฉพาะในช่วงการใช้งานปัจจุบัน (**Temporary Session 100%**) เมื่อผู้ใช้งานดาวน์โหลดรายงาน **PDF / Excel (`.xls`)** และกด **End Session (สิ้นสุด Session)** ระบบจะลบข้อมูลชั่วคราวทั้งหมดรวมถึง **Session Audit Log** และประวัติการนำเข้าออกทันทีโดยไม่มีข้อมูลตกค้าง

---

## 1. วิธีการใช้งานระบบ SentinelAI (6 ขั้นตอนหลัก)

1. **นำเข้าข้อมูล (Upload Alerts)**
   - ผู้ใช้งานเลือกอัปโหลดไฟล์ **JSON** หรือ **CSV** ที่ส่งออกมาจาก Wazuh หรือกรอกข้อมูล Alert ด้วยตนเองในหน้า **`Dashboard & Upload`** จากนั้นระบบจะตรวจสอบรูปแบบและความถูกต้องของข้อมูล (Validation & Deduplication)
2. **เลือก Alert ที่ต้องการวิเคราะห์ (Select Alert)**
   - ระบบแสดงรายการ Alert ทั้งหมดใน Session ปัจจุบันเพื่อให้ผู้ใช้งานเลือกเหตุการณ์ที่ต้องการตรวจสอบ เช่น ประเภทเหตุการณ์ ระดับความรุนแรงเบื้องต้น IP Address และเวลาเกิดเหตุ
   - กรณีอัปโหลดไฟล์ CSV ที่มีหลายรายการ (เช่น 100 Alerts) ผู้ใช้งานสามารถเลือกวิเคราะห์ทีละรายการ และสลับไปเลือก Alert อื่นจากไฟล์เดียวกันได้ทันทีโดยไม่ต้องอัปโหลดไฟล์ใหม่
3. **วิเคราะห์และประเมินความเสี่ยง (AI Analysis)**
   - เมื่อผู้ใช้งานเลือก Alert และกดปุ่ม **Analyze** ในหน้า **`Analysis Workspace`** ระบบจะประมวลผลข้อมูลตามลำดับ ดังนี้:
     - **Data Normalization**: จัดรูปแบบข้อมูลให้อยู่ในโครงสร้างมาตรฐานเดียวกัน
     - **Risk Scoring**: คำนวณคะแนนความเสี่ยง (`0–100`) จากความรุนแรงและพฤติกรรมที่ตรวจพบ
     - **AI Analysis**: สรุปเหตุการณ์และอธิบายสาเหตุที่ควรตรวจสอบภาษาไทยพร้อมอ้างอิงหลักฐาน
     - **MITRE ATT&CK Mapping**: เชื่อมโยงเหตุการณ์กับเทคนิคและกลยุทธ์การโจมตีในกรอบ MITRE ATT&CK
     - **Prioritization**: จัดลำดับความสำคัญของเหตุการณ์ (`Critical`, `High`, `Medium`, `Low`)
4. **ตรวจสอบและยืนยันผล (Analyst Review — Human-in-the-Loop)**
   - ผู้ใช้งานตรวจสอบผลลัพธ์ที่ได้จาก AI ในหน้า **`Analyst Review & Audit`** โดยสามารถ:
     - **พิมพ์ชื่อผู้ตรวจสอบ / ผู้อนุมัติ (Analyst / Reviewer)** ลงในช่องกรอกชื่อได้โดยตรง
     - **ปรับระดับความเสี่ยง (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)** ผ่านเมนู Dropdown และปรับคะแนน **Risk Score (`0–100`)**
     - เลือกสถานะการตรวจสอบ (`Approved`, `Rejected`, `Needs Re-analysis`, `Escalate IR`, `False Positive`) และเพิ่มหมายเหตุความคิดเห็นของนักวิเคราะห์
     - ทุกการตรวจสอบและแก้ไขจะถูกบันทึกไว้ใน **Session Audit Log** ของ Session ปัจจุบัน
5. **สร้างรายงาน (Generate Report)**
   - เมื่อยืนยันผลการวิเคราะห์แล้ว ผู้ใช้งานสามารถเปิดหน้า **`Report`** เพื่อดูตัวอย่างรายงานและดาวน์โหลดรายงานในรูปแบบ **PDF** หรือ **Excel (`.xls`)** ซึ่งประกอบด้วยข้อมูล Alert, คะแนนความเสี่ยง, ผลการวิเคราะห์จาก AI, ข้อมูล MITRE ATT&CK และผลการตรวจสอบของผู้ใช้งาน
6. **สิ้นสุดการใช้งาน (End Session)**
   - ระบบไม่ต้องการการเข้าสู่ระบบหรือสมัครสมาชิก และจะเก็บข้อมูลเฉพาะในช่วงการใช้งานปัจจุบัน (**Temporary Session 100%**)
   - เมื่อเสร็จสิ้น ผู้ใช้งานกดปุ่ม **End Session (สิ้นสุด Session)** บนแถบด้านบน, แถบ Dock ด้านล่าง หรือในหน้า **`Report`** ระบบจะลบข้อมูลชั่วคราวที่เกี่ยวข้องกับการวิเคราะห์ทั้งหมดออกจากฐานข้อมูล (`SecurityAlert`, `AlertAnalysis`, `AnalystReviewRecord`, `ImportHistory`, `AuditLog`) และล้างหน้าจอทันที โดยผู้ใช้งานยังคงเก็บไฟล์รายงาน **PDF / Excel (`.xls`)** ที่ดาวน์โหลดลงเครื่องไว้ได้

---

## 2. หน้าหลักของระบบ (4 หน้าหลัก — นำทางผ่าน Floating MagnificationDock)

| หน้าหลักในเมนู (Floating Dock) | หน้าที่และการทำงานหลัก |
| :--- | :--- |
| **`Dashboard & Upload`** | แสดงภาพรวมข้อมูล Alert ใน Session ปัจจุบัน (`Total Alerts`, `Critical`, `High`, `Medium`, `Low`, กราฟสรุปผล, สถิติแหล่งที่มาของ Alert) และส่วนอัปโหลดไฟล์ JSON / CSV (รองรับหลายแหล่ง เช่น Wazuh, Splunk, Firewall/NetFlow, Suricata) หรือกรอกข้อมูล Alert ด้วยตนเอง |
| **`Analysis Workspace`** | เลือก Alert จากตารางใน Session กดปุ่ม **Analyze** และดูรายละเอียดเหตุการณ์ (`Alert Details`), คะแนนความเสี่ยง (`Risk Score` + `scoring_breakdown`), ผลวิเคราะห์ AI พร้อมอ้างอิงหลักฐาน (`Evidence Citations`) และข้อมูล `MITRE ATT&CK Mapping` ในหน้าเดียว |
| **`Analyst Review & Audit`** | ตรวจสอบผลวิเคราะห์ของ AI พิมพ์ชื่อผู้ตรวจสอบ ปรับระดับความเสี่ยงผ่าน Dropdown เพิ่มหมายเหตุ ยืนยันหรือแก้ไขผล และดูประวัติการใช้งานใน Session ปัจจุบัน (**Session Audit Log**) |
| **`Report`** | แสดงตัวอย่างรายงาน ดาวน์โหลดรายงานในรูปแบบ **PDF** (จัดหน้า A4 พร้อมสี) หรือ **Excel ตารางสี (`.xls`)** พร้อม KPI Banner และกดปุ่ม **End Session** เพื่อสิ้นสุด Session และลบข้อมูลชั่วคราวทั้งหมด |

---

## 3. เทคโนโลยีและเครื่องมือที่ใช้ (Tech Stack & Libraries)

| ส่วนการทำงาน (Layer) | เทคโนโลยี / ไลบรารีที่ใช้ | หน้าที่และการทำงาน |
| :--- | :--- | :--- |
| **Frontend UI** | **React 18 + TypeScript** | พัฒนาเว็บแอปพลิเคชันแบบ Single-Page Application (SPA) 4 หน้าหลัก พร้อม **Floating `MagnificationDock`** (รองรับ Spring Physics บน Desktop และ Touch-Safe Zero-Flicker บนมือถือ) |
| **Styling & Theme** | **Tailwind CSS + Lucide React Icons** | ออกแบบ UI สไตล์ **Deep Navy Blue Frosted Glass (`#1e3a8a` / `#1e40af`)** เปิดเป็น Light Mode ค่าเริ่มต้น และสลับเป็น Dark Mode ได้ทันที |
| **Data Visualization** | **Recharts** | แสดงกราฟสถิติการแจ้งเตือน (Alert Trend, Severity Distribution, MITRE Tactics, Alert Source Distribution) |
| **Frontend Build / Deployment** | **TypeScript (`tsc`) + Custom Node ESM Bundler (`dev-server.mjs`) + Nginx** | รัน Dev Server พอร์ต `3000` (Proxy `/api` → `8080`), ใช้ `nginx.conf` Proxy ใน Docker และสร้าง Bundle พร้อม Cache-Busting + `browserFallbackEngine.ts` (`sessionStorage`) สำหรับ **GitHub Pages** |
| **Backend API Framework** | **Python 3 + FastAPI + Uvicorn** | ให้บริการ RESTful API (พร้อม IDOR Guard, `STRICT_RBAC`, Token Auth, Restricted CORS และ Security Headers) และ Swagger Docs (`/docs`) |
| **ORM & Data Validation** | **SQLAlchemy 2.0 + Pydantic v2** | จัดการโครงสร้างฐานข้อมูลและตรวจสอบความถูกต้องของข้อมูล (Schema Validation) |
| **Database & Storage** | **SQLite (`sentinelai.db`, `secure_delete=ON`) / PostgreSQL 16** | เก็บตารางข้อมูลรวมถึง `temporary_sessions` (เก็บเฉพาะ `SHA-256` ของ Token) และลบข้อมูลชั่วคราวครบ 5 ตารางเฉพาะ Session ปัจจุบันเมื่อกด End Session หรือหมดอายุ |
| **AI & Threat Analysis** | **Deterministic Rule Engine + Hybrid AI Engine + MITRE Mapper** | คำนวณ Risk Score (`0–100`) รองรับ Wazuh Rule Level `0–16`, สกัด IOC, จับคู่ MITRE ATT&CK และสรุปผลวิเคราะห์ภาษาไทยพร้อม `evidence_citations` (รองรับปลั๊กอินเสริม Gemini / OpenAI / Ollama) |
| **Automated Testing** | **Pytest (`TC01`–`TC21`, 21/21 Passed)** | ทดสอบครบวงจร: Ingest, Deduplication, Risk Score, MITRE Mapping, Ground Truth, Wipe (`TC15`), LLM Adapter (`TC16`), IDOR/RBAC (`TC17`), Temporary Session + Upload Guards (`TC18`), Event 7040 & SCA (`TC19`), Extended Benchmark 32 เคส & Rate Limit (`TC20`) และ OTRF Public Telemetry (`TC21`) |

---

## 4. สถาปัตยกรรม AI ที่ใช้ในระบบ (Hybrid Evidence-Grounded AI Engine)

> **สรุปชัดเจน (ระบบนี้ใช้ AI อะไรเป็นตัวหลัก?):**
> ระบบ **SentinelAI** ใช้ **`Built-in Deterministic Evidence AI Engine` (ระบบกฎและหลักฐานที่พัฒนาขึ้นเอง — Rule-Based Expert System ไม่ใช่ LLM ในไฟล์ [analyzer.py](file:///d:/fightikeeee/backend/app/ai_engine/analyzer.py))** เป็น **เอนจินหลักที่ทำงานอยู่จริงในโหมดเริ่มต้น (`mock`)** โดยทำงานร่วมกับ **`Rule-Based Risk Scoring`** ([evaluator.py](file:///d:/fightikeeee/backend/app/rule_engine/evaluator.py))
> - **ทำไมถึงใช้ตัวนี้เป็นตัวหลัก:** ทำงานในเครื่องได้ทันทีโดยไม่ต้องต่ออินเทอร์เน็ต ไม่ต้องเสียเงินค่า API Key และช่วย **ลดความเสี่ยงจากการสร้างข้อมูลที่ไม่มีหลักฐานรองรับ (Evidence-Grounded / Reduced Hallucination Risk)** (หมายเหตุ: ระบบที่ใช้กฎยังมีโอกาสจำแนกเหตุการณ์คลาดเคลื่อนได้ในกรณี Edge Case จึงออกแบบให้มี Human-in-the-Loop Analyst Review กำกับเสมอ)
> - **ส่วน LLM ภายนอกอีก 3 ตัว (`Google Gemini`, `OpenAI`, `Ollama`):** เป็น **"ส่วนขยายเสริม (Optional Plug-in API)"** ที่เตรียมโค้ดเชื่อมต่อไว้ สามารถเปิดใช้งานจริงได้เมื่อกำหนด API Key หรือรัน Ollama Server และควรทดสอบการเชื่อมต่อจริงก่อนนำขึ้นใช้งานจริง

| สถานะการใช้งานในระบบ | โหมด (`AI_PROVIDER`) | เอนจิน / โมเดลที่ใช้ | รายละเอียดการทำงานและการตั้งค่า |
| :--- | :--- | :--- | :--- |
| **✅ ใช้งานจริงเป็นตัวหลัก (Active Main Engine)** | **`mock`** *(ค่าเริ่มต้น)* | **Built-in Deterministic Evidence AI Engine (Expert System AI)** | เอนจินวิเคราะห์หลักฐานเชิงพฤติกรรมที่พัฒนาขึ้นเองในตัวเครื่อง สกัดหลักฐานจาก `Raw Log`, `Command Line`, `IOC Threat Intel` และ `MITRE ATT&CK` เพื่อวิเคราะห์รูปแบบการโจมตี (เช่น Ransomware, Mimikatz LSASS Dump, SQL Injection, PowerShell EncodedCommand, Brute Force, Lateral Movement, Data Exfiltration) พร้อมสร้างสรุปภาษาไทยและขั้นตอนการแก้ไขตามมาตรฐาน NIST SP 800-61 ทันที |
| *🔌 ส่วนขยายเสริม (Optional Plug-in)* | **`gemini`** | **Google Gemini (`gemini-2.5-flash`)** | เปิดใช้งานเพิ่มเติมได้เมื่อต้องการเชื่อมต่อ Google Gemini API โดยตั้งค่า `AI_PROVIDER=gemini` และใส่ `GEMINI_API_KEY` ในไฟล์ `.env` |
| *🔌 ส่วนขยายเสริม (Optional Plug-in)* | **`openai`** | **OpenAI (`gpt-4o-mini`)** | เปิดใช้งานเพิ่มเติมได้เมื่อต้องการเชื่อมต่อ OpenAI API โดยตั้งค่า `AI_PROVIDER=openai` และใส่ `OPENAI_API_KEY` ในไฟล์ `.env` |
| *🔌 ส่วนขยายเสริม (Optional Plug-in)* | **`ollama`** | **Ollama Local LLM (`llama3.1`)** | เปิดใช้งานเพิ่มเติมได้เมื่อต้องการเชื่อมต่อ Local LLM ในองค์กร (`http://localhost:11434`) โดยตั้งค่า `AI_PROVIDER=ollama` |

> **ระบบ Fallback อัตโนมัติ:** หากเปิดใช้ส่วนขยายเสริม (`gemini`, `openai`, `ollama`) แล้วเครือข่ายขัดข้องหรือไม่ได้ใส่ API Key ระบบจะสลับกลับมาใช้ตัวหลัก (**Built-in Deterministic Evidence AI Engine**) ให้อัตโนมัติเสมอ

### หลักการคิดวิเคราะห์และแหล่งอ้างอิงวิธีแก้ไข (How Built-in Evidence AI Engine Works)
ตัว **`Built-in Deterministic Evidence AI Engine`** ([analyzer.py](file:///d:/fightikeeee/backend/app/ai_engine/analyzer.py)) ทำงานในรูปแบบ **Rule-Based Expert System + Dynamic Telemetry Injection** (ระบบผู้เชี่ยวชาญที่ดึงข้อมูลจริงจาก Log มาประกอบเข้ากับคู่มือรับมือภัยคุกคามมาตรฐานสากล) โดยอ้างอิงจาก 3 มาตรฐานหลักของงาน SOC ดังนี้:

1. **อ้างอิงขั้นตอนการแก้ไขและระงับเหตุจากมาตรฐาน NIST SP 800-61 (Computer Security Incident Handling Guide) และ SANS Incident Handler's Handbook:**
   - ทุกคำแนะนำการแก้ไข (`recommendations`) จะถูกจัดเรียงตามลำดับการรับมือเหตุการณ์ 4 ขั้นตอนเสมอ ได้แก่:
     - **Containment (จำกัดวงความเสียหายทันที):** เช่น การสั่งแยกเครื่องออกจากเครือข่าย (`Network Isolation`) หรือระงับสิทธิ์บัญชีผู้ใช้ชั่วคราว (`Disable Account`)
     - **Investigation & Forensics (ตรวจสอบหลักฐานและหาขอบเขต):** เช่น การตรวจสอบ Windows/Sysmon Event ID (`4624`, `4104`, `7045`, `5140`), การถอดรหัสคำสั่ง Base64, การตรวจ DNS/Firewall Logs หรือการค้นหา `file_hash` บนเครื่องอื่นในวงแลน
     - **Eradication (กำจัดต้นตอของภัยคุกคาม):** เช่น การบังคับรีเซ็ตรหัสผ่าน (`Force Password Reset`), การล้าง Kerberos Golden/Silver Ticket, การบล็อก IP/Domain บน WAF/Firewall หรือการแก้ไขโค้ดเป็น Parameterized Queries
     - **Recovery & Hardening (กู้คืนระบบและป้องกันการเกิดซ้ำ):** เช่น การกู้คืนจาก Offline Backup, การเปิดใช้งาน Credential Guard / LSA Protection (`RunAsPPL`) หรือการตั้งค่า Fail2Ban / Account Lockout Policy

2. **อ้างอิงรูปแบบพฤติกรรมการโจมตีจาก MITRE ATT&CK Framework (Enterprise Matrix) และ Wazuh / Sigma Detection Rules:**
   - เชื่อมโยงผลลัพธ์จากโมดูล [mapper.py](file:///d:/fightikeeee/backend/app/mitre_mapping/mapper.py) เพื่อจับคู่คำสั่งและพฤติกรรมใน Log เข้ากับเทคนิคของ MITRE ATT&CK แล้วเลือก Playbook การรับมือที่ตรงกับประเภทภัยคุกคาม เช่น:
     - **`T1486 / T1490` (Ransomware & Shadow Copy Deletion):** ตรวจพบคำสั่ง `vssadmin delete shadows` หรือการเข้ารหัสไฟล์ (`.lockbit`)
     - **`T1003.001` (LSASS Credential Dumping / Mimikatz):** ตรวจพบการเข้าถึงหน่วยความจำของโปรเซส `lsass.exe`
     - **`T1059.001` (PowerShell EncodedCommand Execution):** ตรวจพบการรัน `powershell.exe` แบบซ่อนหน้าต่างและเข้ารหัส Base64 (`-Enc`) เพื่อดึงสคริปต์จาก C2
     - **`T1190` (Exploit Public-Facing Application / SQL Injection):** ตรวจพบ Payload แบบ `UNION SELECT` ที่ดึงข้อมูลจากฐานข้อมูล
     - **`T1110` (Credential Brute Force):** ตรวจพบความพยายามล็อกอินล้มเหลวซ้ำๆ อย่างต่อเนื่อง
     - **`T1548.003` (Sudo Privilege Escalation):** ตรวจพบบัญชีบริการรัน `sudo` เพื่อเข้าถึงไฟล์สำคัญ เช่น `/etc/shadow`
     - **`T1021.002 / T1569.002` (Lateral Movement / PsExec):** ตรวจพบการติดตั้งและรันบริการรีโมตข้ามเครื่องภายในเครือข่าย
     - **`T1041 / T1071.004` (Exfiltration Over C2 / DNS Tunneling):** ตรวจพบการส่งข้อมูลออกนอกองค์กรในปริมาณผิดปกติ

3. **การดึงตัวแปรจริงจาก Log มาประกอบเป็นคำแนะนำเฉพาะเจาะจง (Dynamic Evidence Grounding):**
   - ระบบไม่ได้ใช้ข้อความสำเร็จรูปตายตัว แต่จะดึงค่าตัวแปรจริงที่สกัดได้จาก Alert นั้นๆ ได้แก่ ชื่อเครื่องเป้าหมาย (`hostname`), IP ต้นทางและปลายทาง (`src_ip`, `dst_ip`), บัญชีผู้ใช้ (`username`), ชื่อโปรเซสและคำสั่งที่รัน (`process_name`, `command_line`), โดเมนหรือค่าแฮชของไฟล์ (`domain`, `file_hash`), ผลตรวจ `IOC Threat Intel` ([ioc_enrichment.py](file:///d:/fightikeeee/backend/app/services/ioc_enrichment.py)) และคะแนนแต่ละปัจจัยจาก `Rule Engine` ([evaluator.py](file:///d:/fightikeeee/backend/app/rule_engine/evaluator.py)) มาสร้างเป็นคำอธิบายและขั้นตอนการแก้ไขที่ระบุชื่อเครื่อง ชื่อผู้ใช้ และ IP ของเหตุการณ์นั้นโดยตรง

### แผนผังสถาปัตยกรรมการประมวลผล (AI-Assisted Security Alert Analysis & Rule-Based Risk Prioritization Pipeline)
ระบบแยกส่วนการคำนวณคะแนนตามกฎที่ตรวจสอบได้ (**Rule-Based Risk Scoring** พร้อม `scoring_breakdown`) ออกจากส่วนการสรุปและอธิบายหลักฐานด้วย **LLM / Evidence AI Engine** ดังแผนภาพต่อไปนี้:

```mermaid
flowchart TD
    A["Wazuh Alert + IOC + Log"] --> B["Evidence Analysis + MITRE Mapping"]
    B --> C["Rule-Based Risk Scoring\n(คำนวณคะแนนอย่างตรวจสอบได้ พร้อม scoring_breakdown)"]
    B --> D["LLM / Evidence AI Analysis\n(สรุปและอธิบายหลักฐานภาษาไทย)"]
    C --> E["รวมผลและแสดงคำอธิบาย\n(Analysis Workspace)"]
    D --> E
    E --> F["Analyst ตรวจสอบและยืนยันผล\n(Human-in-the-Loop Review)"]
```

### กลไกความแม่นยำและการป้องกันข้อผิดพลาดของ Rule-Based Risk Scoring ([evaluator.py](file:///d:/fightikeeee/backend/app/rule_engine/evaluator.py))
1. **รองรับ Wazuh Rule Level ครบตามมาตรฐานจริง (`0–16`):** รองรับระดับ `0` (Ignored/0 คะแนน) ถึงระดับ `16` (ระดับสูงสุดของ Wazuh)
2. **คะแนน MITRE ต้องมีหลักฐานยืนยัน (`Evidence-Verified MITRE Scoring`):** ไม่ให้คะแนนเต็มเพียงเพราะมีรหัส MITRE แต่ตรวจสอบว่ามีหลักฐานใน Log รองรับและสอดคล้องกับความรุนแรงของเหตุการณ์
3. **การจำแนกด้วยบริบท ไม่ดูแค่คำสำคัญเดี่ยวๆ (`Context-Aware Classification`):**
   - แยกการใช้งาน **PowerShell ปกติของแอดมิน (`Administrative PowerShell Activity`)** ออกจาก **PowerShell อันตรายที่มีการเข้ารหัสหรือดึงมัลแวร์ (`-enc`, `encodedcommand`, `-w hidden`, `downloadstring`, `c2`)**
   - แยกการอ่านไฟล์ **`/etc/shadow` (`Privilege Escalation`)** ออกจากคำสั่ง **`vssadmin delete shadows` (`Ransomware`)**
4. **ตรวจสอบแหล่งที่มา ความเชื่อมั่น และความสดใหม่ของ IOC (`IOC Credibility & Freshness`):** ตรวจสอบว่า IOC มาจากแหล่งที่เชื่อถือได้ (`AbuseIPDB`, `VirusTotal`, `ThreatFox`, `URLhaus` ฯลฯ), มี `confidence_score >= 70%` และข้อมูลยังไม่เก่าเกิน `90 วัน`
5. **การหักคะแนนงานบำรุงรักษาต้องมีหลักฐานยืนยัน (`Verified Maintenance Guard`):** คำว่า `scheduled maintenance` จะไม่ลดคะแนนทันทีหากไม่มีหลักฐานยืนยันว่าเป็นบัญชีหรือกฎงานบำรุงรักษาที่ได้รับอนุญาต (`backup_svc`, `rule #5501`) และจะไม่ลดคะแนนเด็ดขาดหากพบ IOC หรือ Payload อันตราย
6. **เพดานคะแนนแต่ละหมวดหมู่ (`Category Sub-Caps`) พร้อม `scoring_breakdown`:** จำกัดเพดานคะแนนแยกตามหมวด (`Rule Level <= 42`, `IOC <= 28`, `MITRE <= 22`, `Behavioral Modifiers <= 25`) เพื่อไม่ให้คะแนนพุ่งสูงเกินจริง และแสดงตาราง `scoring_breakdown` ให้ผู้ใช้เห็นที่มาของคะแนนทุกปัจจัยอย่างโปร่งใส

---

## 5. โครงสร้างโฟลเดอร์และตำแหน่งไฟล์ทั้งหมด (Project Directory & File Map)

```text
d:\fightikeeee\
├── README.md                                  # เอกสารภาพรวมระบบ ขั้นตอนการใช้งาน 6 ขั้นตอน โครงสร้าง 4 หน้าหลัก และคู่มือการรัน
├── docker-compose.yml                         # ไฟล์ตั้งค่า Docker Compose (PostgreSQL 16 + FastAPI Backend + Frontend)
├── index.html                                 # ไฟล์ HTML สำหรับ GitHub Pages (สร้างอัตโนมัติพร้อม Cache-Buster ?v=<timestamp>)
├── app.bundle.js                              # ไฟล์ JS Bundle สำหรับ GitHub Pages (สร้างอัตโนมัติจาก npm run build)
├── .nojekyll                                  # ปิดการประมวลผล Jekyll บน GitHub Pages
│
├── datasets\                                  # ชุดข้อมูลสาธารณะจริงและชุด Benchmark สำหรับทดสอบนำเข้าและประเมินผล
│   ├── public_otrf_sample.json                # ข้อมูล Log สาธารณะจริง 18 เหตุการณ์ จาก OTRF Security-Datasets / Mordor (โจมตีจริง 10 + ปกติ 8)
│   ├── public_otrf_ground_truth.json          # ข้อมูลเฉลย Ground-Truth สำหรับชุด OTRF ทั้ง 18 เหตุการณ์
│   ├── convert_otrf_to_sentinelai.py          # สคริปต์สกัดและแปลงข้อมูล OTRF Winlogbeat/NXLog ดิบ พร้อมแนบ _otrf_provenance
│   ├── extended_benchmark_alerts.json         # ชุด Benchmark 32 เหตุการณ์ (Gray-zone, Event 7040, SCA และเคส FP/FN)
│   └── extended_ground_truth.json             # ข้อมูลเฉลย Ground-Truth สำหรับชุด Extended Benchmark 32 เหตุการณ์
│
├── docs\                                      # เอกสารประกอบโครงงาน
│   ├── proposal.md                            # ข้อเสนอโครงงานและแผนการดำเนินงาน (Project Proposal & Roadmap)
│   ├── requirements_srs.md                    # เอกสาร SRS โครงสร้าง 4 หน้าหลัก และข้อกำหนดฟังก์ชัน FR-01 ถึง FR-06
│   ├── architecture.md                        # แผนภาพสถาปัตยกรรมและ Sequence Diagram ของ Temporary Session Workflow
│   ├── test_report.md                         # รายงานผลการทดสอบระบบ (Test Cases & Evaluation Metrics)
│   └── user_manual.md                         # คู่มือการติดตั้งและวิธีการใช้งานระบบ SentinelAI ครบ 6 ขั้นตอน
│
├── backend\                                   # ระบบหลังบ้าน (Python + FastAPI + SQLAlchemy)
│   ├── Dockerfile                             # Dockerfile สำหรับสร้างอิมเมจ Backend
│   ├── requirements.txt                       # รายการแพ็กเกจ Python ที่ใช้งาน
│   ├── sentinelai.db                          # ไฟล์ฐานข้อมูล SQLite สำหรับโหมด Local Development
│   ├── app\
│   │   ├── __init__.py                        # ตัวจัดการ Pure-Python Loader รองรับ Windows App Control Policy
│   │   ├── main.py                            # จุดเริ่มต้นของ FastAPI, Restrictive CORS, Security Headers, API Token Guard และ Optional Demo Seed
│   │   ├── core\
│   │   │   ├── config.py                      # ตั้งค่าตัวแปรแวดล้อม (DATABASE_URL, STRICT_RBAC, SESSION_TTL_MINUTES, MAX_UPLOAD_BYTES, ALLOWED_ORIGINS, AUTO_SEED_DEMO)
│   │   │   └── database.py                    # การเชื่อมต่อฐานข้อมูล SQLAlchemy + SQLite PRAGMA secure_delete=ON และ foreign_keys=ON
│   │   ├── models\
│   │   │   ├── alert.py                       # โมเดลฐานข้อมูล (TemporarySession, SecurityAlert, AlertAnalysis, AnalystReviewRecord, AuditLog, ImportHistory)
│   │   │   └── schemas.py                     # Pydantic Schemas สำหรับตรวจสอบ Request / Response ของทุก Endpoint
│   │   ├── api\
│   │   │   └── routes.py                      # รวม API Endpoints (/session/start, /session/end, Ingest Size/MIME Guard, Per-Session Isolation และ Clear Temporary)
│   │   ├── ai_engine\
│   │   │   └── analyzer.py                    # Module 3: Built-in Deterministic Evidence AI Engine + อะแดปเตอร์ Gemini / OpenAI / Ollama พร้อม Fallback
│   │   ├── rule_engine\
│   │   │   └── evaluator.py                   # Module 4A: Rule-Based Risk Scoring (0–100, Wazuh 0–16, Context-Aware, IOC Credibility, Sub-Caps)
│   │   ├── mitre_mapping\
│   │   │   └── mapper.py                      # Module 4B: จับคู่พฤติกรรมการโจมตีเข้ากับ MITRE ATT&CK Technique & Tactic พร้อมหลักฐาน
│   │   └── services\
│   │       ├── normalizer.py                  # Module 1: ตรวจสอบความสมบูรณ์ แปลงโครงสร้าง JSON/CSV และคำนวณ SHA-256 Deduplication
│   │       ├── ioc_enrichment.py              # Module 2: สกัดและตรวจสอบ IP, Domain, File Hash กับฐานข้อมูล Threat Intel
│   │       └── triage_pipeline.py             # ตัวประสานงาน Pipeline ทั้งหมด (Normalization -> IOC -> MITRE -> Risk Scoring -> AI Analysis)
│   └── tests\
│       └── test_sentinel.py                   # ชุดทดสอบอัตโนมัติ 21 ข้อ (TC01–TC21: Ingest, Scoring, OTRF & Benchmark Eval, LLM Adapters, IDOR/RBAC, Session Token & TTL)
│
└── frontend\                                  # ระบบหน้าบ้าน (React 18 + TypeScript + Tailwind CSS)
    ├── Dockerfile                             # Dockerfile สำหรับสร้างอิมเมจ Frontend (Node Build + Nginx Proxy)
    ├── nginx.conf                             # Nginx Reverse Proxy ส่ง /api/ และ /health ไปยัง Backend + PostgreSQL 16 ใน Docker Compose
    ├── package.json                           # รายการ Dependencies และคำสั่งสคริปต์ (npm run dev, npm run build)
    ├── dev-server.mjs                         # Custom Node Dev Server (พอร์ต 3000) & Production Bundler พร้อม Cache-Busting และธีม Deep Navy
    ├── index.html                             # ไฟล์ HTML หลักของเว็บแอปพลิเคชัน
    └── src\
        ├── main.tsx                           # จุดเริ่มต้นการเรนเดอร์ React Application
        ├── App.tsx                            # ตัวจัดการสถานะหลักและหน้าจอทั้ง 4 หน้า (Full-Width Workspace + Floating MagnificationDock)
        ├── types\
        │   └── index.ts                       # TypeScript Interfaces ทั้งหมด (SecurityAlert, AlertAnalysis, AuditLog ฯลฯ)
        ├── services\
        │   ├── api.ts                         # ฟังก์ชันเรียกใช้งาน REST API ทั้งหมดพร้อมระบบ Fallback อัตโนมัติ
        │   └── browserFallbackEngine.ts       # เอนจินฝั่งเบราว์เซอร์สำหรับรันใช้งานบน GitHub Pages โดยไม่ต้องมี Backend
        ├── utils\
        │   ├── formatDateTime.ts              # ฟังก์ชันแปลงวันและเวลาเป็นรูปแบบภาษาไทย (UTC+7, ไม่มีวินาที)
        │   └── reportExporter.ts              # ระบบส่งออกรายงาน Excel ตารางสี (.xls) พร้อม KPI Banner และหน้าต่างพิมพ์รายงาน PDF (A4)
        ├── components\
        │   ├── MagnificationDock.tsx          # แถบนำทาง Floating Dock สไตล์ macOS (Spring Physics บน Desktop / Touch-Safe บนมือถือ)
        │   └── SeverityBadge.tsx              # คอมโพเนนต์ป้ายแสดงระดับความเสี่ยง (Severity) และสถานะการตรวจสอบ (Review Status)
        ├── partials\
        │   └── Header.tsx                     # แถบด้านบนแสดงโลโก้ SentinelAI, สถานะระบบ, เวลาปัจจุบัน, ค้นหาด่วน, ปุ่ม End Session และสลับธีมมืด/สว่าง
        └── pages\                             # คอมโพเนนต์ของทั้ง 4 หน้าหลัก
            ├── IngestPage.tsx                 # ส่วนนำเข้าข้อมูลในหน้า Dashboard & Upload (อัปโหลด JSON/CSV, กรอก Alert เอง, ล้างประวัติอัตโนมัติเมื่อ End Session)
            ├── SecurityAlertsPage.tsx         # ส่วนตารางเลือก Alert และแสดงรายละเอียดเหตุการณ์ในหน้า Analysis Workspace
            ├── AlertDetailPage.tsx            # ส่วนผลวิเคราะห์ AI, Evidence Citations, Risk Score Breakdown และ MITRE ATT&CK Mapping
            ├── AnalystReviewPage.tsx          # ส่วนตรวจสอบผล พิมพ์ชื่อผู้ตรวจสอบ ปรับระดับความเสี่ยง เพิ่มหมายเหตุ และยืนยันผล
            ├── AuditTrailPage.tsx             # ส่วนแสดงประวัติการใช้งานใน Session ปัจจุบัน (Session Audit Log)
            └── ReportsPage.tsx                # หน้า Report สำหรับแสดงตัวอย่างรายงาน ดาวน์โหลด PDF / Excel (.xls) และกดปุ่ม End Session
```

---

## 5.1 ความปลอดภัยของข้อมูลและข้อจำกัดที่ทราบ (Data Handling & Known Limitations)

**สิ่งที่ระบบทำเพื่อป้องกันข้อมูลตกค้างและความปลอดภัย (ตรวจสอบแล้วจากโค้ดจริง):**
- **Cryptographic Temporary Session Isolation (No Login / No Registration):** เมื่อเปิดเว็บ Frontend ([api.ts](file:///d:/fightikeeee/frontend/src/services/api.ts)) เรียก `POST /api/session/start` อัตโนมัติเพื่อสร้าง Session ID + `X-Session-Token` แบบสุ่ม (`secrets.token_urlsafe(32)`, เก็บเฉพาะ `SHA-256` ในตาราง `temporary_sessions`) ผูกขาดกับ Workspace ชั่วคราวของ Session นั้นเท่านั้น พร้อมระบบหมดอายุอัตโนมัติตาม `SESSION_TTL_MINUTES`
- **ปิดการปลอมตัวด้วยอีเมล & Anonymous OWNER:** ปิดใช้งาน `POST /api/access/verify-email` (`403 Forbidden`), ปฏิเสธการอ้าง `user_email` ลอยๆ หรือ Anonymous (`401 Unauthorized` โดยค่าเริ่มต้น `ALLOW_LEGACY_EMAIL_RBAC=false`, `STRICT_RBAC=true`)
- **End Session ลบเฉพาะ Session ปัจจุบันครบ 5 ตาราง:** `DELETE /api/alerts/clear-temporary` และ `POST /api/session/end` ใน [routes.py](file:///d:/fightikeeee/backend/app/api/routes.py) ลบทั้ง `audit_logs`, `analyst_reviews`, `alert_analyses`, `security_alerts` และ `import_history` ของ Session นั้นเท่านั้น **ไม่ลบข้อมูลของ Session/Workspace อื่น** — ยืนยันด้วย `TC15`, `TC17`, `TC18`
- **จำกัดขนาดไฟล์ & ชนิดไฟล์อัปโหลด + CORS Guard:** ตรวจนามสกุล `.csv`/MIME และจำกัดขนาดอัปโหลด `MAX_UPLOAD_BYTES=5MB` / `MAX_INGEST_RECORDS=500`, จำกัด CORS Origin ชัดเจนใน [main.py](file:///d:/fightikeeee/backend/app/main.py) และทำความสะอาด [.env.example](file:///d:/fightikeeee/.env.example) ให้ตรงกับ [config.py](file:///d:/fightikeeee/backend/app/core/config.py)
- **Docker Proxy & Storage Security:** [frontend/nginx.conf](file:///d:/fightikeeee/frontend/nginx.conf) ทำหน้าที่ Proxy `/api/` ไปยัง FastAPI + PostgreSQL 16 (ผูกพอร์ตเฉพาะ `127.0.0.1:5432`), SQLite เปิด `PRAGMA secure_delete=ON` ใน [database.py](file:///d:/fightikeeee/backend/app/core/database.py), และโหมดไม่มี Backend ใช้ `sessionStorage` ใน [browserFallbackEngine.ts](file:///d:/fightikeeee/frontend/src/services/browserFallbackEngine.ts)

**ข้อจำกัดที่ทราบ (สำหรับการนำไปใช้ระดับ Production เต็มรูปแบบ):**
| ประเด็น | รายละเอียด | แนวทางแก้ไขสำหรับ Production |
| :--- | :--- | :--- |
| **ไม่มี Login / Anonymous Session Model** | ผู้ใช้เริ่มต้นได้รับ Session Token อัตโนมัติโดยไม่ต้องล็อกอิน จึงไม่เหมาะสำหรับองค์กรที่ต้องการแยกตัวตนรายบุคคลแบบ Non-repudiation (ช่องชื่อผู้ตรวจสอบยังพิมพ์เอง) | เชื่อมต่อ SSO / OAuth2 / OIDC + JWT จริง และผูกชื่อผู้ตรวจสอบจากบัญชี |
| **Audit Log ถูกลบเมื่อ End Session** | เป็นไปตามข้อกำหนด Temporary Session แต่ในองค์กรจริงมักต้องเก็บ Audit Trail ไว้ตรวจสอบย้อนหลัง | เพิ่มโหมด Retention Policy แยก (Append-Only / WORM) |
| **PostgreSQL Dead Tuples** | เมื่อใช้ PostgreSQL แถวที่ลบยังอยู่ในหน้าข้อมูลจนกว่าจะ `VACUUM` | ตั้ง `autovacuum` และเข้ารหัสดิสก์ (Encryption at Rest) |

---

## 5.2 แหล่งที่มาของชุดข้อมูลทดสอบและ Benchmark (Dataset Provenance)

ชุดข้อมูลในโฟลเดอร์ [`datasets/`](datasets/) ปัจจุบันประกอบด้วย 5 ไฟล์ แบ่งที่มาออกเป็น **2 ส่วนชัดเจน** ดังนี้:

### 1. ชุดข้อมูลสาธารณะจริงจากภายนอก — 18 เหตุการณ์ (`public_otrf_sample.json`)
- **ไฟล์:** [`datasets/public_otrf_sample.json`](datasets/public_otrf_sample.json) และเฉลย [`datasets/public_otrf_ground_truth.json`](datasets/public_otrf_ground_truth.json)
- **สคริปต์สกัดและแปลงข้อมูล:** [`datasets/convert_otrf_to_sentinelai.py`](datasets/convert_otrf_to_sentinelai.py)
- **แหล่งที่มา:** ดาวน์โหลด Raw Windows Security & Sysmon Logs (Winlogbeat / NXLog) จากโครงการโอเพนซอร์ส **OTRF Security-Datasets (เดิมชื่อ Mordor)** บน GitHub (`https://github.com/OTRF/Security-Datasets`) โดยคงฟิลด์ Log ต้นฉบับและบันทึกข้อมูลอ้างอิงต้นทาง (`_otrf_provenance`: `source_archive`, `source_event_index`, `source_url`, `label_note`) จาก **4 ไฟล์ต้นทาง**:
  1. `cmd_mshta_vbscript_execute_psh.zip` — https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip
  2. `psh_input_capture_promptforcreds.zip` — https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_input_capture_promptforcreds.zip
  3. `covenant_copy_smb_CreateRequest.zip` — https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/covenant_copy_smb_CreateRequest.zip
  4. `covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip` — https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip
- **องค์ประกอบ 18 เหตุการณ์:**
  - **พฤติกรรมโจมตี/หลังเจาะระบบจริง 10 รายการ (`otrf-001`–`otrf-010`):** การล้าง Audit Log (Event ID `1102` / `T1070.001`), `mshta.exe` เรียก PowerShell (`T1218.005`, `T1059.001`), การเข้าถึง SMB `C$` Share (`Event ID 5145` / `T1021.002`) และวางไฟล์ `GruntHTTP.exe` (`Sysmon 11` / `T1105`), Active Directory DCSync (`Event ID 4662` / `T1003.006`), การเข้าถึง `lsass.exe` (`Sysmon 10` / `T1003.001`), การเชื่อมต่อ C2 (`Sysmon 3` / `T1105`) และการโหลด `credui.dll` หลอกขอรหัสผ่าน (`Sysmon 7` / `T1056.002`)
  - **เหตุการณ์ระบบปฏิบัติการ Windows ปกติจากไฟล์จับเดียวกัน 8 รายการ (`otrf-011`–`otrf-018`):** Windows Filtering Platform permit (`AzureGuestAgent`, `svchost.exe`, `WORKSTATION5`), `TrustedInstaller.exe`, กิจกรรม `svchost.exe` (`Sysmon 5`, `7`, `10`) และ `Explorer.EXE` → `conhost.exe`

### 2. ชุด Extended Benchmark ที่สร้างเพิ่มเติมในโปรเจกต์ — 32 เหตุการณ์ (`extended_benchmark_alerts.json`)
- **ไฟล์:** [`datasets/extended_benchmark_alerts.json`](datasets/extended_benchmark_alerts.json) และเฉลย [`datasets/extended_ground_truth.json`](datasets/extended_ground_truth.json)
- **แหล่งที่มา:** ชุดทดสอบที่ออกแบบและสร้างเพิ่มเติมในโปรเจกต์ตามโครงสร้างของ Wazuh Alert ร่วมกับเคส Windows Event `7040` (BITS) และ Wazuh SCA CIS Benchmark เพื่อใช้วัดขอบเขตเคสก้ำกึ่ง (Gray-zone), False Positive และ False Negative (เช่น `bench-017`, `bench-018`, `bench-022`, `bench-023`, `bench-025`, `bench-029`, `bench-030`)

---

## 6. ผลการทดสอบอัตโนมัติและเอกสารประกอบโครงการ (Test Results & Documentation)
- **Automated Test Suite (`pytest`):** ผ่านครบ **`21 / 21` Test Cases (`TC01`–`TC21`)** *(รวมทดสอบ Session Isolation & Upload Guards `TC18`, Wazuh Event 7040 & SCA `TC19`, Extended Benchmark 32 เคส & Rate Limit `TC20`, และ OTRF Public Telemetry Ingestion & Eval `TC21`)*
- **Empirical Evaluation — OTRF Public Dataset ([public_otrf_sample.json](datasets/public_otrf_sample.json), `N = 18` | Deterministic Rule + IOC + MITRE Engine):**
  - **Accuracy:** `100.0%` | **Precision:** `100.0%` | **Recall:** `100.0%` | **F1-Score:** `100.0%` | **FPR:** `0.0%` (`TP = 10, TN = 8, FP = 0, FN = 0`) | **MITRE Mapping Accuracy:** `100.0%`
- **Empirical Evaluation — Extended Benchmark ([extended_benchmark_alerts.json](datasets/extended_benchmark_alerts.json), `N = 32` | Deterministic Rule + IOC + MITRE Engine):**
  - **Accuracy:** `93.8%` | **Precision:** `100.0%` | **Recall:** `88.9%` | **F1-Score:** `94.1%` | **FPR:** `0.0%` (`TP = 16, TN = 14, FP = 0, FN = 2`)
  - **Severity Accuracy:** `90.6%` | **MITRE Mapping Accuracy:** `100.0%`
- [Project Proposal & Roadmap](file:///d:/fightikeeee/docs/proposal.md)
- [Software Requirement Specification (SRS)](file:///d:/fightikeeee/docs/requirements_srs.md)
- [System Architecture & Temporary Session Workflow Diagram](file:///d:/fightikeeee/docs/architecture.md)
- [Test Cases & Evaluation Metrics Report](file:///d:/fightikeeee/docs/test_report.md)
- [Installation Guide & SOC User Manual](file:///d:/fightikeeee/docs/user_manual.md)

---

## 7. การเริ่มต้นใช้งานอย่างรวดเร็ว (Quick Start)

### วิธีที่ 1: ใช้งานออนไลน์ผ่าน GitHub Pages (ไม่ต้องติดตั้ง)
- เปิดเบราว์เซอร์ไปที่: **`https://pumpkinjj23.github.io/SentinelAI/`** *(ทำงานผ่าน `browserFallbackEngine.ts` + `sessionStorage` บนเบราว์เซอร์ได้ทันที)*

### วิธีที่ 2: รันบนเครื่องแบบ Local (FastAPI พอร์ต 8080 + Frontend Dev Server พอร์ต 3000)

1. **รันชุดทดสอบอัตโนมัติ (21 Test Cases) และเปิดเซิร์ฟเวอร์ Backend:**
   ```powershell
   cd d:\fightikeeee\backend
   python -m pytest -q
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8080
   ```

2. **เปิดเซิร์ฟเวอร์ Frontend (ในอีกหน้าต่าง Terminal):**
   ```powershell
   cd d:\fightikeeee\frontend
   npm run dev
   ```

3. **เข้าใช้งานผ่านเบราว์เซอร์:**
   - เว็บแอปพลิเคชัน (Dev Server): **`http://localhost:3000`**
   - เว็บแอปพลิเคชัน (ผ่าน FastAPI Static Bundle): **`http://localhost:8080`**
   - เอกสาร REST API (Swagger UI): **`http://localhost:8080/docs`**

### วิธีที่ 3: รันด้วย Docker Compose (PostgreSQL 16 + FastAPI + Nginx Proxy)
```powershell
cd d:\fightikeeee
docker compose up --build -d
```
- เว็บแอปพลิเคชัน (ผ่าน Nginx + Proxy ไปยัง Backend & PostgreSQL): **`http://localhost:5173`**
- Backend API / Swagger UI: **`http://localhost:8000/docs`**
- โหมด Docker เปิด **`STRICT_RBAC=true`** และปิด **`AUTO_SEED_DEMO=false`** เป็นค่าเริ่มต้น (ตั้งค่ารหัสผ่าน `POSTGRES_PASSWORD` เพิ่มเติมผ่าน `.env` ได้)
