import { DashboardSummary, SecurityAlert } from '../types';
import { formatThaiDateTime, formatThaiDateTimeWithSeconds } from './formatDateTime';

const STATUS_THAI_LABEL: Record<string, string> = {
  PENDING_REVIEW: 'รอตรวจสอบ (Pending Review)',
  APPROVED: 'อนุมัติแล้ว (Approved)',
  ESCALATED: 'ส่งต่อทีม IR (Escalated)',
  FALSE_POSITIVE: 'แจ้งเตือนลวง (False Positive)',
  REJECTED: 'ปฏิเสธ (Rejected)',
};

function escapeHtml(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Generates and downloads a rich, styled Excel Spreadsheet (.xls) with UTF-8 encoding
 * featuring a Deep Navy SOC banner, Executive KPI summary strip, color-coded Severity/Status
 * cells, visual risk bars, multi-line bulleted Remediation Steps, and crisp borders.
 * Opens natively in Microsoft Excel, LibreOffice Calc, WPS Office, and Google Sheets.
 */
export function exportAlertsToCSV(alerts: SecurityAlert[], filenamePrefix = 'SentinelAI-Report') {
  const nowStr = formatThaiDateTime(new Date());
  const totalCount = alerts.length;
  const criticalCount = alerts.filter((a) => a.analysis?.severity === 'CRITICAL').length;
  const highCount = alerts.filter((a) => a.analysis?.severity === 'HIGH').length;
  const mediumCount = alerts.filter((a) => a.analysis?.severity === 'MEDIUM').length;
  const lowCount = alerts.filter((a) => (a.analysis?.severity || 'LOW') === 'LOW').length;
  const approvedCount = alerts.filter((a) => a.status === 'APPROVED').length;
  const escalatedCount = alerts.filter((a) => a.status === 'ESCALATED').length;
  const rejectedCount = alerts.filter(
    (a) => a.status === 'REJECTED' || a.status === 'FALSE_POSITIVE'
  ).length;
  const pendingCount = alerts.filter((a) => a.status === 'PENDING_REVIEW').length;

  const sevStyles: Record<string, { bg: string; color: string }> = {
    CRITICAL: { bg: '#ffe4e6', color: '#9f1239' },
    HIGH: { bg: '#fef3c7', color: '#92400e' },
    MEDIUM: { bg: '#dbeafe', color: '#1e3a8a' },
    LOW: { bg: '#d1fae5', color: '#065f46' },
  };

  const statusStyles: Record<string, { bg: string; color: string }> = {
    APPROVED: { bg: '#dcfce7', color: '#166534' },
    PENDING_REVIEW: { bg: '#fef9c3', color: '#854d0e' },
    ESCALATED: { bg: '#f3e8ff', color: '#6b21a8' },
    FALSE_POSITIVE: { bg: '#f1f5f9', color: '#475569' },
    REJECTED: { bg: '#fee2e2', color: '#991b1b' },
  };

  const dataRowsHtml = alerts
    .map((a, idx) => {
      const an = a.analysis;
      const severity = an?.severity || 'LOW';
      const riskScore = an?.risk_score ?? 0;
      const sevStyle = sevStyles[severity] || sevStyles.LOW;
      const stStyle = statusStyles[a.status] || { bg: '#f8fafc', color: '#334155' };
      const rowBg = idx % 2 === 0 ? '#ffffff' : '#f8fafc';

      const mitreHtml =
        (an?.mitre_mapping || []).length > 0
          ? (an?.mitre_mapping || [])
              .map((m) => `<b>${escapeHtml(m.technique_id)}</b> — ${escapeHtml(m.name)}`)
              .join('<br/>')
          : '-';

      const remediationHtml =
        (an?.recommendations || []).length > 0
          ? (an?.recommendations || [])
              .map((r, rIdx) => `${rIdx + 1}. ${escapeHtml(r.replace(/^\d+\.\s*/, ''))}`)
              .join('<br/>')
          : '-';

      const latestAudit = a.audit_logs && a.audit_logs.length > 0 ? a.audit_logs[0] : null;
      const reviewedBy = latestAudit ? latestAudit.analyst_name : 'รอการอนุมัติ';
      const reviewComment = latestAudit ? latestAudit.comment : '-';

      return `
        <tr style="background:${rowBg};vertical-align:top;">
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;font-weight:bold;color:#1e3a8a;text-align:center;white-space:nowrap;">${escapeHtml(a.alert_code)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;background:${stStyle.bg};color:${stStyle.color};font-weight:bold;text-align:center;white-space:nowrap;">${escapeHtml(STATUS_THAI_LABEL[a.status] || a.status)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;background:${sevStyle.bg};color:${sevStyle.color};font-weight:bold;text-align:center;white-space:nowrap;">${escapeHtml(severity)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;background:${sevStyle.bg};color:${sevStyle.color};font-weight:bold;text-align:center;white-space:nowrap;">${riskScore} / 100</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-weight:bold;color:#0f172a;text-align:left;">${escapeHtml(an?.incident_type || a.description)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;color:#1e293b;text-align:left;">${escapeHtml(a.hostname || '-')}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;color:#1e293b;text-align:center;white-space:nowrap;mso-number-format:'\\@';">${escapeHtml(a.src_ip || '-')}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;color:#1e293b;text-align:center;white-space:nowrap;mso-number-format:'\\@';">${escapeHtml(a.dst_ip || '-')}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;color:#1e293b;text-align:center;">${escapeHtml(a.username || '-')}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;color:#1e3a8a;font-size:10.5pt;text-align:left;">${mitreHtml}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;color:#1e293b;line-height:1.5;text-align:left;">${escapeHtml(an?.ai_summary || '-')}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;background:#f0fdf4;color:#064e3b;line-height:1.55;text-align:left;">${remediationHtml}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-weight:bold;color:#334155;text-align:center;">${escapeHtml(reviewedBy)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;color:#334155;line-height:1.45;text-align:left;">${escapeHtml(reviewComment)}</td>
          <td style="border:1px solid #cbd5e1;padding:8px 10px;font-family:Consolas,monospace;color:#475569;text-align:center;white-space:nowrap;">${escapeHtml(formatThaiDateTimeWithSeconds(a.timestamp))}</td>
        </tr>`;
    })
    .join('');

  const excelHtml = `\uFEFF<!DOCTYPE html>
<html xmlns:o="urn:schemas-microsoft-com:office:office"
      xmlns:x="urn:schemas-microsoft-com:office:excel"
      xmlns="http://www.w3.org/TR/REC-html40">
<head>
  <meta charset="UTF-8" />
  <!--[if gte mso 9]>
  <xml>
    <x:ExcelWorkbook>
      <x:ExcelWorksheets>
        <x:ExcelWorksheet>
          <x:Name>SentinelAI SOC Report</x:Name>
          <x:WorksheetOptions>
            <x:DisplayGridlines/>
            <x:FreezePanes/>
            <x:FrozenNoSplit/>
            <x:SplitHorizontal>5</x:SplitHorizontal>
            <x:TopRowBottomPane>5</x:TopRowBottomPane>
          </x:WorksheetOptions>
        </x:ExcelWorksheet>
      </x:ExcelWorksheets>
    </x:ExcelWorkbook>
  </xml>
  <![endif]-->
  <style>
    body { font-family: 'Sarabun', 'Tahoma', 'Segoe UI', sans-serif; font-size: 11pt; color: #0f172a; }
    table { border-collapse: collapse; }
    td, th { mso-number-format: "\\@"; }
  </style>
</head>
<body>
  <table style="border-collapse:collapse;table-layout:fixed;">
    <colgroup>
      <col width="120" style="width:120px;" />
      <col width="185" style="width:185px;" />
      <col width="115" style="width:115px;" />
      <col width="130" style="width:130px;" />
      <col width="220" style="width:220px;" />
      <col width="165" style="width:165px;" />
      <col width="135" style="width:135px;" />
      <col width="135" style="width:135px;" />
      <col width="120" style="width:120px;" />
      <col width="210" style="width:210px;" />
      <col width="330" style="width:330px;" />
      <col width="370" style="width:370px;" />
      <col width="150" style="width:150px;" />
      <col width="250" style="width:250px;" />
      <col width="185" style="width:185px;" />
    </colgroup>
    <!-- Row 1: Executive Banner -->
    <tr>
      <td colspan="15" style="background:#1e3a8a;color:#ffffff;font-size:15pt;font-weight:bold;text-align:left;vertical-align:middle;padding:12px 16px;border:1px solid #1e3a8a;">
        SentinelAI — AI-Assisted Security Alert Analysis &amp; Remediation Report
      </td>
    </tr>
    <!-- Row 2: Subtitle -->
    <tr>
      <td colspan="15" style="background:#eff6ff;color:#1e3a8a;font-size:10.5pt;font-weight:bold;text-align:left;vertical-align:middle;padding:8px 16px;border:1px solid #bfdbfe;">
        วันที่ออกรายงาน: ${escapeHtml(nowStr)} &nbsp;|&nbsp; จำนวนเหตุการณ์ทั้งหมด: ${totalCount} รายการ &nbsp;|&nbsp; มาตรฐานการประเมิน: Wazuh Rule Engine + MITRE ATT&amp;CK + Human-in-the-Loop
      </td>
    </tr>

    <!-- Row 3: Executive KPI Summary Strip -->
    <tr>
      <td colspan="2" style="background:#f1f5f9;color:#0f172a;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #cbd5e1;">ทั้งหมด (Total)<br/><span style="font-size:13pt;">${totalCount}</span></td>
      <td colspan="1" style="background:#ffe4e6;color:#9f1239;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #fda4af;">CRITICAL<br/><span style="font-size:13pt;">${criticalCount}</span></td>
      <td colspan="1" style="background:#fef3c7;color:#92400e;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #fcd34d;">HIGH<br/><span style="font-size:13pt;">${highCount}</span></td>
      <td colspan="2" style="background:#dbeafe;color:#1e3a8a;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #93c5fd;">MEDIUM<br/><span style="font-size:13pt;">${mediumCount}</span></td>
      <td colspan="2" style="background:#d1fae5;color:#065f46;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #6ee7b7;">LOW<br/><span style="font-size:13pt;">${lowCount}</span></td>
      <td colspan="2" style="background:#dcfce7;color:#166534;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #86efac;">อนุมัติแล้ว (Approved)<br/><span style="font-size:13pt;">${approvedCount}</span></td>
      <td colspan="2" style="background:#f3e8ff;color:#6b21a8;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #d8b4fe;">ส่งต่อ IR (Escalated)<br/><span style="font-size:13pt;">${escalatedCount}</span></td>
      <td colspan="2" style="background:#fee2e2;color:#991b1b;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #fca5a5;">ปฏิเสธ (Rejected)<br/><span style="font-size:13pt;">${rejectedCount}</span></td>
      <td colspan="1" style="background:#fef9c3;color:#854d0e;font-weight:bold;text-align:center;vertical-align:middle;padding:8px 6px;border:1px solid #fde047;">รอตรวจ (Pending)<br/><span style="font-size:13pt;">${pendingCount}</span></td>
    </tr>

    <!-- Row 4: Spacer -->
    <tr><td colspan="15" style="height:8px;border:none;background:#ffffff;"></td></tr>

    <!-- Row 5: Table Column Headers -->
    <tr style="background:#0f172a;color:#ffffff;font-weight:bold;text-align:center;vertical-align:middle;">
      <th style="border:1px solid #334155;padding:10px 8px;">รหัสแจ้งเตือน<br/>(Alert ID)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">สถานะการตรวจสอบ<br/>(Status)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ระดับความรุนแรง<br/>(Severity)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">คะแนนความเสี่ยง<br/>(Risk Score)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ประเภทภัยคุกคาม<br/>(Incident Type)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">เครื่องเป้าหมาย<br/>(Hostname)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ต้นทาง<br/>(Source IP)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ปลายทาง<br/>(Destination IP)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">บัญชีผู้ใช้<br/>(Username)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">กรอบอ้างอิง<br/>(MITRE ATT&amp;CK)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">สรุปเหตุการณ์จาก AI<br/>(AI Summary)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ขั้นตอนการตรวจสอบ / วิธีแก้ไข<br/>(Remediation Actions)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ผู้ตรวจสอบล่าสุด<br/>(Reviewed By)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">ความคิดเห็นผู้ตรวจสอบ<br/>(Review Comment)</th>
      <th style="border:1px solid #334155;padding:10px 8px;">วันเวลาที่เกิดเหตุ<br/>(Timestamp)</th>
    </tr>

    <!-- Data Rows -->
    ${dataRowsHtml}
  </table>
</body>
</html>`;

  const blob = new Blob([excelHtml], { type: 'application/vnd.ms-excel;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${filenamePrefix}-${new Date().toISOString().slice(0, 10)}.xls`;
  link.click();
  URL.revokeObjectURL(url);
}

/**
 * Generates a clean, standalone A4 Printable HTML/PDF Report where the report header
 * and the incident card stay together on Page 1 (never splitting the header onto a blank page)
 * and all background colors/badges are preserved 100% identically in PDF print.
 */
export function exportPrintableRemediationReport(
  alertsToExport: SecurityAlert[],
  reportTitle: string,
  summary?: DashboardSummary | null
) {
  const nowStr = formatThaiDateTime(new Date());

  const incidentSections = alertsToExport
    .map((a, index) => {
      const an = a.analysis;
      if (!an) return '';
      const latestAudit = a.audit_logs && a.audit_logs.length > 0 ? a.audit_logs[0] : null;
      const statusLabel = STATUS_THAI_LABEL[a.status] || a.status;

      const sevColors: Record<string, { bg: string; text: string; border: string }> = {
        CRITICAL: { bg: '#ffe4e6', text: '#9f1239', border: '#fb7185' },
        HIGH: { bg: '#fef3c7', text: '#92400e', border: '#f59e0b' },
        MEDIUM: { bg: '#e0f2fe', text: '#075985', border: '#38bdf8' },
        LOW: { bg: '#d1fae5', text: '#065f46', border: '#10b981' },
      };
      const sevStyle = sevColors[an.severity] || sevColors.LOW;

      const statusBadgeColors: Record<string, { bg: string; text: string; border: string }> = {
        APPROVED: { bg: '#d1fae5', text: '#065f46', border: '#10b981' },
        PENDING_REVIEW: { bg: '#fef3c7', text: '#92400e', border: '#f59e0b' },
        ESCALATED: { bg: '#f3e8ff', text: '#6b21a8', border: '#a855f7' },
        FALSE_POSITIVE: { bg: '#f1f5f9', text: '#475569', border: '#94a3b8' },
        REJECTED: { bg: '#ffe4e6', text: '#9f1239', border: '#fb7185' },
      };
      const stBadgeStyle = statusBadgeColors[a.status] || statusBadgeColors.PENDING_REVIEW;

      const rawPayload = (a.raw_payload || {}) as Record<string, unknown>;
      const agentObj = (rawPayload.agent as Record<string, unknown>) || {};
      const dataObj = (rawPayload.data as Record<string, unknown>) || {};
      const winObj = (dataObj.win as Record<string, unknown>) || {};
      const winSystem = (winObj.system as Record<string, unknown>) || {};
      const eventIdStr = winSystem.eventID ? String(winSystem.eventID) : 'N/A';
      const agentText = agentObj.name
        ? `${String(agentObj.name)} (ID: ${String(agentObj.id || 'N/A')}${
            agentObj.ip ? `, Agent IP: ${String(agentObj.ip)}` : ''
          })`
        : 'N/A';

      const mitreRows = an.mitre_mapping
        .map((m) => {
          const isUnmapped = m.technique_id === 'UNMAPPED';
          const badgeStyle = isUnmapped
            ? 'color:#475569;background:#f1f5f9;'
            : 'color:#047857;background:#ecfdf5;';
          return `
          <tr>
            <td style="padding:6px 10px;border:1px solid #cbd5e1;font-family:monospace;font-weight:800;${badgeStyle}white-space:nowrap;">${escapeHtml(m.technique_id)}</td>
            <td style="padding:6px 10px;border:1px solid #cbd5e1;font-weight:700;word-break:break-word;">${escapeHtml(m.name)}</td>
            <td style="padding:6px 10px;border:1px solid #cbd5e1;word-break:break-word;">${escapeHtml(m.tactic)}</td>
            <td style="padding:6px 10px;border:1px solid #cbd5e1;font-size:12px;word-break:break-word;">${escapeHtml(m.evidence)}</td>
          </tr>`;
        })
        .join('');

      const remediationList = an.recommendations
        .map(
          (rec) =>
            `<li style="margin-bottom:6px;padding:8px 12px;background:#ecfdf5;border-left:4px solid #059669;border-radius:6px;font-weight:700;color:#064e3b;word-break:break-word;">${escapeHtml(
              rec.replace(/^\d+\.\s*/, '')
            )}</li>`
        )
        .join('');

      const isLiveLlm = /^(openai|gemini|ollama|qwen):/i.test(an.ai_provider || '');
      const aiModeBadgeText = isLiveLlm
        ? `Live LLM: ${an.ai_provider}`
        : `Deterministic Fallback (Non-LLM: ${an.ai_provider || 'mock-evidence-engine'})`;
      const aiModeColors = isLiveLlm
        ? { bg: '#ecfdf5', text: '#065f46', border: '#10b981' }
        : { bg: '#fef3c7', text: '#92400e', border: '#f59e0b' };

      const iocList =
        an.ioc_results.length > 0
          ? an.ioc_results
              .map(
                (ioc) =>
                  `<li style="margin-bottom:3px;word-break:break-all;"><strong>[${escapeHtml(
                    ioc.indicator_type.toUpperCase()
                  )}] ${escapeHtml(ioc.value)}</strong> — สถานะ: <strong>${escapeHtml(ioc.reputation)} (${
                    ioc.confidence_score
                  }%)</strong> · <span style="font-family:monospace;font-size:11px;">${escapeHtml(
                    ioc.source_tier || (ioc.is_live ? 'LIVE_API' : 'CURATED_OR_HEURISTIC')
                  )}</span>${
                    ioc.checked_at
                      ? ` · <span style="font-family:monospace;font-size:10.5px;color:#475569;">Checked: ${escapeHtml(
                          ioc.checked_at
                        )}</span>`
                      : ''
                  } | <span style="word-break:break-word;">${escapeHtml(ioc.details)}</span></li>`
              )
              .join('')
          : '<li style="color:#475569;"><strong>No IOC indicators were provided in the source alert. External IOC validation was not performed.</strong><br/><span style="font-size:11.5px;">(ไม่พบตัวบ่งชี้ IOC เช่น IP/Domain/Hash ใน Alert ต้นทาง จึงไม่ได้ส่งตรวจสอบ Threat Intel ภายนอก)</span></li>';

      const scoringBreakdownHtml =
        (an.scoring_breakdown || []).length > 0
          ? an.scoring_breakdown
              .map(
                (b) =>
                  `<li style="margin-bottom:2px;"><strong>${escapeHtml(b.factor)}</strong> (<span style="font-family:monospace;font-weight:800;">${
                    b.points >= 0 ? `+${b.points}` : b.points
                  } pts</span>) — ${escapeHtml(b.reason)}</li>`
              )
              .join('')
          : '<li>ใช้ระดับคะแนนพื้นฐานจาก SIEM Rule Engine</li>';

      const isApproved = a.status === 'APPROVED';
      const remediationSectionTitle = isApproved
        ? 'วิธีแก้ไขและแนวทางการดำเนินการที่อนุมัติแล้ว (Approved Remediation & Action Plan)'
        : 'ขั้นตอนการตรวจสอบและแนวทางแก้ไขแนะนำ (Recommended Investigation & Remediation Actions)';

      const rawSourceTs = rawPayload.timestamp ? String(rawPayload.timestamp) : '';
      const eventTimeFormatted = formatThaiDateTimeWithSeconds(rawSourceTs || a.timestamp);
      const eventTimeEvidence = rawSourceTs || a.timestamp;

      const citationsList =
        (an.evidence_citations || []).length > 0
          ? an.evidence_citations
              .map(
                (c) =>
                  `<li style="margin-bottom:3px;font-family:monospace;font-size:11.5px;word-break:break-word;">${escapeHtml(c)}</li>`
              )
              .join('')
          : `<li style="font-family:monospace;font-size:11.5px;">[Event Timestamp Evidence] Raw='${escapeHtml(
              eventTimeEvidence
            )}' | Thai='${escapeHtml(eventTimeFormatted)}'</li><li style="font-family:monospace;font-size:11.5px;">${escapeHtml(
              a.raw_log
            )}</li>`;

      // Note: Do NOT put page-break-inside:avoid on the outer card so it never gets pushed off Page 1!
      // If there are multiple alerts, start subsequent alerts on a new page cleanly.
      const pageBreakRule = index > 0 ? 'page-break-before: always; margin-top: 10px;' : '';

      return `
      <div style="border:2px solid #cbd5e1;border-radius:12px;padding:16px 18px;margin-bottom:18px;background:#ffffff;${pageBreakRule}">
        <!-- Top Header Row -->
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;border-bottom:2px solid #e2e8f0;padding-bottom:10px;margin-bottom:12px;">
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;min-width:0;">
            <span style="display:inline-block;font-family:monospace;font-size:13px;font-weight:800;background:#059669;color:#ffffff;border:1px solid #047857;padding:4px 10px;border-radius:6px;white-space:nowrap;">${escapeHtml(a.alert_code)}</span>
            <span style="font-size:16px;font-weight:800;color:#0f172a;word-break:break-word;">${escapeHtml(an.incident_type)}</span>
          </div>
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;">
            <span style="display:inline-block;white-space:nowrap;font-size:12px;font-weight:800;padding:4px 10px;border-radius:999px;background:${sevStyle.bg};color:${sevStyle.text};border:1px solid ${sevStyle.border};">
              Severity: ${escapeHtml(an.severity)} | SentinelAI Internal Risk Score: ${an.risk_score}/100
            </span>
            <span style="display:inline-block;white-space:nowrap;font-size:12px;font-weight:800;padding:4px 10px;border-radius:999px;background:${stBadgeStyle.bg};color:${stBadgeStyle.text};border:1px solid ${stBadgeStyle.border};">
              สถานะ: ${escapeHtml(statusLabel)}
            </span>
            <span style="display:inline-block;white-space:nowrap;font-size:11.5px;font-weight:800;padding:4px 10px;border-radius:999px;background:${aiModeColors.bg};color:${aiModeColors.text};border:1px solid ${aiModeColors.border};">
              ${escapeHtml(aiModeBadgeText)}
            </span>
          </div>
        </div>

        <table style="width:100%;table-layout:fixed;border-collapse:collapse;margin-bottom:12px;font-size:12.5px;">
          <tr>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;width:25%;word-break:break-word;"><strong>เครื่องเป้าหมาย (Host):</strong><br/>${escapeHtml(a.hostname || 'unknown-host')}</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;width:25%;word-break:break-word;"><strong>Source IP / Flow:</strong><br/>${escapeHtml(a.src_ip || 'N/A (Host Event)')}</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;width:25%;word-break:break-word;"><strong>Destination IP:</strong><br/>${escapeHtml(a.dst_ip || 'N/A')}</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;width:25%;word-break:break-word;"><strong>บัญชีผู้ใช้:</strong><br/>${escapeHtml(a.username || 'N/A')}</td>
          </tr>
          <tr>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;word-break:break-word;"><strong>Rule ID / Level:</strong><br/>#${escapeHtml(a.rule_id || 'N/A')} (Level ${a.rule_level}/16)</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;word-break:break-word;"><strong>Windows Event ID:</strong><br/>${escapeHtml(eventIdStr)}</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;word-break:break-word;"><strong>Agent Metadata:</strong><br/>${escapeHtml(agentText)}</td>
            <td style="padding:6px 10px;background:#f8fafc;border:1px solid #cbd5e1;word-break:break-word;"><strong>เวลาเกิดเหตุ (Event Time):</strong><br/>${escapeHtml(eventTimeFormatted)}<br/><span style="font-family:monospace;font-size:10.5px;color:#475569;">${escapeHtml(eventTimeEvidence)}</span></td>
          </tr>
        </table>

        <div style="margin-bottom:10px;">
          <h4 style="margin:0 0 4px 0;font-size:13.5px;color:#0f172a;">สรุปเหตุการณ์และพฤติกรรมที่ตรวจพบ (AI Incident & Behavior Summary)</h4>
          <div style="margin:0;font-size:12.5px;line-height:1.55;color:#1e293b;background:#f8fafc;padding:10px 12px;border-radius:8px;border:1px solid #e2e8f0;word-break:break-word;">
            <div style="margin-bottom:6px;"><strong>สรุปเหตุการณ์:</strong> ${escapeHtml(an.ai_summary)}</div>
            <div><strong>การวิเคราะห์พฤติกรรม:</strong> ${escapeHtml(an.behavior_analysis)}</div>
          </div>
        </div>

        <div style="margin-bottom:10px;">
          <h4 style="margin:0 0 4px 0;font-size:13.5px;color:#0f172a;">SentinelAI Internal Risk Score (${an.risk_score}/100 — ${escapeHtml(an.severity)}) และผลการตรวจ IOC</h4>
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:8px 12px;margin-bottom:6px;font-size:12px;color:#334155;">
            <div style="margin-bottom:4px;"><strong>หมายเหตุการคำนวณ:</strong> คะแนนนี้คำนวณโดย <strong>SentinelAI Rule Engine</strong> (สเกล 0–100) จาก SIEM Rule Level, IOC Threat Intel, MITRE ATT&amp;CK และพฤติกรรม — <em>ไม่ใช่คะแนน Risk Score จาก Wazuh โดยตรง</em></div>
            <ul style="margin:2px 0 4px 18px;padding:0;">${scoringBreakdownHtml}</ul>
            <div style="color:#1e293b;word-break:break-word;"><strong>สรุปเหตุผล:</strong> ${escapeHtml(an.risk_justification)}</div>
          </div>
          <div style="font-size:12.5px;font-weight:700;color:#0f172a;margin-bottom:2px;">ผลการตรวจ IOC (IOC Validation Result):</div>
          <ul style="margin:2px 0 0 18px;padding:0;font-size:12px;color:#334155;">${iocList}</ul>
        </div>

        <div style="margin-bottom:12px;">
          <h4 style="margin:0 0 6px 0;font-size:13.5px;color:#047857;">${remediationSectionTitle}</h4>
          <ol style="margin:0;padding-left:20px;font-size:12.5px;line-height:1.55;">
            ${remediationList}
          </ol>
        </div>

        <div style="margin-bottom:12px;">
          <h4 style="margin:0 0 4px 0;font-size:13.5px;color:#0f172a;">เทคนิค MITRE ATT&CK ที่เกี่ยวข้อง</h4>
          <table style="width:100%;border-collapse:collapse;font-size:12px;">
            <thead>
              <tr style="background:#f1f5f9;text-align:left;">
                <th style="padding:6px 10px;border:1px solid #cbd5e1;width:100px;">Technique ID</th>
                <th style="padding:6px 10px;border:1px solid #cbd5e1;width:200px;">Technique Name</th>
                <th style="padding:6px 10px;border:1px solid #cbd5e1;width:140px;">Tactic</th>
                <th style="padding:6px 10px;border:1px solid #cbd5e1;">หลักฐานที่ตรวจพบ</th>
              </tr>
            </thead>
            <tbody>${mitreRows}</tbody>
          </table>
        </div>

        <div style="margin-bottom:12px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:10px 12px;">
          <h4 style="margin:0 0 4px 0;font-size:12.5px;color:#0f172a;">หลักฐานอ้างอิงที่ตรวจสอบย้อนกลับได้ (Traceable Evidence Citations & Raw Log)</h4>
          <div style="font-size:11.5px;color:#334155;margin-bottom:4px;"><strong>Source Timestamp (Full Precision):</strong> <span style="font-family:monospace;">${escapeHtml(eventTimeEvidence)}</span> (${escapeHtml(eventTimeFormatted)})</div>
          <ul style="margin:0 0 6px 16px;padding:0;color:#334155;">${citationsList}</ul>
          <pre style="margin:0;padding:8px;background:#0f172a;color:#e2e8f0;border-radius:6px;font-size:11px;white-space:pre-wrap;word-break:break-word;">${escapeHtml(a.raw_log)}</pre>
        </div>

        <div style="background:${latestAudit ? '#f0fdf4' : '#fffbeb'};border:1px solid ${latestAudit ? '#86efac' : '#fcd34d'};border-radius:8px;padding:10px 12px;font-size:12.5px;word-break:break-word;">
          <strong style="color:${latestAudit ? '#065f46' : '#92400e'};">บันทึกการอนุมัติโดยผู้ตรวจสอบ (Analyst Approval & Audit Record):</strong><br/>
          ${
            latestAudit
              ? `<span><strong>ผู้ดำเนินการ:</strong> ${escapeHtml(latestAudit.analyst_name)} | <strong>การตัดสินใจ:</strong> ${escapeHtml(latestAudit.action)} (${escapeHtml(
                  STATUS_THAI_LABEL[latestAudit.new_status] || latestAudit.new_status
                )}) | <strong>เวลา:</strong> ${escapeHtml(formatThaiDateTimeWithSeconds(
                  latestAudit.created_at
                ))}</span><br/>
                 <span><strong>ความคิดเห็น/สั่งการเพิ่มเติม:</strong> ${escapeHtml(latestAudit.comment)}</span>`
              : `<span>สถานะปัจจุบัน: ${escapeHtml(statusLabel)} — รายงานนี้รอการยืนยันจาก SOC Analyst (Human-in-the-Loop Review Pending)</span>`
          }
        </div>
      </div>`;
    })
    .join('');

  const htmlDoc = `<!doctype html>
<html lang="th">
<head>
  <meta charset="UTF-8" />
  <title>${reportTitle}</title>
  <link href="https://fonts.googleapis.com/css2?family=Sarabun:wght@400;600;700;800&display=swap" rel="stylesheet">
  <style>
    @page {
      size: A4 portrait;
      margin: 10mm 12mm;
    }
    * {
      box-sizing: border-box;
      -webkit-print-color-adjust: exact !important;
      print-color-adjust: exact !important;
      color-adjust: exact !important;
    }
    body {
      font-family: 'Sarabun', system-ui, sans-serif;
      color: #0f172a;
      background: #f1f5f9;
      margin: 0;
      padding: 20px;
    }
    .report-container {
      max-width: 920px;
      margin: 0 auto;
      background: #ffffff;
      padding: 24px 28px;
      border-radius: 14px;
      box-shadow: 0 10px 30px rgba(0,0,0,0.08);
    }
    .no-print-bar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      background: #0f172a;
      color: #ffffff;
      padding: 12px 18px;
      border-radius: 10px;
      margin-bottom: 18px;
    }
    .btn-print {
      background: #10b981;
      color: #022c22;
      border: none;
      padding: 8px 18px;
      border-radius: 8px;
      font-weight: 800;
      font-size: 14px;
      cursor: pointer;
    }
    @media print {
      body {
        background: #ffffff !important;
        padding: 0 !important;
        margin: 0 !important;
      }
      .report-container {
        box-shadow: none !important;
        padding: 0 !important;
        margin: 0 !important;
        max-width: 100% !important;
        border-radius: 0 !important;
      }
      .no-print-bar {
        display: none !important;
      }
    }
  </style>
</head>
<body>
  <div class="report-container">
    <div class="no-print-bar">
      <div>
        <strong>SentinelAI Report Preview</strong> — กดปุ่ม "พิมพ์ / บันทึกเป็น PDF" ด้านขวาเพื่อบันทึกเป็นไฟล์ PDF (เนื้อหาและหัวรายงานจะอยู่ในหน้าเดียวกัน)
      </div>
      <button class="btn-print" onclick="window.print()">🖨️ พิมพ์ / บันทึกเป็น PDF</button>
    </div>

    <!-- Header stays attached directly to the first section on Page 1 -->
    <div style="border-bottom:3px solid #059669;padding-bottom:10px;margin-bottom:14px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:10px;page-break-after:avoid;break-after:avoid;">
      <div>
        <div style="font-size:11px;font-weight:800;color:#059669;letter-spacing:0.8px;text-transform:uppercase;">
          SentinelAI — SOC Intelligence & Incident Remediation Report
        </div>
        <h1 style="margin:2px 0 4px 0;font-size:20px;font-weight:800;color:#0f172a;">${escapeHtml(reportTitle)}</h1>
        <div style="font-size:11px;font-weight:700;color:#1e293b;background:#ecfdf5;border:1px solid #6ee7b7;display:inline-block;padding:2px 8px;border-radius:6px;">
          Standard: Every Report Must Be Evidence-Based, Traceable, and Analyst-Reviewed
        </div>
      </div>
      <div style="text-align:right;font-size:12px;color:#475569;">
        <div><strong>วันที่ออกรายงาน:</strong> ${nowStr}</div>
        <div><strong>จำนวนเหตุการณ์ในรายงาน:</strong> ${alertsToExport.length} รายการ</div>
      </div>
    </div>

    ${
      summary
        ? `<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px;text-align:center;page-break-after:avoid;break-after:avoid;">
            <div style="padding:8px 10px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">
              <div style="font-size:11px;color:#64748b;font-weight:700;">Alerts ทั้งหมดในระบบ</div>
              <div style="font-size:18px;font-weight:800;color:#0f172a;">${summary.total_alerts}</div>
            </div>
            <div style="padding:8px 10px;background:#ecfdf5;border:1px solid #6ee7b7;border-radius:8px;">
              <div style="font-size:11px;color:#047857;font-weight:700;">ตรวจสอบ/อนุมัติแล้ว</div>
              <div style="font-size:18px;font-weight:800;color:#065f46;">${summary.reviewed_count}</div>
            </div>
            <div style="padding:8px 10px;background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;">
              <div style="font-size:11px;color:#b45309;font-weight:700;">รอตรวจสอบ</div>
              <div style="font-size:18px;font-weight:800;color:#92400e;">${summary.pending_review_count}</div>
            </div>
            <div style="padding:8px 10px;background:#eff6ff;border:1px solid #93c5fd;border-radius:8px;">
              <div style="font-size:11px;color:#1d4ed8;font-weight:700;">รายการในรายงานนี้</div>
              <div style="font-size:18px;font-weight:800;color:#1e3a8a;">${alertsToExport.length}</div>
            </div>
          </div>`
        : ''
    }

    ${incidentSections}
  </div>
</body>
</html>`;

  const printWin = window.open('', '_blank');
  if (printWin) {
    printWin.document.open();
    printWin.document.write(htmlDoc);
    printWin.document.close();
  } else {
    const blob = new Blob([htmlDoc], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `SentinelAI-Remediation-Report-${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
  }
}
