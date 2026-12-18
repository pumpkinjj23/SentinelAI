import React from 'react';
import {
  ShieldAlert,
  Clock,
  Terminal,
  ArrowRight,
  Eye,
  UserCheck,
  Flame,
  Zap,
  Globe,
} from 'lucide-react';
import {
  DashboardSummary,
  SecurityAlert,
  SOCUserIdentity,
  WorkspaceInfo,
} from '../types';
import { SIMULATED_ATTACKS } from '../constants/simulatedAttacks';
import { ChartsSection } from '../dashboard/ChartsSection';
import { SeverityBadge } from '../components/SeverityBadge';
import { IngestPage } from './IngestPage';

interface DashboardPageProps {
  summary: DashboardSummary | null;
  alerts: SecurityAlert[];
  activeWorkspace: WorkspaceInfo | null;
  currentUser: SOCUserIdentity;
  simulating: boolean;
  onSimulateAttack: (presetIdx: number) => void;
  onOpenWorkspace: () => void;
  onFilterSeverityAndOpenWorkspace: (severity: string) => void;
  onOpenReview: () => void;
  onInspectAlert: (alert: SecurityAlert) => void;
  onReviewAlert: (alert: SecurityAlert) => void;
  onIngestSuccess: () => void;
  onSelectEventForDetails: (alert: SecurityAlert) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  summary,
  alerts,
  activeWorkspace,
  currentUser,
  simulating,
  onSimulateAttack,
  onOpenWorkspace,
  onFilterSeverityAndOpenWorkspace,
  onOpenReview,
  onInspectAlert,
  onReviewAlert,
  onIngestSuccess,
  onSelectEventForDetails,
}) => {
  const sevCount = (name: string) =>
    summary?.severity_distribution.find((s) => s.name === name)?.value ?? 0;

  const pendingAlertsList = alerts.filter((a) => a.status === 'PENDING_REVIEW');

  return (
    <div className="space-y-5 pt-1">
      {/* Operations Header + Quick Incident Simulation */}
      <div className="sylva-glass-card p-5 space-y-4">
        <div className="space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-400 block">
                SOC Operations Overview
              </span>
              <h1 className="text-xl sm:text-2xl font-bold text-slate-900 dark:text-white mt-0.5 tracking-tight">
                ศูนย์ควบคุมและคัดกรองการแจ้งเตือน
              </h1>
              <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 mt-1">
                นำเข้าไฟล์แจ้งเตือน → วิเคราะห์ความเสี่ยงและหลักฐาน → ตรวจสอบโดยเจ้าหน้าที่ (Review) → ส่งออกรายงาน (PDF / Excel)
              </p>
            </div>

            <button
              type="button"
              onClick={onOpenWorkspace}
              className="px-4 py-2.5 rounded-lg bg-blue-800 hover:bg-blue-700 text-white text-sm font-semibold transition cursor-pointer inline-flex items-center gap-2 shrink-0"
            >
              <span>เปิด Analysis Workspace ({alerts.length})</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2.5">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5 whitespace-nowrap">
              <Terminal className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
              <span>จำลองเหตุการณ์ตัวอย่าง (1-Click Test):</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {SIMULATED_ATTACKS.map((sim, idx) => (
                <button
                  key={idx}
                  type="button"
                  disabled={simulating}
                  onClick={() => onSimulateAttack(idx)}
                  className="px-3 py-1.5 rounded-xl text-xs font-bold bg-white dark:bg-slate-800 hover:bg-blue-700 hover:text-white hover:border-blue-700 text-slate-900 dark:text-white border border-slate-300 dark:border-slate-600 transition cursor-pointer whitespace-nowrap inline-flex items-center gap-1.5"
                >
                  {sim.icon === 'flame' && <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />}
                  {sim.icon === 'zap' && <Zap className="w-3.5 h-3.5 text-amber-500 shrink-0" />}
                  {sim.icon === 'globe' && <Globe className="w-3.5 h-3.5 text-sky-500 shrink-0" />}
                  <span>{sim.label}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* KPI Row: Semantic Severity Strip + Pending Review (tabular-nums) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        <button
          type="button"
          onClick={() => onFilterSeverityAndOpenWorkspace('ALL')}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-blue-700 hover:border-blue-600 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase truncate">
            Total Alerts
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-900 dark:text-white mt-1">
            {summary?.total_alerts ?? 0}
          </div>
          <div className="text-xs font-medium text-blue-700 dark:text-blue-400 mt-1 flex items-center gap-1">
            <ShieldAlert className="w-3.5 h-3.5" /> จำนวนทั้งหมด
          </div>
        </button>

        <button
          type="button"
          onClick={() => onFilterSeverityAndOpenWorkspace('CRITICAL')}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-rose-600 hover:border-rose-500 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-rose-700 dark:text-rose-400 uppercase truncate">
            Critical (วิกฤต)
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-rose-600 dark:text-rose-400 mt-1">
            {sevCount('CRITICAL')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Score 85–100
          </div>
        </button>

        <button
          type="button"
          onClick={() => onFilterSeverityAndOpenWorkspace('HIGH')}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-amber-500 hover:border-amber-500 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-amber-700 dark:text-amber-400 uppercase truncate">
            High (สูง)
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1">
            {sevCount('HIGH')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Score 70–84
          </div>
        </button>

        <button
          type="button"
          onClick={() => onFilterSeverityAndOpenWorkspace('MEDIUM')}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-sky-600 hover:border-sky-500 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-sky-700 dark:text-sky-400 uppercase truncate">
            Medium (ปานกลาง)
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400 mt-1">
            {sevCount('MEDIUM')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Score 45–69
          </div>
        </button>

        <button
          type="button"
          onClick={() => onFilterSeverityAndOpenWorkspace('LOW')}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-emerald-600 hover:border-emerald-500 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400 uppercase truncate">
            Low (ต่ำ)
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
            {sevCount('LOW')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Score 0–44
          </div>
        </button>

        <button
          type="button"
          onClick={onOpenReview}
          className="text-left sylva-glass-card p-4 cursor-pointer border-t-2 border-t-amber-600 hover:border-amber-500 transition min-w-0 overflow-hidden"
        >
          <div className="text-xs font-semibold text-amber-700 dark:text-amber-300 uppercase truncate">
            รอการตรวจสอบ
          </div>
          <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-900 dark:text-white mt-1">
            {summary?.pending_review_count ?? 0}
          </div>
          <div className="text-xs font-medium text-amber-700 dark:text-amber-400 mt-1 flex items-center gap-1">
            <Clock className="w-3.5 h-3.5" /> ไปหน้า Review →
          </div>
        </button>
      </div>

      {/* กราฟสถิติการแจ้งเตือน & Alert Trend */}
      <div className="grid grid-cols-12 gap-5">
        <ChartsSection
          summary={summary}
          onSelectAlertId={(id) => {
            const found = alerts.find((a) => a.id === id);
            if (found) onInspectAlert(found);
          }}
        />
      </div>

      {/* Bottom Grid: Recent Alerts (8 cols) + Alerts ที่รอการตรวจสอบ (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Recent Alerts Table (8 cols) */}
        <div className="xl:col-span-8 sylva-glass-card rounded-[26px] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-700/80 flex items-center justify-between">
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">
                รายการแจ้งเตือนล่าสุด (Recent Alerts)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                คลิกที่รายการเพื่อเปิดหน้า AI Analysis หรือกดปุ่ม Review
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenWorkspace}
              className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
            >
              ดูทั้งหมดในหน้า Analysis Workspace <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="p-3 overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="text-xs uppercase font-bold text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/80 border-b border-slate-200 dark:border-slate-700">
                  <th className="p-2.5">Alert ID</th>
                  <th className="p-2.5 text-center">Risk Score</th>
                  <th className="p-2.5 text-center">Severity</th>
                  <th className="p-2.5">เหตุการณ์ & AI Summary</th>
                  <th className="p-2.5">Host & IP</th>
                  <th className="p-2.5 text-right">การดำเนินการ</th>
                </tr>
              </thead>
              <tbody className="text-sm font-medium divide-y divide-slate-200 dark:divide-slate-700/70">
                {alerts.slice(0, 6).map((alert) => {
                  const an = alert.analysis;
                  return (
                    <tr
                      key={alert.id}
                      onClick={() => onInspectAlert(alert)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/60 transition cursor-pointer"
                    >
                      <td className="p-2.5 font-mono font-bold text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                        {alert.alert_code}
                      </td>
                      <td className="p-2.5 text-center font-mono font-extrabold text-slate-900 dark:text-white">
                        {an?.risk_score ?? 0}
                      </td>
                      <td className="p-2.5 text-center">
                        <SeverityBadge severity={an?.severity} />
                      </td>
                      <td className="p-2.5 max-w-xs">
                        <div className="font-bold text-slate-900 dark:text-white truncate">
                          {an?.incident_type || alert.description}
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-300 truncate">
                          {an?.ai_summary}
                        </div>
                      </td>
                      <td className="p-2.5 font-mono text-xs">
                        <div className="font-bold text-slate-900 dark:text-white">
                          {alert.hostname}
                        </div>
                        <div className="text-sky-700 dark:text-sky-400">
                          {alert.src_ip || 'internal'}
                        </div>
                      </td>
                      <td className="p-2.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectAlert(alert);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs cursor-pointer inline-flex items-center gap-1"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          AI Analysis
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Alerts ที่รอการตรวจสอบ (4 cols) */}
        <div className="xl:col-span-4 sylva-glass-card rounded-[26px] p-5 flex flex-col">
          <div className="flex items-center justify-between pb-3 mb-3 border-b border-slate-200 dark:border-slate-700/80">
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">
                Alerts ที่รอการตรวจสอบ ({pendingAlertsList.length})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                คลิกเพื่อไปหน้า Analyst Review
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenReview}
              className="text-xs font-bold text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
            >
              เปิดหน้า Review -&gt;
            </button>
          </div>

          <div className="space-y-2.5 overflow-y-auto max-h-[380px] pr-1">
            {pendingAlertsList.slice(0, 6).map((a) => (
              <button
                key={a.id}
                type="button"
                onClick={() => onReviewAlert(a)}
                className="w-full text-left p-3.5 rounded-2xl bg-slate-50 hover:bg-slate-100 dark:bg-slate-900/80 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 transition cursor-pointer space-y-1.5 overflow-hidden"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-extrabold text-emerald-700 dark:text-emerald-400">
                    {a.alert_code}
                  </span>
                  <SeverityBadge severity={a.analysis?.severity} />
                </div>
                <div className="text-sm font-bold text-slate-900 dark:text-white truncate">
                  {a.analysis?.incident_type || a.description}
                </div>
                <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                  <span className="font-mono truncate">@{a.hostname}</span>
                  <span className="font-bold text-emerald-700 dark:text-emerald-400 inline-flex items-center gap-1 shrink-0">
                    <UserCheck className="w-3.5 h-3.5" /> ตรวจสอบ
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* ส่วนนำเข้าข้อมูล (Upload Alert) รวมอยู่ในหน้า 1. Dashboard & Upload */}
      <IngestPage
        alerts={alerts}
        workspaceId={activeWorkspace?.id}
        userEmail={currentUser.email}
        onIngestSuccess={onIngestSuccess}
        onSelectEventForDetails={onSelectEventForDetails}
      />
    </div>
  );
};
