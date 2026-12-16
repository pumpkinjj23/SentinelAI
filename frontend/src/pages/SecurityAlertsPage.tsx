import React, { useState, useMemo } from 'react';
import {
  Search,
  ShieldAlert,
  ArrowUpDown,
  UserCheck,
  Repeat,
} from 'lucide-react';
import { SecurityAlert } from '../types';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { formatThaiDateTime } from '../utils/formatDateTime';

interface SecurityAlertsPageProps {
  alerts: SecurityAlert[];
  selectedAlert?: SecurityAlert | null;
  onSelectAlert?: (alert: SecurityAlert) => void;
  workspaceCode?: string;
  workspaceName?: string;
  userRole?: string;
  severityFilter: string;
  setSeverityFilter: (val: string) => void;
  statusFilter: string;
  setStatusFilter: (val: string) => void;
  searchQuery: string;
  setSearchQuery: (val: string) => void;
  onInspectAlert: (alert: SecurityAlert) => void;
  onReviewAlert: (alert: SecurityAlert) => void;
}

export const SecurityAlertsPage: React.FC<SecurityAlertsPageProps> = ({
  alerts,
  selectedAlert,
  onSelectAlert,
  severityFilter,
  setSeverityFilter,
  statusFilter,
  setStatusFilter,
  searchQuery,
  setSearchQuery,
  onInspectAlert,
  onReviewAlert,
}) => {
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState<'risk_desc' | 'risk_asc' | 'time_desc' | 'time_asc'>(
    'risk_desc'
  );
  const activeAlert = selectedAlert || alerts[0] || null;

  const availableSources = useMemo(() => {
    const s = new Set<string>();
    alerts.forEach((a) => {
      if (a.source) s.add(a.source);
    });
    return Array.from(s);
  }, [alerts]);

  const filteredAndSortedAlerts = useMemo(() => {
    const list = alerts.filter((a) => {
      if (sourceFilter !== 'ALL' && a.source !== sourceFilter) return false;
      return true;
    });

    return [...list].sort((a, b) => {
      const scoreA = a.analysis?.risk_score ?? 0;
      const scoreB = b.analysis?.risk_score ?? 0;
      const timeA = new Date(a.timestamp).getTime();
      const timeB = new Date(b.timestamp).getTime();

      if (sortBy === 'risk_desc') return scoreB - scoreA || timeB - timeA;
      if (sortBy === 'risk_asc') return scoreA - scoreB || timeB - timeA;
      if (sortBy === 'time_desc') return timeB - timeA;
      return timeA - timeB;
    });
  }, [alerts, sourceFilter, sortBy]);

  const severityBarColor = (sev?: string) => {
    if (sev === 'CRITICAL') return 'border-l-rose-600';
    if (sev === 'HIGH') return 'border-l-amber-500';
    if (sev === 'MEDIUM') return 'border-l-sky-600';
    return 'border-l-emerald-600';
  };

  const scoreFillColor = (score: number) => {
    if (score >= 85) return 'bg-rose-600';
    if (score >= 70) return 'bg-amber-500';
    if (score >= 45) return 'bg-sky-600';
    return 'bg-emerald-600';
  };

  const severityOptions = [
    { val: 'ALL', label: 'ทั้งหมด' },
    { val: 'CRITICAL', label: 'Critical' },
    { val: 'HIGH', label: 'High' },
    { val: 'MEDIUM', label: 'Medium' },
    { val: 'LOW', label: 'Low' },
  ];

  return (
    <div className="sylva-glass-card rounded-[22px] p-4 flex flex-col gap-3 xl:sticky xl:top-0">
      {/* Header + Count */}
      <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200 dark:border-slate-800">
        <div className="min-w-0">
          <span className="text-[10px] font-bold uppercase tracking-wider text-blue-700 dark:text-blue-400 block">
            Alert Triage Queue
          </span>
          <h2 className="text-sm font-extrabold text-slate-900 dark:text-white flex items-center gap-1.5 truncate">
            <ShieldAlert className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
            <span>รายการเหตุการณ์</span>
            <span className="px-2 py-0.5 rounded-full bg-blue-50 dark:bg-blue-900/40 border border-blue-200 dark:border-blue-500/40 text-[11px] font-mono font-extrabold text-blue-700 dark:text-blue-300 tabular-nums">
              {filteredAndSortedAlerts.length}
            </span>
          </h2>
        </div>

        {activeAlert && (
          <button
            type="button"
            onClick={() => onReviewAlert(activeAlert)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-extrabold text-[11px] transition cursor-pointer shrink-0"
            title="ไปหน้า Analyst Review สำหรับรายการที่เลือก"
          >
            <UserCheck className="w-3.5 h-3.5" />
            <span>Review</span>
          </button>
        )}
      </div>

      {/* Compact Search & Filter Stack */}
      <div className="space-y-2">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="ค้นหา Alert ID, Description, Host, IP"
            placeholder="ค้นหา ID, Host, IP, Description..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-8 pr-3 py-1.5 rounded-xl text-xs font-medium bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:border-blue-600"
          />
        </div>

        {/* Severity Quick Chips */}
        <div className="flex flex-wrap gap-1">
          {severityOptions.map((opt) => {
            const active = severityFilter === opt.val;
            return (
              <button
                key={opt.val}
                type="button"
                onClick={() => setSeverityFilter(opt.val)}
                className={`px-2 py-1 rounded-lg text-[11px] font-bold transition cursor-pointer border ${
                  active
                    ? 'bg-blue-700 text-white border-blue-700 dark:bg-blue-600 dark:border-blue-500'
                    : 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-900/70 dark:hover:bg-slate-800 dark:text-slate-300 dark:border-slate-700'
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="grid grid-cols-2 gap-1.5">
          <select
            aria-label="กรองตามสถานะ"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-xl text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none"
          >
            <option value="ALL">Status: ทั้งหมด</option>
            <option value="PENDING_REVIEW">Pending Review</option>
            <option value="APPROVED">Approved</option>
            <option value="REJECTED">Rejected</option>
            <option value="NEEDS_REANALYSIS">Needs Re-analysis</option>
            <option value="ESCALATED">Escalated IR</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          <select
            aria-label="กรองตามแหล่งข้อมูล"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-xl text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none"
          >
            <option value="ALL">Source: ทั้งหมด</option>
            {availableSources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <ArrowUpDown className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
          <select
            aria-label="เรียงลำดับเหตุการณ์"
            value={sortBy}
            onChange={(e) =>
              setSortBy(e.target.value as 'risk_desc' | 'risk_asc' | 'time_desc' | 'time_asc')
            }
            className="w-full px-2.5 py-1.5 rounded-xl text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none"
          >
            <option value="risk_desc">เรียง: Risk Score (สูง → ต่ำ)</option>
            <option value="risk_asc">เรียง: Risk Score (ต่ำ → สูง)</option>
            <option value="time_desc">เรียง: เวลา (ล่าสุดก่อน)</option>
            <option value="time_asc">เรียง: เวลา (เก่าสุดก่อน)</option>
          </select>
        </div>
      </div>

      {/* Scrollable Triage Queue Rail */}
      <div className="space-y-2 max-h-[420px] xl:max-h-[calc(100dvh-370px)] overflow-y-auto pr-1">
        {filteredAndSortedAlerts.length === 0 ? (
          <div className="p-6 text-center rounded-2xl bg-slate-50 dark:bg-slate-900/70 border border-dashed border-slate-300 dark:border-slate-700 text-xs font-semibold text-slate-500 dark:text-slate-400">
            ไม่พบเหตุการณ์ที่ตรงกับเงื่อนไขตัวกรอง
          </div>
        ) : (
          filteredAndSortedAlerts.map((alert) => {
            const an = alert.analysis;
            const score = an?.risk_score ?? 0;
            const isSelected = activeAlert?.id === alert.id;

            return (
              <button
                key={alert.id}
                type="button"
                onClick={() => (onSelectAlert ? onSelectAlert(alert) : onInspectAlert(alert))}
                className={`w-full text-left p-3 rounded-2xl border border-l-4 transition cursor-pointer space-y-1.5 ${severityBarColor(
                  an?.severity
                )} ${
                  isSelected
                    ? 'bg-blue-50/90 dark:bg-blue-950/40 border-blue-400 dark:border-blue-500 ring-1 ring-blue-500/30 shadow-sm'
                    : 'bg-white hover:bg-slate-50 dark:bg-slate-900/70 dark:hover:bg-slate-800/80 border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-xs font-extrabold text-blue-700 dark:text-blue-400 tabular-nums">
                      {alert.alert_code}
                    </span>
                    {alert.occurrence_count > 1 && (
                      <span
                        title="จำนวนครั้งที่ตรวจพบ Event ซ้ำโดยระบบ Deduplication"
                        className="inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded text-[10px] font-mono font-bold bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 tabular-nums"
                      >
                        <Repeat className="w-2.5 h-2.5" />
                        {alert.occurrence_count}x
                      </span>
                    )}
                  </div>
                  <SeverityBadge severity={an?.severity} />
                </div>

                <div className="text-xs font-bold text-slate-900 dark:text-white line-clamp-2 leading-snug">
                  {an?.incident_type || alert.description}
                </div>

                <div className="flex items-center justify-between gap-2 pt-0.5">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-[11px] font-extrabold text-slate-900 dark:text-white tabular-nums">
                      {score}
                    </span>
                    <div className="w-12 h-1.5 bg-slate-200 dark:bg-slate-700 rounded-full overflow-hidden shrink-0">
                      <div
                        className={`h-full rounded-full ${scoreFillColor(score)}`}
                        style={{ width: `${score}%` }}
                      />
                    </div>
                    <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 truncate">
                      {alert.hostname || alert.source}
                    </span>
                  </div>
                  <StatusBadge status={alert.status} />
                </div>

                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  <span className="truncate">
                    {alert.src_ip ? `${alert.src_ip}${alert.dst_ip ? ` → ${alert.dst_ip}` : ''}` : alert.source}
                  </span>
                  <span className="shrink-0">{formatThaiDateTime(alert.timestamp)}</span>
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
};
