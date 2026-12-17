import React, { useEffect, useState, useCallback } from 'react';
import {
  ShieldAlert,
  UserCheck,
  LayoutDashboard,
  FileBarChart2,
  Trash2,
} from 'lucide-react';
import {
  AuditLog,
  DashboardSummary,
  PageId,
  SecurityAlert,
  SOCUserIdentity,
  WorkspaceInfo,
} from './types';
import { SIMULATED_ATTACKS } from './constants/simulatedAttacks';
import {
  clearTemporaryAlerts,
  ensureBackendSession,
  fetchAlerts,
  fetchAuditLogs,
  fetchDashboardSummary,
  fetchWorkspaces,
  ingestJsonAlerts,
} from './services/api';
import { Header } from './partials/Header';
import { MagnificationDock, DockItemData } from './components/MagnificationDock';
import { DashboardPage } from './pages/DashboardPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { AlertDetailPage } from './pages/AlertDetailPage';
import { AnalystReviewPage } from './pages/AnalystReviewPage';
import { AuditTrailPage } from './pages/AuditTrailPage';
import { ReportsPage } from './pages/ReportsPage';

export function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [activePage, setActivePage] = useState<PageId>('dashboard');

  const [currentUser] = useState<SOCUserIdentity>({
    id: 'temp-session-analyst',
    email: 'temp-session@sentinelai.local',
    display_name: 'Temp Session Analyst (Anonymous)',
  });
  const [workspaces, setWorkspaces] = useState<WorkspaceInfo[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string>('ws-default-001');

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);
  const [latestNotification, setLatestNotification] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [simulating, setSimulating] = useState(false);

  const activeWorkspace =
    workspaces.find((w) => w.id === activeWorkspaceId || w.workspace_code === activeWorkspaceId) ||
    workspaces[0] ||
    null;

  useEffect(() => {
    const htmlEl = document.documentElement;
    if (darkMode) {
      htmlEl.classList.add('dark');
      htmlEl.style.colorScheme = 'dark';
    } else {
      htmlEl.classList.remove('dark');
      htmlEl.style.colorScheme = 'light';
    }
  }, [darkMode]);

  const loadData = useCallback(async () => {
    try {
      const sessionInfo = await ensureBackendSession();
      const wsList = await fetchWorkspaces(currentUser.email);
      setWorkspaces(wsList);

      const targetWs =
        (sessionInfo?.workspace_id && wsList.find((w) => w.id === sessionInfo.workspace_id)) ||
        wsList.find((w) => w.id === activeWorkspaceId || w.workspace_code === activeWorkspaceId) ||
        wsList.find((w) => w.current_user_role !== 'NOT_MEMBER') ||
        wsList[0];

      const wsIdToUse = sessionInfo?.workspace_id || (targetWs ? targetWs.id : 'ws-default-001');
      if (wsIdToUse !== activeWorkspaceId) {
        setActiveWorkspaceId(wsIdToUse);
        try {
          sessionStorage.setItem('sentinelai_workspace_id', wsIdToUse);
        } catch {
          // ignore
        }
      }

      const [sumData, alertsData, logsData] = await Promise.all([
        fetchDashboardSummary(wsIdToUse, currentUser.email),
        fetchAlerts({
          workspace_id: wsIdToUse,
          user_email: currentUser.email,
          severity: severityFilter,
          status: statusFilter,
          search: searchQuery,
        }),
        fetchAuditLogs(wsIdToUse, currentUser.email),
      ]);
      setSummary(sumData);
      setAlerts(alertsData);
      setAuditLogs(logsData);
      if (alertsData.length > 0) {
        setSelectedAlert((prev) =>
          prev ? alertsData.find((a) => a.id === prev.id) || alertsData[0] : alertsData[0]
        );
      } else {
        setSelectedAlert(null);
      }
    } catch (err) {
      console.error('Failed to load SentinelAI data:', err);
    }
  }, [activeWorkspaceId, currentUser.email, severityFilter, statusFilter, searchQuery]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Quick numeric keyboard shortcuts (1-4) to switch SOC views when not typing
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) {
        return;
      }
      if (e.key === '1') setActivePage('dashboard');
      else if (e.key === '2') setActivePage('workspace');
      else if (e.key === '3') setActivePage('review');
      else if (e.key === '4') setActivePage('reports');
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleInspectAlert = (alert: SecurityAlert) => {
    setSelectedAlert(alert);
    setActivePage('workspace');
  };

  const handleReviewAlert = (alert: SecurityAlert) => {
    setSelectedAlert(alert);
    setActivePage('review');
  };

  const handleSimulateAttack = async (presetIdx: number) => {
    try {
      setSimulating(true);
      const preset = SIMULATED_ATTACKS[presetIdx];
      const uniquePayload = {
        ...preset.payload,
        id: `sim-${Date.now()}`,
        timestamp: new Date().toISOString(),
        rule: {
          ...preset.payload.rule,
          description: `${preset.payload.rule.description} [Sim #${Math.floor(Math.random() * 900 + 100)}]`,
        },
      };
      const res = await ingestJsonAlerts(
        uniquePayload,
        activeWorkspace?.id,
        `Live Attack Simulation (${preset.label})`,
        currentUser.email
      );
      await loadData();
      if (res.alerts && res.alerts[0]) {
        const newAlert = res.alerts[0];
        setSelectedAlert(newAlert);
        setLatestNotification(
          `มีข้อมูลใหม่: วิเคราะห์ ${newAlert.alert_code} (${newAlert.analysis?.severity}) เสร็จสิ้น`
        );
        setActivePage('workspace');
      }
    } catch (err) {
      console.error('Simulation error:', err);
    } finally {
      setSimulating(false);
    }
  };

  const handleEndSession = async () => {
    try {
      const res = await clearTemporaryAlerts(activeWorkspace?.id, currentUser.email);
      try {
        localStorage.removeItem('sentinelai_saved_reports');
        localStorage.removeItem('sentinelai_workspace_id');
        sessionStorage.removeItem('sentinelai_workspace_id');
      } catch {
        // ignore
      }
      await loadData();
      setSelectedAlert(null);
      setLatestNotification(
        `สิ้นสุด Session ปัจจุบันเรียบร้อย — ลบข้อมูล Alert ชั่วคราว ${res.deleted_count} รายการ และ Session Audit Log ${res.deleted_audit_logs ?? 0} รายการแล้ว (ไม่กระทบ Session อื่น และรายงานที่คุณดาวน์โหลดไว้ยังคงอยู่)`
      );
      setActivePage('dashboard');
    } catch (err) {
      console.error('End session error:', err);
    }
  };

  const dockItems: DockItemData[] = [
    {
      icon: <LayoutDashboard className="w-5 h-5" />,
      label: 'Dashboard & Upload (1)',
      active: activePage === 'dashboard',
      onClick: () => setActivePage('dashboard'),
    },
    {
      icon: <ShieldAlert className="w-5 h-5" />,
      label: 'Analysis Workspace (2)',
      active: activePage === 'workspace',
      badge: summary?.total_alerts ?? alerts.length,
      onClick: () => setActivePage('workspace'),
    },
    {
      icon: <UserCheck className="w-5 h-5" />,
      label: 'Analyst Review & Audit (3)',
      active: activePage === 'review',
      badge: summary?.pending_review_count ?? 0,
      onClick: () => setActivePage('review'),
    },
    {
      icon: <FileBarChart2 className="w-5 h-5" />,
      label: 'Reports & Export (4)',
      active: activePage === 'reports',
      onClick: () => setActivePage('reports'),
    },
    {
      icon: <Trash2 className="w-5 h-5" />,
      label: 'End Session (ล้างข้อมูลชั่วคราว)',
      className:
        '!text-rose-600 dark:!text-rose-400 hover:!bg-rose-50 dark:hover:!bg-rose-950/60 !border-rose-300 dark:!border-rose-500/40',
      onClick: () => handleEndSession(),
    },
  ];

  return (
    <div
      className={`min-h-[100dvh] lg:h-[100dvh] w-full overflow-x-clip lg:overflow-hidden p-1.5 sm:p-3 lg:p-4 flex flex-col ${
        darkMode ? 'theme-bg-dark' : 'theme-bg-light'
      } text-slate-900 dark:text-slate-100`}
    >
      <div className="sylva-shell flex-1 rounded-[20px] sm:rounded-[24px] p-2.5 sm:p-3.5 lg:p-4 flex overflow-visible lg:overflow-hidden relative">
        <div className="flex-1 flex flex-col overflow-visible lg:overflow-hidden min-w-0">
          <Header
            darkMode={darkMode}
            setDarkMode={setDarkMode}
            alerts={alerts}
            onSelectAlert={handleInspectAlert}
            onQuickSearch={(q) => {
              setSearchQuery(q);
              setActivePage('workspace');
            }}
            latestNotification={latestNotification}
            onEndSession={handleEndSession}
          />

          <main className="flex-1 overflow-visible lg:overflow-y-auto lg:overflow-x-hidden pr-0 sm:pr-1 pb-24 lg:pb-24 space-y-4 sm:space-y-5">
            {activePage === 'dashboard' && (
              <DashboardPage
                summary={summary}
                alerts={alerts}
                activeWorkspace={activeWorkspace}
                currentUser={currentUser}
                simulating={simulating}
                onSimulateAttack={handleSimulateAttack}
                onOpenWorkspace={() => setActivePage('workspace')}
                onFilterSeverityAndOpenWorkspace={(sev) => {
                  setSeverityFilter(sev);
                  setActivePage('workspace');
                }}
                onOpenReview={() => setActivePage('review')}
                onInspectAlert={handleInspectAlert}
                onReviewAlert={handleReviewAlert}
                onIngestSuccess={() => {
                  setLatestNotification('นำเข้าและวิเคราะห์ข้อมูล Security Alerts เสร็จสิ้น');
                  loadData();
                }}
                onSelectEventForDetails={handleInspectAlert}
              />
            )}

            {activePage === 'workspace' && (
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start pt-1">
                <div className="xl:col-span-3 min-w-0">
                  <SecurityAlertsPage
                    alerts={alerts}
                    selectedAlert={selectedAlert}
                    onSelectAlert={(a) => setSelectedAlert(a)}
                    workspaceCode={activeWorkspace?.workspace_code}
                    workspaceName={activeWorkspace?.name}
                    userRole={activeWorkspace?.current_user_role}
                    severityFilter={severityFilter}
                    setSeverityFilter={setSeverityFilter}
                    statusFilter={statusFilter}
                    setStatusFilter={setStatusFilter}
                    searchQuery={searchQuery}
                    setSearchQuery={setSearchQuery}
                    onInspectAlert={(a) => setSelectedAlert(a)}
                    onReviewAlert={handleReviewAlert}
                  />
                </div>

                <div className="xl:col-span-9 min-w-0">
                  <AlertDetailPage
                    alerts={alerts}
                    selectedAlert={selectedAlert}
                    workspaceCode={activeWorkspace?.workspace_code}
                    workspaceName={activeWorkspace?.name}
                    userEmail={currentUser.email}
                    userRole={activeWorkspace?.current_user_role}
                    onSelectAlert={(a) => setSelectedAlert(a)}
                    onGoToReview={handleReviewAlert}
                    onGoToReports={() => setActivePage('reports')}
                    onConfirmed={(updated) => {
                      setSelectedAlert(updated);
                      setLatestNotification(`ยืนยันผลวิเคราะห์ ${updated.alert_code} เสร็จสิ้น`);
                      loadData();
                    }}
                  />
                </div>
              </div>
            )}

            {activePage === 'review' && (
              <div className="space-y-6 pt-1">
                <AnalystReviewPage
                  alerts={alerts}
                  selectedAlert={selectedAlert}
                  workspaceId={activeWorkspace?.id}
                  workspaceCode={activeWorkspace?.workspace_code}
                  userEmail={currentUser.email}
                  userRole={activeWorkspace?.current_user_role}
                  onSelectAlert={(a) => setSelectedAlert(a)}
                  onGoToReports={() => setActivePage('reports')}
                  onDecisionSaved={(updated) => {
                    setSelectedAlert(updated);
                    setLatestNotification(
                      `บันทึกผลการตรวจสอบและหมายเหตุสำหรับ ${updated.alert_code} (${updated.status}) เสร็จสิ้น`
                    );
                    loadData();
                  }}
                />

                <AuditTrailPage
                  logs={auditLogs}
                  workspaceCode={activeWorkspace?.workspace_code}
                  workspaceName={activeWorkspace?.name}
                  userRole={activeWorkspace?.current_user_role}
                />
              </div>
            )}

            {activePage === 'reports' && (
              <ReportsPage
                summary={summary}
                alerts={alerts}
                onSelectAlert={handleInspectAlert}
              />
            )}
          </main>
        </div>

        {/* macOS-style Floating Magnification Dock */}
        <div className="flex fixed bottom-3 sm:bottom-5 left-1/2 -translate-x-1/2 z-40 pointer-events-none">
          <MagnificationDock
            panelHeight={78}
            baseItemSize={46}
            magnification={68}
            distance={160}
            spring={{ mass: 0.1, stiffness: 150, damping: 12 }}
            items={dockItems}
          />
        </div>
      </div>
    </div>
  );
}

export default App;
