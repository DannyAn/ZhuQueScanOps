import { Bell, Check, CheckCheck, ChevronDown, Info, Lock, LogOut, Menu, ShieldCheck, User, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AboutModal } from './components/AboutModal';
import { AccessControlView } from './components/AccessControlView';
import { AuditLogsView } from './components/AuditLogsView';
import { ComputePoolView } from './components/ComputePoolView';
import { DefectClosureView } from './components/DefectClosureView';
import { DtsTicketsView } from './components/DtsTicketsView';
import { FindingsWorkbenchView } from './components/FindingsWorkbenchView';
import { OverviewSummaryView } from './components/OverviewSummaryView';
import { ReposImportView } from './components/ReposImportView';
import { RuleAnalyticsView } from './components/RuleAnalyticsView';
import { SarifPrecheckView } from './components/SarifPrecheckView';
import { ScanResultsView } from './components/ScanResultsView';
import { ScanSchedulesView } from './components/ScanSchedulesView';
import { ScanTasksView } from './components/ScanTasksView';
import { SecguardConfigView } from './components/SecguardConfigView';
import { formatShortTime } from './components/StatusText';
import { TokenSettingsView } from './components/TokenSettingsView';
import { VersionInheritWizard } from './components/VersionInheritWizard';
import { VersionMatrixView } from './components/VersionMatrixView';
import { ZhuqueMark } from './components/ZhuqueMark';
import { PLATFORM_ABOUT } from './config/about';
import { api, type OverviewResponse } from './lib/api';
import { useAuth } from './lib/auth';
import {
  NAVIGATION_TREE,
  findRouteBySecondary,
  getPathForRoute,
  parseRouteFromPath,
  type PrimaryNavId,
  type RouteState,
  type SecondaryNavId,
} from './lib/navigation';
import type {
  AlertNotification,
  ComputeAccount,
  GitTokenPublic,
  OvernightScanDigest,
  PlatformRole,
} from './shared/types';

function getUserCompactRoleLabel(role: PlatformRole | undefined, ownedCount: number): string {
  if (role === 'ADMIN') return '管理员';
  if (role === 'SECURITY_ENGINEER') return '安全工程师';
  if (role === 'AUDITOR') return '审计员';
  if (ownedCount > 0) return `责任人·${ownedCount}仓`;
  return '只读访客';
}

export default function App() {
  const { auth, authLoading, permissions, switchDevUser, logout, refreshAuth } = useAuth();

  const [route, setRoute] = useState<RouteState>(() =>
    parseRouteFromPath(window.location.pathname),
  );
  const [selectedVersion, setSelectedVersion] = useState<string>('V4.0.0-RC2');
  const [inspectRepoId, setInspectRepoId] = useState<string>('');
  const [focusedTaskId, setFocusedTaskId] = useState<string>('');

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overnightDigest, setOvernightDigest] = useState<OvernightScanDigest | null>(null);
  const [tokens, setTokens] = useState<GitTokenPublic[]>([]);
  const [computeAccounts, setComputeAccounts] = useState<ComputeAccount[]>([]);
  const [notifications, setNotifications] = useState<AlertNotification[]>([]);
  const [unreadAlertCount, setUnreadAlertCount] = useState(0);
  const [notifFilter, setNotifFilter] = useState<'all' | 'unread'>('all');
  const [loading, setLoading] = useState(true);
  const [precheckRunning, setPrecheckRunning] = useState(false);
  const [switchingUser, setSwitchingUser] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; isError?: boolean } | null>(null);

  const notifRef = useRef<HTMLDivElement>(null);
  const userRef = useRef<HTMLDivElement>(null);

  const navigateTo = useCallback(
    (secondary: SecondaryNavId, repoBranchId?: string) => {
      const nextRoute = findRouteBySecondary(secondary);
      setRoute(nextRoute);
      if (repoBranchId !== undefined) {
        setInspectRepoId(repoBranchId);
      } else if (secondary !== 'triage') {
        setInspectRepoId('');
      }
      if (secondary !== 'scan-tasks') {
        setFocusedTaskId('');
      }
      const nextPath = getPathForRoute(secondary);
      if (window.location.pathname !== nextPath) {
        window.history.pushState(null, '', nextPath);
      }
      setMobileNavOpen(false);
      setNotifOpen(false);
      setUserMenuOpen(false);
    },
    [],
  );

  const navigatePrimary = useCallback(
    (primaryId: PrimaryNavId) => {
      const group = NAVIGATION_TREE.find((g) => g.id === primaryId);
      if (!group) return;
      navigateTo(group.defaultSecondary);
    },
    [navigateTo],
  );

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRouteFromPath(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const handleOutsideClick = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
      if (userRef.current && !userRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  const notify = useCallback((msg: string, isError?: boolean) => {
    setToast({ msg, isError });
    window.setTimeout(() => {
      setToast((prev) => (prev?.msg === msg ? null : prev));
    }, 4500);
  }, []);

  const refreshNotifications = useCallback(async () => {
    try {
      const res = await api.getNotifications({ limit: 40 });
      setNotifications(res.notifications);
      setUnreadAlertCount(res.unread_count);
    } catch {
      // Keep previous notifications silently if background refresh fails
    }
  }, []);

  const loadData = useCallback(async () => {
    if (authLoading) return;
    if (auth?.sso_enabled && !auth.authenticated) {
      setLoading(false);
      return;
    }
    try {
      const [ov, tok, computeRes, digest, notifRes] = await Promise.all([
        api.getOverview(selectedVersion || undefined),
        api.getTokensAndSettings(),
        api.getComputeAccounts(),
        api.getScanDigest(selectedVersion || undefined),
        api.getNotifications({ limit: 40 }),
      ]);
      setOverview(ov);
      setTokens(tok.tokens);
      setComputeAccounts(computeRes.accounts);
      setOvernightDigest(digest);
      setNotifications(notifRes.notifications);
      setUnreadAlertCount(notifRes.unread_count);
    } catch (err) {
      notify(err instanceof Error ? err.message : '加载平台数据失败', true);
    } finally {
      setLoading(false);
    }
  }, [authLoading, auth?.sso_enabled, auth?.authenticated, selectedVersion, notify]);

  useEffect(() => {
    void loadData();
  }, [loadData, auth?.user?.username]);

  const handleSwitchDevIdentity = useCallback(
    async (username: string, displayName: string) => {
      setSwitchingUser(username);
      try {
        await switchDevUser(username);
        setToast(null);
        setUserMenuOpen(false);
        await loadData();
        notify(`已切换联调身份：${displayName} (${username})`);
      } catch (err) {
        notify(err instanceof Error ? err.message : '切换身份失败', true);
      } finally {
        setSwitchingUser(null);
      }
    },
    [switchDevUser, loadData, notify],
  );

  const handleRunPrecheck = async () => {
    setPrecheckRunning(true);
    try {
      const res = await api.runPrecheckBatch({
        version_code: selectedVersion || undefined,
        changed_ratio: 0.16,
      });
      notify(
        `Git 预检完成：检查 ${res.checked_count} 个分支，跳过无变更 ${res.skipped_count} 个，增量扫描 ${res.scanned_count} 个`,
      );
      await loadData();
    } catch (err) {
      notify(err instanceof Error ? err.message : '预检失败', true);
    } finally {
      setPrecheckRunning(false);
    }
  };

  const activePrimaryGroup = useMemo(
    () => NAVIGATION_TREE.find((g) => g.id === route.primary) || NAVIGATION_TREE[0],
    [route.primary],
  );

  const activeSecondaryMeta = useMemo(
    () =>
      activePrimaryGroup.children.find((c) => c.id === route.secondary) ||
      activePrimaryGroup.children[0],
    [activePrimaryGroup, route.secondary],
  );

  const visibleNotifications = useMemo(() => {
    if (notifFilter === 'unread') {
      return notifications.filter((n) => n.status === 'UNREAD');
    }
    return notifications;
  }, [notifications, notifFilter]);

  const resolveAlertSecondaryRoute = useCallback((targetRoute: string): SecondaryNavId => {
    if (!targetRoute) return 'summary';
    if (targetRoute.startsWith('/')) {
      return parseRouteFromPath(targetRoute).secondary;
    }
    const found = findRouteBySecondary(targetRoute as SecondaryNavId);
    return found.secondary;
  }, []);

  const handleOpenNotification = useCallback(
    async (alert: AlertNotification) => {
      if (alert.status === 'UNREAD') {
        try {
          const res = await api.markNotificationRead(alert.id);
          setNotifications((prev) =>
            prev.map((n) => (n.id === alert.id ? res.notification : n)),
          );
          setUnreadAlertCount((c) => Math.max(0, c - 1));
        } catch {
          // Non-blocking
        }
      }
      const secondary = resolveAlertSecondaryRoute(alert.target_route);
      if (secondary === 'triage' && alert.repo_branch_id) {
        navigateTo('triage', alert.repo_branch_id);
      } else if (secondary === 'scan-tasks' && alert.source_type === 'SCAN_TASK' && alert.source_id) {
        setFocusedTaskId(alert.source_id);
        navigateTo('scan-tasks');
      } else {
        navigateTo(secondary);
      }
    },
    [navigateTo, resolveAlertSecondaryRoute],
  );

  const handleAcknowledgeNotification = useCallback(
    async (alert: AlertNotification, e: React.MouseEvent) => {
      e.stopPropagation();
      try {
        const res = await api.acknowledgeNotification(alert.id);
        setNotifications((prev) =>
          prev.map((n) => (n.id === alert.id ? res.notification : n)),
        );
        if (alert.status === 'UNREAD') {
          setUnreadAlertCount((c) => Math.max(0, c - 1));
        }
        notify('已确认告警通知并记录操作审计');
      } catch (err) {
        notify(err instanceof Error ? err.message : '确认告警失败', true);
      }
    },
    [notify],
  );

  const handleMarkAllRead = useCallback(async () => {
    try {
      await api.markAllNotificationsRead();
      setNotifications((prev) =>
        prev.map((n) => (n.status === 'UNREAD' ? { ...n, status: 'READ' } : n)),
      );
      setUnreadAlertCount(0);
    } catch (err) {
      notify(err instanceof Error ? err.message : '标记全部已读失败', true);
    }
  }, [notify]);

  if (authLoading) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="bg-white border border-slate-200 rounded-lg px-6 py-5 text-xs text-slate-600 flex items-center gap-3">
          <ZhuqueMark className="w-7 h-7 shrink-0" />
          <span>正在校验企业员工身份与平台权限矩阵...</span>
        </div>
      </div>
    );
  }

  if (auth?.sso_enabled && !auth.authenticated) {
    return (
      <div className="min-h-screen bg-[#0F172A] flex items-center justify-center p-6">
        <div className="bg-white border border-slate-200 rounded-lg max-w-md w-full p-6 space-y-5 shadow-xl">
          <div className="flex items-center gap-3">
            <ZhuqueMark className="w-9 h-9 shrink-0" />
            <div>
              <div className="text-base font-semibold text-slate-900">朱雀 ScanOps</div>
              <div className="text-[11px] text-slate-500">
                AI Coding Agent Security Scanning &amp; Governance
              </div>
            </div>
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-700 space-y-1.5">
            <div className="font-semibold text-slate-900 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-[#C9372C]" />
              <span>企业统一身份认证门禁</span>
            </div>
            <p className="text-slate-600 leading-relaxed">
              当前环境已启用企业认证（Provider: <span className="font-mono">{auth.sso_provider}</span>）。请通过企业单点登录网关接入后，按所属角色及名下仓库责任自动分配扫描、研判或只读查看权限。
            </p>
          </div>

          <div className="flex items-center gap-2">
            {auth.sso_login_url ? (
              <a
                href={auth.sso_login_url}
                className="flex-1 text-center px-4 py-2 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md transition-colors"
              >
                前往企业 SSO 登录
              </a>
            ) : (
              <button
                type="button"
                onClick={() => void refreshAuth()}
                className="flex-1 px-4 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 text-white rounded-md transition-colors"
              >
                重新检查网关登录态
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  const compactRoleLabel = getUserCompactRoleLabel(
    auth?.user?.role,
    permissions.owned_repo_count,
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Enterprise Deep-Navy Horizontal Top Navigation */}
      <header className="sticky top-0 z-40 bg-[#0F172A] text-slate-100 border-b border-slate-800">
        <div className="max-w-[1440px] mx-auto px-4 lg:px-6 h-16 flex items-center justify-between gap-4 xl:gap-8">
          {/* Left: Brand Mark + Chinese Main Brand + English Brand + Subtitle */}
          <div className="flex items-center gap-5 xl:gap-8 min-w-0 h-full">
            <button
              type="button"
              onClick={() => navigatePrimary('overview')}
              className="flex items-center gap-3 text-left shrink-0 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C9372C] rounded"
            >
              <ZhuqueMark className="w-8 h-8 shrink-0" />
              <div>
                <div className="flex items-baseline gap-2 leading-tight">
                  <span className="text-[15px] font-semibold tracking-tight text-white">
                    朱雀 ScanOps
                  </span>
                  <span className="hidden sm:inline lg:hidden xl:inline text-[11px] font-normal text-slate-400">
                    代码安全扫描与治理平台
                  </span>
                </div>
                <div className="text-[10.5px] font-medium tracking-normal text-slate-400 leading-tight mt-0.5">
                  AI Coding Agent Security Scanning &amp; Governance
                </div>
              </div>
            </button>

            {/* Center: 6 Horizontal Primary Navigation Items */}
            <nav
              aria-label="主导航"
              className="hidden lg:flex items-center gap-0.5 xl:gap-1 h-full"
            >
              {NAVIGATION_TREE.map((item) => {
                const isActive = route.primary === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigatePrimary(item.id)}
                    aria-current={isActive ? 'page' : undefined}
                    className={`relative h-full px-2.5 xl:px-3.5 text-[13px] transition-colors whitespace-nowrap shrink-0 flex items-center ${
                      isActive
                        ? 'text-white font-semibold bg-slate-800/40'
                        : 'text-slate-300 font-medium hover:text-white hover:bg-slate-800/40'
                    }`}
                  >
                    <span>{item.label}</span>
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 inset-x-2 h-[2px] bg-[#C9372C]"
                      />
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Right: Version Scope, Quick Action, Notifications, User Profile */}
          <div className="flex items-center gap-2 xl:gap-2.5 shrink-0">
            <select
              value={selectedVersion}
              onChange={(e) => setSelectedVersion(e.target.value)}
              aria-label="全局版本基线筛选"
              className="hidden sm:block text-xs font-mono border border-slate-700 rounded-md px-2.5 py-1.5 bg-[#182235] text-slate-100 whitespace-nowrap focus:outline-none focus:border-slate-500"
            >
              <option value="">全部版本基线</option>
              {(overview?.versions || []).map((v) => (
                <option key={v.version_code} value={v.version_code}>
                  {v.version_code}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => navigateTo('sarif')}
              className="hidden md:inline-flex px-3 py-1.5 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              SARIF 接入
            </button>

            <button
              type="button"
              onClick={() => {
                setAboutOpen(true);
                setNotifOpen(false);
                setUserMenuOpen(false);
              }}
              title={`关于 ${PLATFORM_ABOUT.brandName} (v${PLATFORM_ABOUT.version})`}
              aria-label="关于与版本信息"
              className="p-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-md transition-colors"
            >
              <Info className="w-4 h-4" />
            </button>

            {/* Notifications Popover */}
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => {
                  const next = !notifOpen;
                  setNotifOpen(next);
                  setUserMenuOpen(false);
                  if (next) void refreshNotifications();
                }}
                aria-label="告警通知中心"
                className="relative p-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-md transition-colors"
              >
                <Bell className="w-4 h-4" />
                {unreadAlertCount > 0 && (
                  <span
                    aria-label={`${unreadAlertCount} 条未读告警`}
                    className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-[#C9372C] text-white text-[10px] font-mono font-semibold flex items-center justify-center leading-none"
                  >
                    {unreadAlertCount > 99 ? '99+' : unreadAlertCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-96 bg-white text-slate-900 border border-slate-200 rounded-lg shadow-xl z-50 overflow-hidden">
                  <div className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between gap-2 bg-slate-50/70">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900">系统告警通知中心</span>
                      {unreadAlertCount > 0 && (
                        <span className="text-[11px] font-mono tabular-nums text-[#C9372C] font-semibold">
                          未读 {unreadAlertCount}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setNotifFilter('all')}
                        className={`px-2 py-0.5 rounded ${
                          notifFilter === 'all'
                            ? 'bg-slate-900 text-white font-medium'
                            : 'text-slate-600 hover:bg-slate-200/70'
                        }`}
                      >
                        全部
                      </button>
                      <button
                        type="button"
                        onClick={() => setNotifFilter('unread')}
                        className={`px-2 py-0.5 rounded ${
                          notifFilter === 'unread'
                            ? 'bg-slate-900 text-white font-medium'
                            : 'text-slate-600 hover:bg-slate-200/70'
                        }`}
                      >
                        未读
                      </button>
                      {unreadAlertCount > 0 && (
                        <button
                          type="button"
                          onClick={() => void handleMarkAllRead()}
                          className="ml-1 inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 font-medium"
                          title="将所有未读通知标记为已读"
                        >
                          <CheckCheck className="w-3.5 h-3.5" />
                          <span>全部已读</span>
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
                    {visibleNotifications.map((alert) => {
                      const sevCls =
                        alert.severity === 'CRITICAL'
                          ? 'bg-red-50 text-red-700 border-red-200'
                          : alert.severity === 'HIGH'
                            ? 'bg-amber-50 text-amber-800 border-amber-200'
                            : 'bg-slate-100 text-slate-700 border-slate-200';
                      const sevText =
                        alert.severity === 'CRITICAL'
                          ? '严重'
                          : alert.severity === 'HIGH'
                            ? '高危'
                            : alert.severity === 'MEDIUM'
                              ? '中危'
                              : '提示';
                      return (
                        <div
                          key={alert.id}
                          onClick={() => void handleOpenNotification(alert)}
                          role="button"
                          tabIndex={0}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              void handleOpenNotification(alert);
                            }
                          }}
                          className={`w-full text-left px-4 py-3 hover:bg-slate-50 transition-colors cursor-pointer ${
                            alert.status === 'UNREAD' ? 'bg-red-50/25' : ''
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              {alert.status === 'UNREAD' && (
                                <span
                                  aria-hidden="true"
                                  className="w-1.5 h-1.5 rounded-full bg-[#C9372C] shrink-0"
                                />
                              )}
                              <span
                                className={`px-1.5 py-0.5 text-[10px] font-semibold rounded border shrink-0 ${sevCls}`}
                              >
                                {sevText}
                              </span>
                              <span className="text-xs font-medium text-slate-900 truncate">
                                {alert.title}
                              </span>
                            </div>
                            <span className="text-[10px] font-mono text-slate-400 shrink-0">
                              {formatShortTime(alert.created_at)}
                            </span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-1 line-clamp-2">
                            {alert.message}
                          </div>
                          <div className="mt-2 flex items-center justify-between text-[10px]">
                            <span className="font-mono text-slate-400">
                              {alert.version_code || alert.category}
                            </span>
                            {alert.status === 'ACKNOWLEDGED' ? (
                              <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                                <Check className="w-3 h-3" />
                                <span>已确认 ({alert.acknowledged_by || '管理员'})</span>
                              </span>
                            ) : (
                              <button
                                type="button"
                                onClick={(e) => void handleAcknowledgeNotification(alert, e)}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 font-medium"
                              >
                                <Check className="w-3 h-3" />
                                <span>确认告警</span>
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                    {visibleNotifications.length === 0 && (
                      <div className="py-10 text-center text-xs text-slate-400">
                        {notifFilter === 'unread' ? '暂无未读告警通知' : '暂无系统告警通知'}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Profile Popover */}
            <div className="relative" ref={userRef}>
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-200 hover:text-white hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
              >
                <User className="w-4 h-4 text-slate-300 shrink-0" />
                <span className="hidden sm:inline font-medium">
                  {auth?.user?.display_name || '只读访客'}
                </span>
                <span className="hidden xl:inline text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  {compactRoleLabel}
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-slate-400 hidden sm:inline" />
              </button>

              {userMenuOpen && (
                <div className="absolute right-0 mt-2 w-72 bg-white text-slate-900 border border-slate-200 rounded-lg shadow-lg z-50 overflow-hidden text-xs">
                  <div className="px-4 py-3 border-b border-slate-100 bg-slate-50/70">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-semibold text-slate-900 truncate">
                        {auth?.user?.display_name || '未登录访客'}
                      </div>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-white shrink-0">
                        {auth?.user?.role || 'VIEWER'}
                      </span>
                    </div>
                    <div className="text-slate-500 text-[11px] mt-0.5 truncate font-mono">
                      @{auth?.user?.username || 'anonymous'}
                      {auth?.user?.department ? ` · ${auth.user.department}` : ''}
                    </div>
                    <div className="text-[11px] text-slate-600 mt-1 flex items-center justify-between">
                      <span>名下责任仓库</span>
                      <span className="font-mono font-semibold text-slate-900">
                        {permissions.owned_repo_count} 仓
                      </span>
                    </div>
                  </div>
                  <div className="py-1">
                    <button
                      type="button"
                      onClick={() => navigateTo('access-control')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center justify-between"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-[#C9372C]" />
                        <span>授权管理</span>
                      </span>
                      <span className="text-[10px] font-mono text-slate-400">RBAC / 责任人</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateTo('credentials')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50"
                    >
                      凭证管理
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateTo('compute-pool')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center justify-between"
                    >
                      <span>算力资源池</span>
                      <span className="text-[10px] font-mono text-slate-400">
                        {computeAccounts.length} 账号
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateTo('dts-config')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50"
                    >
                      DTS 集成配置
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateTo('onboarding')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50"
                    >
                      仓库接入
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateTo('audit-logs')}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center justify-between"
                    >
                      <span>操作日志</span>
                      <span className="text-[10px] font-mono text-slate-400">
                        {permissions.can_view_audit_logs ? '只读审计' : '仅审计/管理员'}
                      </span>
                    </button>
                  </div>

                  {auth && !auth.sso_enabled && auth.dev_switchable_users && auth.dev_switchable_users.length > 0 && (
                    <div className="border-t border-slate-100 px-3 py-2.5 bg-slate-50/70 space-y-1.5">
                      <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wide flex items-center justify-between">
                        <span>联调身份切换 (非 SSO 模式)</span>
                        <span className="font-mono text-slate-400">DEV</span>
                      </div>
                      <div className="grid grid-cols-1 gap-1 max-h-44 overflow-y-auto">
                        {auth.dev_switchable_users.map((u) => {
                          const isCurrent = auth.user?.username === u.username;
                          return (
                            <button
                              key={u.username}
                              type="button"
                              disabled={switchingUser !== null || isCurrent}
                              onClick={() => void handleSwitchDevIdentity(u.username, u.display_name)}
                              className={`w-full text-left px-2.5 py-1.5 rounded border text-[11px] flex items-center justify-between transition-colors ${
                                isCurrent
                                  ? 'border-slate-900 bg-slate-900 text-white'
                                  : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-100'
                              }`}
                            >
                              <span className="truncate">
                                {u.display_name} ({u.username})
                              </span>
                              <span
                                className={`text-[10px] font-mono shrink-0 ml-1 ${
                                  isCurrent ? 'text-slate-200' : 'text-slate-400'
                                }`}
                              >
                                {u.role === 'VIEWER' && u.owned_repo_count > 0
                                  ? `${u.owned_repo_count}仓责任人`
                                  : u.role}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <div className="border-t border-slate-100 py-1">
                    <button
                      type="button"
                      onClick={() => {
                        setUserMenuOpen(false);
                        setAboutOpen(true);
                      }}
                      className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center justify-between"
                    >
                      <span>关于与联系支持</span>
                      <span className="font-mono text-[11px] text-slate-400">
                        v{PLATFORM_ABOUT.version}
                      </span>
                    </button>
                    {auth?.sso_enabled && (
                      <button
                        type="button"
                        onClick={() => {
                          setUserMenuOpen(false);
                          void logout();
                        }}
                        className="w-full text-left px-4 py-2 text-red-700 hover:bg-red-50 flex items-center gap-1.5"
                      >
                        <LogOut className="w-3.5 h-3.5" />
                        <span>退出当前登录态</span>
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Compact Top Dropdown Trigger for Small Screens (Never a left drawer) */}
            <button
              type="button"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-label="展开顶部导航菜单"
              aria-expanded={mobileNavOpen}
              className="lg:hidden p-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-md"
            >
              {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Compact Top-Down Menu on Small Viewports */}
        {mobileNavOpen && (
          <div className="lg:hidden border-t border-slate-800 bg-[#131D2F] px-4 py-3 space-y-3">
            <div className="sm:hidden">
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                当前版本基线
              </label>
              <select
                value={selectedVersion}
                onChange={(e) => setSelectedVersion(e.target.value)}
                className="w-full text-xs font-mono border border-slate-700 rounded-md px-2.5 py-1.5 bg-[#0F172A] text-slate-100"
              >
                <option value="">全部版本基线</option>
                {(overview?.versions || []).map((v) => (
                  <option key={v.version_code} value={v.version_code}>
                    {v.version_code}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {NAVIGATION_TREE.map((group) => {
                const isActive = route.primary === group.id;
                return (
                  <div
                    key={group.id}
                    className={`border rounded-md p-2.5 ${
                      isActive
                        ? 'border-[#C9372C] bg-slate-800/60'
                        : 'border-slate-700/80 bg-slate-900/40'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => navigatePrimary(group.id)}
                      className={`text-xs font-semibold block w-full text-left ${
                        isActive ? 'text-white' : 'text-slate-200'
                      }`}
                    >
                      {group.label}
                    </button>
                    <div className="mt-1.5 flex flex-wrap gap-x-2.5 gap-y-1">
                      {group.children.map((sub) => (
                        <button
                          key={sub.id}
                          type="button"
                          onClick={() => navigateTo(sub.id)}
                          className={`text-[11px] ${
                            route.secondary === sub.id
                              ? 'text-[#F87171] font-semibold'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {sub.label}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </header>

      {/* Page Header: Breadcrumb + Title + Product Attribution + Secondary Horizontal Tabs */}
      <div className="bg-white border-b border-slate-200">
        <div className="max-w-[1440px] mx-auto px-4 lg:px-6 pt-4">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-3">
            <div>
              <nav aria-label="面包屑导航" className="text-xs text-slate-500 flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => navigatePrimary('overview')}
                  className="hover:text-slate-900"
                >
                  朱雀 ScanOps
                </button>
                <span aria-hidden="true">/</span>
                <button
                  type="button"
                  onClick={() => navigatePrimary(activePrimaryGroup.id)}
                  className="hover:text-slate-900"
                >
                  {activePrimaryGroup.label}
                </button>
                <span aria-hidden="true">/</span>
                <span className="text-slate-900 font-medium">{activeSecondaryMeta.label}</span>
                {selectedVersion && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono text-slate-600">{selectedVersion}</span>
                  </>
                )}
              </nav>

              <h1 className="text-lg font-semibold text-slate-900 mt-1">
                {activeSecondaryMeta.label}
              </h1>
              <p className="text-xs text-slate-500 mt-0.5">{activeSecondaryMeta.description}</p>
            </div>

            <div className="text-xs text-slate-500 whitespace-nowrap pt-0.5">
              <span>产品归属：</span>
              <span className="font-medium text-slate-800">朱雀灵码</span>
              <span className="mx-1.5 text-slate-300">·</span>
              <span className="font-mono text-slate-700">secguard-clang</span>
            </div>
          </div>

          {/* Secondary Horizontal Page Tabs */}
          {activePrimaryGroup.children.length > 1 && (
            <div
              role="tablist"
              aria-label={`${activePrimaryGroup.label}二级功能`}
              className="flex items-center gap-6 -mb-px overflow-x-auto"
            >
              {activePrimaryGroup.children.map((sub) => {
                const active = route.secondary === sub.id;
                return (
                  <button
                    key={sub.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => navigateTo(sub.id)}
                    className={`py-2.5 text-xs border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'border-[#C9372C] text-slate-900 font-semibold'
                        : 'border-transparent text-slate-500 font-medium hover:text-slate-800 hover:border-slate-300'
                    }`}
                  >
                    {sub.label}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Main Content Area */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 lg:px-6 py-6">
        {loading && !overview ? (
          <div className="space-y-4">
            <div className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
            <div className="h-80 bg-white border border-slate-200 rounded-lg animate-pulse" />
          </div>
        ) : (
          <>
            {route.secondary === 'summary' && overview && (
              <OverviewSummaryView
                versions={overview.versions}
                selectedVersion={selectedVersion}
                onSelectVersion={setSelectedVersion}
                matrix={overview.matrix}
                rules={overview.rules}
                recentScans={overview.recent_scans}
                fpLedgerCount={overview.fp_ledger_count}
                digest={overnightDigest}
                onNavigate={navigateTo}
                onInspectBatch={(batchId) => {
                  setFocusedTaskId(batchId);
                  navigateTo('scan-tasks');
                }}
              />
            )}

            {route.secondary === 'repos' && overview && (
              <ReposImportView
                matrix={overview.matrix}
                tokens={tokens}
                computeAccounts={computeAccounts}
                versions={overview.versions}
                selectedVersion={selectedVersion}
                mode="assets"
                onDataChanged={loadData}
                onNotify={notify}
                onOpenInherit={() => navigateTo('inherit')}
                onJumpScanTasks={(taskId) => {
                  setFocusedTaskId(taskId || '');
                  navigateTo('scan-tasks');
                }}
                onVersionCreated={(newVer) => setSelectedVersion(newVer)}
              />
            )}

            {route.secondary === 'inherit' && overview && (
              permissions.can_manage_assets ? (
                <VersionInheritWizard
                  variant="page"
                  versions={overview.versions}
                  matrix={overview.matrix}
                  defaultSourceVersion={selectedVersion}
                  onDataChanged={loadData}
                  onInherited={(newVer) => {
                    setSelectedVersion(newVer);
                    navigateTo('repos');
                  }}
                  onNotify={notify}
                />
              ) : (
                <div className="bg-white border border-slate-200 rounded-lg p-6 text-xs text-slate-600 space-y-2">
                  <div className="flex items-center gap-2 font-semibold text-slate-900 text-sm">
                    <Lock className="w-4 h-4 text-[#C9372C]" />
                    <span>当前身份仅具备资产只读查看权限</span>
                  </div>
                  <p>
                    版本资产继承会批量创建发布版本基线与仓库分支台账，仅平台管理员（ADMIN）可执行。您可以浏览“仓库资产”查看当前版本及责任人分配情况。
                  </p>
                </div>
              )
            )}

            {route.secondary === 'onboarding' && overview && (
              <ReposImportView
                matrix={overview.matrix}
                tokens={tokens}
                versions={overview.versions}
                selectedVersion={selectedVersion}
                mode="onboarding"
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'versions' && overview && (
              <VersionMatrixView
                versions={overview.versions}
                selectedVersion={selectedVersion}
                onSelectVersion={setSelectedVersion}
                matrix={overview.matrix}
                onInspectRepo={(id) => navigateTo('triage', id)}
                onRunPrecheck={handleRunPrecheck}
                precheckRunning={precheckRunning}
              />
            )}

            {route.secondary === 'scan-tasks' && (
              <ScanTasksView
                selectedVersion={selectedVersion}
                focusedTaskId={focusedTaskId}
                onClearFocus={() => setFocusedTaskId('')}
                onJumpResults={() => navigateTo('results')}
                onJumpTriage={(id) => navigateTo('triage', id || '')}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'scan-schedules' && overview && (
              <ScanSchedulesView
                selectedVersion={selectedVersion}
                versions={overview.versions}
                matrix={overview.matrix}
                onJumpScanTasks={(taskId) => {
                  setFocusedTaskId(taskId || '');
                  navigateTo('scan-tasks');
                }}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'results' && overview && (
              <ScanResultsView
                selectedVersion={selectedVersion}
                recentScans={overview.recent_scans}
                matrix={overview.matrix}
                onInspectRepo={(id) => navigateTo('triage', id)}
                onGoSarif={() => navigateTo('sarif')}
              />
            )}

            {route.secondary === 'sarif' && overview && (
              <SarifPrecheckView
                selectedVersion={selectedVersion}
                matrix={overview.matrix}
                recentScans={overview.recent_scans}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'triage' && overview && (
              <FindingsWorkbenchView
                selectedVersion={selectedVersion}
                initialRepoBranchId={inspectRepoId}
                matrix={overview.matrix}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'dts' && (
              <DtsTicketsView
                selectedVersion={selectedVersion}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'closure' && (
              <DefectClosureView
                selectedVersion={selectedVersion}
                onDataChanged={loadData}
                onNotify={notify}
                onJumpTriage={(id) => navigateTo('triage', id)}
              />
            )}

            {route.secondary === 'false-positives' && (
              <RuleAnalyticsView
                selectedVersion={selectedVersion}
                mode="false-positives"
                onNotify={notify}
              />
            )}

            {route.secondary === 'effectiveness' && (
              <RuleAnalyticsView
                selectedVersion={selectedVersion}
                mode="effectiveness"
                onNotify={notify}
                onNavigateConfig={() => navigateTo('secguard-config')}
              />
            )}

            {route.secondary === 'secguard-config' && (
              <SecguardConfigView selectedVersion={selectedVersion} onNotify={notify} />
            )}

            {route.secondary === 'credentials' && (
              <TokenSettingsView
                mode="credentials"
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'compute-pool' && (
              <ComputePoolView
                versions={overview?.versions || []}
                selectedVersion={selectedVersion}
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'dts-config' && (
              <TokenSettingsView
                mode="dts-config"
                onDataChanged={loadData}
                onNotify={notify}
              />
            )}

            {route.secondary === 'access-control' && (
              <AccessControlView onNotify={notify} onDataChanged={loadData} />
            )}

            {route.secondary === 'audit-logs' && <AuditLogsView onNotify={notify} />}
          </>
        )}
      </main>

      {/* Quiet Enterprise Footer */}
      <footer className="border-t border-slate-200 bg-white mt-auto">
        <div className="max-w-[1440px] mx-auto px-4 lg:px-6 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <div>
            朱雀 ScanOps · AI Coding Agent Security Scanning &amp; Governance · 代码安全扫描与治理平台
          </div>
          <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500">
            <span>朱雀灵码 · secguard-clang</span>
            <span aria-hidden="true" className="text-slate-300">|</span>
            <button
              type="button"
              onClick={() => setAboutOpen(true)}
              className="text-slate-600 hover:text-[#C9372C] transition-colors font-sans text-xs font-medium inline-flex items-center gap-1.5"
            >
              <span className="font-mono">v{PLATFORM_ABOUT.version}</span>
              <span>·</span>
              <span>关于与联系</span>
            </button>
          </div>
        </div>
      </footer>

      <AboutModal
        open={aboutOpen}
        onClose={() => setAboutOpen(false)}
        currentPath={getPathForRoute(route.secondary)}
        selectedVersion={selectedVersion}
      />

      {/* Non-blocking Toast */}
      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 max-w-md px-4 py-3 rounded-lg border text-xs font-medium shadow-lg ${
            toast.isError
              ? 'bg-red-50 border-red-200 text-red-900'
              : 'bg-[#0F172A] border-slate-800 text-white'
          }`}
        >
          {toast.msg}
        </div>
      )}
    </div>
  );
}
