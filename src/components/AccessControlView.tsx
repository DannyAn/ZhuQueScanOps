import { KeyRound, Plus, RefreshCw, Search, Shield, Trash2, UserCheck, Users, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import { validateEmail, validateNonEmpty, validateUsername } from '../lib/validation';
import type { AuthSource, PlatformMember, PlatformRole } from '../shared/types';
import { formatShortTime } from './StatusText';

interface AccessControlViewProps {
  onNotify: (msg: string, isError?: boolean) => void;
  onDataChanged?: () => void;
}

const ROLE_META: Record<
  PlatformRole,
  { label: string; shortDesc: string; cls: string }
> = {
  ADMIN: {
    label: '平台管理员',
    shortDesc: '全部系统管理、资产录入、算力/凭证、扫描与审计日志权限',
    cls: 'bg-red-50 text-[#C9372C] border-red-200',
  },
  SECURITY_ENGINEER: {
    label: '安全研判工程师',
    shortDesc: '全仓库扫描调度、问题研判、DTS 提单与 Skills 治理权限',
    cls: 'bg-amber-50 text-amber-800 border-amber-200',
  },
  AUDITOR: {
    label: '日志审计员',
    shortDesc: '全站只读查看 + 安全操作审计日志只读查阅权限',
    cls: 'bg-indigo-50 text-indigo-800 border-indigo-200',
  },
  VIEWER: {
    label: '企业研发员工',
    shortDesc: '默认全站只读；若在资产管理担任研发/安全责任人，自动继承对应仓库执行权',
    cls: 'bg-slate-100 text-slate-700 border-slate-200',
  },
};

export function AccessControlView({ onNotify, onDataChanged }: AccessControlViewProps) {
  const { auth, permissions, refreshAuth } = useAuth();
  const [members, setMembers] = useState<PlatformMember[]>([]);
  const [stats, setStats] = useState({
    total: 0,
    admin_count: 0,
    sec_eng_count: 0,
    auditor_count: 0,
    repo_owner_count: 0,
    viewer_only_count: 0,
  });
  const [ssoInfo, setSsoInfo] = useState<{
    sso_enabled: boolean;
    sso_provider: string;
    trusted_headers: string[];
    admin_allowlist: string[];
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [forbidden, setForbidden] = useState(false);

  const [roleFilter, setRoleFilter] = useState<string>('ALL');
  const [search, setSearch] = useState('');
  const [syncing, setSyncing] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingMember, setEditingMember] = useState<PlatformMember | null>(null);
  const [formUsername, setFormUsername] = useState('');
  const [formDisplayName, setFormDisplayName] = useState('');
  const [formEmail, setFormEmail] = useState('');
  const [formDepartment, setFormDepartment] = useState('');
  const [formEmpNo, setFormEmpNo] = useState('');
  const [formRole, setFormRole] = useState<PlatformRole>('VIEWER');
  const [formAuthSource, setFormAuthSource] = useState<AuthSource>('ENTERPRISE_SYNC');
  const [formNote, setFormNote] = useState('');
  const [saving, setSaving] = useState(false);

  const canManage = permissions.can_manage_system;
  const canViewDirectory = permissions.can_manage_system || permissions.can_view_audit_logs;

  const loadMembers = useCallback(async () => {
    if (!canViewDirectory) {
      setForbidden(true);
      setLoading(false);
      return;
    }
    setLoading(true);
    setForbidden(false);
    try {
      const res = await api.getMembers({ role: roleFilter, search });
      setMembers(res.members);
      setStats(res.stats);
      setSsoInfo(res.sso_integration);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '加载员工授权目录失败';
      if (msg.includes('仅平台管理员') || msg.includes('仅系统管理员') || msg.includes('403')) {
        setForbidden(true);
      } else {
        onNotify(msg, true);
      }
    } finally {
      setLoading(false);
    }
  }, [canViewDirectory, roleFilter, search, onNotify]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const openCreateModal = () => {
    setEditingMember(null);
    setFormUsername('');
    setFormDisplayName('');
    setFormEmail('');
    setFormDepartment('');
    setFormEmpNo('');
    setFormRole('VIEWER');
    setFormAuthSource('ENTERPRISE_SYNC');
    setFormNote('');
    setModalOpen(true);
  };

  const openEditModal = (m: PlatformMember) => {
    setEditingMember(m);
    setFormUsername(m.username);
    setFormDisplayName(m.display_name);
    setFormEmail(m.email);
    setFormDepartment(m.department);
    setFormEmpNo(m.emp_no);
    setFormRole(m.role);
    setFormAuthSource(m.auth_source);
    setFormNote(m.note);
    setModalOpen(true);
  };

  const handleSaveMember = async (e: React.FormEvent) => {
    e.preventDefault();
    const errMsg = [
      editingMember ? null : validateUsername(formUsername, '员工账号用户名'),
      validateNonEmpty(formDisplayName || formUsername, '员工显示姓名', 64),
      validateEmail(formEmail, false),
    ].find(Boolean);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }

    const cleanDisplayName = (formDisplayName || formUsername).trim();
    const cleanEmail = formEmail.trim();
    const cleanDept = formDepartment.trim();
    const cleanEmpNo = formEmpNo.trim();
    const cleanNote = formNote.trim();

    setSaving(true);
    try {
      if (editingMember) {
        await api.updateMember(editingMember.id, {
          display_name: cleanDisplayName,
          email: cleanEmail,
          department: cleanDept,
          emp_no: cleanEmpNo,
          role: formRole,
          note: cleanNote,
        });
        onNotify(`已更新员工 ${cleanDisplayName || editingMember.username} 的授权配置`);
      } else {
        await api.createMember({
          username: formUsername.trim(),
          display_name: cleanDisplayName,
          email: cleanEmail,
          department: cleanDept,
          emp_no: cleanEmpNo,
          role: formRole,
          auth_source: formAuthSource,
          note: cleanNote,
        });
        onNotify(`已新增员工授权：${cleanDisplayName}`);
      }
      setModalOpen(false);
      await loadMembers();
      await refreshAuth();
      onDataChanged?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存授权配置失败', true);
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (m: PlatformMember) => {
    try {
      await api.updateMember(m.id, { enabled: !m.enabled });
      onNotify(`${m.enabled ? '已停用' : '已启用'}账号 ${m.display_name} (${m.username})`);
      await loadMembers();
      await refreshAuth();
      onDataChanged?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '变更账号状态失败', true);
    }
  };

  const handleDeleteMember = async (m: PlatformMember) => {
    try {
      await api.deleteMember(m.id);
      onNotify(`已移除员工 ${m.display_name} (${m.username}) 的授权记录`);
      await loadMembers();
      await refreshAuth();
      onDataChanged?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '移除员工授权失败', true);
    }
  };

  const handleSyncFromRepos = async () => {
    setSyncing(true);
    try {
      const res = await api.syncMembersFromRepos();
      onNotify(
        res.created_count > 0
          ? `已从仓库责任人自动同步 ${res.created_count} 名企业员工：${res.created_usernames.join(', ')}`
          : '所有仓库责任人均已在员工授权目录中，无需新增',
      );
      await loadMembers();
      await refreshAuth();
      onDataChanged?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '同步责任人失败', true);
    } finally {
      setSyncing(false);
    }
  };

  if (forbidden) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-3">
        <div className="w-10 h-10 rounded-md bg-slate-100 border border-slate-200 flex items-center justify-center mx-auto text-slate-500">
          <Shield className="w-5 h-5" />
        </div>
        <h2 className="text-sm font-semibold text-slate-900">授权管理目录受限</h2>
        <p className="text-xs text-slate-600 max-w-lg mx-auto leading-relaxed">
          当前登录身份为 <span className="font-mono font-medium">{auth?.user?.display_name || '普通访客'}</span>（
          {auth?.user?.role || 'VIEWER'}）。员工权限矩阵仅平台管理员与日志审计员可查看。
          {permissions.owned_repo_count > 0
            ? ` 您作为资产责任人，当前对名下 ${permissions.owned_repo_count} 个仓库分支具备扫描执行与研判权限。`
            : ' 您当前具备全站安全态势与缺陷台账的只读查看权限。'}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Architecture Policy & Enterprise SSO Integration Card */}
      <div className="bg-white border border-slate-200 rounded-lg p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-3xl">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <KeyRound className="w-4 h-4 text-[#C9372C]" />
              <span>动态责任人授权 + 企业员工账号无缝对接机制</span>
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              系统默认拒绝匿名或未授权用户触发高成本 AI 扫描与资产变更。除手动授予的全局角色外，
              <strong className="font-semibold text-slate-800">
                在「资产管理」中被指定为仓库 <code className="font-mono text-[11px]">dev_owner</code> 或{' '}
                <code className="font-mono text-[11px]">security_owner</code> 的企业员工
              </strong>
              ，通过 OIDC / OAuth2 / 网关可信请求头 (<code className="font-mono text-[11px]">X-SSO-User</code>)
              登录后，无需额外配置即可自动继承名下仓库的扫描执行、Git 探测、问题研判与 DTS 提单权限；其余员工统一以只读权限访问。
            </p>
          </div>
          <div className="text-right text-[11px] font-mono text-slate-500 shrink-0 space-y-1">
            <div>
              SSO 状态：
              <span className={ssoInfo?.sso_enabled ? 'text-emerald-700 font-semibold' : 'text-amber-700 font-semibold'}>
                {ssoInfo?.sso_enabled ? `已启用 (${ssoInfo.sso_provider})` : '本地联调免密模式'}
              </span>
            </div>
            <div>
              超级管理员名单：{ssoInfo?.admin_allowlist.join(', ') || 'secguard-admin'}
            </div>
          </div>
        </div>
      </div>

      {/* Summary KPI Strip (no pill borders, crisp single-elevation cards) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">纳管员工总数</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.total}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">平台管理员 (ADMIN)</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#C9372C] mt-1">
            {stats.admin_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">安全研判工程师</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {stats.sec_eng_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">仓库责任人 (动态授权)</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {stats.repo_owner_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">日志审计员</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-indigo-700 mt-1">
            {stats.auditor_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-500">纯只读企业员工</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-700 mt-1">
            {stats.viewer_only_count}
          </div>
        </div>
      </div>

      {/* Filter Bar + Admin Actions */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索姓名、账号、邮箱、部门或工号..."
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-64 focus:outline-none focus:border-slate-400"
              />
            </div>

            <select
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
              className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700 focus:outline-none focus:border-slate-400"
            >
              <option value="ALL">全部平台角色</option>
              <option value="ADMIN">平台管理员 (ADMIN)</option>
              <option value="SECURITY_ENGINEER">安全研判工程师 (SECURITY_ENGINEER)</option>
              <option value="AUDITOR">日志审计员 (AUDITOR)</option>
              <option value="VIEWER">企业研发员工 (VIEWER)</option>
            </select>
          </div>

          {canManage && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleSyncFromRepos()}
                disabled={syncing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
                <span>从仓库责任人同步员工</span>
              </button>
              <button
                type="button"
                onClick={openCreateModal}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 text-white rounded-md"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>新增员工授权</span>
              </button>
            </div>
          )}
        </div>

        {/* Members Table */}
        <div className="overflow-x-auto border border-slate-200 rounded-md">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-medium">
                <th className="py-2.5 px-3">员工姓名 / 域账号</th>
                <th className="py-2.5 px-3">部门 / 工号</th>
                <th className="py-2.5 px-3">平台角色</th>
                <th className="py-2.5 px-3">账号来源</th>
                <th className="py-2.5 px-3">动态执行权限范围 (资产责任匹配)</th>
                <th className="py-2.5 px-3">状态</th>
                <th className="py-2.5 px-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading && members.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    正在加载企业员工授权目录...
                  </td>
                </tr>
              ) : members.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    <Users className="w-6 h-6 mx-auto mb-1.5 text-slate-300" />
                    未找到匹配的授权成员记录
                  </td>
                </tr>
              ) : (
                members.map((m) => {
                  const meta = ROLE_META[m.role] || ROLE_META.VIEWER;
                  const ownedBranchCount = m.owned_repo_ids?.length || 0;
                  const ownedNames = m.owned_repo_names || [];
                  return (
                    <tr key={m.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-3 align-top">
                        <div className="font-medium text-slate-900 flex items-center gap-1.5">
                          <span>{m.display_name}</span>
                          {auth?.user?.username === m.username && (
                            <span className="px-1.5 py-0.5 text-[10px] font-mono bg-slate-900 text-white rounded">
                              当前会话
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                          {m.username} · {m.email}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top text-slate-700">
                        <div>{m.department || '-'}</div>
                        <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                          {m.emp_no || '未录工号'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <span
                          className={`inline-block px-2 py-0.5 text-[11px] font-medium rounded border ${meta.cls}`}
                          title={meta.shortDesc}
                        >
                          {meta.label}
                        </span>
                        <div className="text-[10px] font-mono text-slate-400 mt-0.5">{m.role}</div>
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <span className="font-mono text-[11px] text-slate-600">
                          {m.auth_source}
                        </span>
                        {m.last_login_at && (
                          <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                            最近访问 {formatShortTime(m.last_login_at)}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        {m.role === 'ADMIN' || m.role === 'SECURITY_ENGINEER' ? (
                          <span className="inline-flex items-center gap-1 text-[11px] text-emerald-700 font-medium">
                            <UserCheck className="w-3.5 h-3.5" />
                            <span>全部纳管仓库扫描 / 研判权限</span>
                          </span>
                        ) : ownedBranchCount > 0 ? (
                          <div>
                            <div className="text-[11px] font-medium text-emerald-700 font-mono">
                              名下 {ownedBranchCount} 个分支具备执行 &amp; 研判权
                            </div>
                            <div className="text-[10px] text-slate-500 mt-0.5 line-clamp-2">
                              {ownedNames.slice(0, 3).join('、')}
                              {ownedNames.length > 3 ? ` 等 ${ownedNames.length} 仓` : ''}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[11px] text-slate-400">
                            全站只读查看（未担任任何仓库责任人）
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <span
                          className={`inline-block px-1.5 py-0.5 text-[11px] font-medium rounded border ${
                            m.enabled
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : 'bg-slate-100 text-slate-500 border-slate-200'
                          }`}
                        >
                          {m.enabled ? '已启用' : '已停用'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 align-top text-right whitespace-nowrap space-x-2">
                        {canManage ? (
                          <>
                            <button
                              type="button"
                              onClick={() => openEditModal(m)}
                              className="text-xs text-slate-700 hover:text-slate-900 font-medium"
                            >
                              编辑角色
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleToggleEnabled(m)}
                              className="text-xs text-slate-500 hover:text-slate-800"
                            >
                              {m.enabled ? '停用' : '启用'}
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleDeleteMember(m)}
                              title="移除授权"
                              className="text-slate-400 hover:text-[#C9372C] align-middle"
                            >
                              <Trash2 className="w-3.5 h-3.5 inline" />
                            </button>
                          </>
                        ) : (
                          <span className="text-[11px] text-slate-400">只读审计</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create / Edit Member Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg shadow-xl w-full max-w-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
              <h3 className="text-sm font-semibold text-slate-900">
                {editingMember ? `编辑员工授权 · ${editingMember.username}` : '新增企业员工授权'}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleSaveMember} className="p-5 space-y-3.5 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    企业域账号 (username) *
                  </label>
                  <input
                    type="text"
                    required
                    disabled={Boolean(editingMember)}
                    value={formUsername}
                    onChange={(e) => setFormUsername(e.target.value)}
                    placeholder="例如 zhangwei"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 font-mono disabled:bg-slate-100"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">姓名 *</label>
                  <input
                    type="text"
                    required
                    value={formDisplayName}
                    onChange={(e) => setFormDisplayName(e.target.value)}
                    placeholder="例如 张伟"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">企业邮箱</label>
                  <input
                    type="email"
                    value={formEmail}
                    onChange={(e) => setFormEmail(e.target.value)}
                    placeholder="zhangwei@corp.internal"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">员工工号</label>
                  <input
                    type="text"
                    value={formEmpNo}
                    onChange={(e) => setFormEmpNo(e.target.value)}
                    placeholder="例如 E20104"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">所属部门 / 团队</label>
                  <input
                    type="text"
                    value={formDepartment}
                    onChange={(e) => setFormDepartment(e.target.value)}
                    placeholder="OS 内核研发部"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">平台角色 *</label>
                  <select
                    value={formRole}
                    onChange={(e) => setFormRole(e.target.value as PlatformRole)}
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    <option value="VIEWER">企业研发员工 (VIEWER · 责任仓库可执行)</option>
                    <option value="SECURITY_ENGINEER">安全研判工程师 (SECURITY_ENGINEER)</option>
                    <option value="AUDITOR">日志审计员 (AUDITOR)</option>
                    <option value="ADMIN">平台管理员 (ADMIN)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">授权备注说明</label>
                <textarea
                  rows={2}
                  value={formNote}
                  onChange={(e) => setFormNote(e.target.value)}
                  placeholder="说明授权依据或业务归属"
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div className="pt-2 flex items-center justify-end gap-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="px-3.5 py-1.5 border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-1.5 bg-[#0F172A] hover:bg-slate-800 text-white rounded-md font-medium disabled:opacity-50"
                >
                  {saving ? '保存中...' : '保存授权'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
