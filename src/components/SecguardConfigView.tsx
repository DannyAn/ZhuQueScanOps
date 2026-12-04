import { FileCode2, Lock, RotateCcw, Save, Search, Settings2 } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import { validateTomlWatermarks } from '../lib/validation';
import {
  SECGUARD_REPO_TOML_PATH,
  SECGUARD_USER_TOML_PATH,
  createDefaultUserTomlStructured,
} from '../shared/secguardToml';
import type {
  SecguardRepoOverrideMode,
  SecguardRepoTomlOverviewRow,
  SecguardTomlStructured,
  SecguardUserTomlBundle,
} from '../shared/types';
import { SecguardTomlEditorModal } from './SecguardTomlEditorModal';
import { SecguardTomlEditorPane } from './SecguardTomlEditorPane';
import { formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  onNotify: (msg: string, isError?: boolean) => void;
}

type ConfigSubTab = 'personal' | 'platform_default' | 'repos';

const MODE_LABELS: Record<SecguardRepoOverrideMode, { label: string; cls: string }> = {
  PLATFORM_OVERWRITE: { label: '平台强制覆盖', cls: 'text-[#C9372C] font-semibold' },
  FALLBACK_IF_MISSING: { label: '缺失时兜底注入', cls: 'text-blue-700 font-medium' },
  DISABLED: { label: '仅沿用原仓/用户基线', cls: 'text-slate-500' },
};

export function SecguardConfigView({ selectedVersion, onNotify }: Props) {
  const { auth } = useAuth();
  const [activeTab, setActiveTab] = useState<ConfigSubTab>('personal');
  const [loading, setLoading] = useState(true);
  const [userBundle, setUserBundle] = useState<SecguardUserTomlBundle | null>(null);
  const [repoRows, setRepoRows] = useState<SecguardRepoTomlOverviewRow[]>([]);
  const [repoSearch, setRepoSearch] = useState('');

  // Personal state
  const [personalInjectEnabled, setPersonalInjectEnabled] = useState(true);
  const [personalStructured, setPersonalStructured] = useState<SecguardTomlStructured>(() =>
    createDefaultUserTomlStructured(),
  );
  const [personalRaw, setPersonalRaw] = useState('');
  const [personalValid, setPersonalValid] = useState(true);
  const [personalErrors, setPersonalErrors] = useState<string[]>([]);

  // Platform default state
  const [defaultInjectEnabled, setDefaultInjectEnabled] = useState(true);
  const [defaultStructured, setDefaultStructured] = useState<SecguardTomlStructured>(() =>
    createDefaultUserTomlStructured(),
  );
  const [defaultRaw, setDefaultRaw] = useState('');
  const [defaultValid, setDefaultValid] = useState(true);
  const [defaultErrors, setDefaultErrors] = useState<string[]>([]);

  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [editingRepoId, setEditingRepoId] = useState<string | null>(null);

  const syncUserBundleToForm = useCallback((bundle: SecguardUserTomlBundle) => {
    setUserBundle(bundle);
    setPersonalInjectEnabled(bundle.personal.inject_enabled);
    setPersonalStructured(bundle.personal.structured);
    setPersonalRaw(bundle.personal.raw_toml);
    setPersonalValid(true);
    setPersonalErrors([]);

    setDefaultInjectEnabled(bundle.platform_default.inject_enabled);
    setDefaultStructured(bundle.platform_default.structured);
    setDefaultRaw(bundle.platform_default.raw_toml);
    setDefaultValid(true);
    setDefaultErrors([]);
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [uBundle, rOverview] = await Promise.all([
        api.getUserSecguardToml(),
        api.getRepoTomlOverview(selectedVersion || undefined),
      ]);
      syncUserBundleToForm(uBundle);
      setRepoRows(rOverview.repos);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载插件配置失败', true);
    } finally {
      setLoading(false);
    }
  }, [selectedVersion, syncUserBundleToForm, onNotify]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, auth?.user?.username]);

  const handleSavePersonal = async () => {
    if (!personalValid) {
      onNotify(`保存失败：${personalErrors[0] || 'TOML 语法无效'}`, true);
      return;
    }
    const watermarkErr = validateTomlWatermarks(
      personalStructured.scan.memory_high_watermark_mb,
      personalStructured.scan.memory_low_watermark_mb,
    );
    if (watermarkErr) {
      onNotify(`保存失败：${watermarkErr}`, true);
      return;
    }
    setSaving(true);
    try {
      const updated = await api.saveUserSecguardToml({
        target_scope: 'PERSONAL',
        inject_enabled: personalInjectEnabled,
        raw_toml: personalRaw,
        structured: personalStructured,
      });
      syncUserBundleToForm(updated);
      onNotify(`已保存当前账号 (${auth?.user?.username}) 的 ${SECGUARD_USER_TOML_PATH}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存个人配置失败', true);
    } finally {
      setSaving(false);
    }
  };

  const handleResetPersonal = async () => {
    setResetting(true);
    try {
      const updated = await api.resetPersonalSecguardToml();
      syncUserBundleToForm(updated);
      onNotify('已清除个人覆盖，恢复继承平台全局默认用户基线');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '重置失败', true);
    } finally {
      setResetting(false);
    }
  };

  const handleSavePlatformDefault = async () => {
    if (!defaultValid) {
      onNotify(`保存失败：${defaultErrors[0] || 'TOML 语法无效'}`, true);
      return;
    }
    const watermarkErr = validateTomlWatermarks(
      defaultStructured.scan.memory_high_watermark_mb,
      defaultStructured.scan.memory_low_watermark_mb,
    );
    if (watermarkErr) {
      onNotify(`保存失败：${watermarkErr}`, true);
      return;
    }
    setSaving(true);
    try {
      const updated = await api.saveUserSecguardToml({
        target_scope: 'PLATFORM_DEFAULT',
        inject_enabled: defaultInjectEnabled,
        raw_toml: defaultRaw,
        structured: defaultStructured,
      });
      syncUserBundleToForm(updated);
      onNotify(`已更新平台全局默认 ${SECGUARD_USER_TOML_PATH} 基线`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存全局默认基线失败', true);
    } finally {
      setSaving(false);
    }
  };

  const filteredRepos = useMemo(() => {
    const q = repoSearch.trim().toLowerCase();
    if (!q) return repoRows;
    return repoRows.filter(
      (r) =>
        r.repo_name.toLowerCase().includes(q) ||
        r.subsystem.toLowerCase().includes(q) ||
        r.branch.toLowerCase().includes(q) ||
        r.dev_owner.toLowerCase().includes(q),
    );
  }, [repoRows, repoSearch]);

  const customizedRepoCount = useMemo(
    () => repoRows.filter((r) => r.customized).length,
    [repoRows],
  );

  return (
    <div className="space-y-6">
      {/* 4-Card KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">用户级配置挂载路径</div>
          <div className="mt-1.5 text-sm font-semibold font-mono text-slate-900">
            {SECGUARD_USER_TOML_PATH}
          </div>
          <div className="mt-2 text-[11px] text-slate-500">
            容器隔离家目录自动注入，跨版本持久
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">
            当前账号 ({auth?.user?.username || 'admin'}) 配置态
          </div>
          <div className="mt-1.5 text-sm font-semibold text-slate-900">
            {userBundle?.personal.customized ? '已配置个人专属覆盖' : '沿用平台全局默认基线'}
          </div>
          <div className="mt-2 text-[11px] text-slate-500 font-mono">
            注入开关：{userBundle?.effective_user.inject_enabled ? 'ENABLED' : 'CONTAINER_DEFAULT'}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">仓库级配置标准路径</div>
          <div className="mt-1.5 text-xs font-semibold font-mono text-slate-900 truncate">
            {SECGUARD_REPO_TOML_PATH}
          </div>
          <div className="mt-2 text-[11px] text-slate-500">
            整文件覆盖语义：支持宏白名单、契约与大仓内存预算
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">已托管仓库覆盖数</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {customizedRepoCount}
            </span>
            <span className="text-xs text-slate-500">/ {repoRows.length} 仓库分支</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500">
            未独立配置的仓库沿用原仓 TOML 或用户级基线
          </div>
        </div>
      </section>

      {/* Main Card with Sub-tabs */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-slate-50/60">
          <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md">
            <button
              type="button"
              onClick={() => setActiveTab('personal')}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                activeTab === 'personal'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              个人配置 (~/.codeagent/secguard.toml)
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('platform_default')}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                activeTab === 'platform_default'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              全局默认用户基线
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('repos')}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                activeTab === 'repos'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              仓库级配置台账 ({repoRows.length})
            </button>
          </div>

          <div className="text-[11px] text-slate-500">
            读取序：<span className="font-mono">.codeagent/secguard.toml</span> &gt;{' '}
            <span className="font-mono">.codeagent/secguard-clang/secguard.toml</span> &gt;{' '}
            <span className="font-mono">~/.codeagent/secguard.toml</span>
          </div>
        </div>

        <div className="p-5">
          {loading ? (
            <div className="py-12 text-center text-xs text-slate-500">
              正在加载用户级与仓库级 secguard.toml 配置...
            </div>
          ) : (
            <>
              {/* Tab 1: Personal ~/.codeagent/secguard.toml */}
              {activeTab === 'personal' && userBundle && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg border border-slate-200 bg-slate-50/60">
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-slate-900">
                        个人用户级配置 ({auth?.user?.display_name || auth?.user?.username})
                      </div>
                      <div className="text-[11px] text-slate-500">
                        当您通过控制台发起“立即扫描”时，调度器会将本配置注入隔离容器的{' '}
                        <span className="font-mono text-slate-700">$HOME/.codeagent/secguard.toml</span>。
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <label className="inline-flex items-center gap-2 text-xs text-slate-800">
                        <input
                          type="checkbox"
                          checked={personalInjectEnabled}
                          onChange={(e) => setPersonalInjectEnabled(e.target.checked)}
                        />
                        <span>调度扫描时注入此配置（关闭则沿用容器预置文件）</span>
                      </label>

                      {userBundle.personal.customized && (
                        <button
                          type="button"
                          disabled={resetting || saving}
                          onClick={() => void handleResetPersonal()}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          <span>{resetting ? '恢复中...' : '恢复全局基线'}</span>
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={saving || !personalValid}
                        onClick={() => void handleSavePersonal()}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md disabled:opacity-50"
                      >
                        <Save className="w-3.5 h-3.5" />
                        <span>{saving ? '保存中...' : '保存个人配置'}</span>
                      </button>
                    </div>
                  </div>

                  <SecguardTomlEditorPane
                    scopeType="USER"
                    scopeLabel={`个人配置 (${auth?.user?.username || 'user'})`}
                    targetPath={SECGUARD_USER_TOML_PATH}
                    structured={personalStructured}
                    rawToml={personalRaw}
                    baselineStructured={userBundle.platform_default.structured}
                    onChange={(next) => {
                      setPersonalStructured(next.structured);
                      setPersonalRaw(next.rawToml);
                      setPersonalValid(next.syntaxValid);
                      setPersonalErrors(next.syntaxErrors);
                    }}
                    onNotify={onNotify}
                  />
                </div>
              )}

              {/* Tab 2: Platform Default Baseline */}
              {activeTab === 'platform_default' && userBundle && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg border border-slate-200 bg-slate-50/60">
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-slate-900">
                        平台全局默认用户级基线 (__default__)
                      </div>
                      <div className="text-[11px] text-slate-500">
                        所有未单独配置个人 ~/.codeagent/secguard.toml 的成员，以及定时批量扫描任务，默认继承此全局基线。
                      </div>
                    </div>

                    {userBundle.can_edit_platform_default ? (
                      <div className="flex flex-wrap items-center gap-3">
                        <label className="inline-flex items-center gap-2 text-xs text-slate-800">
                          <input
                            type="checkbox"
                            checked={defaultInjectEnabled}
                            onChange={(e) => setDefaultInjectEnabled(e.target.checked)}
                          />
                          <span>默认向扫描容器注入基线</span>
                        </label>
                        <button
                          type="button"
                          disabled={saving || !defaultValid}
                          onClick={() => void handleSavePlatformDefault()}
                          className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 text-white rounded-md disabled:opacity-50"
                        >
                          <Save className="w-3.5 h-3.5" />
                          <span>{saving ? '保存中...' : '保存全局默认基线'}</span>
                        </button>
                      </div>
                    ) : (
                      <div className="inline-flex items-center gap-1.5 text-xs text-slate-600">
                        <Lock className="w-3.5 h-3.5 text-[#C9372C]" />
                        <span>仅平台管理员或安全工程师可修改全局默认基线</span>
                      </div>
                    )}
                  </div>

                  <SecguardTomlEditorPane
                    scopeType="USER"
                    scopeLabel="平台全局默认用户基线"
                    targetPath={SECGUARD_USER_TOML_PATH}
                    structured={defaultStructured}
                    rawToml={defaultRaw}
                    readOnly={!userBundle.can_edit_platform_default}
                    onChange={(next) => {
                      setDefaultStructured(next.structured);
                      setDefaultRaw(next.rawToml);
                      setDefaultValid(next.syntaxValid);
                      setDefaultErrors(next.syntaxErrors);
                    }}
                    onNotify={onNotify}
                  />
                </div>
              )}

              {/* Tab 3: Repository-level .codeagent/secguard-clang/secguard.toml Table */}
              {activeTab === 'repos' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="text-xs text-slate-600">
                      按代码仓库分支管理{' '}
                      <span className="font-mono text-slate-800">{SECGUARD_REPO_TOML_PATH}</span>{' '}
                      定制配置（树外宏白名单、分配释放契约、排除目录、关闭类型及大仓内存预算）。
                    </div>

                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={repoSearch}
                        onChange={(e) => setRepoSearch(e.target.value)}
                        placeholder="搜索仓库、分支、子系统或责任人..."
                        className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-72 focus:outline-none focus:border-blue-600"
                      />
                    </div>
                  </div>

                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                            <th className="py-2.5 px-4">仓库 / 分支</th>
                            <th className="py-2.5 px-3">配置状态</th>
                            <th className="py-2.5 px-3">容器注入策略</th>
                            <th className="py-2.5 px-3">宏与函数契约 / 排除</th>
                            <th className="py-2.5 px-3">关闭类型 / 跳过检测</th>
                            <th className="py-2.5 px-3">最近更新</th>
                            <th className="py-2.5 px-4 text-right">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 text-xs">
                          {filteredRepos.map((row) => {
                            const modeMeta = MODE_LABELS[row.override_mode];
                            return (
                              <tr key={row.repo_branch_id} className="hover:bg-slate-50/70">
                                <td className="py-2.5 px-4">
                                  <div className="font-mono font-semibold text-slate-900">
                                    {row.repo_name}
                                  </div>
                                  <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
                                    {row.version_code} · {row.branch} · {row.subsystem}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  {row.customized ? (
                                    <span className="text-emerald-700 font-semibold">
                                      已定制仓库 TOML
                                    </span>
                                  ) : (
                                    <span className="text-slate-400">默认继承用户基线</span>
                                  )}
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  <span className={modeMeta.cls}>{modeMeta.label}</span>
                                </td>
                                <td className="py-2.5 px-3 font-mono tabular-nums text-[11px] text-slate-700">
                                  契约 {row.contracts_count} · 排除 {row.exclude_paths_count}
                                  {row.memory_pressure_enabled ? ' · 回压开启' : ''}
                                </td>
                                <td className="py-2.5 px-3 font-mono tabular-nums text-[11px] text-slate-700">
                                  禁型 {row.disabled_types_count} · 跳测 {row.skip_detectors_count}
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap text-[11px] text-slate-500">
                                  {row.updated_at ? (
                                    <div>
                                      <div>{row.updated_by || '平台管理员'}</div>
                                      <div className="font-mono text-slate-400">
                                        {formatShortTime(row.updated_at)}
                                      </div>
                                    </div>
                                  ) : (
                                    <span className="text-slate-400">—</span>
                                  )}
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap">
                                  <button
                                    type="button"
                                    onClick={() => setEditingRepoId(row.repo_branch_id)}
                                    className="inline-flex items-center gap-1 text-xs font-medium text-[#C9372C] hover:text-[#9E261E]"
                                  >
                                    {row.can_edit ? (
                                      <Settings2 className="w-3.5 h-3.5" />
                                    ) : (
                                      <FileCode2 className="w-3.5 h-3.5" />
                                    )}
                                    <span>{row.can_edit ? '配置 secguard.toml' : '查看配置'}</span>
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                          {filteredRepos.length === 0 && (
                            <tr>
                              <td colSpan={7} className="py-10 text-center text-xs text-slate-400">
                                暂无匹配的仓库配置记录。
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </section>

      <SecguardTomlEditorModal
        open={Boolean(editingRepoId)}
        repoBranchId={editingRepoId}
        onClose={() => setEditingRepoId(null)}
        onSaved={() => void loadAll()}
        onNotify={onNotify}
      />
    </div>
  );
}
