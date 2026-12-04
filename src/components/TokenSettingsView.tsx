import { KeyRound, Plus, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import {
  validateDomainHost,
  validateNonEmpty,
  validateSafeHttpUrl,
} from '../lib/validation';
import {
  GIT_PROVIDER_META,
  type DtsSettings,
  type GitProvider,
  type GitTokenPublic,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  mode?: 'credentials' | 'dts-config';
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const KNOWN_DEFAULT_DOMAINS = new Set(
  Object.values(GIT_PROVIDER_META).map((m) => m.defaultDomain),
);

export function TokenSettingsView({
  mode = 'credentials',
  onDataChanged,
  onNotify,
}: Props) {
  const { permissions } = useAuth();
  const [tokens, setTokens] = useState<GitTokenPublic[]>([]);
  const [zoneFilter, setZoneFilter] = useState<string>('ALL');
  const [dtsSettings, setDtsSettings] = useState<Omit<DtsSettings, 'encrypted_api_token'> | null>(
    null,
  );

  const [modalOpen, setModalOpen] = useState(false);
  const [tokenForm, setTokenForm] = useState({
    name: '',
    provider: 'CODEHUB_YELLOW' as GitProvider,
    host_domain: GIT_PROVIDER_META.CODEHUB_YELLOW.defaultDomain,
    username: 'secguard-bot',
    raw_token: '',
    scope: 'read_repository, read_api',
  });

  const [dtsForm, setDtsForm] = useState({
    api_base_url: '',
    default_project_key: '',
    raw_api_token: '',
    auto_submit_enabled: true,
    webhook_mode: 'INTERNAL_LEDGER' as 'INTERNAL_LEDGER' | 'EXTERNAL_API',
  });

  const loadAll = async () => {
    try {
      const res = await api.getTokensAndSettings();
      setTokens(res.tokens);
      setDtsSettings(res.dts_settings);
      setDtsForm({
        api_base_url: res.dts_settings.api_base_url,
        default_project_key: res.dts_settings.default_project_key,
        raw_api_token: '',
        auto_submit_enabled: res.dts_settings.auto_submit_enabled,
        webhook_mode: res.dts_settings.webhook_mode,
      });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载凭证配置失败', true);
    }
  };

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filteredTokens = useMemo(() => {
    if (zoneFilter === 'ALL') return tokens;
    if (zoneFilter === 'OTHER') {
      return tokens.filter(
        (t) =>
          t.provider !== 'OPEN_ZONE' &&
          t.provider !== 'CODEHUB_YELLOW' &&
          t.provider !== 'CODEHUB_GREEN',
      );
    }
    return tokens.filter((t) => t.provider === zoneFilter);
  }, [tokens, zoneFilter]);

  const pagination = usePagination(filteredTokens, 10);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [zoneFilter]);

  const handleAddToken = async () => {
    const errMsg = [
      validateNonEmpty(tokenForm.name, '凭证名称'),
      validateDomainHost(tokenForm.host_domain, 'Git 主机域名'),
      validateNonEmpty(tokenForm.username, 'Token 关联用户名'),
      validateNonEmpty(tokenForm.raw_token, 'Personal Access Token', 512),
    ].find(Boolean);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }
    if (tokenForm.raw_token.trim().length < 4) {
      onNotify('Personal Access Token 长度至少 4 个字符。', true);
      return;
    }
    try {
      await api.createToken({
        ...tokenForm,
        name: tokenForm.name.trim(),
        host_domain: tokenForm.host_domain.trim(),
        username: tokenForm.username.trim(),
        raw_token: tokenForm.raw_token.trim(),
        scope: tokenForm.scope.trim() || 'read_repository',
      });
      onNotify(`已安全加密存储凭证：${tokenForm.name.trim()}`);
      setModalOpen(false);
      setTokenForm({
        name: '',
        provider: 'CODEHUB_YELLOW',
        host_domain: GIT_PROVIDER_META.CODEHUB_YELLOW.defaultDomain,
        username: 'secguard-bot',
        raw_token: '',
        scope: 'read_repository, read_api',
      });
      await loadAll();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '添加 Token 失败', true);
    }
  };

  const handleDeleteToken = async (id: string, name: string) => {
    try {
      await api.deleteToken(id);
      onNotify(`已吊销并移除凭证：${name}`);
      await loadAll();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '移除失败', true);
    }
  };

  const handleSaveDts = async () => {
    const errMsg = [
      validateSafeHttpUrl(dtsForm.api_base_url, 'DTS API / Webhook 地址', true),
      validateNonEmpty(dtsForm.default_project_key, '默认 DTS 项目 Key'),
    ].find(Boolean);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }
    try {
      await api.updateDtsSettings({
        api_base_url: dtsForm.api_base_url.trim(),
        default_project_key: dtsForm.default_project_key.trim(),
        raw_api_token: dtsForm.raw_api_token.trim() || undefined,
        auto_submit_enabled: dtsForm.auto_submit_enabled,
        webhook_mode: dtsForm.webhook_mode,
      });
      onNotify('DTS 缺陷管理系统对接配置已保存');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存失败', true);
    }
  };

  return (
    <div className="space-y-6">
      {/* Git Repository Tokens */}
      {mode === 'credentials' && (
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              代码仓库访问凭证 Vault (Git Token 配置)
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              用于 git ls-remote 变更预检、Worker 浅克隆拉取代码与 CI SARIF 推送鉴权；所有 Token 均在服务端 AES-256-GCM 加密存储并脱敏展示
            </p>
          </div>
          <button
            type="button"
            disabled={!permissions.can_manage_system}
            title={permissions.can_manage_system ? undefined : '仅平台管理员可新增 Git 凭证'}
            onClick={() => setModalOpen(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>新增 Git Token</span>
          </button>
        </div>

        <div className="px-4 py-2.5 border-b border-slate-100 bg-slate-50/50 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md">
            {[
              { id: 'ALL', label: `全部区域 (${tokens.length})` },
              { id: 'OPEN_ZONE', label: 'Open (开放区)' },
              { id: 'CODEHUB_YELLOW', label: 'CodeHub (黄区)' },
              { id: 'CODEHUB_GREEN', label: 'CodeHub (绿区)' },
              { id: 'OTHER', label: '其他 Git 平台' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setZoneFilter(tab.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  zoneFilter === tab.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <span className="text-[11px] text-slate-500 font-mono">
            开放区 open.test.com · 黄区 codehub-y.test.com · 绿区 codehub-g.test.com
          </span>
        </div>

        <div className="divide-y divide-slate-100">
          {pagination.pagedItems.map((tok) => (
            <div
              key={tok.id}
              className="p-4 flex flex-wrap items-center justify-between gap-4 hover:bg-slate-50/70"
            >
              <div className="flex items-start gap-3">
                <KeyRound className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" />
                <div>
                  <div className="text-sm font-semibold text-slate-900">{tok.name}</div>
                  <div className="text-xs text-slate-500 font-mono mt-1">
                    {GIT_PROVIDER_META[tok.provider]?.label || tok.provider} · {tok.host_domain} ·
                    user: {tok.username} · scope: {tok.scope}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-5">
                <div className="text-right">
                  <div className="font-mono text-xs text-slate-800">{tok.masked_token}</div>
                  <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                    最近使用：{formatShortTime(tok.last_used_at)}
                  </div>
                </div>
                {permissions.can_manage_system && (
                  <button
                    type="button"
                    onClick={() => handleDeleteToken(tok.id, tok.name)}
                    aria-label={`删除 ${tok.name}`}
                    className="p-1.5 text-slate-400 hover:text-red-600 transition-colors"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          ))}
          {filteredTokens.length === 0 && (
            <div className="py-12 text-center text-sm text-slate-500">
              当前区域分类下尚未配置 Git 仓库访问凭证，请点击右上角“新增 Git Token”。
            </div>
          )}
        </div>
        <PaginationBar
          total={pagination.total}
          page={pagination.page}
          pageSize={pagination.pageSize}
          onPageChange={pagination.setPage}
          onPageSizeChange={pagination.setPageSize}
        />
      </section>
      )}

      {/* DTS Integration Settings */}
      {mode === 'dts-config' && (
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-slate-900">
            DTS 缺陷管理系统对接设置
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            配置企业 DTS 系统的 REST 接口地址、默认项目模块与自动提单网关模式
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block font-medium text-slate-700 mb-1">DTS API Base URL</label>
            <input
              type="text"
              value={dtsForm.api_base_url}
              onChange={(e) => setDtsForm({ ...dtsForm, api_base_url: e.target.value })}
              className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">默认 DTS 项目 Key</label>
            <input
              type="text"
              value={dtsForm.default_project_key}
              onChange={(e) => setDtsForm({ ...dtsForm, default_project_key: e.target.value })}
              className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">
              更新 DTS API Token (当前：{dtsSettings?.masked_api_token || '未配置'})
            </label>
            <input
              type="password"
              value={dtsForm.raw_api_token}
              onChange={(e) => setDtsForm({ ...dtsForm, raw_api_token: e.target.value })}
              placeholder="留空则保持原有密钥不变"
              className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">提单通道模式</label>
            <select
              value={dtsForm.webhook_mode}
              onChange={(e) =>
                setDtsForm({
                  ...dtsForm,
                  webhook_mode: e.target.value as 'INTERNAL_LEDGER' | 'EXTERNAL_API',
                })
              }
              className="w-full border border-slate-200 rounded-md px-3 py-2 bg-white"
            >
              <option value="INTERNAL_LEDGER">平台内置 DTS 跟踪台账 (沙箱/联调可用)</option>
              <option value="EXTERNAL_API">同步推送至外部企业 DTS REST API</option>
            </select>
          </div>
        </div>

        <div className="flex items-center justify-between pt-2 border-t border-slate-200">
          <label className="flex items-center gap-2 text-xs text-slate-700">
            <input
              type="checkbox"
              checked={dtsForm.auto_submit_enabled}
              onChange={(e) =>
                setDtsForm({ ...dtsForm, auto_submit_enabled: e.target.checked })
              }
            />
            <span>允许为开启了自动提单的仓库自动生成 DTS 缺陷单</span>
          </label>
          <button
            type="button"
            disabled={!permissions.can_manage_system}
            title={permissions.can_manage_system ? undefined : '仅平台管理员可修改 DTS 对接配置'}
            onClick={handleSaveDts}
            className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            保存 DTS 配置
          </button>
        </div>
      </section>
      )}

      {/* Add Token Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-md w-full p-6 space-y-4">
            <h3 className="text-base font-semibold text-slate-900">新增代码仓库访问 Token</h3>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">凭证名称</label>
                <input
                  type="text"
                  value={tokenForm.name}
                  onChange={(e) => setTokenForm({ ...tokenForm, name: e.target.value })}
                  placeholder="例如：GitLab 嵌入式部门只读 Token"
                  className="w-full border border-slate-200 rounded-md px-3 py-2"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    代码区 / 平台分类
                  </label>
                  <select
                    value={tokenForm.provider}
                    onChange={(e) => {
                      const nextProvider = e.target.value as GitProvider;
                      const shouldReplaceDomain =
                        !tokenForm.host_domain.trim() ||
                        KNOWN_DEFAULT_DOMAINS.has(tokenForm.host_domain.trim());
                      setTokenForm({
                        ...tokenForm,
                        provider: nextProvider,
                        host_domain: shouldReplaceDomain
                          ? GIT_PROVIDER_META[nextProvider].defaultDomain
                          : tokenForm.host_domain,
                      });
                    }}
                    className="w-full border border-slate-200 rounded-md px-3 py-2 bg-white"
                  >
                    <option value="OPEN_ZONE">Open (开放区)</option>
                    <option value="CODEHUB_YELLOW">CodeHub (黄区)</option>
                    <option value="CODEHUB_GREEN">CodeHub (绿区)</option>
                    <option value="GITLAB">GitLab</option>
                    <option value="GITHUB">GitHub</option>
                    <option value="GITEE">Gitee 企业版</option>
                    <option value="SELF_HOSTED">自建 Git / Gerrit</option>
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Git 服务域名</label>
                  <input
                    type="text"
                    value={tokenForm.host_domain}
                    onChange={(e) => setTokenForm({ ...tokenForm, host_domain: e.target.value })}
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
                  />
                </div>
              </div>
              <div className="text-[11px] text-slate-500 -mt-1">
                企业内部区域名参考：开放区 open.test.com · 黄区 codehub-y.test.com · 绿区
                codehub-g.test.com
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">用户名 / Bot 账号</label>
                  <input
                    type="text"
                    value={tokenForm.username}
                    onChange={(e) => setTokenForm({ ...tokenForm, username: e.target.value })}
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">权限范围 (Scope)</label>
                  <input
                    type="text"
                    value={tokenForm.scope}
                    onChange={(e) => setTokenForm({ ...tokenForm, scope: e.target.value })}
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
                  />
                </div>
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Access Token 明文 (提交后仅保留脱敏掩码)
                </label>
                <input
                  type="password"
                  value={tokenForm.raw_token}
                  onChange={(e) => setTokenForm({ ...tokenForm, raw_token: e.target.value })}
                  placeholder="glpat-xxxxxxxx / ghp_xxxxxxxx"
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-2"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                onClick={handleAddToken}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
              >
                加密保存 Token
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
