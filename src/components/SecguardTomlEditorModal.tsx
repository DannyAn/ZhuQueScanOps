import { Lock, RotateCcw, Save, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api } from '../lib/api';
import { validateTomlWatermarks } from '../lib/validation';
import { createDefaultUserTomlStructured, serializeSecguardToml } from '../shared/secguardToml';
import type {
  SecguardRepoOverrideMode,
  SecguardRepoTomlBundle,
  SecguardTomlStructured,
} from '../shared/types';
import { SecguardTomlEditorPane } from './SecguardTomlEditorPane';

interface Props {
  open: boolean;
  repoBranchId: string | null;
  onClose: () => void;
  onSaved?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const OVERRIDE_MODE_OPTIONS: Array<{
  value: SecguardRepoOverrideMode;
  label: string;
  desc: string;
}> = [
  {
    value: 'PLATFORM_OVERWRITE',
    label: '平台配置覆盖写入 (推荐)',
    desc: '调度器写入 .codeagent/secguard-clang/secguard.toml 并设置 SECGUARD_CONFIG 环境变量确保生效',
  },
  {
    value: 'FALLBACK_IF_MISSING',
    label: '仓库缺失时兜底注入',
    desc: '若仓库自带 .codeagent/secguard.toml 或 secguard-clang/secguard.toml 则保留原仓文件，否则写入本配置',
  },
  {
    value: 'DISABLED',
    label: '仅使用仓库原生/用户基线',
    desc: '不注入仓库级文件，交由 secguard 按原生顺序读取仓库自带配置或 ~/.codeagent/secguard.toml',
  },
];

export function SecguardTomlEditorModal({
  open,
  repoBranchId,
  onClose,
  onSaved,
  onNotify,
}: Props) {
  const [bundle, setBundle] = useState<SecguardRepoTomlBundle | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);

  const [overrideMode, setOverrideMode] = useState<SecguardRepoOverrideMode>('PLATFORM_OVERWRITE');
  const [structured, setStructured] = useState<SecguardTomlStructured>(() =>
    createDefaultUserTomlStructured(),
  );
  const [rawToml, setRawToml] = useState('');
  const [syntaxValid, setSyntaxValid] = useState(true);
  const [syntaxErrors, setSyntaxErrors] = useState<string[]>([]);

  const onCloseRef = useRef(onClose);
  const onNotifyRef = useRef(onNotify);
  onCloseRef.current = onClose;
  onNotifyRef.current = onNotify;

  useEffect(() => {
    if (!open || !repoBranchId) return;
    let cancelled = false;
    setLoading(true);
    api
      .getRepoSecguardToml(repoBranchId)
      .then((res) => {
        if (cancelled) return;
        setBundle(res);
        setOverrideMode(res.repo_config.override_mode);
        setStructured(res.repo_config.structured);
        setRawToml(
          res.repo_config.raw_toml ||
            serializeSecguardToml(res.repo_config.structured, {
              scopeType: 'REPO',
              scopeLabel: `${res.repo.repo_name} (${res.repo.branch})`,
            }),
        );
        setSyntaxValid(true);
        setSyntaxErrors([]);
      })
      .catch((err) => {
        if (!cancelled) {
          onNotifyRef.current(
            err instanceof Error ? err.message : '加载仓库 secguard.toml 失败',
            true,
          );
          onCloseRef.current();
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, repoBranchId]);

  if (!open || !repoBranchId) return null;

  const handleSave = async () => {
    if (!bundle) return;
    if (!syntaxValid) {
      onNotify(`无法保存：${syntaxErrors[0] || 'TOML 语法校验未通过'}`, true);
      return;
    }
    const watermarkErr = validateTomlWatermarks(
      structured.scan.memory_high_watermark_mb,
      structured.scan.memory_low_watermark_mb,
    );
    if (watermarkErr) {
      onNotify(`无法保存：${watermarkErr}`, true);
      return;
    }
    setSaving(true);
    try {
      const updated = await api.saveRepoSecguardToml(repoBranchId, {
        override_mode: overrideMode,
        raw_toml: rawToml,
        structured,
      });
      setBundle(updated);
      setOverrideMode(updated.repo_config.override_mode);
      setStructured(updated.repo_config.structured);
      setRawToml(updated.repo_config.raw_toml);
      onNotify(
        `已保存仓库「${updated.repo.repo_name}」的 .codeagent/secguard-clang/secguard.toml`,
      );
      onSaved?.();
      onClose();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存仓库 secguard.toml 失败', true);
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    if (!bundle) return;
    setResetting(true);
    try {
      const updated = await api.resetRepoSecguardToml(repoBranchId);
      setBundle(updated);
      setOverrideMode(updated.repo_config.override_mode);
      setStructured(updated.repo_config.structured);
      setRawToml(updated.repo_config.raw_toml);
      setSyntaxValid(true);
      setSyntaxErrors([]);
      onNotify(`已清除仓库「${updated.repo.repo_name}」的定制覆盖，恢复默认继承策略`);
      onSaved?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '重置失败', true);
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-white border border-slate-200 rounded-lg max-w-5xl w-full max-h-[92vh] flex flex-col shadow-xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 flex items-start justify-between gap-4 bg-slate-50/70">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold text-slate-900">
                仓库级插件配置：{bundle?.repo.repo_name || '加载中...'}
              </h3>
              {bundle && (
                <span className="font-mono text-xs text-slate-500">
                  {bundle.repo.version_code} · {bundle.repo.branch}
                </span>
              )}
              {bundle?.repo_config.customized && (
                <span className="text-[11px] font-medium text-[#C9372C]">已托管定制</span>
              )}
            </div>
            <div className="text-xs text-slate-500 mt-1 font-mono">
              目标路径：{bundle?.target_path || '.codeagent/secguard-clang/secguard.toml'}
              {bundle?.repo.dev_owner ? ` · 研发责任人: ${bundle.repo.dev_owner}` : ''}
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md hover:bg-slate-200/60"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 overflow-y-auto flex-1 space-y-4">
          {loading || !bundle ? (
            <div className="py-16 text-center text-xs text-slate-500">
              正在读取仓库级 secguard.toml 与用户级基线合并结果...
            </div>
          ) : (
            <>
              {!bundle.can_edit && (
                <div className="px-3.5 py-2.5 rounded-md border border-slate-200 bg-slate-50 text-xs text-slate-700 flex items-center gap-2">
                  <Lock className="w-4 h-4 text-[#C9372C] shrink-0" />
                  <span>
                    当前账号仅具备只读查看权限；仅平台管理员、安全工程师或该仓库责任人可修改此配置。
                  </span>
                </div>
              )}

              {/* Injection Policy Selector */}
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50/50 space-y-2">
                <div className="text-xs font-semibold text-slate-900">
                  容器调度注入策略 (SSH / Agent 扫描启动时如何处理仓库级 secguard.toml)
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                  {OVERRIDE_MODE_OPTIONS.map((opt) => {
                    const active = overrideMode === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={!bundle.can_edit}
                        onClick={() => setOverrideMode(opt.value)}
                        className={`text-left p-2.5 rounded-md border transition-colors disabled:opacity-60 ${
                          active
                            ? 'border-[#C9372C] bg-white shadow-xs'
                            : 'border-slate-200 bg-white/70 hover:bg-white'
                        }`}
                      >
                        <div className="text-xs font-semibold text-slate-900">{opt.label}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                          {opt.desc}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <SecguardTomlEditorPane
                scopeType="REPO"
                scopeLabel={`${bundle.repo.repo_name} (${bundle.repo.branch})`}
                targetPath={bundle.target_path}
                structured={structured}
                rawToml={rawToml}
                readOnly={!bundle.can_edit}
                baselineStructured={bundle.effective_user_config.structured}
                mergedPreview={{
                  effective_toml: bundle.merged_preview.effective_toml,
                  overridden_keys: bundle.merged_preview.overridden_keys,
                }}
                onChange={(next) => {
                  setStructured(next.structured);
                  setRawToml(next.rawToml);
                  setSyntaxValid(next.syntaxValid);
                  setSyntaxErrors(next.syntaxErrors);
                }}
                onNotify={onNotify}
              />
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
          <div className="text-[11px] text-slate-500">
            {bundle?.repo_config.customized
              ? `上次更新: ${bundle.repo_config.updated_by} (${bundle.repo_config.updated_at.slice(0, 16).replace('T', ' ')})`
              : '当前尚未保存仓库定制配置，展示按子系统推断的推荐初始模板'}
          </div>

          <div className="flex items-center gap-2">
            {bundle?.can_edit && bundle.repo_config.customized && (
              <button
                type="button"
                disabled={resetting || saving}
                onClick={() => void handleReset()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-200 rounded-md bg-white hover:bg-slate-50 disabled:opacity-50"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>{resetting ? '重置中...' : '清除定制覆盖'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-200 rounded-md bg-white hover:bg-slate-50"
            >
              关闭
            </button>
            {bundle?.can_edit && (
              <button
                type="button"
                disabled={saving || !syntaxValid}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md disabled:opacity-50"
              >
                <Save className="w-3.5 h-3.5" />
                <span>{saving ? '保存中...' : '保存仓库配置'}</span>
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
