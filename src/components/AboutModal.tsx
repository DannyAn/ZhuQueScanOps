import { Check, Copy, Mail, MessageSquare, UserCheck, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { PLATFORM_ABOUT } from '../config/about';
import { ZhuqueMark } from './ZhuqueMark';

interface AboutModalProps {
  open: boolean;
  onClose: () => void;
  currentPath: string;
  selectedVersion?: string;
}

function formatBuildTime(iso: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function AboutModal({
  open,
  onClose,
  currentPath,
  selectedVersion,
}: AboutModalProps) {
  const [copiedField, setCopiedField] = useState<'email' | 'diag' | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const copyText = async (text: string, field: 'email' | 'diag') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 2200);
    } catch {
      // Clipboard API unavailable in restricted context; ignore silently
    }
  };

  const diagnosticSummary = [
    `平台名称: ${PLATFORM_ABOUT.brandName} (${PLATFORM_ABOUT.cnPositioning})`,
    `前端版本: v${PLATFORM_ABOUT.version} (${PLATFORM_ABOUT.commitSha})`,
    `构建时间: ${formatBuildTime(PLATFORM_ABOUT.buildTime)}`,
    `运行模式: ${PLATFORM_ABOUT.mode}`,
    `当前页面: ${currentPath}`,
    `基线筛选: ${selectedVersion || '全部版本基线'}`,
    `浏览器: ${navigator.userAgent}`,
  ].join('\n');

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 px-4 py-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="about-modal-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl bg-white border border-slate-200 rounded-lg shadow-xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Enterprise Deep-Navy Header */}
        <div className="bg-[#0F172A] text-white px-6 py-5 border-b border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-center gap-3.5 min-w-0">
            <ZhuqueMark className="w-10 h-10 shrink-0" />
            <div className="min-w-0">
              <div className="flex items-center gap-2.5 flex-wrap">
                <h2
                  id="about-modal-title"
                  className="text-base font-semibold tracking-tight text-white"
                >
                  {PLATFORM_ABOUT.brandName}
                </h2>
                <span className="px-2 py-0.5 text-[11px] font-mono font-semibold bg-[#C9372C] text-white rounded">
                  v{PLATFORM_ABOUT.version}
                </span>
              </div>
              <p className="text-xs text-slate-300 mt-0.5">
                {PLATFORM_ABOUT.cnPositioning}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {PLATFORM_ABOUT.enSubtitle}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="关闭关于弹窗"
            className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded-md transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body: Contact & Frontend Version Info */}
        <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Left: Contact Maintainer */}
          <section className="border border-slate-200 rounded-md p-4 bg-slate-50/60 flex flex-col justify-between gap-4">
            <div>
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                联系维护与技术支持
              </h3>
              <p className="text-xs text-slate-600 leading-relaxed mt-2">
                {PLATFORM_ABOUT.supportNotice}
              </p>

              <dl className="mt-4 space-y-3 text-xs">
                <div className="flex items-start gap-2.5">
                  <UserCheck className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                  <div className="min-w-0">
                    <dt className="text-[11px] text-slate-500">平台负责人 / 维护团队</dt>
                    <dd className="font-medium text-slate-900 mt-0.5">
                      {PLATFORM_ABOUT.supportOwner}
                    </dd>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <Mail className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <dt className="text-[11px] text-slate-500">联系邮箱</dt>
                    <dd className="mt-0.5 flex items-center gap-2 flex-wrap">
                      <a
                        href={`mailto:${PLATFORM_ABOUT.supportEmail}?subject=${encodeURIComponent(
                          `[${PLATFORM_ABOUT.brandName} v${PLATFORM_ABOUT.version}] 问题反馈与咨询`,
                        )}`}
                        className="font-mono text-xs text-[#C9372C] hover:underline break-all"
                      >
                        {PLATFORM_ABOUT.supportEmail}
                      </a>
                      <button
                        type="button"
                        onClick={() => copyText(PLATFORM_ABOUT.supportEmail, 'email')}
                        className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[11px] text-slate-600 hover:text-slate-900 border border-slate-200 bg-white rounded"
                      >
                        {copiedField === 'email' ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-600" />
                            <span>已复制</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>复制</span>
                          </>
                        )}
                      </button>
                    </dd>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <MessageSquare className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                  <div className="min-w-0">
                    <dt className="text-[11px] text-slate-500">沟通与反馈渠道</dt>
                    <dd className="text-slate-800 mt-0.5 leading-relaxed">
                      {PLATFORM_ABOUT.supportChannel}
                    </dd>
                  </div>
                </div>
              </dl>
            </div>
          </section>

          {/* Right: Frontend Version & Build Identity */}
          <section className="border border-slate-200 rounded-md p-4 bg-white flex flex-col justify-between gap-4">
            <div>
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                前端版本与构建信息
              </h3>

              <dl className="mt-3 divide-y divide-slate-100 text-xs">
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">前端版本</dt>
                  <dd className="font-mono font-semibold text-slate-900">
                    v{PLATFORM_ABOUT.version}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">构建 Commit</dt>
                  <dd className="font-mono text-slate-800">{PLATFORM_ABOUT.commitSha}</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">构建时间</dt>
                  <dd className="font-mono text-slate-800">
                    {formatBuildTime(PLATFORM_ABOUT.buildTime)}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">运行模式</dt>
                  <dd className="font-mono text-slate-800">{PLATFORM_ABOUT.mode}</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">分析引擎归属</dt>
                  <dd className="font-mono text-slate-800">
                    {PLATFORM_ABOUT.engineAttribution}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-3">
                  <dt className="text-slate-500">当前页面路径</dt>
                  <dd className="font-mono text-slate-700 truncate max-w-[180px]">
                    {currentPath}
                  </dd>
                </div>
              </dl>
            </div>

            <button
              type="button"
              onClick={() => copyText(diagnosticSummary, 'diag')}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-800 rounded-md transition-colors"
            >
              {copiedField === 'diag' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" />
                  <span>已复制版本与环境信息</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5 text-slate-600" />
                  <span>复制版本与环境信息（用于反馈问题）</span>
                </>
              )}
            </button>
          </section>
        </div>

        {/* Footer */}
        <div className="px-6 py-3 bg-slate-50 border-t border-slate-200 flex items-center justify-between gap-4 text-xs text-slate-500">
          <span>
            {PLATFORM_ABOUT.brandName} · {PLATFORM_ABOUT.engineAttribution}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 text-white rounded-md transition-colors"
          >
            关闭
          </button>
        </div>
      </div>
    </div>
  );
}
