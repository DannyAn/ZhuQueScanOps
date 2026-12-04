export interface PlatformAboutInfo {
  brandName: string;
  cnPositioning: string;
  enSubtitle: string;
  engineAttribution: string;
  version: string;
  commitSha: string;
  buildTime: string;
  mode: string;
  supportOwner: string;
  supportEmail: string;
  supportChannel: string;
  supportNotice: string;
}

export const PLATFORM_ABOUT: PlatformAboutInfo = {
  brandName: '朱雀 ScanOps',
  cnPositioning: '代码安全扫描与治理平台',
  enSubtitle: 'AI Coding Agent Security Scanning & Governance',
  engineAttribution: '朱雀灵码 · secguard-clang',
  version: typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : '1.0.0',
  commitSha: typeof __APP_COMMIT__ !== 'undefined' ? __APP_COMMIT__ : 'local',
  buildTime: typeof __BUILD_TIME__ !== 'undefined' ? __BUILD_TIME__ : '',
  mode: import.meta.env.MODE || 'production',
  supportOwner:
    import.meta.env.VITE_SUPPORT_OWNER || '朱雀 ScanOps 平台维护团队',
  supportEmail:
    import.meta.env.VITE_SUPPORT_EMAIL || 'scanops-support@internal.corp',
  supportChannel:
    import.meta.env.VITE_SUPPORT_CHANNEL ||
    '企业内部 IM「朱雀 ScanOps 安全治理支持群」',
  supportNotice:
    import.meta.env.VITE_SUPPORT_NOTICE ||
    '如遇仓库接入、误报规则调优、DTS 联动或账号权限问题，请附带右侧版本号截图或一键复制环境信息联系维护人。',
};
