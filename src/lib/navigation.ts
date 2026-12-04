export type PrimaryNavId =
  | 'overview'
  | 'assets'
  | 'scanning'
  | 'defects'
  | 'rules'
  | 'settings';

export type SecondaryNavId =
  | 'summary'
  | 'repos'
  | 'inherit'
  | 'onboarding'
  | 'versions'
  | 'scan-tasks'
  | 'scan-schedules'
  | 'results'
  | 'sarif'
  | 'triage'
  | 'dts'
  | 'closure'
  | 'false-positives'
  | 'effectiveness'
  | 'secguard-config'
  | 'credentials'
  | 'compute-pool'
  | 'dts-config'
  | 'access-control'
  | 'audit-logs';

export interface SecondaryNavItem {
  id: SecondaryNavId;
  label: string;
  description: string;
  path: string;
}

export interface PrimaryNavItem {
  id: PrimaryNavId;
  label: string;
  defaultSecondary: SecondaryNavId;
  children: SecondaryNavItem[];
}

export const NAVIGATION_TREE: PrimaryNavItem[] = [
  {
    id: 'overview',
    label: '总览',
    defaultSecondary: 'summary',
    children: [
      {
        id: 'summary',
        label: '治理总览',
        description: '跨版本安全扫描收敛态势、待研判风险与近期调度活动汇总',
        path: '/overview',
      },
    ],
  },
  {
    id: 'assets',
    label: '资产管理',
    defaultSecondary: 'repos',
    children: [
      {
        id: 'repos',
        label: '仓库资产',
        description: '管理代码仓库分支台账、研发/安全责任人、DTS 默认指派与凭证绑定',
        path: '/assets/repos',
      },
      {
        id: 'inherit',
        label: '继承版本',
        description: '基于已有版本批量继承仓库资产配置与凭证引用，快速初始化新版本分支台账',
        path: '/assets/inherit',
      },
      {
        id: 'onboarding',
        label: '仓库接入',
        description: '通过 YAML / CSV 模板批量导入初始化代码仓库与分支版本映射',
        path: '/assets/onboarding',
      },
    ],
  },
  {
    id: 'scanning',
    label: '扫描治理',
    defaultSecondary: 'versions',
    children: [
      {
        id: 'versions',
        label: '版本治理',
        description: '按发布版本对比仓库分支检出、未确认、误报继承与 DTS 提单矩阵',
        path: '/scanning/versions',
      },
      {
        id: 'scan-tasks',
        label: '扫描任务',
        description: '统一管理手工、批量及定期 AI Agent 扫描任务队列、子任务进度与执行适配器状态',
        path: '/scanning/tasks',
      },
      {
        id: 'scan-schedules',
        label: '扫描计划',
        description: '配置单仓库或全版本定期扫描计划、执行时段、时区及任务防重排队策略',
        path: '/scanning/schedules',
      },
      {
        id: 'results',
        label: '扫描结果',
        description: '查看 secguard-clang 调度执行、CI 推送与 Git 预检跳过流水记录',
        path: '/scanning/results',
      },
      {
        id: 'sarif',
        label: 'SARIF 接入与预检',
        description: '上传或模拟 CI 推送 SARIF 验证误报继承，执行 Git 变更预检调度',
        path: '/scanning/sarif',
      },
    ],
  },
  {
    id: 'defects',
    label: '缺陷管理',
    defaultSecondary: 'triage',
    children: [
      {
        id: 'triage',
        label: '问题研判',
        description: '审查源码上下文与 Agent 推理轨迹，确认真实漏洞或标记误报继承',
        path: '/defects/triage',
      },
      {
        id: 'dts',
        label: 'DTS 问题单',
        description: '跟踪已提交至 DTS 缺陷系统的安全问题单、指派人及处理状态',
        path: '/defects/dts',
      },
      {
        id: 'closure',
        label: '缺陷闭环',
        description: '追踪真实漏洞提单覆盖率、未闭环缺陷队列与修复收敛验证',
        path: '/defects/closure',
      },
    ],
  },
  {
    id: 'rules',
    label: 'Skills 治理',
    defaultSecondary: 'effectiveness',
    children: [
      {
        id: 'effectiveness',
        label: 'Skill 目录与策略',
        description:
          '管理 secguard-clang 29 个独立 skills/<id>/SKILL.md 契约、sgre 前置过滤与逐 Skill 研判补丁生成',
        path: '/skills/catalog',
      },
      {
        id: 'false-positives',
        label: '误报归因与记忆',
        description:
          '分析人工研判误报归因分类，沉淀 FP 指纹记忆台账反哺 sgre 过滤剪枝与 SKILL.md 负样本排除',
        path: '/skills/memory',
      },
      {
        id: 'secguard-config',
        label: '插件配置 (TOML)',
        description:
          '统一治理用户级 (~/.codeagent/secguard.toml) 与仓库级 (.codeagent/secguard-clang/secguard.toml) 扫描配置，并在容器调度时自动生效',
        path: '/skills/config',
      },
    ],
  },
  {
    id: 'settings',
    label: '系统设置',
    defaultSecondary: 'credentials',
    children: [
      {
        id: 'credentials',
        label: '凭证管理',
        description: '管理代码仓库访问 Token 与 CI 推送凭证（服务端加密存储与脱敏）',
        path: '/settings/credentials',
      },
      {
        id: 'compute-pool',
        label: '算力资源池',
        description: '统一管理 AI Agent 算力账号（员工独立/团队共享/全局默认调试）与仓库配额分配',
        path: '/settings/compute-pool',
      },
      {
        id: 'dts-config',
        label: 'DTS 集成配置',
        description: '配置企业 DTS 缺陷系统接口地址、默认项目模块与自动提单策略',
        path: '/settings/dts',
      },
      {
        id: 'access-control',
        label: '授权管理',
        description: '企业员工统一身份映射、平台角色授权与仓库责任人动态执行权限治理',
        path: '/settings/access',
      },
      {
        id: 'audit-logs',
        label: '操作日志',
        description: '只读审计平台关键配置变更、扫描调度、凭证操作与缺陷研判流水（仅审计员/管理员可查阅）',
        path: '/settings/audit-logs',
      },
    ],
  },
];

export interface RouteState {
  primary: PrimaryNavId;
  secondary: SecondaryNavId;
}

export function findRouteBySecondary(secondaryId: SecondaryNavId): RouteState {
  for (const group of NAVIGATION_TREE) {
    if (group.children.some((c) => c.id === secondaryId)) {
      return { primary: group.id, secondary: secondaryId };
    }
  }
  return { primary: 'overview', secondary: 'summary' };
}

export function parseRouteFromPath(pathname: string): RouteState {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  if (normalized === '/' || normalized === '/overview') {
    return { primary: 'overview', secondary: 'summary' };
  }
  const legacyAliases: Record<string, RouteState> = {
    '/rules': { primary: 'rules', secondary: 'effectiveness' },
    '/rules/effectiveness': { primary: 'rules', secondary: 'effectiveness' },
    '/rules/false-positives': { primary: 'rules', secondary: 'false-positives' },
    '/rules/evolution': { primary: 'rules', secondary: 'effectiveness' },
    '/skills': { primary: 'rules', secondary: 'effectiveness' },
    '/skills/evolution': { primary: 'rules', secondary: 'effectiveness' },
  };
  if (legacyAliases[normalized]) {
    return legacyAliases[normalized];
  }
  for (const group of NAVIGATION_TREE) {
    for (const child of group.children) {
      if (child.path === normalized) {
        return { primary: group.id, secondary: child.id };
      }
    }
    if (`/${group.id}` === normalized) {
      return { primary: group.id, secondary: group.defaultSecondary };
    }
  }
  return { primary: 'overview', secondary: 'summary' };
}

export function getPathForRoute(secondaryId: SecondaryNavId): string {
  for (const group of NAVIGATION_TREE) {
    const found = group.children.find((c) => c.id === secondaryId);
    if (found) return found.path;
  }
  return '/overview';
}
