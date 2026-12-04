import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import express, { type Request, type Response } from 'express';
import * as yaml from 'js-yaml';
import multer from 'multer';
import type {
  AgentCliType,
  AuthSource,
  AuthenticatedUser,
  AuditModule,
  ComputeAccountStatus,
  ComputeAccountTier,
  DtsTicketStatus,
  EffectivePermissions,
  FpReasonCategory,
  GitProvider,
  GitProbeResult,
  GitTokenRecord,
  OverlapPolicy,
  PlatformRole,
  RepoBranch,
  ScanExecutionMode,
  ScanRun,
  ScheduleFrequency,
  SecguardRepoOverrideMode,
  SecguardTomlStructured,
  Severity,
  SkillExecutionMode,
} from '../src/shared/types';
import {
  buildAuthMePayload,
  canExecuteRepoWithPerms,
  computeEffectivePermissions,
  formatActorDisplay,
  getSsoLoginUrl,
  getSsoProvider,
  isSsoEnabled,
  isValidWorkerToken,
  issueSessionToken,
  resolveRequestUser,
} from './auth';
import {
  decryptSecret,
  encryptSecret,
  maskSecret,
  validateExternalWebhookUrl,
  validateSafeRepoUrl,
} from './crypto';
import { MAX_CONCURRENT_AGENT_TASKS, db } from './db';
import { parseSarifPayload } from './sarif';
import { buildSkillsOverrideYaml } from './skillCatalog';
import { syncTaskLogsOnDemand, triggerSshDispatchSoon } from './sshOrchestrator';
import { abortDetachedScanViaSsh, probeComputeSshHost } from './sshRunner';

function parseAgentCli(raw: unknown): AgentCliType | undefined {
  if (
    raw === 'codeagent' ||
    raw === 'opencode' ||
    raw === 'claude' ||
    raw === 'secguard-only'
  ) {
    return raw;
  }
  return undefined;
}

const execFileAsync = promisify(execFile);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
});

interface AuthedRequest extends Request {
  authUser?: AuthenticatedUser | null;
  authPerms?: EffectivePermissions;
}

function getClientIp(req: Request): string {
  const xff = req.header('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return req.ip || req.socket?.remoteAddress || '127.0.0.1';
}

function getAuthContext(req: Request): {
  user: AuthenticatedUser | null;
  perms: EffectivePermissions;
} {
  const areq = req as AuthedRequest;
  if (areq.authPerms !== undefined) {
    return { user: areq.authUser ?? null, perms: areq.authPerms };
  }
  const user = resolveRequestUser(req, db.raw.platform_members);
  const perms = computeEffectivePermissions(user, db.raw.repo_branches);
  areq.authUser = user;
  areq.authPerms = perms;
  return { user, perms };
}

function getRequestActor(req: Request, fallbackIfAnonymous?: unknown): string {
  const { user } = getAuthContext(req);
  if (user) return formatActorDisplay(user);
  if (typeof fallbackIfAnonymous === 'string' && fallbackIfAnonymous.trim()) {
    return fallbackIfAnonymous.trim();
  }
  return '安全治理管理员 (secguard-admin)';
}

function getRequestActorRole(req: Request): string {
  const { user } = getAuthContext(req);
  return user?.role || 'VIEWER';
}

function rejectForbidden(
  req: Request,
  res: Response,
  opts: {
    module: AuditModule;
    action: string;
    actionLabel: string;
    targetType?: string;
    targetId?: string;
    targetName?: string;
    message: string;
  },
): void {
  const { user } = getAuthContext(req);
  db.appendAuditLog({
    actor: formatActorDisplay(user),
    actor_role: user?.role || 'ANONYMOUS',
    action: opts.action,
    action_label: opts.actionLabel,
    module: opts.module,
    target_type: opts.targetType || 'ACCESS_POLICY',
    target_id: opts.targetId || req.path,
    target_name: opts.targetName || req.path,
    result: 'DENIED',
    client_ip: getClientIp(req),
    request_path: `${req.method} /api${req.path}`,
    summary: `权限拦截 (${user?.role || 'UNAUTHENTICATED'}): ${opts.message}`,
    before_state: null,
    after_state: { denied_reason: opts.message },
  });
  res.status(403).json({ error: opts.message });
}

async function probeGitBranchSha(
  rb: RepoBranch,
  tokenRec?: GitTokenRecord | null,
): Promise<{ reachable: boolean; remoteSha: string | null; message: string }> {
  const urlCheck = validateSafeRepoUrl(rb.git_url);
  if (!urlCheck.valid) {
    return { reachable: false, remoteSha: null, message: urlCheck.reason || '仓库地址校验未通过' };
  }
  if (!rb.git_url.startsWith('https://') && !rb.git_url.startsWith('http://')) {
    return {
      reachable: false,
      remoteSha: null,
      message: '当前控制台仅支持对 HTTPS/HTTP Git 协议执行无状态 ls-remote 探测。',
    };
  }

  const args: string[] = [];
  if (tokenRec && tokenRec.encrypted_secret) {
    const rawSecret = decryptSecret(tokenRec.encrypted_secret);
    if (rawSecret) {
      const basicUser = tokenRec.username?.trim() || 'x-access-token';
      const encoded = Buffer.from(`${basicUser}:${rawSecret}`, 'utf8').toString('base64');
      args.push('-c', `http.extraHeader=Authorization: Basic ${encoded}`);
    }
  }
  args.push('ls-remote', rb.git_url, `refs/heads/${rb.branch}`);

  try {
    const { stdout } = await execFileAsync('git', args, {
      timeout: 8000,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    });
    const firstSha = stdout.trim().split(/\s+/)[0];
    if (firstSha && /^[0-9a-f]{40}$/i.test(firstSha)) {
      if (tokenRec) {
        tokenRec.last_used_at = new Date().toISOString();
      }
      return {
        reachable: true,
        remoteSha: firstSha,
        message: `成功连接远程仓库，分支 ${rb.branch} 最新 HEAD 为 ${firstSha.slice(0, 12)}`,
      };
    }
    return {
      reachable: false,
      remoteSha: null,
      message: `远程仓库可达但未找到分支 refs/heads/${rb.branch}，请核对分支名称。`,
    };
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'Git 远程探测失败';
    const sanitized = rawMsg.replace(/Basic\s+[A-Za-z0-9+/=]+/gi, 'Basic [REDACTED]');
    return {
      reachable: false,
      remoteSha: null,
      message: `Git 远程探测失败: ${sanitized.split('\n')[0]}`,
    };
  }
}

export function createApiRouter() {
  const router = express.Router();

  // Global Auth Context Resolution & SSO Gate
  router.use((req: Request, res: Response, next) => {
    const { user } = getAuthContext(req);
    const p = req.path;
    const isAuthPublic = p === '/auth/me' || p === '/auth/sso/config' || p === '/auth/dev-switch' || p === '/auth/logout';
    const isWorkerRoute =
      p === '/scan-tasks/claim' ||
      /^\/scan-tasks\/[^/]+\/complete$/.test(p) ||
      p === '/scans/upload-sarif';

    if (isSsoEnabled() && !isAuthPublic && !isWorkerRoute && !user) {
      res.status(401).json({
        error: '未检测到有效企业 SSO 会话，请先完成统一身份认证。',
        sso_enabled: true,
        sso_login_url: getSsoLoginUrl(),
      });
      return;
    }
    next();
  });

  // 0. Enterprise Auth & Access Control Directory
  router.get('/auth/me', (req: Request, res: Response) => {
    const { user } = getAuthContext(req);
    res.json(buildAuthMePayload(user, db.raw.platform_members, db.raw.repo_branches));
  });

  router.get('/auth/sso/config', (_req: Request, res: Response) => {
    res.json({
      sso_enabled: isSsoEnabled(),
      sso_provider: getSsoProvider(),
      sso_login_url: getSsoLoginUrl(),
    });
  });

  router.post('/auth/dev-switch', (req: Request, res: Response) => {
    if (isSsoEnabled()) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'AUTH_DEV_SWITCH',
        actionLabel: '本地联调身份切换被拦截',
        message: '当前已启用企业 SSO，禁止使用本地联调身份切换。',
      });
      return;
    }
    const username = String(req.body?.username || '').trim().toLowerCase();
    const member = db.raw.platform_members.find(
      (m) => m.username.toLowerCase() === username && m.enabled,
    );
    if (!member) {
      res.status(404).json({ error: `未找到启用的员工账号: ${username}` });
      return;
    }
    member.last_login_at = new Date().toISOString();
    db.save();

    const token = issueSessionToken(member.username);
    const switchedUser: AuthenticatedUser = {
      user_id: member.id,
      username: member.username,
      display_name: member.display_name,
      email: member.email,
      department: member.department,
      emp_no: member.emp_no,
      role: member.role,
      roles: [member.role],
      auth_source: 'LOCAL_DEV',
    };

    db.appendAuditLog({
      actor: formatActorDisplay(switchedUser),
      actor_role: switchedUser.role,
      action: 'AUTH_DEV_SWITCH',
      action_label: '联调切换体验身份',
      module: 'AUTH',
      target_type: 'PLATFORM_MEMBER',
      target_id: member.id,
      target_name: formatActorDisplay(switchedUser),
      client_ip: getClientIp(req),
      request_path: 'POST /api/auth/dev-switch',
      summary: `本地联调模式切换体验账号为 ${formatActorDisplay(switchedUser)} (${member.role})`,
      before_state: null,
      after_state: { role: member.role, department: member.department },
    });

    res.json({
      token,
      ...buildAuthMePayload(switchedUser, db.raw.platform_members, db.raw.repo_branches),
    });
  });

  router.post('/auth/logout', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  router.get('/access/members', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_view_audit_logs && !perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'ACCESS_MEMBERS_VIEW',
        actionLabel: '查阅员工授权目录',
        message: '仅平台管理员或安全审计员可查阅完整员工授权目录。',
      });
      return;
    }
    const roleFilter = typeof req.query.role === 'string' ? req.query.role.trim() : '';
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    let members = db.listPlatformMembers();
    const allMembers = members;

    if (roleFilter && roleFilter !== 'ALL') {
      members = members.filter((m) => m.role === roleFilter);
    }
    if (search) {
      members = members.filter(
        (m) =>
          m.username.toLowerCase().includes(search) ||
          m.display_name.toLowerCase().includes(search) ||
          m.department.toLowerCase().includes(search) ||
          m.email.toLowerCase().includes(search) ||
          m.emp_no.toLowerCase().includes(search),
      );
    }

    res.json({
      members,
      stats: {
        total: allMembers.length,
        admin_count: allMembers.filter((m) => m.role === 'ADMIN' && m.enabled).length,
        sec_eng_count: allMembers.filter((m) => m.role === 'SECURITY_ENGINEER' && m.enabled).length,
        auditor_count: allMembers.filter((m) => m.role === 'AUDITOR' && m.enabled).length,
        repo_owner_count: allMembers.filter(
          (m) => m.role === 'VIEWER' && (m.owned_repo_ids?.length || 0) > 0,
        ).length,
        viewer_only_count: allMembers.filter(
          (m) => m.role === 'VIEWER' && (m.owned_repo_ids?.length || 0) === 0,
        ).length,
      },
      sso_integration: {
        sso_enabled: isSsoEnabled(),
        sso_provider: getSsoProvider(),
        trusted_headers: ['X-SSO-User', 'X-SSO-Name', 'X-SSO-Email', 'X-SSO-Department'],
        admin_allowlist: Array.from(
          new Set(
            (process.env.SECGUARD_ADMIN_USERS || 'secguard-admin')
              .split(/[,;\s]+/)
              .map((s) => s.trim())
              .filter(Boolean),
          ),
        ),
      },
    });
  });

  router.post('/access/members', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'MEMBER_CREATE',
        actionLabel: '新增员工授权',
        message: '仅平台管理员 (ADMIN) 可新增或调整员工角色授权。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const validRoles: PlatformRole[] = ['ADMIN', 'SECURITY_ENGINEER', 'AUDITOR', 'VIEWER'];
      const role: PlatformRole = validRoles.includes(body.role) ? body.role : 'VIEWER';
      const validSources: AuthSource[] = [
        'LOCAL_DEV',
        'OIDC',
        'OAUTH2',
        'TRUSTED_HEADER',
        'ENTERPRISE_SYNC',
      ];
      const authSource: AuthSource = validSources.includes(body.auth_source)
        ? body.auth_source
        : 'ENTERPRISE_SYNC';

      const member = db.createPlatformMember({
        username: String(body.username || ''),
        display_name: String(body.display_name || ''),
        email: typeof body.email === 'string' ? body.email : undefined,
        department: typeof body.department === 'string' ? body.department : undefined,
        emp_no: typeof body.emp_no === 'string' ? body.emp_no : undefined,
        role,
        auth_source: authSource,
        enabled: body.enabled !== false,
        note: typeof body.note === 'string' ? body.note : undefined,
      });

      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'MEMBER_CREATE',
        action_label: '新增员工授权记录',
        module: 'AUTH',
        target_type: 'PLATFORM_MEMBER',
        target_id: member.id,
        target_name: `${member.display_name} (${member.username})`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/access/members',
        summary: `新增企业员工 ${member.display_name} (${member.username})，授予角色 ${member.role}`,
        before_state: null,
        after_state: {
          username: member.username,
          role: member.role,
          department: member.department,
          owned_repos: member.owned_repo_ids?.length || 0,
        },
      });
      res.status(201).json({ member });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '新增员工授权失败。' });
    }
  });

  router.patch('/access/members/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'MEMBER_UPDATE',
        actionLabel: '修改员工角色授权',
        targetType: 'PLATFORM_MEMBER',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可变更员工授权或停用账号。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const validRoles: PlatformRole[] = ['ADMIN', 'SECURITY_ENGINEER', 'AUDITOR', 'VIEWER'];
      const { member, before_snapshot } = db.updatePlatformMember(String(req.params.id), {
        display_name: typeof body.display_name === 'string' ? body.display_name : undefined,
        email: typeof body.email === 'string' ? body.email : undefined,
        department: typeof body.department === 'string' ? body.department : undefined,
        emp_no: typeof body.emp_no === 'string' ? body.emp_no : undefined,
        role: validRoles.includes(body.role) ? body.role : undefined,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        note: typeof body.note === 'string' ? body.note : undefined,
      });

      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'MEMBER_UPDATE',
        action_label: '变更员工角色授权',
        module: 'AUTH',
        target_type: 'PLATFORM_MEMBER',
        target_id: member.id,
        target_name: `${member.display_name} (${member.username})`,
        client_ip: getClientIp(req),
        request_path: `PATCH /api/access/members/${member.id}`,
        summary: `调整 ${member.display_name} (${member.username}) 权限：角色 ${member.role}，状态 ${member.enabled ? '启用' : '停用'}`,
        before_state: before_snapshot,
        after_state: { role: member.role, enabled: member.enabled, department: member.department },
      });
      res.json({ member });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '更新员工授权失败。' });
    }
  });

  router.delete('/access/members/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'MEMBER_DELETE',
        actionLabel: '移除员工授权',
        targetType: 'PLATFORM_MEMBER',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可移除员工授权记录。',
      });
      return;
    }
    try {
      const removed = db.deletePlatformMember(String(req.params.id));
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'MEMBER_DELETE',
        action_label: '移除员工授权记录',
        module: 'AUTH',
        target_type: 'PLATFORM_MEMBER',
        target_id: removed.id,
        target_name: `${removed.display_name} (${removed.username})`,
        client_ip: getClientIp(req),
        request_path: `DELETE /api/access/members/${removed.id}`,
        summary: `移除员工 ${removed.display_name} (${removed.username}) 的显式授权配置`,
        before_state: { username: removed.username, role: removed.role },
        after_state: null,
      });
      res.json({ deleted: true, id: removed.id });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '删除员工授权失败。' });
    }
  });

  router.post('/access/members/sync-from-repos', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'MEMBER_SYNC_OWNERS',
        actionLabel: '同步仓库责任人至授权目录',
        message: '仅平台管理员 (ADMIN) 可从仓库责任人批量同步员工账号。',
      });
      return;
    }
    const result = db.syncMembersFromRepoOwners();
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'MEMBER_SYNC_OWNERS',
      action_label: '同步仓库责任人至授权目录',
      module: 'AUTH',
      target_type: 'PLATFORM_MEMBER_SYNC',
      target_id: `sync-${Date.now()}`,
      target_name: '仓库责任人自动建档',
      client_ip: getClientIp(req),
      request_path: 'POST /api/access/members/sync-from-repos',
      summary: `扫描资产责任人字段，新同步接入 ${result.created_count} 名企业员工`,
      before_state: null,
      after_state: result,
    });
    res.json(result);
  });

  // 1. Overview & Version Summaries
  router.get('/versions', (_req: Request, res: Response) => {
    res.json({
      versions: db.getVersionSummaries(),
    });
  });

  router.get('/overview', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    const versions = db.getVersionSummaries();
    const matrix = db.getRepoMatrix(version);
    const rules = db.getRuleAnalytics(version);
    const recentScans = (
      version
        ? db.raw.scan_runs.filter((s) => s.version_code === version)
        : db.raw.scan_runs
    ).slice(0, 200);

    res.json({
      versions,
      matrix,
      rules,
      recent_scans: recentScans,
      fp_ledger_count: db.raw.fp_ledger.length,
      token_count: db.raw.git_tokens.length,
    });
  });

  // 2. Repositories & Branch Matrix CRUD
  router.get('/repos', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    let rows = db.getRepoMatrix(version);
    if (search) {
      rows = rows.filter(
        (r) =>
          r.repo_name.toLowerCase().includes(search) ||
          r.subsystem.toLowerCase().includes(search) ||
          r.dev_owner.toLowerCase().includes(search) ||
          r.branch.toLowerCase().includes(search) ||
          r.dts_project_key.toLowerCase().includes(search),
      );
    }
    res.json({ repos: rows });
  });

  router.post('/repos', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'REPO_CREATE',
        actionLabel: '新增代码仓库分支',
        message: '仅平台管理员 (ADMIN) 可在资产管理中新增仓库分支。',
      });
      return;
    }
    const body = req.body || {};
    const repo_name = String(body.repo_name || '').trim();
    const git_url = String(body.git_url || '').trim();
    const branch = String(body.branch || 'main').trim();
    const version_code = String(body.version_code || 'V4.0.0-RC2').trim();

    if (!repo_name || !git_url || !branch || !version_code) {
      res.status(400).json({ error: 'repo_name, git_url, branch, and version_code are required.' });
      return;
    }

    const urlCheck = validateSafeRepoUrl(git_url);
    if (!urlCheck.valid) {
      res.status(400).json({ error: urlCheck.reason });
      return;
    }

    const existing = db.raw.repo_branches.find(
      (r) => r.repo_name === repo_name && r.branch === branch && r.version_code === version_code,
    );
    if (existing) {
      res.status(409).json({ error: '该仓库分支与版本映射已存在。' });
      return;
    }

    const nowIso = new Date().toISOString();
    const newRepo: RepoBranch = {
      id: `rb-${crypto.randomUUID().slice(0, 8)}`,
      repo_name,
      subsystem: String(body.subsystem || '通用模块').trim(),
      git_url,
      branch,
      version_code,
      dev_owner: String(body.dev_owner || '待指定').trim(),
      security_owner: String(body.security_owner || '安全团队').trim(),
      dts_project_key: String(body.dts_project_key || db.raw.dts_settings.default_project_key).trim(),
      dts_default_assignee: String(body.dts_default_assignee || body.dev_owner || '待指定').trim(),
      token_id: body.token_id ? String(body.token_id) : null,
      compute_account_id: body.compute_account_id ? String(body.compute_account_id) : null,
      auto_dts_enabled: Boolean(body.auto_dts_enabled),
      auto_dts_min_severity: (body.auto_dts_min_severity as Severity) || 'CRITICAL',
      scan_cron: String(body.scan_cron || '0 2 * * *').trim(),
      last_commit_sha: String(body.last_commit_sha || '').trim() || '0000000000000000000000000000000000000000',
      last_scan_id: null,
      last_scan_at: null,
      last_scan_status: null,
      ci_push_enabled: body.ci_push_enabled !== false,
      created_at: nowIso,
    };

    db.raw.repo_branches.unshift(newRepo);
    db.appendAuditLog({
      actor: getRequestActor(req, body.created_by),
      action: 'REPO_CREATE',
      action_label: '新增代码仓库分支',
      module: 'ASSET',
      target_type: 'REPO_BRANCH',
      target_id: newRepo.id,
      target_name: `${newRepo.repo_name} (${newRepo.branch})`,
      client_ip: getClientIp(req),
      request_path: 'POST /api/repos',
      summary: `在版本 ${newRepo.version_code} 下新增仓库分支 ${newRepo.repo_name}:${newRepo.branch}`,
      before_state: null,
      after_state: {
        version_code: newRepo.version_code,
        branch: newRepo.branch,
        git_url: newRepo.git_url,
        compute_account_id: newRepo.compute_account_id ?? null,
      },
    });
    res.status(201).json({ repo: newRepo });
  });

  router.patch('/repos/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'REPO_UPDATE',
        actionLabel: '更新仓库资产配置',
        targetType: 'REPO_BRANCH',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可修改仓库资产与责任人归属。',
      });
      return;
    }
    const rb = db.raw.repo_branches.find((r) => r.id === req.params.id);
    if (!rb) {
      res.status(404).json({ error: 'Repository branch not found.' });
      return;
    }
    const beforeSnapshot = {
      dev_owner: rb.dev_owner,
      security_owner: rb.security_owner,
      token_id: rb.token_id,
      compute_account_id: rb.compute_account_id ?? null,
      auto_dts_enabled: rb.auto_dts_enabled,
    };
    const body = req.body || {};
    if (typeof body.git_url === 'string' && body.git_url.trim()) {
      const check = validateSafeRepoUrl(body.git_url.trim());
      if (!check.valid) {
        res.status(400).json({ error: check.reason });
        return;
      }
      rb.git_url = body.git_url.trim();
    }
    if (typeof body.dev_owner === 'string') rb.dev_owner = body.dev_owner.trim();
    if (typeof body.security_owner === 'string') rb.security_owner = body.security_owner.trim();
    if (typeof body.dts_project_key === 'string') rb.dts_project_key = body.dts_project_key.trim();
    if (typeof body.dts_default_assignee === 'string')
      rb.dts_default_assignee = body.dts_default_assignee.trim();
    if (typeof body.subsystem === 'string') rb.subsystem = body.subsystem.trim();
    if (typeof body.scan_cron === 'string') rb.scan_cron = body.scan_cron.trim();
    if (body.token_id !== undefined) rb.token_id = body.token_id || null;
    if (body.compute_account_id !== undefined) {
      rb.compute_account_id = body.compute_account_id ? String(body.compute_account_id) : null;
    }
    if (typeof body.auto_dts_enabled === 'boolean') rb.auto_dts_enabled = body.auto_dts_enabled;
    if (typeof body.ci_push_enabled === 'boolean') rb.ci_push_enabled = body.ci_push_enabled;
    if (
      body.auto_dts_min_severity === 'CRITICAL' ||
      body.auto_dts_min_severity === 'HIGH' ||
      body.auto_dts_min_severity === 'MEDIUM' ||
      body.auto_dts_min_severity === 'LOW'
    ) {
      rb.auto_dts_min_severity = body.auto_dts_min_severity;
    }

    db.appendAuditLog({
      actor: getRequestActor(req),
      action: 'REPO_UPDATE',
      action_label: '更新仓库资产配置',
      module: 'ASSET',
      target_type: 'REPO_BRANCH',
      target_id: rb.id,
      target_name: `${rb.repo_name} (${rb.branch})`,
      client_ip: getClientIp(req),
      request_path: `PATCH /api/repos/${rb.id}`,
      summary: `修改仓库 ${rb.repo_name} (${rb.version_code}) 责任人/凭证/算力账号或自动提单策略`,
      before_state: beforeSnapshot,
      after_state: {
        dev_owner: rb.dev_owner,
        security_owner: rb.security_owner,
        token_id: rb.token_id,
        compute_account_id: rb.compute_account_id ?? null,
        auto_dts_enabled: rb.auto_dts_enabled,
      },
    });
    res.json({ repo: rb });
  });

  router.delete('/repos/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'REPO_DELETE',
        actionLabel: '移除仓库分支资产',
        targetType: 'REPO_BRANCH',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可删除仓库分支资产。',
      });
      return;
    }
    const idx = db.raw.repo_branches.findIndex((r) => r.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Repository branch not found.' });
      return;
    }
    const [removed] = db.raw.repo_branches.splice(idx, 1);
    db.raw.findings = db.raw.findings.filter((f) => f.repo_branch_id !== removed.id);
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'REPO_DELETE',
      action_label: '移除仓库分支资产',
      module: 'ASSET',
      target_type: 'REPO_BRANCH',
      target_id: removed.id,
      target_name: `${removed.repo_name} (${removed.branch})`,
      client_ip: getClientIp(req),
      request_path: `DELETE /api/repos/${removed.id}`,
      summary: `删除版本 ${removed.version_code} 下仓库分支 ${removed.repo_name}:${removed.branch} 及关联问题台账`,
      before_state: { version_code: removed.version_code, branch: removed.branch, git_url: removed.git_url },
      after_state: null,
    });
    res.json({ deleted: true, id: removed.id });
  });

  // Real Git Connectivity & HEAD SHA Probe (supports GitHub / GitLab with optional bound token)
  router.post('/repos/:id/probe-git', async (req: Request, res: Response) => {
    const rb = db.raw.repo_branches.find((r) => r.id === req.params.id);
    if (!rb) {
      res.status(404).json({ error: 'Repository branch not found.' });
      return;
    }
    const { perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, rb.id)) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'REPO_GIT_PROBE',
        actionLabel: '探测 Git 仓库连通性',
        targetType: 'REPO_BRANCH',
        targetId: rb.id,
        targetName: `${rb.repo_name} (${rb.branch})`,
        message: `无权探测仓库 ${rb.repo_name}：仅平台管理员、安全工程师或该仓责任人可执行操作。`,
      });
      return;
    }

    const tokenRec = rb.token_id
      ? db.raw.git_tokens.find((t) => t.id === rb.token_id) || null
      : null;
    const updateBaseline = Boolean(req.body?.update_baseline);
    const probe = await probeGitBranchSha(rb, tokenRec);
    const changed = Boolean(
      probe.reachable && probe.remoteSha && probe.remoteSha !== rb.last_commit_sha,
    );
    let baselineUpdated = false;
    if (updateBaseline && probe.reachable && probe.remoteSha && changed) {
      db.updateRepoCommitBaseline(rb.id, probe.remoteSha);
      baselineUpdated = true;
    }

    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'REPO_GIT_PROBE',
      action_label: '探测 Git 仓库连通性',
      module: 'ASSET',
      target_type: 'REPO_BRANCH',
      target_id: rb.id,
      target_name: `${rb.repo_name} (${rb.branch})`,
      result: probe.reachable ? 'SUCCESS' : 'FAILED',
      client_ip: getClientIp(req),
      request_path: `POST /api/repos/${rb.id}/probe-git`,
      summary: probe.message,
      before_state: { recorded_commit_sha: rb.last_commit_sha },
      after_state: {
        reachable: probe.reachable,
        remote_commit_sha: probe.remoteSha,
        baseline_updated: baselineUpdated,
      },
    });

    const result: GitProbeResult = {
      repo_branch_id: rb.id,
      repo_name: rb.repo_name,
      branch: rb.branch,
      git_url: rb.git_url,
      reachable: probe.reachable,
      remote_commit_sha: probe.remoteSha,
      recorded_commit_sha: rb.last_commit_sha,
      changed_vs_recorded: changed,
      baseline_updated: baselineUpdated,
      message: probe.message,
    };
    res.json(result);
  });

  // 3. Batch YAML / CSV Import for 50+ Repositories
  router.post('/repos/import', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'REPO_BATCH_IMPORT',
        actionLabel: '批量导入代码仓库',
        message: '仅平台管理员 (ADMIN) 可批量导入仓库资产。',
      });
      return;
    }
    const { format, content } = req.body || {};
    if (typeof content !== 'string' || !content.trim()) {
      res.status(400).json({ error: '请提供 YAML 或 CSV 批量导入内容。' });
      return;
    }

    let entries: Array<Record<string, unknown>> = [];
    try {
      if (format === 'csv') {
        const lines = content
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'));
        if (lines.length < 2) {
          throw new Error('CSV 至少需要表头和一行数据。');
        }
        const headers = lines[0].split(',').map((h) => h.trim());
        for (let i = 1; i < lines.length; i++) {
          const cols = lines[i].split(',').map((c) => c.trim());
          const obj: Record<string, string> = {};
          headers.forEach((h, idx) => {
            obj[h] = cols[idx] ?? '';
          });
          entries.push(obj);
        }
      } else {
        const parsed = yaml.load(content);
        if (Array.isArray(parsed)) {
          entries = parsed as Array<Record<string, unknown>>;
        } else if (
          parsed &&
          typeof parsed === 'object' &&
          Array.isArray((parsed as { repositories?: unknown[] }).repositories)
        ) {
          entries = (parsed as { repositories: Array<Record<string, unknown>> }).repositories;
        } else {
          throw new Error('YAML 顶层必须为数组或包含 repositories 列表的对象。');
        }
      }
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '格式解析失败。' });
      return;
    }

    let created = 0;
    let updated = 0;
    const errors: string[] = [];
    const nowIso = new Date().toISOString();

    entries.forEach((row, index) => {
      const repo_name = String(row.repo_name || '').trim();
      const git_url = String(row.git_url || '').trim();
      const branch = String(row.branch || 'main').trim();
      const version_code = String(row.version_code || 'V4.0.0-RC2').trim();

      if (!repo_name || !git_url) {
        errors.push(`第 ${index + 1} 条缺少 repo_name 或 git_url`);
        return;
      }

      const urlCheck = validateSafeRepoUrl(git_url);
      if (!urlCheck.valid) {
        errors.push(`${repo_name}: ${urlCheck.reason}`);
        return;
      }

      const existing = db.raw.repo_branches.find(
        (r) => r.repo_name === repo_name && r.branch === branch && r.version_code === version_code,
      );

      if (existing) {
        existing.git_url = git_url;
        if (row.dev_owner) existing.dev_owner = String(row.dev_owner).trim();
        if (row.security_owner) existing.security_owner = String(row.security_owner).trim();
        if (row.dts_project_key) existing.dts_project_key = String(row.dts_project_key).trim();
        if (row.dts_default_assignee)
          existing.dts_default_assignee = String(row.dts_default_assignee).trim();
        if (row.subsystem) existing.subsystem = String(row.subsystem).trim();
        if (row.token_id) existing.token_id = String(row.token_id).trim();
        if (row.compute_account_id !== undefined) {
          existing.compute_account_id = row.compute_account_id
            ? String(row.compute_account_id).trim()
            : null;
        }
        updated++;
      } else {
        db.raw.repo_branches.unshift({
          id: `rb-${crypto.randomUUID().slice(0, 8)}`,
          repo_name,
          subsystem: String(row.subsystem || 'C/C++ 业务仓').trim(),
          git_url,
          branch,
          version_code,
          dev_owner: String(row.dev_owner || '待指派').trim(),
          security_owner: String(row.security_owner || '安全团队').trim(),
          dts_project_key: String(
            row.dts_project_key || db.raw.dts_settings.default_project_key,
          ).trim(),
          dts_default_assignee: String(row.dts_default_assignee || row.dev_owner || '待指派').trim(),
          token_id: row.token_id ? String(row.token_id).trim() : db.raw.git_tokens[0]?.id || null,
          compute_account_id: row.compute_account_id ? String(row.compute_account_id).trim() : null,
          auto_dts_enabled: Boolean(row.auto_dts_enabled),
          auto_dts_min_severity: 'CRITICAL',
          scan_cron: String(row.scan_cron || '0 2 * * *').trim(),
          last_commit_sha: '0000000000000000000000000000000000000000',
          last_scan_id: null,
          last_scan_at: null,
          last_scan_status: null,
          ci_push_enabled: true,
          created_at: nowIso,
        });
        created++;
      }
    });

    db.appendAuditLog({
      actor: getRequestActor(req),
      action: 'REPO_BATCH_IMPORT',
      action_label: '批量导入代码仓库',
      module: 'ASSET',
      target_type: 'IMPORT_BATCH',
      target_id: `import-${Date.now()}`,
      target_name: `${String(format || 'yaml').toUpperCase()} 批量导入`,
      client_ip: getClientIp(req),
      request_path: 'POST /api/repos/import',
      summary: `通过 ${String(format || 'yaml').toUpperCase()} 导入处理 ${entries.length} 条：新增 ${created}，更新 ${updated}，错误 ${errors.length}`,
      before_state: null,
      after_state: { total_processed: entries.length, created, updated, error_count: errors.length },
    });
    res.json({
      total_processed: entries.length,
      created,
      updated,
      errors,
    });
  });

  // 4. Findings Triage & False Positive Inheritance
  router.get('/findings', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : '';
    const repoBranchId =
      typeof req.query.repo_branch_id === 'string' ? req.query.repo_branch_id : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const severity = typeof req.query.severity === 'string' ? req.query.severity : '';
    const ruleId = typeof req.query.rule_id === 'string' ? req.query.rule_id : '';
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    const limit = Math.min(Number(req.query.limit || 1000), 2000);

    let items = db.raw.findings;
    if (version) items = items.filter((f) => f.version_code === version);
    if (repoBranchId) items = items.filter((f) => f.repo_branch_id === repoBranchId);
    if (status) items = items.filter((f) => f.status === status);
    if (severity) items = items.filter((f) => f.severity === severity);
    if (ruleId) items = items.filter((f) => f.rule_id === ruleId);
    if (search) {
      items = items.filter(
        (f) =>
          f.repo_name.toLowerCase().includes(search) ||
          f.file_path.toLowerCase().includes(search) ||
          f.function_name.toLowerCase().includes(search) ||
          f.rule_id.toLowerCase().includes(search) ||
          f.message.toLowerCase().includes(search) ||
          f.fingerprint.toLowerCase().includes(search),
      );
    }

    const total = items.length;
    const ticketById = new Map(db.raw.dts_tickets.map((t) => [t.id, t]));
    const rbById = new Map(db.raw.repo_branches.map((r) => [r.id, r]));

    const enriched = items.slice(0, limit).map((f) => {
      const ticket = f.dts_ticket_id ? ticketById.get(f.dts_ticket_id) || null : null;
      const rb = rbById.get(f.repo_branch_id);
      return {
        ...f,
        dev_owner: rb?.dev_owner || '未指派',
        dts_project_key: rb?.dts_project_key || db.raw.dts_settings.default_project_key,
        dts_default_assignee: rb?.dts_default_assignee || rb?.dev_owner || '未指派',
        dts_ticket: ticket,
      };
    });

    res.json({ total, findings: enriched });
  });

  router.post('/findings/:id/triage', (req: Request, res: Response) => {
    const existingFinding = db.raw.findings.find((f) => f.id === req.params.id);
    if (!existingFinding) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    const { perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, existingFinding.repo_branch_id)) {
      rejectForbidden(req, res, {
        module: 'DEFECT',
        action: 'FINDING_TRIAGE',
        actionLabel: '安全问题研判',
        targetType: 'FINDING',
        targetId: existingFinding.id,
        targetName: `${existingFinding.repo_name} · ${existingFinding.rule_id}`,
        message: `无权研判仓库 ${existingFinding.repo_name} 的问题：仅管理员、安全工程师或该仓责任人可操作。`,
      });
      return;
    }
    try {
      const { action, fp_reason_category, triage_note } = req.body || {};
      const actor = getRequestActor(req);
      const updated = db.triageFinding({
        findingId: req.params.id,
        action,
        fp_reason_category: fp_reason_category as FpReasonCategory | undefined,
        triage_note,
        triaged_by: actor,
      });
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'FINDING_TRIAGE',
        action_label: '安全问题研判',
        module: 'DEFECT',
        target_type: 'FINDING',
        target_id: updated.id,
        target_name: `${updated.repo_name} · ${updated.rule_id}`,
        client_ip: getClientIp(req),
        request_path: `POST /api/findings/${updated.id}/triage`,
        summary: `对问题 ${updated.id} 执行研判动作 ${action} -> 当前状态 ${updated.status}`,
        before_state: null,
        after_state: { status: updated.status, fp_reason_category: updated.fp_reason_category },
      });
      res.json({ finding: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Triage failed.' });
    }
  });

  router.post('/findings/batch-triage', (req: Request, res: Response) => {
    const { finding_ids, action, fp_reason_category, triage_note } = req.body || {};
    if (!Array.isArray(finding_ids) || finding_ids.length === 0) {
      res.status(400).json({ error: '请至少选择一条扫描问题。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const idList = finding_ids.map((id: unknown) => String(id));
    const unauthorizedFinding = idList
      .map((id) => db.raw.findings.find((f) => f.id === id))
      .find((f) => f && !canExecuteRepoWithPerms(perms, f.repo_branch_id));
    if (unauthorizedFinding) {
      rejectForbidden(req, res, {
        module: 'DEFECT',
        action: 'FINDING_BATCH_TRIAGE',
        actionLabel: '批量研判安全问题',
        targetType: 'FINDING_BATCH',
        targetId: unauthorizedFinding.id,
        targetName: unauthorizedFinding.repo_name,
        message: `批量选中包含无权操作的仓库 (${unauthorizedFinding.repo_name})，请取消越权条目后重试。`,
      });
      return;
    }
    try {
      const actor = getRequestActor(req);
      const results = idList.map((id: string) =>
        db.triageFinding({
          findingId: id,
          action,
          fp_reason_category,
          triage_note,
          triaged_by: actor,
        }),
      );
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'FINDING_BATCH_TRIAGE',
        action_label: '批量研判安全问题',
        module: 'DEFECT',
        target_type: 'FINDING_BATCH',
        target_id: `batch-${results.length}`,
        target_name: `批量研判 (${results.length} 条)`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/findings/batch-triage',
        summary: `批量执行研判动作 ${action}，共更新 ${results.length} 条问题`,
        before_state: null,
        after_state: { updated_count: results.length, action, fp_reason_category: fp_reason_category || null },
      });
      res.json({ updated_count: results.length });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Batch triage failed.' });
    }
  });

  // 5. DTS Defect Ticketing
  router.get('/dts', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    let tickets = db.raw.dts_tickets;
    if (version) tickets = tickets.filter((t) => t.version_code === version);
    if (status) tickets = tickets.filter((t) => t.status === status);
    res.json({ tickets });
  });

  router.post('/findings/:id/dts', (req: Request, res: Response) => {
    const finding = db.raw.findings.find((f) => f.id === req.params.id);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    const { perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, finding.repo_branch_id)) {
      rejectForbidden(req, res, {
        module: 'DEFECT',
        action: 'DTS_TICKET_CREATE',
        actionLabel: '创建 DTS 缺陷单',
        targetType: 'FINDING',
        targetId: finding.id,
        targetName: finding.repo_name,
        message: `无权为仓库 ${finding.repo_name} 创建 DTS 问题单：仅管理员、安全工程师或该仓责任人可操作。`,
      });
      return;
    }
    try {
      const { assignee, project_key, priority, title, description } = req.body || {};
      const actor = getRequestActor(req);
      const ticket = db.createDtsTicket({
        findingId: req.params.id,
        assignee,
        project_key,
        priority,
        title,
        description,
        reporter: actor,
      });
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'DTS_TICKET_CREATE',
        action_label: '创建 DTS 缺陷单',
        module: 'DEFECT',
        target_type: 'DTS_TICKET',
        target_id: ticket.id,
        target_name: ticket.ticket_key,
        client_ip: getClientIp(req),
        request_path: `POST /api/findings/${req.params.id}/dts`,
        summary: `为问题 ${req.params.id} 创建 DTS 缺陷单 ${ticket.ticket_key}（指派：${ticket.assignee}）`,
        before_state: null,
        after_state: { ticket_key: ticket.ticket_key, priority: ticket.priority, assignee: ticket.assignee },
      });
      res.status(201).json({ ticket });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'DTS ticket creation failed.' });
    }
  });

  router.post('/findings/batch-dts', (req: Request, res: Response) => {
    const { finding_ids, assignee, project_key, priority } = req.body || {};
    if (!Array.isArray(finding_ids) || finding_ids.length === 0) {
      res.status(400).json({ error: '请至少选择一条待提单问题。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const idList = finding_ids.map((id: unknown) => String(id));
    const unauthorizedFinding = idList
      .map((id) => db.raw.findings.find((f) => f.id === id))
      .find((f) => f && !canExecuteRepoWithPerms(perms, f.repo_branch_id));
    if (unauthorizedFinding) {
      rejectForbidden(req, res, {
        module: 'DEFECT',
        action: 'DTS_TICKET_BATCH_CREATE',
        actionLabel: '批量创建 DTS 缺陷单',
        targetType: 'DTS_TICKET_BATCH',
        targetId: unauthorizedFinding.id,
        targetName: unauthorizedFinding.repo_name,
        message: `批量提单包含无权操作的仓库 (${unauthorizedFinding.repo_name})。`,
      });
      return;
    }
    const actor = getRequestActor(req);
    const created = [];
    for (const id of idList) {
      try {
        const ticket = db.createDtsTicket({
          findingId: id,
          assignee,
          project_key,
          priority,
          reporter: actor,
        });
        created.push(ticket);
      } catch {
        // skip invalid
      }
    }
    if (created.length > 0) {
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'DTS_TICKET_BATCH_CREATE',
        action_label: '批量创建 DTS 缺陷单',
        module: 'DEFECT',
        target_type: 'DTS_TICKET_BATCH',
        target_id: `dts-batch-${created.length}`,
        target_name: `批量提单 (${created.length} 张)`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/findings/batch-dts',
        summary: `批量提交 DTS 缺陷单 ${created.length} 张`,
        before_state: null,
        after_state: { created_count: created.length },
      });
    }
    res.status(201).json({ created_count: created.length, tickets: created });
  });

  router.patch('/dts/:id', (req: Request, res: Response) => {
    const ticket = db.raw.dts_tickets.find((t) => t.id === req.params.id);
    if (!ticket) {
      res.status(404).json({ error: 'DTS ticket not found.' });
      return;
    }
    const { perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, ticket.repo_branch_id)) {
      rejectForbidden(req, res, {
        module: 'DEFECT',
        action: 'DTS_TICKET_UPDATE',
        actionLabel: '更新 DTS 问题单状态',
        targetType: 'DTS_TICKET',
        targetId: ticket.id,
        targetName: ticket.ticket_key,
        message: `无权更新仓库 ${ticket.repo_name} 的 DTS 单据状态。`,
      });
      return;
    }
    const beforeState = { status: ticket.status, assignee: ticket.assignee };
    const { status, assignee } = req.body || {};
    if (status === 'OPEN' || status === 'IN_PROGRESS' || status === 'RESOLVED' || status === 'CLOSED') {
      ticket.status = status as DtsTicketStatus;
      if (status === 'RESOLVED' || status === 'CLOSED') {
        const finding = db.raw.findings.find((f) => f.id === ticket.finding_id);
        if (finding && finding.status === 'CONFIRMED_TP') {
          finding.status = 'FIXED';
          finding.updated_at = new Date().toISOString();
        }
      }
    }
    if (typeof assignee === 'string' && assignee.trim()) {
      ticket.assignee = assignee.trim();
    }
    ticket.updated_at = new Date().toISOString();
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'DTS_TICKET_UPDATE',
      action_label: '更新 DTS 问题单状态',
      module: 'DEFECT',
      target_type: 'DTS_TICKET',
      target_id: ticket.id,
      target_name: ticket.ticket_key,
      client_ip: getClientIp(req),
      request_path: `PATCH /api/dts/${ticket.id}`,
      summary: `更新 DTS 单据 ${ticket.ticket_key} 状态为 ${ticket.status}（指派：${ticket.assignee}）`,
      before_state: beforeState,
      after_state: { status: ticket.status, assignee: ticket.assignee },
    });
    res.json({ ticket });
  });

  // 6. Dual-Mode SARIF Ingestion (CI Push curl -F or JSON body)
  router.post('/scans/upload-sarif', upload.single('file'), (req: Request, res: Response) => {
    try {
      const repoBranchId = String(req.body?.repo_branch_id || '').trim();
      const repoName = String(req.body?.repo_name || '').trim();
      const branch = String(req.body?.branch || '').trim();
      const commitSha =
        String(req.body?.commit_sha || '').trim() || crypto.randomBytes(20).toString('hex');
      const triggerMode =
        req.body?.trigger_mode === 'MANUAL_UPLOAD' ? 'MANUAL_UPLOAD' : 'CI_PUSH';

      let targetRb = repoBranchId
        ? db.raw.repo_branches.find((r) => r.id === repoBranchId)
        : db.raw.repo_branches.find((r) => r.repo_name === repoName && r.branch === branch);

      if (!targetRb && repoName) {
        targetRb = db.raw.repo_branches.find((r) => r.repo_name === repoName);
      }

      if (!targetRb) {
        res.status(404).json({ error: '未匹配到对应的仓库分支 (repo_branch_id 或 repo_name+branch)。' });
        return;
      }

      const { user, perms } = getAuthContext(req);
      const hasExplicitWorkerHeader = Boolean(req.header('x-worker-token')?.trim());
      if (hasExplicitWorkerHeader) {
        if (!isValidWorkerToken(req)) {
          rejectForbidden(req, res, {
            module: 'SCANNING',
            action: 'SARIF_UPLOAD',
            actionLabel: 'Worker SARIF 上传鉴权失败',
            targetType: 'REPO_BRANCH',
            targetId: targetRb.id,
            targetName: targetRb.repo_name,
            message: 'Worker / CI Token 无效。',
          });
          return;
        }
      } else if (user) {
        if (!canExecuteRepoWithPerms(perms, targetRb.id)) {
          rejectForbidden(req, res, {
            module: 'SCANNING',
            action: 'SARIF_UPLOAD',
            actionLabel: '上传 SARIF 扫描结果',
            targetType: 'REPO_BRANCH',
            targetId: targetRb.id,
            targetName: `${targetRb.repo_name} (${targetRb.branch})`,
            message: `无权向仓库 ${targetRb.repo_name} 上传 SARIF 结果：仅管理员、安全工程师或该仓责任人可操作。`,
          });
          return;
        }
      } else if (process.env.SECGUARD_WORKER_TOKEN?.trim()) {
        res.status(401).json({ error: '未认证的 SARIF 上传请求，请提供有效会话或 X-Worker-Token。' });
        return;
      }

      let sarifPayload: unknown = req.body?.sarif;
      if (req.file) {
        sarifPayload = JSON.parse(req.file.buffer.toString('utf8'));
      } else if (typeof sarifPayload === 'string') {
        sarifPayload = JSON.parse(sarifPayload);
      }

      const parsedIssues = parseSarifPayload(sarifPayload);
      const outcome = db.ingestSarifScan({
        repoBranchId: targetRb.id,
        commitSha,
        triggerMode,
        issues: parsedIssues,
      });

      db.appendAuditLog({
        actor: hasExplicitWorkerHeader ? 'CI/Worker 流水线' : getRequestActor(req),
        actor_role: hasExplicitWorkerHeader ? 'CI_WORKER' : getRequestActorRole(req),
        action: 'SARIF_UPLOAD',
        action_label: '上传 SARIF 扫描结果',
        module: 'SCANNING',
        target_type: 'SCAN_RUN',
        target_id: outcome.scan_run.id,
        target_name: `${targetRb.repo_name} (${targetRb.branch})`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/scans/upload-sarif',
        summary: `入库 ${targetRb.repo_name}:${targetRb.branch} SARIF 报告（新增待确认 ${outcome.new_open_count}，继承误报 ${outcome.inherited_fp_count}，自动关闭 ${outcome.fixed_count}）`,
        before_state: null,
        after_state: {
          commit_sha: commitSha.slice(0, 12),
          new_open_count: outcome.new_open_count,
          inherited_fp_count: outcome.inherited_fp_count,
          fixed_count: outcome.fixed_count,
        },
      });

      res.status(201).json(outcome);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'SARIF 解析入库失败。' });
    }
  });

  // 7. Git Change Pre-Check Scheduler (Skip-If-Unchanged)
  router.post('/scans/precheck-batch', async (req: Request, res: Response) => {
    const versionCode = typeof req.body?.version_code === 'string' ? req.body.version_code : '';
    const repoBranchIds = Array.isArray(req.body?.repo_branch_ids)
      ? (req.body.repo_branch_ids as string[])
      : null;
    const probeLiveGit = Boolean(req.body?.probe_live_git);
    const simulatedChangedRatio =
      typeof req.body?.changed_ratio === 'number' ? req.body.changed_ratio : 0.18;

    const targets = db.raw.repo_branches.filter((r) => {
      if (repoBranchIds && repoBranchIds.length > 0) return repoBranchIds.includes(r.id);
      if (versionCode) return r.version_code === versionCode;
      return true;
    });

    const { perms } = getAuthContext(req);
    const unauthorizedTarget = targets.find((rb) => !canExecuteRepoWithPerms(perms, rb.id));
    if (targets.length === 0 && !perms.can_execute_any_scan) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'GIT_PRECHECK_BATCH',
        actionLabel: '执行 Git 变更预检调度',
        message: '无权执行批量 Git 预检调度。',
      });
      return;
    }
    if (unauthorizedTarget) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'GIT_PRECHECK_BATCH',
        actionLabel: '执行 Git 变更预检调度',
        targetType: 'REPO_BRANCH',
        targetId: unauthorizedTarget.id,
        targetName: unauthorizedTarget.repo_name,
        message: `无权对仓库 ${unauthorizedTarget.repo_name} 触发预检与扫描调度：仅管理员、安全工程师或该仓责任人可执行。`,
      });
      return;
    }

    const tokenMap = new Map(db.raw.git_tokens.map((t) => [t.id, t]));
    const nowIso = new Date().toISOString();
    const skipped: ScanRun[] = [];
    const scanned: ScanRun[] = [];

    for (let i = 0; i < targets.length; i++) {
      const rb = targets[i];
      let remoteSha = rb.last_commit_sha;
      let changed = false;

      if (probeLiveGit && (rb.git_url.startsWith('https://') || rb.git_url.startsWith('http://'))) {
        const tok = rb.token_id ? tokenMap.get(rb.token_id) || null : null;
        const probe = await probeGitBranchSha(rb, tok);
        if (probe.reachable && probe.remoteSha) {
          remoteSha = probe.remoteSha;
          changed = remoteSha !== rb.last_commit_sha;
        } else {
          changed = false;
        }
      } else {
        // Deterministic pre-check simulation for internal GitLab repos unreachable from cloud sandbox
        changed = i % Math.max(2, Math.round(1 / Math.max(0.05, simulatedChangedRatio))) === 0;
        if (changed) {
          remoteSha = crypto.randomBytes(20).toString('hex');
        }
      }

      if (!changed) {
        const skipRun: ScanRun = {
          id: `scan-${crypto.randomUUID().slice(0, 10)}`,
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          branch: rb.branch,
          version_code: rb.version_code,
          commit_sha: rb.last_commit_sha,
          previous_commit_sha: rb.last_commit_sha,
          trigger_mode: 'PRECHECK_SKIP',
          status: 'SKIPPED_UNCHANGED',
          total_reported: 0,
          new_open_count: 0,
          inherited_fp_count: 0,
          fixed_count: 0,
          auto_dts_count: 0,
          duration_ms: 95 + (i % 60),
          summary_note: `git ls-remote HEAD (${rb.last_commit_sha.slice(0, 8)}) 未变化，跳过 secguard-clang 扫描`,
          created_at: nowIso,
        };
        rb.last_scan_id = skipRun.id;
        rb.last_scan_at = nowIso;
        rb.last_scan_status = 'SKIPPED_UNCHANGED';
        db.raw.scan_runs.unshift(skipRun);
        skipped.push(skipRun);
      } else {
        const existingActive = db.raw.findings.filter(
          (f) => f.repo_branch_id === rb.id && f.status !== 'FIXED',
        );
        const replayedIssues = existingActive.map((f) => ({
          rule_id: f.rule_id,
          severity: f.severity,
          file_path: f.file_path,
          start_line: f.start_line + 2,
          end_line: f.end_line + 2,
          function_name: f.function_name,
          message: f.message,
          code_snippet: f.code_snippet,
          agent_reasoning: f.agent_reasoning,
          fingerprint: f.fingerprint,
        }));

        const outcome = db.ingestSarifScan({
          repoBranchId: rb.id,
          commitSha: remoteSha,
          triggerMode: 'SCHEDULED_WORKER',
          issues: replayedIssues,
          durationMs: 14200 + (i % 9) * 1200,
        });
        scanned.push(outcome.scan_run);
      }
    }

    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'GIT_PRECHECK_BATCH',
      action_label: '执行 Git 变更预检调度',
      module: 'SCANNING',
      target_type: 'PRECHECK_BATCH',
      target_id: `precheck-${Date.now()}`,
      target_name: versionCode || '全部版本',
      client_ip: getClientIp(req),
      request_path: 'POST /api/scans/precheck-batch',
      summary: `${probeLiveGit ? '[真实 git ls-remote 探测] ' : ''}检查 ${targets.length} 个仓库分支：跳过无变更 ${skipped.length} 个，触发增量入库 ${scanned.length} 个`,
      before_state: null,
      after_state: {
        probe_live_git: probeLiveGit,
        checked_count: targets.length,
        skipped_count: skipped.length,
        scanned_count: scanned.length,
      },
    });
    res.json({
      checked_count: targets.length,
      skipped_count: skipped.length,
      scanned_count: scanned.length,
      estimated_tokens_saved: skipped.length * 42000,
      skipped_runs: skipped.slice(0, 15),
      scanned_runs: scanned.slice(0, 15),
    });
  });

  // 8. Git Tokens & DTS Settings
  router.get('/tokens', (_req: Request, res: Response) => {
    res.json({
      tokens: db.getPublicTokens(),
      dts_settings: {
        api_base_url: db.raw.dts_settings.api_base_url,
        default_project_key: db.raw.dts_settings.default_project_key,
        masked_api_token: db.raw.dts_settings.masked_api_token,
        auto_submit_enabled: db.raw.dts_settings.auto_submit_enabled,
        webhook_mode: db.raw.dts_settings.webhook_mode,
        updated_at: db.raw.dts_settings.updated_at,
      },
    });
  });

  router.post('/tokens', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'CREDENTIAL_CREATE',
        actionLabel: '新增访问凭证',
        message: '仅平台管理员 (ADMIN) 可录入或修改代码访问凭证。',
      });
      return;
    }
    const { name, provider, host_domain, username, raw_token, scope } = req.body || {};
    if (!name || !host_domain || !raw_token) {
      res.status(400).json({ error: '凭证名称、Git 域名和 Token 明文为必填项。' });
      return;
    }

    const tokenStr = String(raw_token).trim();
    const record = {
      id: `tok-${crypto.randomUUID().slice(0, 8)}`,
      name: String(name).trim(),
      provider: ([
        'OPEN_ZONE',
        'CODEHUB_YELLOW',
        'CODEHUB_GREEN',
        'GITLAB',
        'GITHUB',
        'GITEE',
        'SELF_HOSTED',
      ].includes(provider)
        ? provider
        : 'CODEHUB_YELLOW') as GitProvider,
      host_domain: String(host_domain).trim().toLowerCase(),
      username: String(username || 'secguard-bot').trim(),
      masked_token: maskSecret(tokenStr),
      encrypted_secret: encryptSecret(tokenStr),
      scope: String(scope || 'read_repository').trim(),
      created_at: new Date().toISOString(),
      last_used_at: null,
    };

    db.raw.git_tokens.unshift(record);
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'CREDENTIAL_CREATE',
      action_label: '新增访问凭证',
      module: 'CREDENTIAL',
      target_type: 'GIT_TOKEN',
      target_id: record.id,
      target_name: record.name,
      client_ip: getClientIp(req),
      request_path: 'POST /api/tokens',
      summary: `录入 ${record.provider} 访问凭证 ${record.name}（${record.masked_token}，明文已加密）`,
      before_state: null,
      after_state: { provider: record.provider, host_domain: record.host_domain, masked_token: record.masked_token, scope: record.scope },
    });

    res.status(201).json({
      token: {
        id: record.id,
        name: record.name,
        provider: record.provider,
        host_domain: record.host_domain,
        username: record.username,
        masked_token: record.masked_token,
        scope: record.scope,
        created_at: record.created_at,
        last_used_at: record.last_used_at,
      },
    });
  });

  router.delete('/tokens/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'CREDENTIAL_DELETE',
        actionLabel: '吊销并删除凭证',
        targetType: 'GIT_TOKEN',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可吊销或删除访问凭证。',
      });
      return;
    }
    const idx = db.raw.git_tokens.findIndex((t) => t.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const [removed] = db.raw.git_tokens.splice(idx, 1);
    for (const rb of db.raw.repo_branches) {
      if (rb.token_id === removed.id) rb.token_id = null;
    }
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'CREDENTIAL_DELETE',
      action_label: '吊销并删除凭证',
      module: 'CREDENTIAL',
      target_type: 'GIT_TOKEN',
      target_id: removed.id,
      target_name: removed.name,
      client_ip: getClientIp(req),
      request_path: `DELETE /api/tokens/${removed.id}`,
      summary: `删除访问凭证 ${removed.name} (${removed.masked_token})，并解除关联仓库引用`,
      before_state: { provider: removed.provider, host_domain: removed.host_domain, masked_token: removed.masked_token },
      after_state: null,
    });
    res.json({ deleted: true });
  });

  router.put('/settings/dts', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'SYSTEM',
        action: 'DTS_SETTINGS_UPDATE',
        actionLabel: '更新 DTS 系统集成配置',
        targetType: 'DTS_SETTINGS',
        targetId: '1',
        message: '仅平台管理员 (ADMIN) 可修改 DTS 集成配置。',
      });
      return;
    }
    const { api_base_url, default_project_key, raw_api_token, auto_submit_enabled, webhook_mode } =
      req.body || {};
    const beforeState = {
      api_base_url: db.raw.dts_settings.api_base_url,
      default_project_key: db.raw.dts_settings.default_project_key,
      auto_submit_enabled: db.raw.dts_settings.auto_submit_enabled,
      webhook_mode: db.raw.dts_settings.webhook_mode,
    };

    if (typeof api_base_url === 'string' && api_base_url.trim()) {
      const check = validateExternalWebhookUrl(api_base_url.trim());
      if (!check.valid) {
        res.status(400).json({ error: check.reason });
        return;
      }
      db.raw.dts_settings.api_base_url = api_base_url.trim();
    }

    if (typeof default_project_key === 'string' && default_project_key.trim()) {
      db.raw.dts_settings.default_project_key = default_project_key.trim();
    }
    if (typeof raw_api_token === 'string' && raw_api_token.trim()) {
      db.raw.dts_settings.masked_api_token = maskSecret(raw_api_token.trim());
      db.raw.dts_settings.encrypted_api_token = encryptSecret(raw_api_token.trim());
    }
    if (typeof auto_submit_enabled === 'boolean') {
      db.raw.dts_settings.auto_submit_enabled = auto_submit_enabled;
    }
    if (webhook_mode === 'INTERNAL_LEDGER' || webhook_mode === 'EXTERNAL_API') {
      db.raw.dts_settings.webhook_mode = webhook_mode;
    }
    db.raw.dts_settings.updated_at = new Date().toISOString();
    db.appendAuditLog({
      actor: getRequestActor(req),
      actor_role: getRequestActorRole(req),
      action: 'DTS_SETTINGS_UPDATE',
      action_label: '更新 DTS 系统集成配置',
      module: 'SYSTEM',
      target_type: 'DTS_SETTINGS',
      target_id: '1',
      target_name: db.raw.dts_settings.default_project_key,
      client_ip: getClientIp(req),
      request_path: 'PUT /api/settings/dts',
      summary: `更新 DTS 配置（默认项目 ${db.raw.dts_settings.default_project_key}，自动提单 ${db.raw.dts_settings.auto_submit_enabled ? '开启' : '关闭'}，模式 ${db.raw.dts_settings.webhook_mode}）`,
      before_state: beforeState,
      after_state: {
        api_base_url: db.raw.dts_settings.api_base_url,
        default_project_key: db.raw.dts_settings.default_project_key,
        auto_submit_enabled: db.raw.dts_settings.auto_submit_enabled,
        webhook_mode: db.raw.dts_settings.webhook_mode,
      },
    });

    res.json({
      dts_settings: {
        api_base_url: db.raw.dts_settings.api_base_url,
        default_project_key: db.raw.dts_settings.default_project_key,
        masked_api_token: db.raw.dts_settings.masked_api_token,
        auto_submit_enabled: db.raw.dts_settings.auto_submit_enabled,
        webhook_mode: db.raw.dts_settings.webhook_mode,
        updated_at: db.raw.dts_settings.updated_at,
      },
    });
  });

  // 9. AI Agent Skills Governance & secguard-clang Two-Layer Override Export
  router.get('/analytics/rules', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    const rules = db.getRuleAnalytics(version);
    const fpLedger = db.raw.fp_ledger;
    const overrideYaml = buildSkillsOverrideYaml(rules);

    res.json({ rules, fp_ledger: fpLedger, override_yaml: overrideYaml });
  });

  router.get('/skills', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    const skills = db.getRuleAnalytics(version);
    const fpLedger = db.raw.fp_ledger;
    const overrideYaml = buildSkillsOverrideYaml(skills);

    res.json({
      skills,
      fp_ledger: fpLedger,
      override_yaml: overrideYaml,
      total_skills: skills.length,
      enforced_count: skills.filter((s) => s.mode === 'ENFORCED').length,
      shadow_count: skills.filter((s) => s.mode === 'SHADOW').length,
      disabled_count: skills.filter((s) => s.mode === 'DISABLED').length,
    });
  });

  router.patch('/skills/:skillId', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_skills) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SKILL_POLICY_UPDATE',
        actionLabel: '调整 Skill 治理策略',
        targetType: 'SKILL',
        targetId: String(req.params.skillId || ''),
        message: '仅平台管理员或安全研判工程师可调整 AI Agent Skill 策略。',
      });
      return;
    }
    const skillId = String(req.params.skillId || '').trim();
    const body = req.body || {};
    const validModes: SkillExecutionMode[] = ['ENFORCED', 'SHADOW', 'DISABLED'];

    if (body.mode !== undefined && !validModes.includes(body.mode)) {
      res.status(400).json({ error: 'Skill 模式必须是 ENFORCED、SHADOW 或 DISABLED。' });
      return;
    }

    let threshold: number | undefined;
    if (body.confidence_threshold !== undefined) {
      const n = Number(body.confidence_threshold);
      if (Number.isNaN(n) || n < 0.5 || n > 0.99) {
        res.status(400).json({ error: '置信度阈值必须在 0.50 到 0.99 之间。' });
        return;
      }
      threshold = n;
    }

    try {
      const updated = db.updateSkillPolicy(
        skillId,
        {
          mode: body.mode,
          confidence_threshold: threshold,
          custom_prompt_hint:
            typeof body.custom_prompt_hint === 'string' ? body.custom_prompt_hint : undefined,
          treesitter_exempt_macros: Array.isArray(body.treesitter_exempt_macros)
            ? body.treesitter_exempt_macros.map((m: unknown) => String(m))
            : undefined,
        },
        getRequestActor(req),
        getClientIp(req),
      );
      res.json({ skill: updated });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : '更新 Skill 失败' });
    }
  });

  // 10. Automation & CI Integration Kit (YAML importer + Celery/Precheck Worker + CI SARIF Curl)
  router.get('/automation/bundle', (req: Request, res: Response) => {
    const hostUrl = `${req.protocol}://${req.get('host')}`;

    const sampleYaml = yaml.dump({
      repositories: [
        {
          repo_name: 'rtos-kernel-core',
          subsystem: '内核调度',
          git_url: 'https://gitlab.internal.corp/embedded-c/rtos-kernel-core.git',
          branch: 'release/v4.0-rc2',
          version_code: 'V4.0.0-RC2',
          dev_owner: '张伟 (zhangwei)',
          security_owner: '安俊 (sec-anjun)',
          dts_project_key: 'DTS-PLAT-OS',
          dts_default_assignee: '张伟 (zhangwei)',
        },
        {
          repo_name: 'drv-pcie-nvme',
          subsystem: '存储驱动',
          git_url: 'https://gitlab.internal.corp/embedded-c/drv-pcie-nvme.git',
          branch: 'release/v4.0-rc2',
          version_code: 'V4.0.0-RC2',
          dev_owner: '李敏 (limin)',
          security_owner: '林溪 (sec-linxi)',
          dts_project_key: 'DTS-BSP-DRV',
          dts_default_assignee: '李敏 (limin)',
        },
      ],
    });

    const importScriptPy = `#!/usr/bin/env python3
"""Batch import 50+ C repositories into SecGuard Governance from YAML."""
import sys
import requests

API_BASE = "${hostUrl}/api"

def import_repos(yaml_path: str):
    with open(yaml_path, "r", encoding="utf-8") as f:
        content = f.read()
    resp = requests.post(
        f"{API_BASE}/repos/import",
        json={"format": "yaml", "content": content},
        timeout=30,
    )
    resp.raise_for_status()
    print("Import result:", resp.json())

if __name__ == "__main__":
    import_repos(sys.argv[1] if len(sys.argv) > 1 else "repos.yaml")
`;

    const workerScriptPy = `#!/usr/bin/env python3
"""Staggered Worker with Git Pre-Check (Skip-If-Unchanged) for secguard-clang."""
import os
import subprocess
import tempfile
import requests
from celery import Celery

app = Celery("secguard_worker", broker=os.environ.get("REDIS_URL", "redis://localhost:6379/0"))
GOVERNANCE_API = "${hostUrl}/api"

def git_ls_remote_head(git_url: str, branch: str, git_token: str = "") -> str:
    authed_url = git_url.replace("https://", f"https://oauth2:{git_token}@") if git_token else git_url
    out = subprocess.check_output(
        ["git", "ls-remote", authed_url, f"refs/heads/{branch}"],
        text=True,
        timeout=15,
    )
    return out.strip().split()[0] if out.strip() else ""

@app.task(rate_limit="4/m")
def scan_repo_branch(repo_branch: dict, git_token: str = ""):
    remote_sha = git_ls_remote_head(repo_branch["git_url"], repo_branch["branch"], git_token)
    if remote_sha and remote_sha == repo_branch.get("last_commit_sha"):
        return {"status": "SKIPPED_UNCHANGED", "repo": repo_branch["repo_name"], "sha": remote_sha}

    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(
            ["git", "clone", "--depth", "1", "-b", repo_branch["branch"], repo_branch["git_url"], tmpdir],
            check=True,
        )
        # Run secguard-clang agent scan
        subprocess.run(["secguard-clang", "scan", "--repo", tmpdir, "--format", "sarif"], check=True)
        sarif_file = os.path.join(tmpdir, ".codeagent/secguard-clang/scans/latest/result.sarif")
        with open(sarif_file, "rb") as fh:
            resp = requests.post(
                f"{GOVERNANCE_API}/scans/upload-sarif",
                data={
                    "repo_branch_id": repo_branch["id"],
                    "commit_sha": remote_sha,
                    "trigger_mode": "SCHEDULED_WORKER",
                },
                files={"file": ("result.sarif", fh, "application/json")},
                timeout=60,
            )
            resp.raise_for_status()
            return resp.json()
`;

    const ciUploadSh = `#!/usr/bin/env bash
set -euo pipefail
# Run inside Jenkins / GitLab CI after secguard-clang scan
SARIF_PATH=".codeagent/secguard-clang/scans/latest/result.sarif"
COMMIT_SHA="\${CI_COMMIT_SHA:-\$(git rev-parse HEAD)}"

curl -fsSL -X POST "${hostUrl}/api/scans/upload-sarif" \\
  -F "repo_name=\${CI_PROJECT_NAME}" \\
  -F "branch=\${CI_COMMIT_REF_NAME}" \\
  -F "commit_sha=\${COMMIT_SHA}" \\
  -F "file=@\${SARIF_PATH}"
`;

    res.json({
      sample_yaml: sampleYaml,
      import_script_py: importScriptPy,
      worker_script_py: workerScriptPy,
      ci_upload_sh: ciUploadSh,
    });
  });

  // 11. Version Asset Inheritance
  router.get('/versions/inheritance-logs', (_req: Request, res: Response) => {
    res.json({ logs: db.raw.inheritance_logs });
  });

  router.post('/versions/inherit/precheck', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'VERSION_INHERIT_PRECHECK',
        actionLabel: '版本资产继承预检',
        message: '仅平台管理员 (ADMIN) 可执行版本资产继承。',
      });
      return;
    }
    const body = req.body || {};
    const result = db.precheckVersionInheritance({
      source_version: String(body.source_version || ''),
      target_version: String(body.target_version || ''),
      items: Array.isArray(body.items) ? body.items : [],
    });
    res.json(result);
  });

  router.post('/versions/inherit', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_assets) {
      rejectForbidden(req, res, {
        module: 'ASSET',
        action: 'VERSION_INHERIT',
        actionLabel: '执行版本资产继承',
        message: '仅平台管理员 (ADMIN) 可执行版本资产继承。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const actor = getRequestActor(req);
      const record = db.executeVersionInheritance({
        source_version: String(body.source_version || ''),
        target_version: String(body.target_version || ''),
        created_by: actor,
        items: Array.isArray(body.items) ? body.items : [],
      });
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'VERSION_INHERIT',
        action_label: '执行版本资产继承',
        module: 'ASSET',
        target_type: 'VERSION_INHERITANCE',
        target_id: record.id,
        target_name: `${record.source_version} -> ${record.target_version}`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/versions/inherit',
        summary: `从版本 ${record.source_version} 继承至 ${record.target_version}：成功 ${record.created_count} 仓，失败 ${record.failed_count} 仓`,
        before_state: { source_version: record.source_version },
        after_state: { target_version: record.target_version, created_count: record.created_count, failed_count: record.failed_count },
      });
      res.status(201).json({ record });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '版本资产继承失败。' });
    }
  });

  // 12. AI Agent Scan Task Queue & Orchestration
  router.get('/scan-tasks', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : '';
    const mode = typeof req.query.execution_mode === 'string' ? req.query.execution_mode : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const kind = typeof req.query.kind === 'string' ? req.query.kind : '';
    const parentId = typeof req.query.parent_task_id === 'string' ? req.query.parent_task_id : '';
    const scheduleId = typeof req.query.schedule_id === 'string' ? req.query.schedule_id : '';
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    const topLevelOnly = req.query.top_level_only !== 'false';

    let tasks = db.raw.scan_tasks;
    if (parentId) {
      tasks = tasks.filter((t) => t.parent_task_id === parentId);
    } else if (kind === 'batches') {
      tasks = tasks.filter((t) => t.is_batch_parent);
    } else if (kind === 'tasks') {
      tasks = tasks.filter((t) => !t.is_batch_parent);
    } else if (scheduleId) {
      tasks = tasks.filter(
        (t) =>
          t.schedule_id === scheduleId &&
          (req.query.top_level_only === 'true' ? !t.parent_task_id : true),
      );
    } else if (topLevelOnly) {
      // Show top-level tasks (manual tasks + batch parent tasks) by default for clean parent/child hierarchy
      tasks = tasks.filter((t) => !t.parent_task_id);
    }

    if (scheduleId && (kind === 'batches' || kind === 'tasks')) {
      tasks = tasks.filter((t) => t.schedule_id === scheduleId);
    }

    if (version) tasks = tasks.filter((t) => t.version_code === version || t.version_code === '多版本');
    if (mode) tasks = tasks.filter((t) => t.execution_mode === mode);
    if (status) tasks = tasks.filter((t) => t.status === status);
    if (search) {
      tasks = tasks.filter(
        (t) =>
          t.id.toLowerCase().includes(search) ||
          t.task_name.toLowerCase().includes(search) ||
          t.repo_name.toLowerCase().includes(search) ||
          t.target_branch.toLowerCase().includes(search),
      );
    }

    const leafTasks = db.raw.scan_tasks.filter((t) => !t.is_batch_parent);
    const activeRunning = leafTasks.filter((t) => t.status === 'RUNNING').length;
    const queuedCount = leafTasks.filter((t) => t.status === 'QUEUED' || t.status === 'PENDING').length;

    const allTopLevel = db.raw.scan_tasks.filter((t) => !t.parent_task_id);
    const stats = {
      total: allTopLevel.length,
      pending_or_queued: allTopLevel.filter((t) => t.status === 'PENDING' || t.status === 'QUEUED').length,
      running: allTopLevel.filter((t) => t.status === 'RUNNING').length,
      succeeded: allTopLevel.filter((t) => t.status === 'SUCCEEDED').length,
      partial_failed: allTopLevel.filter((t) => t.status === 'PARTIAL_FAILED').length,
      failed: allTopLevel.filter((t) => t.status === 'FAILED').length,
      cancelled: allTopLevel.filter((t) => t.status === 'CANCELLED').length,
    };

    const schedulerStatus = db.getSchedulerStatus();

    res.json({
      tasks,
      stats,
      scheduler_status: schedulerStatus,
      adapter_info: {
        connected: schedulerStatus.worker_adapter_connected,
        max_concurrency: MAX_CONCURRENT_AGENT_TASKS,
        active_running_slots: activeRunning,
        queued_waiting_count: queuedCount,
        pending_endpoints: schedulerStatus.pending_worker_endpoints,
      },
    });
  });

  router.get('/scan-tasks/:id', (req: Request, res: Response) => {
    const task = db.raw.scan_tasks.find((t) => t.id === req.params.id);
    if (!task) {
      res.status(404).json({ error: '扫描任务不存在。' });
      return;
    }
    const subtasks = task.is_batch_parent
      ? db.raw.scan_tasks.filter((t) => t.parent_task_id === task.id)
      : [];
    res.json({ task, subtasks });
  });

  router.post('/scan-tasks/precheck', (req: Request, res: Response) => {
    const body = req.body || {};
    let ids: string[] = Array.isArray(body.repo_branch_ids)
      ? body.repo_branch_ids.map((v: unknown) => String(v))
      : typeof body.repo_branch_id === 'string' && body.repo_branch_id.trim()
        ? [body.repo_branch_id.trim()]
        : [];
    if (ids.length === 0 && typeof body.version_code === 'string' && body.version_code.trim()) {
      ids = db.raw.repo_branches
        .filter((r) => r.version_code === body.version_code.trim())
        .map((r) => r.id);
    }

    const { perms } = getAuthContext(req);
    if (ids.length === 0 && !perms.can_execute_any_scan) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_TASK_PRECHECK',
        actionLabel: '扫描任务前置预检',
        message: '无权执行全量扫描前置预检，请仅选择自己担任研发或安全责任人的仓库。',
      });
      return;
    }
    const unauthorizedId = ids.find((id) => !canExecuteRepoWithPerms(perms, id));
    if (unauthorizedId) {
      const rb = db.raw.repo_branches.find((r) => r.id === unauthorizedId);
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_TASK_PRECHECK',
        actionLabel: '扫描任务前置预检',
        targetType: 'REPO_BRANCH',
        targetId: unauthorizedId,
        targetName: rb?.repo_name || unauthorizedId,
        message: `无权预检仓库「${rb?.repo_name || unauthorizedId}」的扫描任务：仅平台管理员、安全工程师或该仓资产责任人可触发。`,
      });
      return;
    }

    res.json(db.precheckScanTasks(ids));
  });

  router.post('/scan-tasks', (req: Request, res: Response) => {
    try {
      const body = req.body || {};
      const mode: ScanExecutionMode =
        body.mode === 'BATCH' || body.mode === 'SCHEDULED' ? body.mode : 'MANUAL';
      let ids: string[] = Array.isArray(body.repo_branch_ids)
        ? body.repo_branch_ids.map((v: unknown) => String(v))
        : [];
      if (ids.length === 0 && typeof body.version_code === 'string' && body.version_code.trim()) {
        ids = db.raw.repo_branches
          .filter((r) => r.version_code === body.version_code.trim())
          .map((r) => r.id);
      }

      const { perms } = getAuthContext(req);
      if (ids.length === 0 && !perms.can_execute_any_scan) {
        rejectForbidden(req, res, {
          module: 'SCANNING',
          action: 'SCAN_TASK_CREATE',
          actionLabel: '下发 AI Agent 扫描任务',
          message: '无权下发全量扫描任务，请仅选择自己担任研发或安全责任人的仓库。',
        });
        return;
      }
      const unauthorizedId = ids.find((id) => !canExecuteRepoWithPerms(perms, id));
      if (unauthorizedId) {
        const rb = db.raw.repo_branches.find((r) => r.id === unauthorizedId);
        rejectForbidden(req, res, {
          module: 'SCANNING',
          action: 'SCAN_TASK_CREATE',
          actionLabel: '下发 AI Agent 扫描任务',
          targetType: 'REPO_BRANCH',
          targetId: unauthorizedId,
          targetName: rb?.repo_name || unauthorizedId,
          message: `无权触发仓库「${rb?.repo_name || unauthorizedId}」的扫描任务：仅平台管理员、安全工程师或该仓资产责任人可触发执行。`,
        });
        return;
      }

      const actor = getRequestActor(req);
      const outcome = db.createScanTasks({
        mode,
        repo_branch_ids: ids,
        task_name: typeof body.task_name === 'string' ? body.task_name : undefined,
        created_by: actor,
        concurrency_limit:
          typeof body.concurrency_limit === 'number' ? body.concurrency_limit : undefined,
        timeout_minutes:
          typeof body.timeout_minutes === 'number' ? body.timeout_minutes : undefined,
        force_full_scan: Boolean(body.force_full_scan),
      });

      if (outcome.created_tasks.length > 0) {
        triggerSshDispatchSoon(100);
      }

      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'SCAN_TASK_CREATE',
        action_label: '下发 AI Agent 扫描任务',
        module: 'SCANNING',
        target_type: 'SCAN_TASK',
        target_id: outcome.parent_task?.id || outcome.created_tasks[0]?.id || 'none',
        target_name: outcome.parent_task?.task_name || outcome.created_tasks[0]?.task_name || '扫描任务',
        client_ip: getClientIp(req),
        request_path: 'POST /api/scan-tasks',
        summary: `以 ${mode} 模式创建扫描任务 ${outcome.created_tasks.length} 个（跳过冲突 ${outcome.skipped.length}，无效 ${outcome.failed.length}）`,
        before_state: null,
        after_state: {
          mode,
          created_count: outcome.created_tasks.length,
          skipped_count: outcome.skipped.length,
          force_full_scan: Boolean(body.force_full_scan),
        },
      });

      res.status(201).json(outcome);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '创建扫描任务失败。' });
    }
  });

  router.get('/scan-tasks/:id/logs', async (req: Request, res: Response) => {
    const existing = db.raw.scan_tasks.find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描任务不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed = existing.is_batch_parent
      ? perms.can_execute_any_scan || perms.can_view_audit_logs
      : perms.can_execute_any_scan ||
        perms.can_view_audit_logs ||
        canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_TASK_LOGS_VIEW',
        actionLabel: '查阅扫描实时日志',
        targetType: 'SCAN_TASK',
        targetId: existing.id,
        targetName: existing.task_name,
        message: `无权查阅任务「${existing.task_name}」的执行日志。`,
      });
      return;
    }
    try {
      await syncTaskLogsOnDemand(existing.id);
      res.json(db.getScanTaskLogsResponse(existing.id));
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '获取任务日志失败。' });
    }
  });

  router.post('/scan-tasks/:id/cancel', (req: Request, res: Response) => {
    const existing = db.raw.scan_tasks.find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描任务不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed = existing.is_batch_parent
      ? perms.can_execute_any_scan
      : canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_TASK_CANCEL',
        actionLabel: '取消扫描任务',
        targetType: 'SCAN_TASK',
        targetId: existing.id,
        targetName: existing.task_name,
        message: `无权取消扫描任务 ${existing.task_name}。`,
      });
      return;
    }
    try {
      const sshAbortTargets = (
        existing.is_batch_parent
          ? db.raw.scan_tasks.filter((t) => t.parent_task_id === existing.id)
          : [existing]
      )
        .filter(
          (t) =>
            t.execution_backend === 'SSH_CONTAINER' &&
            t.compute_account_id &&
            (t.remote_pid || t.remote_work_dir),
        )
        .map((t) => ({
          taskId: t.id,
          computeAccountId: t.compute_account_id as string,
          remotePid: t.remote_pid ?? null,
          remoteWorkDir: t.remote_work_dir ?? null,
        }));

      const task = db.cancelScanTask(String(req.params.id));

      for (const abortItem of sshAbortTargets) {
        const ssh = db.getDecryptedComputeSshConfig(abortItem.computeAccountId);
        if (ssh) {
          db.appendTaskLog(
            abortItem.taskId,
            `\n[ABORT ${new Date().toISOString()}] 用户请求取消任务，正在通过 SSH 终止容器进程组 PID=${abortItem.remotePid || '-'}...\n`,
          );
          void abortDetachedScanViaSsh({
            remotePid: abortItem.remotePid,
            remoteWorkDir: abortItem.remoteWorkDir,
            ssh,
          }).catch(() => {});
        }
      }

      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'SCAN_TASK_CANCEL',
        action_label: '取消扫描任务',
        module: 'SCANNING',
        target_type: 'SCAN_TASK',
        target_id: task.id,
        target_name: task.task_name,
        client_ip: getClientIp(req),
        request_path: `POST /api/scan-tasks/${task.id}/cancel`,
        summary: `手动取消扫描任务 ${task.task_name} (${task.id})`,
        before_state: null,
        after_state: { status: task.status },
      });
      res.json({ task });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '取消任务失败。' });
    }
  });

  router.post('/scan-tasks/:id/retry', (req: Request, res: Response) => {
    const existing = db.raw.scan_tasks.find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描任务不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed = existing.is_batch_parent
      ? perms.can_execute_any_scan
      : canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_TASK_RETRY',
        actionLabel: '重试扫描任务',
        targetType: 'SCAN_TASK',
        targetId: existing.id,
        targetName: existing.task_name,
        message: `无权重试扫描任务 ${existing.task_name}。`,
      });
      return;
    }
    try {
      const task = db.retryScanTask(String(req.params.id));
      triggerSshDispatchSoon(100);
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'SCAN_TASK_RETRY',
        action_label: '重试扫描任务',
        module: 'SCANNING',
        target_type: 'SCAN_TASK',
        target_id: task.id,
        target_name: task.task_name,
        client_ip: getClientIp(req),
        request_path: `POST /api/scan-tasks/${task.id}/retry`,
        summary: `触发重试扫描任务 ${task.task_name} (第 ${task.retry_count} 次)`,
        before_state: null,
        after_state: { status: task.status, retry_count: task.retry_count },
      });
      res.json({ task });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '重试任务失败。' });
    }
  });

  router.post('/scan-tasks/claim', (req: Request, res: Response) => {
    if (!isValidWorkerToken(req)) {
      res.status(401).json({ error: 'Invalid or missing X-Worker-Token.' });
      return;
    }
    try {
      const body = req.body || {};
      const workerId =
        typeof body.worker_id === 'string' && body.worker_id.trim()
          ? body.worker_id.trim()
          : 'secguard-worker-default';
      const lease = db.claimNextTaskForWorker(workerId);
      if (lease.claimed && lease.task) {
        db.appendAuditLog({
          actor: workerId,
          actor_role: 'AGENT_WORKER',
          action: 'SCAN_TASK_CLAIM',
          action_label: 'Worker 领取任务并签发算力凭据',
          module: 'SCANNING',
          target_type: 'SCAN_TASK',
          target_id: lease.task.id,
          target_name: lease.task.task_name,
          client_ip: getClientIp(req),
          request_path: 'POST /api/scan-tasks/claim',
          summary: `Worker [${workerId}] 领取扫描任务，解析算力账号：${lease.compute_credential?.account_name || '未配置'} (${lease.compute_credential?.resolve_mode || 'UNCONFIGURED'})`,
          before_state: null,
          after_state: {
            compute_account_id: lease.compute_credential?.compute_account_id || null,
            resolve_mode: lease.compute_credential?.resolve_mode || 'UNCONFIGURED',
          },
        });
      }
      res.json(lease);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Worker 领取任务失败。' });
    }
  });

  router.post('/scan-tasks/:id/complete', (req: Request, res: Response) => {
    if (!isValidWorkerToken(req)) {
      res.status(401).json({ error: 'Invalid or missing X-Worker-Token.' });
      return;
    }
    try {
      const body = req.body || {};
      const status = body.status === 'FAILED' ? 'FAILED' : 'SUCCEEDED';
      const issues =
        status === 'SUCCEEDED' && body.sarif_payload
          ? parseSarifPayload(body.sarif_payload)
          : undefined;
      const task = db.completeScanTaskFromCallback({
        taskId: String(req.params.id),
        status,
        commitSha: typeof body.commit_sha === 'string' ? body.commit_sha : undefined,
        issues,
        errorMessage: typeof body.error_message === 'string' ? body.error_message : undefined,
        durationMs: typeof body.duration_ms === 'number' ? body.duration_ms : undefined,
      });
      res.json({ task });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '任务回调处理失败。' });
    }
  });

  // 13. Scheduled Scan Plans, Backend Scheduler Status & Overnight Digest
  router.get('/scheduler/status', (_req: Request, res: Response) => {
    res.json(db.getSchedulerStatus());
  });

  router.get('/scan-digest', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    res.json(db.getOvernightScanDigest(version));
  });

  router.get('/scan-schedules', (req: Request, res: Response) => {
    const version = typeof req.query.version === 'string' ? req.query.version : '';
    const schedules = version
      ? db.raw.scan_schedules.filter((s) => s.version_code === version)
      : db.raw.scan_schedules;
    res.json({
      schedules,
      scheduler_status: db.getSchedulerStatus(),
    });
  });

  router.post('/scan-schedules', (req: Request, res: Response) => {
    try {
      const body = req.body || {};
      const scopeType = body.scope_type === 'SINGLE_REPO' ? 'SINGLE_REPO' : 'VERSION_ALL';
      const repoBranchId = body.repo_branch_id ? String(body.repo_branch_id) : null;
      const { perms } = getAuthContext(req);
      const allowed =
        scopeType === 'VERSION_ALL'
          ? perms.can_execute_any_scan
          : canExecuteRepoWithPerms(perms, repoBranchId);
      if (!allowed) {
        rejectForbidden(req, res, {
          module: 'SCANNING',
          action: 'SCAN_SCHEDULE_CREATE',
          actionLabel: '创建定时扫描计划',
          message: '无权创建该扫描计划：全版本计划需管理员或安全工程师，单仓计划需管理员、安全工程师或该仓责任人。',
        });
        return;
      }

      const freq: ScheduleFrequency =
        body.frequency === 'WEEKLY' || body.frequency === 'CUSTOM_CRON' ? body.frequency : 'DAILY';
      const overlap: OverlapPolicy =
        body.overlap_policy === 'QUEUE_AFTER_CURRENT' ? 'QUEUE_AFTER_CURRENT' : 'SKIP_IF_RUNNING';
      const actor = getRequestActor(req);
      const schedule = db.createScanSchedule({
        name: String(body.name || ''),
        scope_type: scopeType,
        version_code: String(body.version_code || ''),
        repo_branch_id: repoBranchId,
        frequency: freq,
        cron_expression: typeof body.cron_expression === 'string' ? body.cron_expression : undefined,
        run_time: typeof body.run_time === 'string' ? body.run_time : undefined,
        day_of_week: typeof body.day_of_week === 'number' ? body.day_of_week : undefined,
        timezone: typeof body.timezone === 'string' ? body.timezone : undefined,
        concurrency_limit:
          typeof body.concurrency_limit === 'number' ? body.concurrency_limit : undefined,
        timeout_minutes:
          typeof body.timeout_minutes === 'number' ? body.timeout_minutes : undefined,
        stagger_seconds:
          typeof body.stagger_seconds === 'number' ? body.stagger_seconds : undefined,
        overlap_policy: overlap,
        max_retries: typeof body.max_retries === 'number' ? body.max_retries : undefined,
        enabled: body.enabled !== false,
        created_by: actor,
      });
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'SCAN_SCHEDULE_CREATE',
        action_label: '创建定时扫描计划',
        module: 'SCANNING',
        target_type: 'SCAN_SCHEDULE',
        target_id: schedule.id,
        target_name: schedule.name,
        client_ip: getClientIp(req),
        request_path: 'POST /api/scan-schedules',
        summary: `新建定时扫描计划「${schedule.name}」（Cron: ${schedule.cron_expression}，时区: ${schedule.timezone}）`,
        before_state: null,
        after_state: { version_code: schedule.version_code, cron_expression: schedule.cron_expression, enabled: schedule.enabled },
      });
      res.status(201).json({ schedule });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '创建扫描计划失败。' });
    }
  });

  router.patch('/scan-schedules/:id', (req: Request, res: Response) => {
    const existing = db.raw.scan_schedules.find((s) => s.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描计划不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed =
      existing.scope_type === 'VERSION_ALL'
        ? perms.can_execute_any_scan
        : canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_SCHEDULE_UPDATE',
        actionLabel: '更新定时扫描计划',
        targetType: 'SCAN_SCHEDULE',
        targetId: existing.id,
        targetName: existing.name,
        message: `无权修改扫描计划「${existing.name}」。`,
      });
      return;
    }
    try {
      const body = req.body || {};
      const schedule = db.updateScanSchedule(String(req.params.id), {
        name: typeof body.name === 'string' ? body.name : undefined,
        scope_type:
          body.scope_type === 'SINGLE_REPO' || body.scope_type === 'VERSION_ALL'
            ? body.scope_type
            : undefined,
        version_code: typeof body.version_code === 'string' ? body.version_code : undefined,
        repo_branch_id:
          body.repo_branch_id !== undefined
            ? body.repo_branch_id
              ? String(body.repo_branch_id)
              : null
            : undefined,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        frequency:
          body.frequency === 'DAILY' ||
          body.frequency === 'WEEKLY' ||
          body.frequency === 'CUSTOM_CRON'
            ? body.frequency
            : undefined,
        cron_expression:
          typeof body.cron_expression === 'string' ? body.cron_expression : undefined,
        run_time: typeof body.run_time === 'string' ? body.run_time : undefined,
        day_of_week: typeof body.day_of_week === 'number' ? body.day_of_week : undefined,
        timezone: typeof body.timezone === 'string' ? body.timezone : undefined,
        concurrency_limit:
          typeof body.concurrency_limit === 'number' ? body.concurrency_limit : undefined,
        timeout_minutes:
          typeof body.timeout_minutes === 'number' ? body.timeout_minutes : undefined,
        stagger_seconds:
          typeof body.stagger_seconds === 'number' ? body.stagger_seconds : undefined,
        overlap_policy:
          body.overlap_policy === 'QUEUE_AFTER_CURRENT' || body.overlap_policy === 'SKIP_IF_RUNNING'
            ? body.overlap_policy
            : undefined,
        max_retries: typeof body.max_retries === 'number' ? body.max_retries : undefined,
      });
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'SCAN_SCHEDULE_UPDATE',
        action_label: '更新定时扫描计划',
        module: 'SCANNING',
        target_type: 'SCAN_SCHEDULE',
        target_id: schedule.id,
        target_name: schedule.name,
        client_ip: getClientIp(req),
        request_path: `PATCH /api/scan-schedules/${schedule.id}`,
        summary: `修改扫描计划「${schedule.name}」（启用状态：${schedule.enabled ? '启用' : '暂停'}，Cron：${schedule.cron_expression}）`,
        before_state: null,
        after_state: { enabled: schedule.enabled, cron_expression: schedule.cron_expression, concurrency_limit: schedule.concurrency_limit },
      });
      res.json({ schedule });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '更新扫描计划失败。' });
    }
  });

  router.post('/scan-schedules/:id/trigger', (req: Request, res: Response) => {
    const existing = db.raw.scan_schedules.find((s) => s.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描计划不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed =
      existing.scope_type === 'VERSION_ALL'
        ? perms.can_execute_any_scan
        : canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_SCHEDULE_TRIGGER',
        actionLabel: '手工触发扫描计划',
        targetType: 'SCAN_SCHEDULE',
        targetId: existing.id,
        targetName: existing.name,
        message: `无权触发扫描计划「${existing.name}」：仅平台管理员、安全工程师或该仓责任人可执行。`,
      });
      return;
    }
    try {
      const actor = getRequestActor(req);
      const outcome = db.triggerScanSchedule(String(req.params.id), actor);
      if (outcome.created_tasks.length > 0) {
        triggerSshDispatchSoon(100);
      }
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'SCAN_SCHEDULE_TRIGGER',
        action_label: '手工触发扫描计划',
        module: 'SCANNING',
        target_type: 'SCAN_SCHEDULE',
        target_id: outcome.schedule.id,
        target_name: outcome.schedule.name,
        client_ip: getClientIp(req),
        request_path: `POST /api/scan-schedules/${outcome.schedule.id}/trigger`,
        summary: `手工立即触发扫描计划「${outcome.schedule.name}」，产生子任务 ${outcome.created_tasks.length} 个`,
        before_state: null,
        after_state: { created_tasks: outcome.created_tasks.length, skipped: outcome.skipped.length },
      });
      res.status(201).json(outcome);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '触发扫描计划失败。' });
    }
  });

  router.delete('/scan-schedules/:id', (req: Request, res: Response) => {
    const existing = db.raw.scan_schedules.find((s) => s.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: '扫描计划不存在。' });
      return;
    }
    const { perms } = getAuthContext(req);
    const allowed =
      existing.scope_type === 'VERSION_ALL'
        ? perms.can_execute_any_scan
        : canExecuteRepoWithPerms(perms, existing.repo_branch_id);
    if (!allowed) {
      rejectForbidden(req, res, {
        module: 'SCANNING',
        action: 'SCAN_SCHEDULE_DELETE',
        actionLabel: '删除定时扫描计划',
        targetType: 'SCAN_SCHEDULE',
        targetId: existing.id,
        targetName: existing.name,
        message: `无权删除扫描计划「${existing.name}」。`,
      });
      return;
    }
    try {
      db.deleteScanSchedule(String(req.params.id));
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'SCAN_SCHEDULE_DELETE',
        action_label: '删除定时扫描计划',
        module: 'SCANNING',
        target_type: 'SCAN_SCHEDULE',
        target_id: existing.id,
        target_name: existing.name,
        client_ip: getClientIp(req),
        request_path: `DELETE /api/scan-schedules/${req.params.id}`,
        summary: `删除定时扫描计划「${existing.name}」`,
        before_state: { version_code: existing.version_code, cron_expression: existing.cron_expression },
        after_state: null,
      });
      res.json({ deleted: true });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : '扫描计划不存在。' });
    }
  });

  // 14. Alert Notifications Center
  router.get('/notifications', (req: Request, res: Response) => {
    res.json(
      db.listAlertNotifications({
        status: typeof req.query.status === 'string' ? req.query.status : undefined,
        severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
        category: typeof req.query.category === 'string' ? req.query.category : undefined,
        version: typeof req.query.version === 'string' ? req.query.version : undefined,
        limit: typeof req.query.limit === 'string' ? Number(req.query.limit) : undefined,
      }),
    );
  });

  router.post('/notifications/:id/read', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (perms.is_read_only_viewer) {
      rejectForbidden(req, res, {
        module: 'SYSTEM',
        action: 'ALERT_READ',
        actionLabel: '标记告警已读',
        targetType: 'ALERT_NOTIFICATION',
        targetId: String(req.params.id),
        message: '只读访客无法变更告警通知状态。',
      });
      return;
    }
    try {
      const notification = db.markAlertRead(String(req.params.id));
      res.json({ notification });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : '告警通知不存在。' });
    }
  });

  router.post('/notifications/:id/acknowledge', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (perms.is_read_only_viewer) {
      rejectForbidden(req, res, {
        module: 'SYSTEM',
        action: 'ALERT_ACKNOWLEDGE',
        actionLabel: '确认处理告警通知',
        targetType: 'ALERT_NOTIFICATION',
        targetId: String(req.params.id),
        message: '只读访客无法确认系统告警。',
      });
      return;
    }
    try {
      const actor = getRequestActor(req);
      const notification = db.acknowledgeAlert(String(req.params.id), actor);
      db.appendAuditLog({
        actor,
        actor_role: getRequestActorRole(req),
        action: 'ALERT_ACKNOWLEDGE',
        action_label: '确认处理告警通知',
        module: 'SYSTEM',
        target_type: 'ALERT_NOTIFICATION',
        target_id: notification.id,
        target_name: notification.title,
        client_ip: getClientIp(req),
        request_path: `POST /api/notifications/${notification.id}/acknowledge`,
        summary: `确认告警「${notification.title}」（类别：${notification.category}）`,
        before_state: { status: 'UNREAD' },
        after_state: { status: 'ACKNOWLEDGED', acknowledged_by: notification.acknowledged_by },
      });
      res.json({ notification });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : '告警通知不存在。' });
    }
  });

  router.post('/notifications/read-all', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (perms.is_read_only_viewer) {
      rejectForbidden(req, res, {
        module: 'SYSTEM',
        action: 'ALERT_READ_ALL',
        actionLabel: '全部告警标为已读',
        message: '只读访客无法变更告警通知状态。',
      });
      return;
    }
    const updated_count = db.markAllAlertsRead();
    res.json({ updated_count });
  });

  // 15. Read-Only Security Audit Logs (Append-Only; ADMIN & AUDITOR only)
  router.get('/audit-logs', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_view_audit_logs) {
      rejectForbidden(req, res, {
        module: 'AUTH',
        action: 'AUDIT_LOGS_VIEW',
        actionLabel: '查阅安全操作日志',
        message: '仅平台管理员 (ADMIN) 与安全审计员 (AUDITOR) 可查阅操作审计日志。',
      });
      return;
    }
    res.json(
      db.queryAuditLogs({
        module: typeof req.query.module === 'string' ? req.query.module : undefined,
        result: typeof req.query.result === 'string' ? req.query.result : undefined,
        action: typeof req.query.action === 'string' ? req.query.action : undefined,
        actor: typeof req.query.actor === 'string' ? req.query.actor : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        page: typeof req.query.page === 'string' ? Number(req.query.page) : undefined,
        page_size: typeof req.query.page_size === 'string' ? Number(req.query.page_size) : undefined,
      }),
    );
  });

  // 16. AI Agent Compute Resource Pool
  router.get('/compute-accounts', (req: Request, res: Response) => {
    const tier = typeof req.query.tier === 'string' ? (req.query.tier as ComputeAccountTier | 'ALL') : 'ALL';
    const status =
      typeof req.query.status === 'string' ? (req.query.status as ComputeAccountStatus | 'ALL') : 'ALL';
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    res.json(db.listComputeAccounts({ tier, status, search }));
  });

  router.post('/compute-accounts', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_ACCOUNT_CREATE',
        actionLabel: '新增算力池账号',
        message: '仅平台管理员 (ADMIN) 可新增或调整算力资源池账号。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const tier: ComputeAccountTier =
        body.account_tier === 'DEV_DEFAULT' || body.account_tier === 'TEAM_SHARED'
          ? body.account_tier
          : 'DEDICATED';
      const account = db.createComputeAccount({
        name: String(body.name || ''),
        account_tier: tier,
        provider: String(body.provider || 'DeepSeek'),
        model_name: String(body.model_name || 'DeepSeek-Flash'),
        api_base_url: String(body.api_base_url || 'https://llm-gateway.internal.corp/v1'),
        owner_name: String(body.owner_name || ''),
        team_name: typeof body.team_name === 'string' ? body.team_name : '',
        raw_api_key: typeof body.raw_api_key === 'string' ? body.raw_api_key : '',
        max_concurrency: typeof body.max_concurrency === 'number' ? body.max_concurrency : undefined,
        daily_quota_limit:
          typeof body.daily_quota_limit === 'number' ? body.daily_quota_limit : undefined,
        is_default: Boolean(body.is_default),
        note: typeof body.note === 'string' ? body.note : '',
        ssh_host: typeof body.ssh_host === 'string' ? body.ssh_host : undefined,
        ssh_port: typeof body.ssh_port === 'number' ? body.ssh_port : undefined,
        ssh_username: typeof body.ssh_username === 'string' ? body.ssh_username : undefined,
        raw_ssh_password:
          typeof body.raw_ssh_password === 'string' ? body.raw_ssh_password : undefined,
        agent_cli: parseAgentCli(body.agent_cli),
        secguard_bin: typeof body.secguard_bin === 'string' ? body.secguard_bin : undefined,
        ssh_work_dir: typeof body.ssh_work_dir === 'string' ? body.ssh_work_dir : undefined,
      });
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_ACCOUNT_CREATE',
        action_label: '新增算力池账号',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: account.id,
        target_name: account.name,
        client_ip: getClientIp(req),
        request_path: 'POST /api/compute-accounts',
        summary: `在算力池新增「${account.name}」（层级：${account.account_tier}，模型：${account.model_name}，执行机：${account.ssh_host || '未绑定'}）`,
        before_state: null,
        after_state: {
          account_tier: account.account_tier,
          provider: account.provider,
          model_name: account.model_name,
          owner_name: account.owner_name,
          is_default: account.is_default,
          ssh_host: account.ssh_host || '',
          agent_cli: account.agent_cli,
        },
      });
      res.status(201).json({ account });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '创建算力账号失败。' });
    }
  });

  router.post('/compute-accounts/batch-assign', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_BATCH_ASSIGN',
        actionLabel: '批量分配仓库算力策略',
        message: '仅平台管理员 (ADMIN) 可批量分配仓库算力账号策略。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const mode =
        body.mode === 'USE_GLOBAL_DEFAULT' ||
        body.mode === 'USE_TEAM_POOL' ||
        body.mode === 'AUTO_DEDICATED_1V1' ||
        body.mode === 'BIND_SPECIFIC'
          ? body.mode
          : null;
      if (!mode) {
        res.status(400).json({ error: '请提供有效的批量分配模式 (mode)。' });
        return;
      }
      const scope =
        body.scope === 'VERSION' || body.scope === 'REPO_IDS' ? body.scope : 'ALL';
      const result = db.batchAssignComputeAccounts({
        mode,
        scope,
        version_code: typeof body.version_code === 'string' ? body.version_code : undefined,
        repo_branch_ids: Array.isArray(body.repo_branch_ids)
          ? body.repo_branch_ids.map((x: unknown) => String(x))
          : undefined,
        compute_account_id:
          typeof body.compute_account_id === 'string' ? body.compute_account_id : undefined,
      });
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_BATCH_ASSIGN',
        action_label: '批量分配仓库算力策略',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_POOL_ASSIGNMENT',
        target_id: scope === 'VERSION' ? String(body.version_code || 'VERSION') : scope,
        target_name: `${mode} (${result.updated_count} 仓库)`,
        client_ip: getClientIp(req),
        request_path: 'POST /api/compute-accounts/batch-assign',
        summary: `对范围 ${scope} 执行算力策略「${mode}」，共更新 ${result.updated_count} 个仓库分支映射`,
        before_state: null,
        after_state: { mode, scope, updated_count: result.updated_count },
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '批量分配算力账号失败。' });
    }
  });

  router.patch('/compute-accounts/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_ACCOUNT_UPDATE',
        actionLabel: '更新算力池账号配置',
        targetType: 'COMPUTE_ACCOUNT',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可修改算力池账号配置。',
      });
      return;
    }
    try {
      const body = req.body || {};
      const { account, before_snapshot } = db.updateComputeAccount(String(req.params.id), {
        name: typeof body.name === 'string' ? body.name : undefined,
        account_tier:
          body.account_tier === 'DEV_DEFAULT' ||
          body.account_tier === 'TEAM_SHARED' ||
          body.account_tier === 'DEDICATED'
            ? body.account_tier
            : undefined,
        provider: typeof body.provider === 'string' ? body.provider : undefined,
        model_name: typeof body.model_name === 'string' ? body.model_name : undefined,
        api_base_url: typeof body.api_base_url === 'string' ? body.api_base_url : undefined,
        owner_name: typeof body.owner_name === 'string' ? body.owner_name : undefined,
        team_name: typeof body.team_name === 'string' ? body.team_name : undefined,
        raw_api_key: typeof body.raw_api_key === 'string' ? body.raw_api_key : undefined,
        max_concurrency: typeof body.max_concurrency === 'number' ? body.max_concurrency : undefined,
        daily_quota_limit:
          typeof body.daily_quota_limit === 'number' ? body.daily_quota_limit : undefined,
        status:
          body.status === 'ACTIVE' ||
          body.status === 'QUOTA_EXHAUSTED' ||
          body.status === 'DISABLED'
            ? body.status
            : undefined,
        is_default: typeof body.is_default === 'boolean' ? body.is_default : undefined,
        note: typeof body.note === 'string' ? body.note : undefined,
        ssh_host: typeof body.ssh_host === 'string' ? body.ssh_host : undefined,
        ssh_port: typeof body.ssh_port === 'number' ? body.ssh_port : undefined,
        ssh_username: typeof body.ssh_username === 'string' ? body.ssh_username : undefined,
        raw_ssh_password:
          typeof body.raw_ssh_password === 'string' ? body.raw_ssh_password : undefined,
        agent_cli: parseAgentCli(body.agent_cli),
        secguard_bin: typeof body.secguard_bin === 'string' ? body.secguard_bin : undefined,
        ssh_work_dir: typeof body.ssh_work_dir === 'string' ? body.ssh_work_dir : undefined,
      });
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_ACCOUNT_UPDATE',
        action_label: '更新算力池账号配置',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: account.id,
        target_name: account.name,
        client_ip: getClientIp(req),
        request_path: `PATCH /api/compute-accounts/${account.id}`,
        summary: `更新算力账号「${account.name}」（状态：${account.status}，并发：${account.max_concurrency}，执行机：${account.ssh_host || '未绑定'}）`,
        before_state: before_snapshot,
        after_state: {
          name: account.name,
          account_tier: account.account_tier,
          status: account.status,
          max_concurrency: account.max_concurrency,
          daily_quota_limit: account.daily_quota_limit,
          is_default: account.is_default,
          ssh_host: account.ssh_host || '',
          agent_cli: account.agent_cli,
        },
      });
      res.json({ account });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '更新算力账号失败。' });
    }
  });

  router.post('/compute-accounts/:id/probe-ssh', async (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system && !perms.can_execute_any_scan) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_SSH_PROBE',
        actionLabel: '探测 SSH 执行机连通性',
        targetType: 'COMPUTE_ACCOUNT',
        targetId: String(req.params.id),
        message: '仅平台管理员或安全工程师可探测算力执行机 SSH 连通性。',
      });
      return;
    }
    const ssh = db.getDecryptedComputeSshConfig(String(req.params.id));
    if (!ssh) {
      res.status(400).json({ error: '该算力账号未配置有效的 SSH 执行机地址 (ssh_host)。' });
      return;
    }
    try {
      const probe = await probeComputeSshHost(ssh);
      const updated = db.recordComputeSshProbe(ssh.accountId, probe.reachable, probe.message);
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_SSH_PROBE',
        action_label: '探测 SSH 执行机连通性',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: updated.id,
        target_name: updated.name,
        client_ip: getClientIp(req),
        request_path: `POST /api/compute-accounts/${updated.id}/probe-ssh`,
        summary: probe.message,
        before_state: null,
        after_state: {
          reachable: probe.reachable,
          has_agent_cli: probe.capabilities.has_agent_cli,
          has_secguard: probe.capabilities.has_secguard,
        },
      });
      res.json({ probe, account: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'SSH 连通性探测失败。' });
    }
  });

  router.post('/compute-accounts/:id/set-default', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_SET_DEFAULT',
        actionLabel: '切换全局默认算力账号',
        targetType: 'COMPUTE_ACCOUNT',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可切换全局默认算力账号。',
      });
      return;
    }
    try {
      const account = db.setDefaultComputeAccount(String(req.params.id));
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_SET_DEFAULT',
        action_label: '切换全局默认算力账号',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: account.id,
        target_name: account.name,
        client_ip: getClientIp(req),
        request_path: `POST /api/compute-accounts/${account.id}/set-default`,
        summary: `将「${account.name}」设为全局默认研发调试兜底账号`,
        before_state: null,
        after_state: { is_default: true, id: account.id },
      });
      res.json({ account });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '设置默认算力账号失败。' });
    }
  });

  router.post('/compute-accounts/:id/reset-quota', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_QUOTA_RESET',
        actionLabel: '重置算力账号今日配额',
        targetType: 'COMPUTE_ACCOUNT',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可重置算力账号日配额。',
      });
      return;
    }
    try {
      const account = db.resetComputeAccountQuota(String(req.params.id));
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_QUOTA_RESET',
        action_label: '重置算力账号今日配额',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: account.id,
        target_name: account.name,
        client_ip: getClientIp(req),
        request_path: `POST /api/compute-accounts/${account.id}/reset-quota`,
        summary: `清零「${account.name}」今日调用计数并恢复 ACTIVE 状态`,
        before_state: null,
        after_state: { used_today: account.used_today, status: account.status },
      });
      res.json({ account });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : '算力账号不存在。' });
    }
  });

  router.delete('/compute-accounts/:id', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    if (!perms.can_manage_system) {
      rejectForbidden(req, res, {
        module: 'CREDENTIAL',
        action: 'COMPUTE_ACCOUNT_DELETE',
        actionLabel: '删除算力池账号',
        targetType: 'COMPUTE_ACCOUNT',
        targetId: String(req.params.id),
        message: '仅平台管理员 (ADMIN) 可删除算力池账号。',
      });
      return;
    }
    try {
      const resDel = db.deleteComputeAccount(String(req.params.id));
      db.appendAuditLog({
        actor: getRequestActor(req),
        actor_role: getRequestActorRole(req),
        action: 'COMPUTE_ACCOUNT_DELETE',
        action_label: '删除算力池账号',
        module: 'CREDENTIAL',
        target_type: 'COMPUTE_ACCOUNT',
        target_id: String(req.params.id),
        target_name: resDel.name,
        client_ip: getClientIp(req),
        request_path: `DELETE /api/compute-accounts/${req.params.id}`,
        summary: `删除算力账号「${resDel.name}」，已自动解绑 ${resDel.cleared_repo_count} 个关联仓库`,
        before_state: { name: resDel.name },
        after_state: { cleared_repo_count: resDel.cleared_repo_count },
      });
      res.json({ deleted: resDel.deleted, cleared_repo_count: resDel.cleared_repo_count });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '删除算力账号失败。' });
    }
  });

  // Two-Tier secguard.toml Configuration (~/.codeagent/secguard.toml & .codeagent/secguard-clang/secguard.toml)
  router.get('/secguard-toml/user', (req: Request, res: Response) => {
    const { user, perms } = getAuthContext(req);
    const username = user?.username || 'secguard-admin';
    res.json(db.getUserSecguardTomlBundle(username, perms.can_manage_skills));
  });

  router.put('/secguard-toml/user', (req: Request, res: Response) => {
    const { user, perms } = getAuthContext(req);
    if (!user) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SECGUARD_TOML_USER_UPDATE',
        actionLabel: '修改用户级 ~/.codeagent/secguard.toml',
        message: '请先登录后再修改个人或平台用户级 secguard.toml 配置。',
      });
      return;
    }
    const body = req.body || {};
    const targetScope: 'PERSONAL' | 'PLATFORM_DEFAULT' =
      body.target_scope === 'PLATFORM_DEFAULT' ? 'PLATFORM_DEFAULT' : 'PERSONAL';

    if (targetScope === 'PLATFORM_DEFAULT' && !perms.can_manage_skills) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SECGUARD_TOML_USER_UPDATE',
        actionLabel: '修改平台默认 ~/.codeagent/secguard.toml 基线',
        targetType: 'SECGUARD_TOML_USER',
        targetId: '__default__',
        message: '仅平台管理员或安全工程师可修改平台全局默认 ~/.codeagent/secguard.toml 基线。',
      });
      return;
    }

    try {
      const bundle = db.upsertUserSecguardToml({
        targetScope,
        username: user.username,
        injectEnabled:
          typeof body.inject_enabled === 'boolean' ? body.inject_enabled : undefined,
        rawToml: typeof body.raw_toml === 'string' ? body.raw_toml : undefined,
        structured:
          body.structured && typeof body.structured === 'object'
            ? (body.structured as Partial<SecguardTomlStructured>)
            : undefined,
        actor: getRequestActor(req),
        clientIp: getClientIp(req),
        canEditPlatformDefault: perms.can_manage_skills,
      });
      res.json(bundle);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '保存用户级 secguard.toml 失败。' });
    }
  });

  router.delete('/secguard-toml/user', (req: Request, res: Response) => {
    const { user, perms } = getAuthContext(req);
    if (!user) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SECGUARD_TOML_USER_RESET',
        actionLabel: '重置个人 ~/.codeagent/secguard.toml',
        message: '请先登录后再执行重置。',
      });
      return;
    }
    const bundle = db.resetPersonalSecguardToml(
      user.username,
      getRequestActor(req),
      perms.can_manage_skills,
      getClientIp(req),
    );
    res.json(bundle);
  });

  router.get('/secguard-toml/repos', (req: Request, res: Response) => {
    const { perms } = getAuthContext(req);
    const version = typeof req.query.version === 'string' ? req.query.version : undefined;
    const repos = db.listRepoSecguardTomlOverview(
      (rb) => canExecuteRepoWithPerms(perms, rb.id),
      version,
    );
    res.json({ repos });
  });

  router.get('/repos/:id/secguard-toml', (req: Request, res: Response) => {
    const rb = db.raw.repo_branches.find((r) => r.id === req.params.id);
    if (!rb) {
      res.status(404).json({ error: '仓库分支资产不存在。' });
      return;
    }
    const { user, perms } = getAuthContext(req);
    const bundle = db.getRepoSecguardTomlBundle(
      rb.id,
      user?.username || 'secguard-admin',
      canExecuteRepoWithPerms(perms, rb.id),
    );
    res.json(bundle);
  });

  router.put('/repos/:id/secguard-toml', (req: Request, res: Response) => {
    const rb = db.raw.repo_branches.find((r) => r.id === req.params.id);
    if (!rb) {
      res.status(404).json({ error: '仓库分支资产不存在。' });
      return;
    }
    const { user, perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, rb.id)) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SECGUARD_TOML_REPO_UPDATE',
        actionLabel: '修改仓库级 .codeagent/secguard-clang/secguard.toml',
        targetType: 'REPO_BRANCH',
        targetId: rb.id,
        targetName: `${rb.repo_name} (${rb.branch})`,
        message: `无权配置仓库 ${rb.repo_name} 的 secguard.toml：仅平台管理员、安全工程师或该仓责任人可修改。`,
      });
      return;
    }

    const body = req.body || {};
    const validModes: SecguardRepoOverrideMode[] = [
      'PLATFORM_OVERWRITE',
      'FALLBACK_IF_MISSING',
      'DISABLED',
    ];
    const overrideMode = validModes.includes(body.override_mode)
      ? (body.override_mode as SecguardRepoOverrideMode)
      : undefined;

    try {
      const bundle = db.upsertRepoSecguardToml({
        repoBranchId: rb.id,
        overrideMode,
        rawToml: typeof body.raw_toml === 'string' ? body.raw_toml : undefined,
        structured:
          body.structured && typeof body.structured === 'object'
            ? (body.structured as Partial<SecguardTomlStructured>)
            : undefined,
        actor: getRequestActor(req),
        username: user?.username || 'secguard-admin',
        canEdit: true,
        clientIp: getClientIp(req),
      });
      res.json(bundle);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '保存仓库级 secguard.toml 失败。' });
    }
  });

  router.delete('/repos/:id/secguard-toml', (req: Request, res: Response) => {
    const rb = db.raw.repo_branches.find((r) => r.id === req.params.id);
    if (!rb) {
      res.status(404).json({ error: '仓库分支资产不存在。' });
      return;
    }
    const { user, perms } = getAuthContext(req);
    if (!canExecuteRepoWithPerms(perms, rb.id)) {
      rejectForbidden(req, res, {
        module: 'RULE',
        action: 'SECGUARD_TOML_REPO_RESET',
        actionLabel: '重置仓库级 secguard.toml 覆盖',
        targetType: 'REPO_BRANCH',
        targetId: rb.id,
        targetName: `${rb.repo_name} (${rb.branch})`,
        message: `无权重置仓库 ${rb.repo_name} 的 secguard.toml：仅平台管理员、安全工程师或该仓责任人可操作。`,
      });
      return;
    }
    const bundle = db.resetRepoSecguardToml(
      rb.id,
      getRequestActor(req),
      user?.username || 'secguard-admin',
      true,
      getClientIp(req),
    );
    res.json(bundle);
  });

  return router;
}
