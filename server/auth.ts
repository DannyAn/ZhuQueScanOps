import crypto from 'node:crypto';
import type { Request } from 'express';
import type {
  AuthenticatedUser,
  AuthMeResponse,
  AuthSource,
  DevSwitchableIdentity,
  EffectivePermissions,
  PlatformMember,
  PlatformRole,
  RepoBranch,
} from '../src/shared/types';

const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32).toString('hex');

function getSessionSecret(): string {
  return process.env.SECGUARD_SESSION_SECRET?.trim() || EPHEMERAL_SESSION_SECRET;
}

export function isSsoEnabled(): boolean {
  return String(process.env.SECGUARD_SSO_ENABLED || 'false').toLowerCase() === 'true';
}

export function getSsoProvider(): string {
  return process.env.SECGUARD_SSO_PROVIDER?.trim() || 'OIDC';
}

export function getSsoLoginUrl(): string {
  return process.env.SECGUARD_SSO_LOGIN_URL?.trim() || '/api/auth/sso/login';
}

export function parseAdminAllowlist(): Set<string> {
  const raw = process.env.SECGUARD_ADMIN_USERS || 'secguard-admin';
  return new Set(
    raw
      .split(/[,;\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

function timingSafeEqualsStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function issueSessionToken(username: string, ttlSeconds = 12 * 3600): string {
  const payload = Buffer.from(
    JSON.stringify({
      u: username,
      exp: Date.now() + ttlSeconds * 1000,
    }),
    'utf8',
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySessionToken(token: string): string | null {
  if (!token || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payload)
    .digest('base64url');
  if (!timingSafeEqualsStr(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      u?: unknown;
      exp?: unknown;
    };
    if (typeof parsed.u !== 'string' || !parsed.u.trim()) return null;
    if (typeof parsed.exp !== 'number' || Date.now() > parsed.exp) return null;
    return parsed.u.trim();
  } catch {
    return null;
  }
}

export function extractIdentityTokens(ownerField: string): string[] {
  if (!ownerField || !ownerField.trim()) return [];
  const tokens = new Set<string>();
  const segments = ownerField
    .split(/[,，;；/、|]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  for (const seg of segments) {
    const lower = seg.toLowerCase();
    tokens.add(lower);

    // Match parenthesized employee ID/username such as "张伟 (zhangwei)"
    const parenRegex = /\(([^)]+)\)/g;
    let m: RegExpExecArray | null;
    while ((m = parenRegex.exec(seg)) !== null) {
      const inner = m[1].trim().toLowerCase();
      if (inner) {
        tokens.add(inner);
        if (inner.includes('@')) {
          tokens.add(inner.split('@')[0]);
        }
      }
    }

    // Strip parenthesized suffix to extract plain display name e.g. "张伟"
    const stripped = seg.replace(/\([^)]*\)/g, '').trim().toLowerCase();
    if (stripped) tokens.add(stripped);

    if (lower.includes('@')) {
      tokens.add(lower.split('@')[0]);
    }
  }
  return Array.from(tokens);
}

export function matchesOwnerIdentity(
  identity: Pick<AuthenticatedUser, 'username' | 'display_name' | 'email' | 'emp_no'>,
  ownerField: string,
): boolean {
  if (!ownerField || !ownerField.trim()) return false;
  const ownerTokens = extractIdentityTokens(ownerField);
  if (ownerTokens.length === 0) return false;

  const userTokens = new Set<string>();
  if (identity.username) userTokens.add(identity.username.trim().toLowerCase());
  if (identity.emp_no) userTokens.add(identity.emp_no.trim().toLowerCase());
  if (identity.display_name) userTokens.add(identity.display_name.trim().toLowerCase());
  if (identity.email) {
    const mail = identity.email.trim().toLowerCase();
    userTokens.add(mail);
    if (mail.includes('@')) userTokens.add(mail.split('@')[0]);
  }

  return ownerTokens.some((tok) => userTokens.has(tok));
}

function memberToAuthenticatedUser(member: PlatformMember, authSource?: AuthSource): AuthenticatedUser {
  const allowlist = parseAdminAllowlist();
  const isAllowlistedAdmin =
    allowlist.has(member.username.toLowerCase()) ||
    (member.email ? allowlist.has(member.email.toLowerCase()) : false);
  const role: PlatformRole = isAllowlistedAdmin ? 'ADMIN' : member.role;
  return {
    user_id: member.id,
    username: member.username,
    display_name: member.display_name,
    email: member.email,
    department: member.department,
    emp_no: member.emp_no,
    role,
    roles: [role],
    auth_source: authSource || member.auth_source,
  };
}

function hasValidGatewaySecret(req: Request): boolean {
  const configured = process.env.SECGUARD_SSO_GATEWAY_SECRET?.trim() || '';
  if (!configured) return true;
  const provided = req.header('x-sso-gateway-secret')?.trim() || '';
  if (!provided) return false;
  return timingSafeEqualsStr(configured, provided);
}

export function resolveRequestUser(req: Request, members: PlatformMember[]): AuthenticatedUser | null {
  const ssoEnabled = isSsoEnabled();
  const authHeader = req.header('authorization') || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (bearer) {
    const username = verifySessionToken(bearer);
    if (username) {
      const found = members.find(
        (m) => m.username.toLowerCase() === username.toLowerCase() && m.enabled,
      );
      if (found) {
        return memberToAuthenticatedUser(found, ssoEnabled ? 'OIDC' : 'LOCAL_DEV');
      }
      if (!found && parseAdminAllowlist().has(username.toLowerCase())) {
        return {
          user_id: `sso-${username}`,
          username,
          display_name: username,
          email: `${username}@corp.internal`,
          department: '系统治理团队',
          emp_no: '',
          role: 'ADMIN',
          roles: ['ADMIN'],
          auth_source: ssoEnabled ? 'OIDC' : 'LOCAL_DEV',
        };
      }
      return null;
    }
  }

  const ssoUser = req.header('x-sso-user')?.trim() || '';
  if (ssoUser && hasValidGatewaySecret(req)) {
    const found = members.find(
      (m) =>
        (m.username.toLowerCase() === ssoUser.toLowerCase() ||
          (m.email && m.email.toLowerCase() === ssoUser.toLowerCase())) &&
        m.enabled,
    );
    if (found) {
      return memberToAuthenticatedUser(found, 'TRUSTED_HEADER');
    }
    // Check if member exists but was explicitly disabled
    const disabledMatch = members.find(
      (m) =>
        (m.username.toLowerCase() === ssoUser.toLowerCase() ||
          (m.email && m.email.toLowerCase() === ssoUser.toLowerCase())) &&
        !m.enabled,
    );
    if (disabledMatch) {
      return null;
    }

    const displayName = req.header('x-sso-name')?.trim() || ssoUser;
    const email = req.header('x-sso-email')?.trim() || `${ssoUser}@corp.internal`;
    const dept = req.header('x-sso-department')?.trim() || '研发部门';
    const role: PlatformRole = parseAdminAllowlist().has(ssoUser.toLowerCase()) ? 'ADMIN' : 'VIEWER';
    return {
      user_id: `sso-${ssoUser}`,
      username: ssoUser,
      display_name: displayName,
      email,
      department: dept,
      emp_no: '',
      role,
      roles: [role],
      auth_source: 'TRUSTED_HEADER',
    };
  }

  if (ssoEnabled) {
    return null;
  }

  // Dev / Preview fallback: default to secguard-admin (or first active ADMIN)
  const adminMember =
    members.find((m) => m.enabled && m.username === 'secguard-admin') ||
    members.find((m) => m.enabled && m.role === 'ADMIN');

  if (adminMember) {
    return memberToAuthenticatedUser(adminMember, 'LOCAL_DEV');
  }

  return {
    user_id: 'mbr-admin',
    username: 'secguard-admin',
    display_name: '安全治理管理员',
    email: 'secguard-admin@corp.internal',
    department: '平台安全治理组',
    emp_no: 'E00001',
    role: 'ADMIN',
    roles: ['ADMIN'],
    auth_source: 'LOCAL_DEV',
  };
}

export function computeEffectivePermissions(
  user: AuthenticatedUser | null,
  repoBranches: RepoBranch[],
): EffectivePermissions {
  if (!user) {
    return {
      can_manage_system: false,
      can_manage_assets: false,
      can_manage_skills: false,
      can_view_audit_logs: false,
      can_execute_any_scan: false,
      executable_repo_ids: [],
      owned_repo_ids: [],
      owned_repo_count: 0,
      is_read_only_viewer: true,
    };
  }

  const ownedRepoIds = repoBranches
    .filter(
      (rb) =>
        matchesOwnerIdentity(user, rb.dev_owner) || matchesOwnerIdentity(user, rb.security_owner),
    )
    .map((rb) => rb.id);

  const isAdmin = user.role === 'ADMIN';
  const isSecEng = user.role === 'SECURITY_ENGINEER';
  const isAuditor = user.role === 'AUDITOR';

  const can_manage_system = isAdmin;
  const can_manage_assets = isAdmin;
  const can_manage_skills = isAdmin || isSecEng;
  const can_view_audit_logs = isAdmin || isAuditor;
  const can_execute_any_scan = isAdmin || isSecEng;
  const executable_repo_ids = can_execute_any_scan
    ? repoBranches.map((rb) => rb.id)
    : ownedRepoIds;

  return {
    can_manage_system,
    can_manage_assets,
    can_manage_skills,
    can_view_audit_logs,
    can_execute_any_scan,
    executable_repo_ids,
    owned_repo_ids: ownedRepoIds,
    owned_repo_count: ownedRepoIds.length,
    is_read_only_viewer:
      !can_manage_system &&
      !can_manage_assets &&
      !can_manage_skills &&
      executable_repo_ids.length === 0,
  };
}

export function buildAuthMePayload(
  user: AuthenticatedUser | null,
  members: PlatformMember[],
  repoBranches: RepoBranch[],
): AuthMeResponse {
  const ssoEnabled = isSsoEnabled();
  const permissions = computeEffectivePermissions(user, repoBranches);

  let devSwitchableUsers: DevSwitchableIdentity[] | undefined;
  if (!ssoEnabled) {
    devSwitchableUsers = members
      .filter((m) => m.enabled)
      .map((m) => {
        const ownedCount = repoBranches.filter(
          (rb) => matchesOwnerIdentity(m, rb.dev_owner) || matchesOwnerIdentity(m, rb.security_owner),
        ).length;
        const roleDesc =
          m.role === 'ADMIN'
            ? '全局管理员（资产/权限/算力/扫描/审计全部权限）'
            : m.role === 'SECURITY_ENGINEER'
              ? '安全研判工程师（全仓扫描、研判、Skills 策略）'
              : m.role === 'AUDITOR'
                ? '安全审计员（全站只读 + 操作日志审计）'
                : ownedCount > 0
                  ? `仓库责任人（仅对名下 ${ownedCount} 个分支具备执行/研判权，其余只读）`
                  : '普通研发访客（全站只读查看，无扫描执行与修改权）';
        return {
          username: m.username,
          display_name: m.display_name,
          department: m.department,
          role: m.role,
          owned_repo_count: ownedCount,
          description: roleDesc,
        };
      });
  }

  return {
    sso_enabled: ssoEnabled,
    sso_provider: getSsoProvider(),
    sso_login_url: getSsoLoginUrl(),
    authenticated: Boolean(user),
    user,
    permissions,
    dev_switchable_users: devSwitchableUsers,
  };
}

export function canExecuteRepoWithPerms(
  perms: EffectivePermissions,
  repoBranchId: string | null | undefined,
): boolean {
  if (perms.can_execute_any_scan) return true;
  if (!repoBranchId) return false;
  return perms.executable_repo_ids.includes(repoBranchId);
}

export function isValidWorkerToken(req: Request): boolean {
  const expected = process.env.SECGUARD_WORKER_TOKEN?.trim() || '';
  if (!expected) return true; // If unset, open for local worker testing
  const provided =
    req.header('x-worker-token')?.trim() ||
    (req.header('authorization')?.startsWith('Bearer ')
      ? req.header('authorization')!.slice(7).trim()
      : '');
  if (!provided) return false;
  return timingSafeEqualsStr(expected, provided);
}

export function formatActorDisplay(user: AuthenticatedUser | null): string {
  if (!user) return '未认证访客';
  if (user.display_name && user.username && !user.display_name.includes(user.username)) {
    return `${user.display_name} (${user.username})`;
  }
  return user.display_name || user.username;
}
