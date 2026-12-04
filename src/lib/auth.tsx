import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { api, setAuthToken } from './api';
import type { AuthMeResponse, EffectivePermissions } from '../shared/types';

const EMPTY_PERMS: EffectivePermissions = {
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

interface AuthContextValue {
  auth: AuthMeResponse | null;
  authLoading: boolean;
  permissions: EffectivePermissions;
  refreshAuth: () => Promise<void>;
  switchDevUser: (username: string) => Promise<void>;
  logout: () => Promise<void>;
  canExecuteRepo: (repoBranchId: string | null | undefined) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [authLoading, setAuthLoading] = useState(true);

  const refreshAuth = useCallback(async () => {
    try {
      const me = await api.getAuthMe();
      setAuth(me);
    } catch {
      // Keep prior state or unauthenticated shell
    } finally {
      setAuthLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const switchDevUser = useCallback(async (username: string) => {
    const res = await api.devSwitchIdentity(username);
    setAuthToken(res.token || null);
    setAuth({
      sso_enabled: res.sso_enabled,
      sso_provider: res.sso_provider,
      sso_login_url: res.sso_login_url,
      authenticated: res.authenticated,
      user: res.user,
      permissions: res.permissions,
      dev_switchable_users: res.dev_switchable_users,
    });
  }, []);

  const logout = useCallback(async () => {
    await api.logout().catch(() => undefined);
    setAuthToken(null);
    await refreshAuth();
  }, [refreshAuth]);

  const permissions = auth?.permissions ?? EMPTY_PERMS;

  const executableRepoSet = useMemo(
    () => new Set(permissions.executable_repo_ids),
    [permissions.executable_repo_ids],
  );

  const canExecuteRepo = useCallback(
    (repoBranchId: string | null | undefined) => {
      if (permissions.can_execute_any_scan) return true;
      if (!repoBranchId) return false;
      return executableRepoSet.has(repoBranchId);
    },
    [permissions.can_execute_any_scan, executableRepoSet],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      auth,
      authLoading,
      permissions,
      refreshAuth,
      switchDevUser,
      logout,
      canExecuteRepo,
    }),
    [auth, authLoading, permissions, refreshAuth, switchDevUser, logout, canExecuteRepo],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
