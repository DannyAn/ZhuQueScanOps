import { Client, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type {
  AgentCliType,
  ComputeSshProbeResult,
  ScanExecutionPhase,
  SecguardRepoOverrideMode,
} from '../src/shared/types';
import { validateSafeRepoUrl } from './crypto';

export interface ComputeSshConfig {
  accountId: string;
  sshHost: string;
  sshPort: number;
  sshUsername: string;
  sshPassword: string;
  agentCli: AgentCliType;
  secguardBin: string;
  sshWorkDir: string;
  provider: string;
  modelName: string;
  apiBaseUrl: string;
  apiKey: string;
}

export interface LaunchDetachedSshInput {
  taskId: string;
  repoName: string;
  gitUrl: string;
  branch: string;
  recordedCommitSha: string;
  forceFullScan: boolean;
  gitCredential?: {
    username: string;
    secret: string;
  } | null;
  skillPolicy: {
    disabled_skills: string[];
    shadow_skills: string[];
    sgre_exempt_macros: string[];
    skill_thresholds: Record<string, number>;
  };
  tomlInjection?: {
    userToml?: string | null;
    repoToml?: string | null;
    repoOverrideMode?: SecguardRepoOverrideMode;
  };
  ssh: ComputeSshConfig;
}

export interface LaunchDetachedSshResult {
  skipped_unchanged: boolean;
  commit_sha?: string;
  remote_pid?: number;
  remote_work_dir?: string;
  execution_phase: ScanExecutionPhase;
  initial_log: string;
}

export interface PollDetachedSshResult {
  finished: boolean;
  exit_code: number | null;
  commit_sha: string | null;
  sarif_raw: string | null;
  new_log_chunk: string;
  next_offset: number;
  execution_phase: ScanExecutionPhase | null;
}

const HOST_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,253}$/;
const USER_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const TASK_ID_REGEX = /^[a-zA-Z0-9_-]{3,64}$/;
const POSIX_PATH_REGEX = /^\/[a-zA-Z0-9._/@-]+$/;
const SECGUARD_CMD_REGEX = /^\/[a-zA-Z0-9._/@:-]+$/;

export function shQuote(value: string): string {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function validateSshHost(raw: string): { valid: boolean; value: string; reason?: string } {
  const value = raw.trim();
  if (!value) {
    return { valid: false, value, reason: 'SSH 服务器地址不能为空。' };
  }
  const lower = value.toLowerCase();
  if (lower === '169.254.169.254' || lower === 'metadata.google.internal') {
    return { valid: false, value, reason: '禁止配置云元数据保留地址作为 SSH 执行机。' };
  }
  if (!HOST_REGEX.test(value)) {
    return { valid: false, value, reason: 'SSH 服务器地址格式无效（仅支持 IPv4/IPv6/合法主机名）。' };
  }
  return { valid: true, value };
}

export function validateSshPort(port: unknown): { valid: boolean; value: number; reason?: string } {
  const num = Number(port ?? 22);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return { valid: false, value: 22, reason: 'SSH 端口必须为 1–65535 的整数。' };
  }
  return { valid: true, value: num };
}

export function validateSshUsername(raw: string): { valid: boolean; value: string; reason?: string } {
  const value = raw.trim();
  if (!USER_REGEX.test(value)) {
    return { valid: false, value, reason: 'SSH 用户名格式无效（仅支持字母、数字及 . _ -）。' };
  }
  return { valid: true, value };
}

export function validatePosixPath(
  raw: string,
  label: string,
): { valid: boolean; value: string; reason?: string } {
  const value = raw.trim().replace(/\/+$/, '') || '/';
  if (value === '/' || value.includes('..') || !POSIX_PATH_REGEX.test(value)) {
    return {
      valid: false,
      value,
      reason: `${label} 必须为安全的 POSIX 绝对路径（不允许空格、引号或 .. 路径穿越）。`,
    };
  }
  return { valid: true, value };
}

export function validateSecguardCommand(
  raw: string,
  label = 'Agent Slash 扫描指令',
): { valid: boolean; value: string; reason?: string } {
  const value = raw.trim();
  if (!value || value === '/' || value.includes('..') || !SECGUARD_CMD_REGEX.test(value)) {
    return {
      valid: false,
      value,
      reason: `${label} 必须为以 / 开头的安全指令或路径（如 /secguard-clang/secguard 或 /secguard-clang:secguard，不含空格或 ..）。`,
    };
  }
  return { valid: true, value };
}

export function sanitizeLogText(raw: string, extraSecrets: string[] = []): string {
  if (!raw) return '';
  let text = raw;
  for (const secret of extraSecrets) {
    const s = secret?.trim();
    if (s && s.length >= 4) {
      text = text.split(s).join('***');
    }
  }
  text = text.replace(/(https?:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1***:***@');
  text = text.replace(/(Bearer\s+|Basic\s+)[A-Za-z0-9._\-+=]+/gi, '$1***');
  text = text.replace(/(sk-|ghp_|glpat-|xoxb-|ch-y-|ch-g-)[A-Za-z0-9._\-]{6,}/gi, '$1***');
  return text;
}

export function extractLatestExecutionPhase(logText: string): ScanExecutionPhase | null {
  const regex = /===\s*\[PHASE:([A-Z_]+)\]\s*===/g;
  let last: string | null = null;
  let match: RegExpExecArray | null = null;
  while ((match = regex.exec(logText)) !== null) {
    last = match[1];
  }
  if (!last) return null;
  if (
    last === 'GIT_CLONE' ||
    last === 'AGENT_MODEL_SWITCH' ||
    last === 'SECGUARD_SCAN' ||
    last === 'SARIF_COLLECT' ||
    last === 'COMPLETED' ||
    last === 'FAILED'
  ) {
    return last;
  }
  return null;
}

function buildSshConnectConfig(ssh: {
  sshHost: string;
  sshPort: number;
  sshUsername: string;
  sshPassword: string;
}): ConnectConfig {
  return {
    host: ssh.sshHost,
    port: ssh.sshPort,
    username: ssh.sshUsername,
    password: ssh.sshPassword || undefined,
    readyTimeout: 8000,
    keepaliveInterval: 10000,
    keepaliveCountMax: 2,
  };
}

async function withSshConnection<T>(
  ssh: {
    sshHost: string;
    sshPort: number;
    sshUsername: string;
    sshPassword: string;
  },
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const hostCheck = validateSshHost(ssh.sshHost);
  if (!hostCheck.valid) throw new Error(hostCheck.reason);
  const portCheck = validateSshPort(ssh.sshPort);
  if (!portCheck.valid) throw new Error(portCheck.reason);
  const userCheck = validateSshUsername(ssh.sshUsername);
  if (!userCheck.valid) throw new Error(userCheck.reason);

  return new Promise<T>((resolve, reject) => {
    const conn = new Client();
    let settled = false;

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
      } catch {
        // ignore
      }
      reject(err);
    };

    const timer = setTimeout(() => {
      finishReject(new Error(`SSH 连接超时 (${hostCheck.value}:${portCheck.value})`));
    }, 12_000);

    conn.on('ready', async () => {
      try {
        const result = await fn(conn);
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          conn.end();
          resolve(result);
        }
      } catch (err) {
        clearTimeout(timer);
        finishReject(err instanceof Error ? err : new Error(String(err)));
      }
    });

    conn.on('error', (err) => {
      clearTimeout(timer);
      finishReject(new Error(`SSH 连接失败: ${err.message}`));
    });

    try {
      conn.connect(
        buildSshConnectConfig({
          sshHost: hostCheck.value,
          sshPort: portCheck.value,
          sshUsername: userCheck.value,
          sshPassword: ssh.sshPassword,
        }),
      );
    } catch (err) {
      clearTimeout(timer);
      finishReject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

function execSshCommand(
  conn: Client,
  command: string,
  timeoutMs = 15_000,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    let done = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        reject(new Error(`远程命令执行超时 (${timeoutMs}ms)`));
      }
    }, timeoutMs);

    conn.exec(command, (err, stream) => {
      if (err) {
        clearTimeout(timer);
        if (!done) {
          done = true;
          reject(err);
        }
        return;
      }
      let stdout = '';
      let stderr = '';
      stream.on('data', (chunk: Buffer) => {
        if (stdout.length < 256 * 1024) stdout += chunk.toString('utf8');
      });
      stream.stderr.on('data', (chunk: Buffer) => {
        if (stderr.length < 256 * 1024) stderr += chunk.toString('utf8');
      });
      stream.on('close', (code: number | null) => {
        clearTimeout(timer);
        if (!done) {
          done = true;
          resolve({ code: typeof code === 'number' ? code : 0, stdout, stderr });
        }
      });
    });
  });
}

function openSftp(conn: Client): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => {
      if (err) reject(err);
      else resolve(sftp);
    });
  });
}

function sftpWriteText(
  sftp: SFTPWrapper,
  remotePath: string,
  content: string,
  mode = 0o600,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const stream = sftp.createWriteStream(remotePath, { mode });
    stream.on('error', reject);
    stream.on('close', () => resolve());
    stream.end(Buffer.from(content, 'utf8'));
  });
}

function sftpStat(sftp: SFTPWrapper, remotePath: string): Promise<{ size: number } | null> {
  return new Promise((resolve) => {
    sftp.stat(remotePath, (err, stats) => {
      if (err || !stats) resolve(null);
      else resolve({ size: stats.size });
    });
  });
}

function sftpReadSlice(
  sftp: SFTPWrapper,
  remotePath: string,
  start: number,
  endInclusive: number,
): Promise<string> {
  if (endInclusive < start) return Promise.resolve('');
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const stream = sftp.createReadStream(remotePath, { start, end: endInclusive });
    stream.on('data', (c: Buffer) => chunks.push(c));
    stream.on('error', reject);
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function sftpReadFullText(sftp: SFTPWrapper, remotePath: string, maxBytes = 8 * 1024 * 1024): Promise<string | null> {
  return sftpStat(sftp, remotePath).then((st) => {
    if (!st) return null;
    if (st.size === 0) return '';
    const end = Math.min(st.size - 1, maxBytes - 1);
    return sftpReadSlice(sftp, remotePath, 0, end);
  });
}

export async function probeComputeSshHost(ssh: ComputeSshConfig): Promise<ComputeSshProbeResult> {
  const probedAt = new Date().toISOString();
  const hostCheck = validateSshHost(ssh.sshHost);
  if (!hostCheck.valid) {
    return {
      account_id: ssh.accountId,
      ssh_host: ssh.sshHost,
      ssh_port: ssh.sshPort,
      agent_cli: ssh.agentCli,
      reachable: false,
      probed_at: probedAt,
      message: hostCheck.reason || 'SSH 主机地址无效',
      capabilities: {},
    };
  }
  const cmdCheck = validateSecguardCommand(ssh.secguardBin, 'Agent Slash 扫描指令');
  if (!cmdCheck.valid) {
    return {
      account_id: ssh.accountId,
      ssh_host: ssh.sshHost,
      ssh_port: ssh.sshPort,
      agent_cli: ssh.agentCli,
      reachable: false,
      probed_at: probedAt,
      message: cmdCheck.reason || '扫描指令格式无效',
      capabilities: {},
    };
  }
  const workDirCheck = validatePosixPath(ssh.sshWorkDir, '容器工作目录');
  if (!workDirCheck.valid) {
    return {
      account_id: ssh.accountId,
      ssh_host: ssh.sshHost,
      ssh_port: ssh.sshPort,
      agent_cli: ssh.agentCli,
      reachable: false,
      probed_at: probedAt,
      message: workDirCheck.reason || '工作目录路径无效',
      capabilities: {},
    };
  }

  try {
    const cliName = ssh.agentCli;
    const isBinaryOnly = cliName === 'secguard-only';
    const probeCmd = [
      'export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin:$PATH"',
      'echo "ARCH=$(uname -srm 2>/dev/null || uname -a)"',
      'command -v git >/dev/null 2>&1 && echo "HAS_GIT=1" || echo "HAS_GIT=0"',
      isBinaryOnly
        ? 'echo "AGENT_PATH=secguard-only"'
        : `echo "AGENT_PATH=$(command -v ${shQuote(cliName)} 2>/dev/null || echo '')"`,
      isBinaryOnly
        ? `[ -x ${shQuote(cmdCheck.value)} ] && echo "HAS_SECGUARD=1" || echo "HAS_SECGUARD=0"`
        : `( [ -x ${shQuote(cmdCheck.value)} ] || find "$HOME/.codeagent" "$HOME/.claude" "$HOME/.config/opencode" /opt /secguard-clang -maxdepth 4 -iname "*secguard*" 2>/dev/null | grep -q . ) && echo "HAS_SECGUARD=1" || echo "HAS_SECGUARD=0"`,
      `mkdir -p ${shQuote(workDirCheck.value)} && [ -w ${shQuote(workDirCheck.value)} ] && echo "WORK_WRITABLE=1" || echo "WORK_WRITABLE=0"`,
      `df -Pk ${shQuote(workDirCheck.value)} 2>/dev/null | awk 'NR==2 {print "DISK_KB=" $4}' || true`,
    ].join(' && ');

    const res = await withSshConnection(ssh, (conn) => execSshCommand(conn, `bash -lc ${shQuote(probeCmd)}`, 12_000));
    const lines = res.stdout.split(/\r?\n/);
    const map = new Map<string, string>();
    for (const line of lines) {
      const idx = line.indexOf('=');
      if (idx > 0) {
        map.set(line.slice(0, idx).trim(), line.slice(idx + 1).trim());
      }
    }

    const hasGit = map.get('HAS_GIT') === '1';
    const agentPath = map.get('AGENT_PATH') || '';
    const hasAgentCli = isBinaryOnly ? true : Boolean(agentPath);
    const hasSecguard = map.get('HAS_SECGUARD') === '1';
    const workWritable = map.get('WORK_WRITABLE') === '1';
    const diskKb = Number(map.get('DISK_KB') || '0');
    const diskFreeGb = Number.isFinite(diskKb) && diskKb > 0 ? Number((diskKb / (1024 * 1024)).toFixed(1)) : null;

    const missing: string[] = [];
    if (!hasGit) missing.push('git');
    if (!hasAgentCli) missing.push(`Agent CLI (${cliName})`);
    if (isBinaryOnly && !hasSecguard) missing.push(`独立扫描程序 (${cmdCheck.value})`);
    if (!workWritable) missing.push(`可写工作目录 (${workDirCheck.value})`);

    const message =
      missing.length === 0
        ? isBinaryOnly
          ? `SSH 容器就绪：${cmdCheck.value} 可执行${diskFreeGb !== null ? `，剩余磁盘 ${diskFreeGb} GB` : ''}`
          : `SSH 容器就绪：${cliName} 已安装（将自动拼接指令 ${cmdCheck.value} 执行）${
              hasSecguard ? '，已检测到 secguard 插件/Skill' : ''
            }${diskFreeGb !== null ? `，剩余磁盘 ${diskFreeGb} GB` : ''}`
        : `SSH 已连通，但缺少运行依赖：${missing.join('、')}`;

    return {
      account_id: ssh.accountId,
      ssh_host: hostCheck.value,
      ssh_port: ssh.sshPort,
      agent_cli: ssh.agentCli,
      reachable: true,
      probed_at: probedAt,
      message,
      capabilities: {
        os_arch: map.get('ARCH') || undefined,
        has_git: hasGit,
        has_agent_cli: hasAgentCli,
        agent_cli_path: agentPath || undefined,
        has_secguard: hasSecguard,
        work_dir_writable: workWritable,
        disk_free_gb: diskFreeGb,
      },
    };
  } catch (err) {
    return {
      account_id: ssh.accountId,
      ssh_host: ssh.sshHost,
      ssh_port: ssh.sshPort,
      agent_cli: ssh.agentCli,
      reachable: false,
      probed_at: probedAt,
      message: err instanceof Error ? err.message : 'SSH 探测失败',
      capabilities: {},
    };
  }
}

export async function launchDetachedScanViaSsh(
  input: LaunchDetachedSshInput,
): Promise<LaunchDetachedSshResult> {
  if (!TASK_ID_REGEX.test(input.taskId)) {
    throw new Error('任务 ID 格式不合法，拒绝远程执行。');
  }
  const urlCheck = validateSafeRepoUrl(input.gitUrl);
  if (!urlCheck.valid) {
    throw new Error(urlCheck.reason || 'Git 仓库地址校验失败。');
  }
  const cmdCheck = validateSecguardCommand(input.ssh.secguardBin, 'Agent Slash 扫描指令');
  if (!cmdCheck.valid) throw new Error(cmdCheck.reason);
  const workRootCheck = validatePosixPath(input.ssh.sshWorkDir, '容器工作目录');
  if (!workRootCheck.valid) throw new Error(workRootCheck.reason);

  const remoteWorkDir = `${workRootCheck.value}/${input.taskId}`;
  const branch = input.branch.trim();
  if (!branch || /[\r\n\0]/.test(branch)) {
    throw new Error('目标分支名称不合法。');
  }

  return withSshConnection(input.ssh, async (conn) => {
    const sftp = await openSftp(conn);

    // 1. Optional remote SHA fast check unless forceFullScan is enabled
    const hasValidBaseline =
      !input.forceFullScan &&
      Boolean(input.recordedCommitSha) &&
      !/^0+$/.test(input.recordedCommitSha) &&
      input.recordedCommitSha !== 'snapshot-backfilled';

    const askpassScript = input.gitCredential?.secret
      ? [
          '#!/usr/bin/env bash',
          'case "$1" in',
          `  *Username*) printf '%s\\n' ${shQuote(input.gitCredential.username || 'x-access-token')} ;;`,
          `  *) printf '%s\\n' ${shQuote(input.gitCredential.secret)} ;;`,
          'esac',
          '',
        ].join('\n')
      : null;

    // Ensure remoteWorkDir + subdirs exist before optional ls-remote or run.sh upload
    await execSshCommand(
      conn,
      `mkdir -p ${shQuote(remoteWorkDir)} ${shQuote(`${remoteWorkDir}/out`)} ${shQuote(`${remoteWorkDir}/home`)} && chmod 700 ${shQuote(remoteWorkDir)}`,
      10_000,
    );

    if (askpassScript) {
      await sftpWriteText(sftp, `${remoteWorkDir}/git-askpass.sh`, askpassScript, 0o700);
    }

    if (hasValidBaseline) {
      const lsRemoteCmd = askpassScript
        ? `GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=${shQuote(`${remoteWorkDir}/git-askpass.sh`)} git ls-remote ${shQuote(input.gitUrl)} ${shQuote(`refs/heads/${branch}`)}`
        : `GIT_TERMINAL_PROMPT=0 git ls-remote ${shQuote(input.gitUrl)} ${shQuote(`refs/heads/${branch}`)}`;
      const lsRes = await execSshCommand(conn, lsRemoteCmd, 15_000).catch(() => ({
        code: 1,
        stdout: '',
        stderr: '',
      }));
      if (lsRes.code === 0 && lsRes.stdout.trim()) {
        const remoteSha = lsRes.stdout.trim().split(/\s+/)[0];
        if (remoteSha && remoteSha === input.recordedCommitSha) {
          await execSshCommand(conn, `rm -rf ${shQuote(remoteWorkDir)}`, 8_000).catch(() => {});
          return {
            skipped_unchanged: true,
            commit_sha: remoteSha,
            execution_phase: 'COMPLETED',
            initial_log: `[PRECHECK] 远端分支 ${branch} HEAD (${remoteSha.slice(0, 12)}) 与上次已扫基线一致，跳过执行并释放槽位。\n`,
          };
        }
      }
    }

    // 2. Write dynamic skill policy JSON (disabled/shadow skills & sgre macros)
    const policyPayload = {
      task_id: input.taskId,
      repo_name: input.repoName,
      branch,
      agent_cli: input.ssh.agentCli,
      compute_provider: input.ssh.provider,
      compute_model: input.ssh.modelName,
      ...input.skillPolicy,
    };
    await sftpWriteText(
      sftp,
      `${remoteWorkDir}/secguard-policy.json`,
      JSON.stringify(policyPayload, null, 2),
      0o600,
    );

    // 2.5 Write user-level & repo-level secguard.toml overrides when enabled
    const hasUserToml = Boolean(input.tomlInjection?.userToml && input.tomlInjection.userToml.trim());
    const repoOverrideMode: SecguardRepoOverrideMode =
      input.tomlInjection?.repoOverrideMode || 'PLATFORM_OVERWRITE';
    const hasRepoToml = Boolean(
      repoOverrideMode !== 'DISABLED' &&
        input.tomlInjection?.repoToml &&
        input.tomlInjection.repoToml.trim(),
    );

    if (hasUserToml && input.tomlInjection?.userToml) {
      await sftpWriteText(sftp, `${remoteWorkDir}/user-secguard.toml`, input.tomlInjection.userToml, 0o600);
    }
    if (hasRepoToml && input.tomlInjection?.repoToml) {
      await sftpWriteText(sftp, `${remoteWorkDir}/repo-secguard.toml`, input.tomlInjection.repoToml, 0o600);
    }

    // 3. Write run.sh (git clone -> secguard.toml inject -> model switch -> headless codeagent/claude/opencode slash cmd -> sarif)
    const runScript = buildRemoteRunScript({
      taskId: input.taskId,
      remoteWorkDir,
      gitUrl: input.gitUrl,
      branch,
      hasAskpass: Boolean(askpassScript),
      hasUserToml,
      hasRepoToml,
      repoOverrideMode,
      ssh: input.ssh,
      secguardBin: cmdCheck.value,
    });
    await sftpWriteText(sftp, `${remoteWorkDir}/run.sh`, runScript, 0o700);

    // 4. Launch detached runner inside its own session / PGID so SSH disconnect never kills 30-60 min scan
    const launchCmd = [
      `setsid nohup bash ${shQuote(`${remoteWorkDir}/run.sh`)} > ${shQuote(`${remoteWorkDir}/scan.log`)} 2>&1 < /dev/null &`,
      `PID=$!`,
      `echo "$PID" > ${shQuote(`${remoteWorkDir}/run.pid`)}`,
      `echo "$PID"`,
    ].join(' ');
    const launchRes = await execSshCommand(conn, launchCmd, 10_000);
    const parsedPid = Number.parseInt(launchRes.stdout.trim().split(/\s+/).pop() || '0', 10);
    if (!Number.isFinite(parsedPid) || parsedPid <= 0) {
      throw new Error(`容器脱离启动失败，未获取到有效 PID：${launchRes.stderr || launchRes.stdout}`);
    }

    const headerLog = [
      `[DISPATCH] 已通过 SSH 连接执行机 ${input.ssh.sshUsername}@${input.ssh.sshHost}:${input.ssh.sshPort}`,
      `[DISPATCH] 工作目录: ${remoteWorkDir} · 后台进程 PID: ${parsedPid}`,
      `[DISPATCH] 目标算力模型: ${input.ssh.provider} / ${input.ssh.modelName} · Agent CLI: ${input.ssh.agentCli}`,
      `[DISPATCH] TOML 配置注入: 用户级=${hasUserToml ? '~/.codeagent/secguard.toml' : '沿用容器默认'} · 仓库级=${hasRepoToml ? `.codeagent/secguard-clang/secguard.toml (${repoOverrideMode})` : '沿用仓库自带'}`,
      `[DISPATCH] Agent Slash 扫描指令: ${cmdCheck.value} (detached setsid，支持 30–60 分钟断线续传日志追踪)\n`,
    ].join('\n');

    return {
      skipped_unchanged: false,
      remote_pid: parsedPid,
      remote_work_dir: remoteWorkDir,
      execution_phase: 'GIT_CLONE',
      initial_log: headerLog,
    };
  });
}

function buildRemoteRunScript(opts: {
  taskId: string;
  remoteWorkDir: string;
  gitUrl: string;
  branch: string;
  hasAskpass: boolean;
  hasUserToml: boolean;
  hasRepoToml: boolean;
  repoOverrideMode: SecguardRepoOverrideMode;
  ssh: ComputeSshConfig;
  secguardBin: string;
}): string {
  const wd = opts.remoteWorkDir;
  const homeDir = `${wd}/home`;
  const outDir = `${wd}/out`;
  const repoDir = `${wd}/repo`;

  const codeagentCfg = JSON.stringify(
    {
      provider: opts.ssh.provider,
      model: opts.ssh.modelName,
      base_url: opts.ssh.apiBaseUrl,
      ...(opts.ssh.apiKey ? { api_key: opts.ssh.apiKey } : {}),
    },
    null,
    2,
  );

  return `#!/usr/bin/env bash
set -uo pipefail
ORIG_HOME="$HOME"
export PATH="$ORIG_HOME/.local/bin:$ORIG_HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin:$PATH"

WORKDIR=${shQuote(wd)}
OUT_DIR=${shQuote(outDir)}
REPO_DIR=${shQuote(repoDir)}
export HOME=${shQuote(homeDir)}

mkdir -p "$OUT_DIR" "$HOME/.codeagent" "$HOME/.claude" "$HOME/.config/opencode"

# Preserve pre-installed Agent commands / skills / plugins from container user's ORIG_HOME
# while isolating model config files per task so concurrent tasks never overwrite each other.
for BASE_REL in ".codeagent" ".claude" ".config/opencode"; do
  if [ -d "$ORIG_HOME/$BASE_REL" ]; then
    for SUB in commands plugins skills agents mcp.json CLAUDE.md AGENTS.md; do
      if [ -e "$ORIG_HOME/$BASE_REL/$SUB" ] && [ ! -e "$HOME/$BASE_REL/$SUB" ]; then
        ln -s "$ORIG_HOME/$BASE_REL/$SUB" "$HOME/$BASE_REL/$SUB" 2>/dev/null || true
      fi
    done
  fi
done

# Materialize user-level ~/.codeagent/secguard.toml (or fall back to container ORIG_HOME)
${
  opts.hasUserToml
    ? [
        'cp "$WORKDIR/user-secguard.toml" "$HOME/.codeagent/secguard.toml"',
        'cp "$WORKDIR/user-secguard.toml" "$HOME/.claude/secguard.toml" 2>/dev/null || true',
        'export SECGUARD_USER_CONFIG="$HOME/.codeagent/secguard.toml"',
        'echo "[SECGUARD_CFG] 已写入用户级配置: $HOME/.codeagent/secguard.toml"',
      ].join('\n')
    : [
        'if [ -f "$ORIG_HOME/.codeagent/secguard.toml" ]; then',
        '  ln -s "$ORIG_HOME/.codeagent/secguard.toml" "$HOME/.codeagent/secguard.toml" 2>/dev/null || true',
        '  export SECGUARD_USER_CONFIG="$HOME/.codeagent/secguard.toml"',
        '  echo "[SECGUARD_CFG] 未开启平台用户级覆盖，沿用容器预置: $ORIG_HOME/.codeagent/secguard.toml"',
        'fi',
      ].join('\n')
}

cleanup_secrets() {
  rm -f "$WORKDIR/git-askpass.sh" 2>/dev/null || true
}
trap cleanup_secrets EXIT

echo "=== [PHASE:GIT_CLONE] ==="
echo "[$(date -Iseconds)] 开始拉取仓库源码: ${opts.gitUrl} (分支: ${opts.branch})"
${
  opts.hasAskpass
    ? 'export GIT_ASKPASS="$WORKDIR/git-askpass.sh"\nexport GIT_TERMINAL_PROMPT=0'
    : 'export GIT_TERMINAL_PROMPT=0'
}
if ! git clone --depth=1 --branch ${shQuote(opts.branch)} ${shQuote(opts.gitUrl)} "$REPO_DIR"; then
  echo "[ERROR] git clone 失败，请检查仓库地址、目标分支或 Git 凭证。"
  echo 12 > "$OUT_DIR/exit.code"
  exit 12
fi
rm -f "$WORKDIR/git-askpass.sh" 2>/dev/null || true
COMMIT_SHA=$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo "unknown")
echo "$COMMIT_SHA" > "$OUT_DIR/commit.sha"
echo "[$(date -Iseconds)] 源码拉取完成，当前 Commit SHA: $COMMIT_SHA"

# Materialize repo-level .codeagent/secguard-clang/secguard.toml according to override_mode
# Native secguard reading order: --config > SECGUARD_CONFIG > .codeagent/secguard.toml > .codeagent/secguard-clang/secguard.toml > ~/.codeagent/secguard.toml
${
  opts.hasRepoToml && opts.repoOverrideMode === 'PLATFORM_OVERWRITE'
    ? [
        'mkdir -p "$REPO_DIR/.codeagent/secguard-clang"',
        'cp "$WORKDIR/repo-secguard.toml" "$REPO_DIR/.codeagent/secguard-clang/secguard.toml"',
        'export SECGUARD_CONFIG="$REPO_DIR/.codeagent/secguard-clang/secguard.toml"',
        'echo "[SECGUARD_CFG] 已按 PLATFORM_OVERWRITE 覆盖写入 .codeagent/secguard-clang/secguard.toml 并设置 SECGUARD_CONFIG"',
      ].join('\n')
    : opts.hasRepoToml && opts.repoOverrideMode === 'FALLBACK_IF_MISSING'
      ? [
          'if [ -f "$REPO_DIR/.codeagent/secguard.toml" ]; then',
          '  echo "[SECGUARD_CFG] 检测到仓库自带 .codeagent/secguard.toml，按 FALLBACK_IF_MISSING 保留原仓文件"',
          'elif [ -f "$REPO_DIR/.codeagent/secguard-clang/secguard.toml" ]; then',
          '  echo "[SECGUARD_CFG] 检测到仓库自带 .codeagent/secguard-clang/secguard.toml，按 FALLBACK_IF_MISSING 保留原仓文件"',
          'else',
          '  mkdir -p "$REPO_DIR/.codeagent/secguard-clang"',
          '  cp "$WORKDIR/repo-secguard.toml" "$REPO_DIR/.codeagent/secguard-clang/secguard.toml"',
          '  echo "[SECGUARD_CFG] 仓库未自带 secguard.toml，已按 FALLBACK_IF_MISSING 策略注入 .codeagent/secguard-clang/secguard.toml"',
          'fi',
        ].join('\n')
      : [
          'if [ -f "$REPO_DIR/.codeagent/secguard.toml" ]; then',
          '  echo "[SECGUARD_CFG] 使用代码仓库原生 .codeagent/secguard.toml"',
          'elif [ -f "$REPO_DIR/.codeagent/secguard-clang/secguard.toml" ]; then',
          '  echo "[SECGUARD_CFG] 使用代码仓库原生 .codeagent/secguard-clang/secguard.toml"',
          'else',
          '  echo "[SECGUARD_CFG] 原仓无 secguard.toml，将自动回落至用户级 ~/.codeagent/secguard.toml"',
          'fi',
        ].join('\n')
}

echo "=== [PHASE:AGENT_MODEL_SWITCH] ==="
export SECGUARD_AGENT_CLI=${shQuote(opts.ssh.agentCli)}
export SECGUARD_PROVIDER=${shQuote(opts.ssh.provider)}
export SECGUARD_MODEL=${shQuote(opts.ssh.modelName)}
export SECGUARD_BASE_URL=${shQuote(opts.ssh.apiBaseUrl)}
export CODEAGENT_PROVIDER=${shQuote(opts.ssh.provider)}
export CODEAGENT_MODEL=${shQuote(opts.ssh.modelName)}
export CODEAGENT_BASE_URL=${shQuote(opts.ssh.apiBaseUrl)}
export ANTHROPIC_BASE_URL=${shQuote(opts.ssh.apiBaseUrl)}
export ANTHROPIC_MODEL=${shQuote(opts.ssh.modelName)}
export OPENAI_BASE_URL=${shQuote(opts.ssh.apiBaseUrl)}
export OPENAI_MODEL=${shQuote(opts.ssh.modelName)}
${
  opts.ssh.apiKey
    ? [
        `export SECGUARD_API_KEY=${shQuote(opts.ssh.apiKey)}`,
        `export CODEAGENT_API_KEY=${shQuote(opts.ssh.apiKey)}`,
        `export ANTHROPIC_API_KEY=${shQuote(opts.ssh.apiKey)}`,
        `export OPENAI_API_KEY=${shQuote(opts.ssh.apiKey)}`,
      ].join('\n')
    : ''
}

cat > "$HOME/.codeagent/config.json" <<'JSON_EOF'
${codeagentCfg}
JSON_EOF
cp "$HOME/.codeagent/config.json" "$HOME/.claude/settings.json" 2>/dev/null || true
cp "$HOME/.codeagent/config.json" "$HOME/.config/opencode/config.json" 2>/dev/null || true

if [ "$SECGUARD_AGENT_CLI" != "secguard-only" ]; then
  if command -v "$SECGUARD_AGENT_CLI" >/dev/null 2>&1; then
    echo "[$(date -Iseconds)] 已检测到 $SECGUARD_AGENT_CLI ($(command -v "$SECGUARD_AGENT_CLI"))，已切换隔离配置至模型 ${opts.ssh.provider}/${opts.ssh.modelName}"
  else
    echo "[ERROR] 容器内未找到指定的 Agent CLI: $SECGUARD_AGENT_CLI"
    echo 13 > "$OUT_DIR/exit.code"
    exit 13
  fi
fi

echo "=== [PHASE:SECGUARD_SCAN] ==="
SECGUARD_CMD=${shQuote(opts.secguardBin)}
SARIF_OUT="$OUT_DIR/result.sarif"
cd "$REPO_DIR"

if [ "$SECGUARD_AGENT_CLI" = "secguard-only" ]; then
  if [ ! -x "$SECGUARD_CMD" ]; then
    echo "[ERROR] secguard-only 模式下未找到可执行程序: $SECGUARD_CMD"
    echo 14 > "$OUT_DIR/exit.code"
    exit 14
  fi
  echo "[$(date -Iseconds)] 启动独立扫描程序: $SECGUARD_CMD --repo $REPO_DIR --output $SARIF_OUT --format sarif --model $SECGUARD_MODEL"
  "$SECGUARD_CMD" \\
    --repo "$REPO_DIR" \\
    --output "$SARIF_OUT" \\
    --format sarif \\
    --model "$SECGUARD_MODEL" \\
    --policy "$WORKDIR/secguard-policy.json"
  SCAN_RC=$?
else
  AGENT_PROMPT="${'${SECGUARD_CMD}'}
请对当前代码仓库 ($REPO_DIR，分支 ${opts.branch}) 执行完整安全扫描，优先加载用户级配置 ~/.codeagent/secguard.toml 与仓库级配置 .codeagent/secguard-clang/secguard.toml（以及策略快照 $WORKDIR/secguard-policy.json），并在完成后将 SARIF 2.1.0 报告输出到 $SARIF_OUT（若默认输出至 .codeagent/secguard-clang/scans/latest/result.sarif 也可）。"

  HELP_TEXT=$("$SECGUARD_AGENT_CLI" --help 2>&1 || true)
  CLI_ARGS=()

  if [ "$SECGUARD_AGENT_CLI" = "opencode" ]; then
    if printf '%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])run([[:space:]]|$)'; then
      CLI_ARGS+=("run")
    elif printf '%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])-p([[:space:],]|$)'; then
      CLI_ARGS+=("-p")
    fi
    if printf '%s' "$HELP_TEXT" | grep -q -- "--model"; then
      CLI_ARGS+=("--model" "$SECGUARD_MODEL")
    fi
    CLI_ARGS+=("$AGENT_PROMPT")
  else
    # codeagent / claude headless print invocation passing the slash command as prompt
    if printf '%s' "$HELP_TEXT" | grep -q -- "--print"; then
      CLI_ARGS+=("-p")
    elif printf '%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])-p([[:space:],]|$)'; then
      CLI_ARGS+=("-p")
    fi
    if printf '%s' "$HELP_TEXT" | grep -q -- "--model"; then
      CLI_ARGS+=("--model" "$SECGUARD_MODEL")
    fi
    if printf '%s' "$HELP_TEXT" | grep -q -- "--dangerously-skip-permissions"; then
      CLI_ARGS+=("--dangerously-skip-permissions")
    elif printf '%s' "$HELP_TEXT" | grep -q -- "--permission-mode"; then
      CLI_ARGS+=("--permission-mode" "bypassPermissions")
    fi
    CLI_ARGS+=("$AGENT_PROMPT")
  fi

  echo "[$(date -Iseconds)] 以非交互模式启动 $SECGUARD_AGENT_CLI 并发送 Slash 扫描指令: $SECGUARD_CMD (模型: $SECGUARD_MODEL)"
  "$SECGUARD_AGENT_CLI" "${'${CLI_ARGS[@]}'}"
  SCAN_RC=$?
fi

# Collect SARIF from common secguard-clang output locations
if [ ! -f "$SARIF_OUT" ]; then
  for CAND in \\
    "$REPO_DIR/.codeagent/secguard-clang/scans/latest/result.sarif" \\
    "$REPO_DIR/.claude/secguard-clang/scans/latest/result.sarif" \\
    "$REPO_DIR/result.sarif" \\
    "$REPO_DIR/secguard.sarif" \\
    "$REPO_DIR/secguard-results.sarif" \\
    "$WORKDIR/result.sarif"; do
    if [ -f "$CAND" ]; then
      cp "$CAND" "$SARIF_OUT"
      break
    fi
  done
fi

if [ ! -f "$SARIF_OUT" ]; then
  FOUND_SARIF=$(find "$REPO_DIR" -maxdepth 5 -type f -name "*.sarif" 2>/dev/null | head -n 1 || true)
  if [ -n "$FOUND_SARIF" ] && [ -f "$FOUND_SARIF" ]; then
    cp "$FOUND_SARIF" "$SARIF_OUT"
  fi
fi

echo "=== [PHASE:SARIF_COLLECT] ==="
if [ "$SCAN_RC" -ne 0 ] && [ ! -f "$SARIF_OUT" ]; then
  echo "[ERROR] $SECGUARD_AGENT_CLI 执行 $SECGUARD_CMD 退出异常 (exit_code=$SCAN_RC)"
  echo "$SCAN_RC" > "$OUT_DIR/exit.code"
  exit "$SCAN_RC"
fi

if [ ! -f "$SARIF_OUT" ]; then
  echo "[ERROR] $SECGUARD_AGENT_CLI 已结束 (exit_code=$SCAN_RC)，但未在 $SARIF_OUT 或 .codeagent/secguard-clang/scans/latest/result.sarif 检测到 SARIF 结果。"
  echo 15 > "$OUT_DIR/exit.code"
  exit 15
fi

echo "[$(date -Iseconds)] SARIF 结果已就绪 ($SARIF_OUT)，准备回传朱雀平台入库。"
echo 0 > "$OUT_DIR/exit.code"
exit 0
`;
}

export async function pollDetachedScanViaSsh(opts: {
  taskId: string;
  remotePid: number;
  remoteWorkDir: string;
  logOffset: number;
  extraSecrets?: string[];
  ssh: ComputeSshConfig;
}): Promise<PollDetachedSshResult> {
  const wd = opts.remoteWorkDir;
  const secrets = [
    opts.ssh.sshPassword,
    opts.ssh.apiKey,
    ...(opts.extraSecrets || []),
  ].filter(Boolean);

  return withSshConnection(opts.ssh, async (conn) => {
    const sftp = await openSftp(conn);

    // 1. Read incremental slice from scan.log
    let nextOffset = opts.logOffset || 0;
    let newLogRaw = '';
    const logStat = await sftpStat(sftp, `${wd}/scan.log`);
    if (logStat && logStat.size > nextOffset) {
      const readEnd = Math.min(logStat.size - 1, nextOffset + 512 * 1024 - 1);
      newLogRaw = await sftpReadSlice(sftp, `${wd}/scan.log`, nextOffset, readEnd);
      nextOffset = readEnd + 1;
    }

    const newLogChunk = sanitizeLogText(newLogRaw, secrets);
    const executionPhase = extractLatestExecutionPhase(newLogChunk);

    // 2. Check exit.code first
    const exitRaw = await sftpReadFullText(sftp, `${wd}/out/exit.code`, 64);
    let finished = false;
    let exitCode: number | null = null;

    if (exitRaw !== null && exitRaw.trim() !== '') {
      finished = true;
      const parsed = Number.parseInt(exitRaw.trim(), 10);
      exitCode = Number.isFinite(parsed) ? parsed : 1;
    } else if (opts.remotePid > 0) {
      // Check if PID is still running
      const psRes = await execSshCommand(
        conn,
        `ps -p ${opts.remotePid} -o pid= >/dev/null 2>&1 && echo "ALIVE" || echo "GONE"`,
        8_000,
      );
      if (psRes.stdout.trim() === 'GONE') {
        // Re-check exit.code once in case process exited right between stat calls
        const exitRetry = await sftpReadFullText(sftp, `${wd}/out/exit.code`, 64);
        finished = true;
        if (exitRetry !== null && exitRetry.trim() !== '') {
          const parsed = Number.parseInt(exitRetry.trim(), 10);
          exitCode = Number.isFinite(parsed) ? parsed : 1;
        } else {
          exitCode = 137;
        }
      }
    }

    if (!finished) {
      return {
        finished: false,
        exit_code: null,
        commit_sha: null,
        sarif_raw: null,
        new_log_chunk: newLogChunk,
        next_offset: nextOffset,
        execution_phase: executionPhase,
      };
    }

    // Pull any remaining log tail before cleanup
    const finalStat = await sftpStat(sftp, `${wd}/scan.log`);
    let finalChunk = newLogChunk;
    if (finalStat && finalStat.size > nextOffset) {
      const rest = await sftpReadSlice(
        sftp,
        `${wd}/scan.log`,
        nextOffset,
        Math.min(finalStat.size - 1, nextOffset + 512 * 1024 - 1),
      );
      finalChunk += sanitizeLogText(rest, secrets);
      nextOffset = finalStat.size;
    }

    const commitRaw = await sftpReadFullText(sftp, `${wd}/out/commit.sha`, 128);
    const commitSha = commitRaw ? commitRaw.trim().split(/\s+/)[0] : null;
    const sarifRaw =
      exitCode === 0 ? await sftpReadFullText(sftp, `${wd}/out/result.sarif`, 12 * 1024 * 1024) : null;

    // Clean remote working directory & any leftover ephemeral files
    await execSshCommand(conn, `rm -rf ${shQuote(wd)}`, 10_000).catch(() => {});

    return {
      finished: true,
      exit_code: exitCode,
      commit_sha: commitSha,
      sarif_raw: sarifRaw,
      new_log_chunk: finalChunk,
      next_offset: nextOffset,
      execution_phase: extractLatestExecutionPhase(finalChunk) || (exitCode === 0 ? 'COMPLETED' : 'FAILED'),
    };
  });
}

export async function abortDetachedScanViaSsh(opts: {
  remotePid: number | null;
  remoteWorkDir: string | null;
  ssh: ComputeSshConfig;
}): Promise<void> {
  if (!opts.ssh.sshHost) return;
  const cmds: string[] = [];
  if (opts.remotePid && opts.remotePid > 0) {
    const pid = Math.floor(opts.remotePid);
    cmds.push(
      `kill -TERM -- -${pid} 2>/dev/null || kill -TERM ${pid} 2>/dev/null || true`,
      'sleep 1',
      `kill -KILL -- -${pid} 2>/dev/null || kill -KILL ${pid} 2>/dev/null || true`,
    );
  }
  if (opts.remoteWorkDir && opts.remoteWorkDir.startsWith('/')) {
    cmds.push(`rm -rf ${shQuote(opts.remoteWorkDir)} 2>/dev/null || true`);
  }
  if (cmds.length === 0) return;

  await withSshConnection(opts.ssh, (conn) => execSshCommand(conn, cmds.join(' ; '), 12_000));
}
