import type { ScanExecutionPhase } from '../src/shared/types';
import { db } from './db';
import { parseSarifPayload } from './sarif';
import { launchDetachedScanViaSsh, pollDetachedScanViaSsh } from './sshRunner';

let orchestratorTimer: NodeJS.Timeout | null = null;
let inFlightTick = false;
let soonTimer: NodeJS.Timeout | null = null;

const inFlightTaskPolls = new Map<string, Promise<void>>();
const lastOnDemandSyncAt = new Map<string, number>();

const PHASE_LABEL_MAP: Record<ScanExecutionPhase, string> = {
  QUEUED: '任务排队中',
  GIT_CLONE: '正在容器内拉取最新分支代码 (git clone)...',
  AGENT_MODEL_SWITCH: '已启动 Agent CLI 并切换至目标模型，准备调用 secguard...',
  SECGUARD_SCAN: 'secguard-clang (sgre + Skills) 正在深度分析中...',
  SARIF_COLLECT: '正在回收 SARIF 结果与 SFTP 完整日志...',
  COMPLETED: '扫描已完成并完成 SARIF 入库',
  FAILED: '容器扫描执行失败',
  CANCELLED: '扫描任务已取消',
};

function describePhase(phase: ScanExecutionPhase | null, agentCli: string | null): string | undefined {
  if (!phase) return undefined;
  if (phase === 'AGENT_MODEL_SWITCH' && agentCli) {
    return `已启动 ${agentCli} 并切换模型配置，准备执行 secguard...`;
  }
  return PHASE_LABEL_MAP[phase];
}

function extractTailErrorReason(content: string): string {
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const errLine = [...lines].reverse().find((l) => /\[ERROR\]|fatal:|error:/i.test(l));
  if (errLine) return errLine.slice(0, 320);
  const tail = lines.slice(-3).join(' | ');
  return tail ? tail.slice(0, 320) : '容器内 secguard 进程异常退出（详见任务执行日志）。';
}

async function pollSingleRunningSshTask(taskId: string): Promise<void> {
  const existing = inFlightTaskPolls.get(taskId);
  if (existing) {
    return existing;
  }

  const run = (async () => {
    const task = db.raw.scan_tasks.find((t) => t.id === taskId);
    if (
      !task ||
      task.is_batch_parent ||
      task.status !== 'RUNNING' ||
      task.execution_backend !== 'SSH_CONTAINER' ||
      !task.compute_account_id ||
      !task.remote_work_dir
    ) {
      return;
    }

    const ssh = db.getDecryptedComputeSshConfig(task.compute_account_id);
    if (!ssh) {
      db.markSshTaskFailedOrRetry(task.id, '关联的算力账号 SSH 配置已失效或被清除。');
      return;
    }

    const gitCred = db.getDecryptedGitCredential(task.token_id);
    const extraSecrets = gitCred?.secret ? [gitCred.secret] : [];

    try {
      const poll = await pollDetachedScanViaSsh({
        taskId: task.id,
        remotePid: task.remote_pid || 0,
        remoteWorkDir: task.remote_work_dir,
        logOffset: task.log_offset || 0,
        extraSecrets,
        ssh,
      });

      // Re-check task status in case user cancelled while SFTP poll was in flight
      const freshTask = db.raw.scan_tasks.find((t) => t.id === task.id);
      if (!freshTask || freshTask.status !== 'RUNNING') {
        return;
      }

      if (!poll.finished) {
        db.updateSshTaskProgress(task.id, {
          logOffset: poll.next_offset,
          executionPhase: poll.execution_phase,
          statusMessage: describePhase(poll.execution_phase, freshTask.agent_cli || ssh.agentCli),
          newLogChunk: poll.new_log_chunk,
        });
        return;
      }

      if (poll.new_log_chunk) {
        db.appendTaskLog(task.id, poll.new_log_chunk);
      }

      if (poll.exit_code === 0 && poll.sarif_raw) {
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(poll.sarif_raw);
        } catch (err) {
          db.markSshTaskFailedOrRetry(
            task.id,
            `SARIF 结果文件 JSON 解析失败: ${err instanceof Error ? err.message : String(err)}`,
            `\n[ERROR] SARIF 解析失败: ${err instanceof Error ? err.message : String(err)}\n`,
          );
          return;
        }

        try {
          const issues = parseSarifPayload(parsedJson);
          const logTail = db.readTaskLog(task.id, 8192).content;
          db.completeScanTaskFromCallback({
            taskId: task.id,
            status: 'SUCCEEDED',
            commitSha: poll.commit_sha || undefined,
            issues,
            workerId: ssh.sshHost,
            executionLogTail: logTail,
          });
        } catch (err) {
          db.markSshTaskFailedOrRetry(
            task.id,
            `SARIF 入库校验失败: ${err instanceof Error ? err.message : String(err)}`,
            `\n[ERROR] SARIF 入库失败: ${err instanceof Error ? err.message : String(err)}\n`,
          );
        }
        return;
      }

      const logContent = db.readTaskLog(task.id, 32 * 1024).content;
      const reason =
        poll.exit_code === 0
          ? 'secguard 返回 exit_code=0，但未在工作区产出合法 result.sarif 文件。'
          : `容器扫描异常退出 (exit_code=${poll.exit_code ?? 'unknown'}): ${extractTailErrorReason(logContent)}`;
      db.markSshTaskFailedOrRetry(task.id, reason, `\n[ERROR] ${reason}\n`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const staleMs = task.last_heartbeat_at ? Date.now() - Date.parse(task.last_heartbeat_at) : 0;
      // Append transient SSH poll warning without failing immediately unless unreachable > 4 minutes
      const warnLine = `\n[WARN ${new Date().toISOString()}] SFTP 日志轮询暂不可达 (${msg})，将在下一轮重试...\n`;
      db.appendTaskLog(task.id, warnLine);
      if (staleMs > 240_000) {
        db.markSshTaskFailedOrRetry(task.id, `SSH 轮询连续失联超过 4 分钟: ${msg}`);
      }
    }
  })().finally(() => {
    inFlightTaskPolls.delete(taskId);
  });

  inFlightTaskPolls.set(taskId, run);
  return run;
}

async function dispatchQueuedSshTasks(): Promise<void> {
  const candidates = db.selectDispatchableSshCandidates();
  if (candidates.length === 0) return;

  const skillPolicy = db.getSkillPolicySnapshot();

  for (const item of candidates) {
    const { task, repoBranch, ssh, accountName } = item;
    // Double-check still queued
    const fresh = db.raw.scan_tasks.find((t) => t.id === task.id);
    if (!fresh || (fresh.status !== 'QUEUED' && fresh.status !== 'PENDING')) {
      continue;
    }

    db.markSshTaskLaunching(task.id, ssh.sshHost, ssh.agentCli, ssh.accountId, accountName);

    const gitCred = db.getDecryptedGitCredential(task.token_id);
    const recordedCommit = repoBranch?.last_commit_sha || task.target_snapshot?.commit_sha_at_creation || '';
    const tomlInjection = db.resolveEffectiveTomlForTask(task.created_by, task.repo_branch_id);

    try {
      const launchRes = await launchDetachedScanViaSsh({
        taskId: task.id,
        repoName: task.repo_name,
        gitUrl: task.git_url,
        branch: task.target_branch,
        recordedCommitSha: recordedCommit,
        forceFullScan: Boolean(task.force_full_scan),
        gitCredential: gitCred,
        skillPolicy,
        tomlInjection,
        ssh,
      });

      if (launchRes.initial_log) {
        db.appendTaskLog(task.id, launchRes.initial_log);
      }

      if (launchRes.skipped_unchanged) {
        db.completeScanTaskFromCallback({
          taskId: task.id,
          status: 'SKIPPED_UNCHANGED',
          commitSha: launchRes.commit_sha,
          workerId: ssh.sshHost,
          executionLogTail: db.readTaskLog(task.id, 8192).content,
        });
        continue;
      }

      if (!launchRes.remote_pid || !launchRes.remote_work_dir) {
        db.markSshTaskFailedOrRetry(
          task.id,
          'SSH 启动容器后台扫描进程失败：未能获取有效远端 PID 或工作目录。',
        );
        continue;
      }

      db.markSshTaskDispatched({
        taskId: task.id,
        remotePid: launchRes.remote_pid,
        remoteWorkDir: launchRes.remote_work_dir,
        executionPhase: launchRes.execution_phase,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      db.markSshTaskFailedOrRetry(
        task.id,
        `SSH 执行机 [${ssh.sshHost}] 启动扫描失败: ${msg}`,
        `\n[ERROR ${new Date().toISOString()}] SSH 登录/启动失败 (${ssh.sshHost}:${ssh.sshPort}): ${msg}\n`,
      );
    }
  }
}

export async function runSshOrchestratorTick(): Promise<void> {
  if (inFlightTick) return;
  inFlightTick = true;
  try {
    const runningSsh = db.getRunningSshTasks();
    if (runningSsh.length > 0) {
      await Promise.allSettled(runningSsh.map((t) => pollSingleRunningSshTask(t.id)));
    }
    await dispatchQueuedSshTasks();
  } catch (err) {
    console.error('SSH orchestrator tick error:', err);
  } finally {
    inFlightTick = false;
  }
}

export async function syncTaskLogsOnDemand(taskId: string): Promise<void> {
  const task = db.raw.scan_tasks.find((t) => t.id === taskId);
  if (
    !task ||
    task.is_batch_parent ||
    task.status !== 'RUNNING' ||
    task.execution_backend !== 'SSH_CONTAINER'
  ) {
    return;
  }
  const now = Date.now();
  const prev = lastOnDemandSyncAt.get(taskId) || 0;
  if (now - prev < 2500) {
    return;
  }
  lastOnDemandSyncAt.set(taskId, now);
  await pollSingleRunningSshTask(taskId);
}

export function triggerSshDispatchSoon(delayMs = 200): void {
  if (soonTimer) return;
  soonTimer = setTimeout(() => {
    soonTimer = null;
    void runSshOrchestratorTick();
  }, delayMs);
  soonTimer.unref();
}

export function startSshOrchestrator(intervalMs = 6000): void {
  if (orchestratorTimer) return;
  orchestratorTimer = setInterval(() => {
    void runSshOrchestratorTick();
  }, intervalMs);
  orchestratorTimer.unref();
  triggerSshDispatchSoon(500);
}

export function stopSshOrchestrator(): void {
  if (soonTimer) {
    clearTimeout(soonTimer);
    soonTimer = null;
  }
  if (orchestratorTimer) {
    clearInterval(orchestratorTimer);
    orchestratorTimer = null;
  }
}
