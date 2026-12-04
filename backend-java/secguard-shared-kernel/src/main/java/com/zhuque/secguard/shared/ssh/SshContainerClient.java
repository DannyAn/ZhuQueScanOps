package com.zhuque.secguard.shared.ssh;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SftpATTRS;
import com.jcraft.jsch.SftpException;
import com.zhuque.secguard.shared.security.SafeUrlValidator;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Real SSH/SFTP execution client for Phase 1 fixed-container scanning (codeagent / claude / opencode).
 * Supports host capability probing, detached setsid launch with $ORIG_HOME plugin symlink preservation,
 * incremental SFTP log streaming, secret redaction, SARIF collection, and PGID abort.
 */
public final class SshContainerClient {

    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,253}$");
    private static final Pattern USER_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{1,64}$");
    private static final Pattern TASK_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{3,64}$");
    private static final Pattern POSIX_PATH_PATTERN = Pattern.compile("^/[a-zA-Z0-9._/@-]+$");
    private static final Pattern SECGUARD_CMD_PATTERN = Pattern.compile("^/[a-zA-Z0-9._/@:-]+$");
    private static final Pattern PHASE_MARKER_PATTERN = Pattern.compile("===\\s*\\[PHASE:([A-Z_]+)]\\s*===");

    private static final Pattern URL_CRED_PATTERN = Pattern.compile("(https?://)([^:@\\s/]+):([^@\\s/]+)@", Pattern.CASE_INSENSITIVE);
    private static final Pattern AUTH_HEADER_PATTERN = Pattern.compile("(Bearer\\s+|Basic\\s+)[A-Za-z0-9._\\-+=]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern TOKEN_PREFIX_PATTERN = Pattern.compile("(sk-|ghp_|glpat-|xoxb-|ch-y-|ch-g-)[A-Za-z0-9._\\-]{6,}", Pattern.CASE_INSENSITIVE);

    private static final ObjectMapper JSON_MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private SshContainerClient() {}

    public record ComputeSshConfig(
            String accountId,
            String accountName,
            String sshHost,
            int sshPort,
            String sshUsername,
            String sshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir,
            String provider,
            String modelName,
            String apiBaseUrl,
            String apiKey
    ) {}

    public record GitCredential(String username, String secret) {}

    public record SkillPolicy(
            @JsonProperty("disabled_skills") List<String> disabledSkills,
            @JsonProperty("shadow_skills") List<String> shadowSkills,
            @JsonProperty("sgre_exempt_macros") List<String> sgreExemptMacros,
            @JsonProperty("skill_thresholds") Map<String, Double> skillThresholds
    ) {}

    public record ProbeCapabilities(
            String osArch,
            boolean hasGit,
            boolean hasAgentCli,
            String agentCliPath,
            boolean hasSecguard,
            boolean workDirWritable,
            Double diskFreeGb
    ) {}

    public record ProbeResult(
            String accountId,
            String sshHost,
            int sshPort,
            String agentCli,
            boolean reachable,
            String probedAt,
            String message,
            ProbeCapabilities capabilities
    ) {}

    public record TomlInjection(
            String userToml,
            String repoToml,
            String repoOverrideMode
    ) {}

    public record LaunchDetachedRequest(
            String taskId,
            String repoName,
            String gitUrl,
            String branch,
            String recordedCommitSha,
            boolean forceFullScan,
            GitCredential gitCredential,
            SkillPolicy skillPolicy,
            TomlInjection tomlInjection,
            ComputeSshConfig ssh
    ) {
        public LaunchDetachedRequest(
                String taskId,
                String repoName,
                String gitUrl,
                String branch,
                String recordedCommitSha,
                boolean forceFullScan,
                GitCredential gitCredential,
                SkillPolicy skillPolicy,
                ComputeSshConfig ssh
        ) {
            this(taskId, repoName, gitUrl, branch, recordedCommitSha, forceFullScan, gitCredential, skillPolicy, null, ssh);
        }
    }

    public record LaunchDetachedResult(
            boolean skippedUnchanged,
            String commitSha,
            Long remotePid,
            String remoteWorkDir,
            String executionPhase,
            String initialLog
    ) {}

    public record PollDetachedRequest(
            String taskId,
            long remotePid,
            String remoteWorkDir,
            long logOffset,
            List<String> extraSecrets,
            ComputeSshConfig ssh
    ) {}

    public record PollDetachedResult(
            boolean finished,
            Integer exitCode,
            String commitSha,
            String sarifRaw,
            String newLogChunk,
            long nextOffset,
            String executionPhase
    ) {}

    public record ExecResult(int exitCode, String stdout, String stderr) {}

    public record ValidationResult(boolean valid, String value, String reason) {}

    public static String shQuote(String value) {
        String raw = value == null ? "" : value;
        return "'" + raw.replace("'", "'\\''") + "'";
    }

    public static ValidationResult validateSshHost(String raw) {
        String value = raw == null ? "" : raw.trim();
        if (value.isEmpty()) {
            return new ValidationResult(false, value, "SSH 服务器地址不能为空。");
        }
        String lower = value.toLowerCase(Locale.ROOT);
        if ("169.254.169.254".equals(lower) || "metadata.google.internal".equals(lower)) {
            return new ValidationResult(false, value, "禁止配置云元数据保留地址作为 SSH 执行机。");
        }
        if (!HOST_PATTERN.matcher(value).matches()) {
            return new ValidationResult(false, value, "SSH 服务器地址格式无效（仅支持 IPv4/IPv6/合法主机名）。");
        }
        return new ValidationResult(true, value, null);
    }

    public static ValidationResult validateSshPort(Integer port) {
        int value = port == null ? 22 : port;
        if (value < 1 || value > 65535) {
            return new ValidationResult(false, "22", "SSH 端口必须为 1–65535 的整数。");
        }
        return new ValidationResult(true, String.valueOf(value), null);
    }

    public static ValidationResult validateSshUsername(String raw) {
        String value = raw == null ? "" : raw.trim();
        if (!USER_PATTERN.matcher(value).matches()) {
            return new ValidationResult(false, value, "SSH 用户名格式无效（仅支持字母、数字及 . _ -）。");
        }
        return new ValidationResult(true, value, null);
    }

    public static ValidationResult validatePosixPath(String raw, String label) {
        String trimmed = raw == null ? "" : raw.trim().replaceAll("/+$", "");
        String value = trimmed.isEmpty() ? "/" : trimmed;
        if ("/".equals(value) || value.contains("..") || !POSIX_PATH_PATTERN.matcher(value).matches()) {
            return new ValidationResult(false, value, label + " 必须为安全的 POSIX 绝对路径（不允许空格、引号或 .. 路径穿越）。");
        }
        return new ValidationResult(true, value, null);
    }

    public static ValidationResult validateSecguardCommand(String raw, String label) {
        String effLabel = (label == null || label.isBlank()) ? "Agent Slash 扫描指令" : label;
        String value = raw == null ? "" : raw.trim();
        if (value.isEmpty() || "/".equals(value) || value.contains("..") || !SECGUARD_CMD_PATTERN.matcher(value).matches()) {
            return new ValidationResult(
                    false,
                    value,
                    effLabel + " 必须为以 / 开头的安全指令或路径（如 /secguard-clang/secguard 或 /secguard-clang:secguard，不含空格或 ..）。"
            );
        }
        return new ValidationResult(true, value, null);
    }

    public static String sanitizeLogText(String raw, List<String> extraSecrets) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String text = raw;
        if (extraSecrets != null) {
            for (String s : extraSecrets) {
                if (s != null) {
                    String trimmed = s.trim();
                    if (trimmed.length() >= 4) {
                        text = text.replace(trimmed, "***");
                    }
                }
            }
        }
        text = URL_CRED_PATTERN.matcher(text).replaceAll("$1***:***@");
        text = AUTH_HEADER_PATTERN.matcher(text).replaceAll("$1***");
        text = TOKEN_PREFIX_PATTERN.matcher(text).replaceAll("$1***");
        return text;
    }

    public static String extractLatestExecutionPhase(String logText) {
        if (logText == null || logText.isEmpty()) {
            return null;
        }
        Matcher matcher = PHASE_MARKER_PATTERN.matcher(logText);
        String last = null;
        while (matcher.find()) {
            last = matcher.group(1);
        }
        if (last == null) {
            return null;
        }
        return switch (last) {
            case "GIT_CLONE", "AGENT_MODEL_SWITCH", "SECGUARD_SCAN", "SARIF_COLLECT", "COMPLETED", "FAILED" -> last;
            default -> null;
        };
    }

    public static ProbeResult probeHost(ComputeSshConfig ssh) {
        String probedAt = Instant.now().toString();
        ValidationResult hostCheck = validateSshHost(ssh.sshHost());
        if (!hostCheck.valid()) {
            return new ProbeResult(ssh.accountId(), ssh.sshHost(), ssh.sshPort(), ssh.agentCli(),
                    false, probedAt, hostCheck.reason(), emptyCapabilities());
        }
        ValidationResult cmdCheck = validateSecguardCommand(ssh.secguardBin(), "Agent Slash 扫描指令");
        if (!cmdCheck.valid()) {
            return new ProbeResult(ssh.accountId(), ssh.sshHost(), ssh.sshPort(), ssh.agentCli(),
                    false, probedAt, cmdCheck.reason(), emptyCapabilities());
        }
        ValidationResult workDirCheck = validatePosixPath(ssh.sshWorkDir(), "容器工作目录");
        if (!workDirCheck.valid()) {
            return new ProbeResult(ssh.accountId(), ssh.sshHost(), ssh.sshPort(), ssh.agentCli(),
                    false, probedAt, workDirCheck.reason(), emptyCapabilities());
        }

        try {
            String cliName = (ssh.agentCli() == null || ssh.agentCli().isBlank()) ? "codeagent" : ssh.agentCli().trim();
            boolean isBinaryOnly = "secguard-only".equals(cliName);
            String probeCmd = String.join(" && ",
                    "export PATH=\"$HOME/.local/bin:$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin:$PATH\"",
                    "echo \"ARCH=$(uname -srm 2>/dev/null || uname -a)\"",
                    "command -v git >/dev/null 2>&1 && echo \"HAS_GIT=1\" || echo \"HAS_GIT=0\"",
                    isBinaryOnly
                            ? "echo \"AGENT_PATH=secguard-only\""
                            : "echo \"AGENT_PATH=$(command -v " + shQuote(cliName) + " 2>/dev/null || echo '')\"",
                    isBinaryOnly
                            ? "[ -x " + shQuote(cmdCheck.value()) + " ] && echo \"HAS_SECGUARD=1\" || echo \"HAS_SECGUARD=0\""
                            : "( [ -x " + shQuote(cmdCheck.value()) + " ] || find \"$HOME/.codeagent\" \"$HOME/.claude\" \"$HOME/.config/opencode\" /opt /secguard-clang -maxdepth 4 -iname \"*secguard*\" 2>/dev/null | grep -q . ) && echo \"HAS_SECGUARD=1\" || echo \"HAS_SECGUARD=0\"",
                    "mkdir -p " + shQuote(workDirCheck.value()) + " && [ -w " + shQuote(workDirCheck.value()) + " ] && echo \"WORK_WRITABLE=1\" || echo \"WORK_WRITABLE=0\"",
                    "df -Pk " + shQuote(workDirCheck.value()) + " 2>/dev/null | awk 'NR==2 {print \"DISK_KB=\" $4}' || true"
            );

            ExecResult res = withSshSession(ssh, session -> execCommand(session, "bash -lc " + shQuote(probeCmd), 12_000));
            Map<String, String> kv = new HashMap<>();
            for (String line : res.stdout().split("\\r?\\n")) {
                int idx = line.indexOf('=');
                if (idx > 0) {
                    kv.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
                }
            }

            boolean hasGit = "1".equals(kv.get("HAS_GIT"));
            String agentPath = kv.getOrDefault("AGENT_PATH", "");
            boolean hasAgentCli = isBinaryOnly || !agentPath.isBlank();
            boolean hasSecguard = "1".equals(kv.get("HAS_SECGUARD"));
            boolean workWritable = "1".equals(kv.get("WORK_WRITABLE"));

            Double diskFreeGb = null;
            try {
                long kb = Long.parseLong(kv.getOrDefault("DISK_KB", "0"));
                if (kb > 0) {
                    diskFreeGb = Math.round((kb / (1024.0 * 1024.0)) * 10.0) / 10.0;
                }
            } catch (NumberFormatException ignored) {
            }

            List<String> missing = new ArrayList<>();
            if (!hasGit) missing.add("git");
            if (!hasAgentCli) missing.add("Agent CLI (" + cliName + ")");
            if (isBinaryOnly && !hasSecguard) missing.add("独立扫描程序 (" + cmdCheck.value() + ")");
            if (!workWritable) missing.add("可写工作目录 (" + workDirCheck.value() + ")");

            String diskSuffix = diskFreeGb != null ? "，剩余磁盘 " + diskFreeGb + " GB" : "";
            String message;
            if (missing.isEmpty()) {
                if (isBinaryOnly) {
                    message = "SSH 容器就绪：" + cmdCheck.value() + " 可执行" + diskSuffix;
                } else {
                    message = "SSH 容器就绪：" + cliName + " 已安装（将自动拼接指令 " + cmdCheck.value() + " 执行）"
                            + (hasSecguard ? "，已检测到 secguard 插件/Skill" : "")
                            + diskSuffix;
                }
            } else {
                message = "SSH 已连通，但缺少运行依赖：" + String.join("、", missing);
            }

            String osArch = kv.get("ARCH");
            return new ProbeResult(
                    ssh.accountId(),
                    hostCheck.value(),
                    ssh.sshPort(),
                    cliName,
                    true,
                    probedAt,
                    message,
                    new ProbeCapabilities(
                            (osArch != null && !osArch.isBlank()) ? osArch : null,
                            hasGit,
                            hasAgentCli,
                            agentPath.isBlank() ? null : agentPath,
                            hasSecguard,
                            workWritable,
                            diskFreeGb
                    )
            );
        } catch (Exception ex) {
            String msg = ex.getMessage() != null ? ex.getMessage() : "SSH 探测失败";
            return new ProbeResult(ssh.accountId(), ssh.sshHost(), ssh.sshPort(), ssh.agentCli(),
                    false, probedAt, msg, emptyCapabilities());
        }
    }

    public static LaunchDetachedResult launchDetachedScan(LaunchDetachedRequest req) throws Exception {
        if (req.taskId() == null || !TASK_ID_PATTERN.matcher(req.taskId()).matches()) {
            throw new IllegalArgumentException("任务 ID 格式不合法，拒绝远程执行。");
        }
        SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(req.gitUrl());
        if (!urlCheck.valid()) {
            throw new IllegalArgumentException(urlCheck.reason());
        }
        ValidationResult cmdCheck = validateSecguardCommand(req.ssh().secguardBin(), "Agent Slash 扫描指令");
        if (!cmdCheck.valid()) {
            throw new IllegalArgumentException(cmdCheck.reason());
        }
        ValidationResult workRootCheck = validatePosixPath(req.ssh().sshWorkDir(), "容器工作目录");
        if (!workRootCheck.valid()) {
            throw new IllegalArgumentException(workRootCheck.reason());
        }
        String branch = req.branch() == null ? "" : req.branch().trim();
        if (branch.isEmpty() || branch.indexOf('\r') >= 0 || branch.indexOf('\n') >= 0 || branch.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("目标分支名称不合法。");
        }

        String remoteWorkDir = workRootCheck.value() + "/" + req.taskId();

        return withSshSession(req.ssh(), session -> {
            execCommand(
                    session,
                    "mkdir -p " + shQuote(remoteWorkDir) + " " + shQuote(remoteWorkDir + "/out") + " " + shQuote(remoteWorkDir + "/home")
                            + " && chmod 700 " + shQuote(remoteWorkDir),
                    10_000
            );

            ChannelSftp sftp = openSftp(session);
            try {
                boolean hasAskpass = req.gitCredential() != null && req.gitCredential().secret() != null
                        && !req.gitCredential().secret().isBlank();
                if (hasAskpass) {
                    String askpassUser = (req.gitCredential().username() == null || req.gitCredential().username().isBlank())
                            ? "x-access-token" : req.gitCredential().username();
                    String askpassScript = String.join("\n",
                            "#!/usr/bin/env bash",
                            "case \"$1\" in",
                            "  *Username*) printf '%s\\n' " + shQuote(askpassUser) + " ;;",
                            "  *) printf '%s\\n' " + shQuote(req.gitCredential().secret()) + " ;;",
                            "esac",
                            ""
                    );
                    sftpWriteText(sftp, remoteWorkDir + "/git-askpass.sh", askpassScript, 0700);
                }

                String baselineSha = req.recordedCommitSha() == null ? "" : req.recordedCommitSha().trim();
                boolean hasValidBaseline = !req.forceFullScan()
                        && !baselineSha.isEmpty()
                        && !baselineSha.matches("^0+$")
                        && !"snapshot-backfilled".equals(baselineSha);

                if (hasValidBaseline) {
                    String lsRemoteCmd = hasAskpass
                            ? "GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=" + shQuote(remoteWorkDir + "/git-askpass.sh")
                                + " git ls-remote " + shQuote(req.gitUrl()) + " " + shQuote("refs/heads/" + branch)
                            : "GIT_TERMINAL_PROMPT=0 git ls-remote " + shQuote(req.gitUrl()) + " " + shQuote("refs/heads/" + branch);
                    try {
                        ExecResult lsRes = execCommand(session, lsRemoteCmd, 15_000);
                        if (lsRes.exitCode() == 0 && !lsRes.stdout().isBlank()) {
                            String remoteSha = lsRes.stdout().trim().split("\\s+")[0];
                            if (remoteSha.equals(baselineSha)) {
                                execQuiet(session, "rm -rf " + shQuote(remoteWorkDir), 8_000);
                                String skipLog = "[PRECHECK] 远端分支 " + branch + " HEAD ("
                                        + remoteSha.substring(0, Math.min(12, remoteSha.length()))
                                        + ") 与上次已扫基线一致，跳过执行并释放槽位。\n";
                                return new LaunchDetachedResult(true, remoteSha, null, null, "COMPLETED", skipLog);
                            }
                        }
                    } catch (Exception ignored) {
                    }
                }

                Map<String, Object> policyPayload = new LinkedHashMap<>();
                policyPayload.put("task_id", req.taskId());
                policyPayload.put("repo_name", req.repoName());
                policyPayload.put("branch", branch);
                policyPayload.put("agent_cli", req.ssh().agentCli());
                policyPayload.put("compute_provider", req.ssh().provider());
                policyPayload.put("compute_model", req.ssh().modelName());
                if (req.skillPolicy() != null) {
                    policyPayload.put("disabled_skills", req.skillPolicy().disabledSkills());
                    policyPayload.put("shadow_skills", req.skillPolicy().shadowSkills());
                    policyPayload.put("sgre_exempt_macros", req.skillPolicy().sgreExemptMacros());
                    policyPayload.put("skill_thresholds", req.skillPolicy().skillThresholds());
                }
                sftpWriteText(sftp, remoteWorkDir + "/secguard-policy.json", JSON_MAPPER.writeValueAsString(policyPayload), 0600);

                boolean hasUserToml = req.tomlInjection() != null
                        && req.tomlInjection().userToml() != null
                        && !req.tomlInjection().userToml().isBlank();
                String repoOverrideMode = (req.tomlInjection() != null && req.tomlInjection().repoOverrideMode() != null
                        && !req.tomlInjection().repoOverrideMode().isBlank())
                        ? req.tomlInjection().repoOverrideMode().trim()
                        : "PLATFORM_OVERWRITE";
                boolean hasRepoToml = !"DISABLED".equals(repoOverrideMode)
                        && req.tomlInjection() != null
                        && req.tomlInjection().repoToml() != null
                        && !req.tomlInjection().repoToml().isBlank();

                if (hasUserToml) {
                    sftpWriteText(sftp, remoteWorkDir + "/user-secguard.toml", req.tomlInjection().userToml(), 0600);
                }
                if (hasRepoToml) {
                    sftpWriteText(sftp, remoteWorkDir + "/repo-secguard.toml", req.tomlInjection().repoToml(), 0600);
                }

                String runScript = buildRemoteRunScript(
                        remoteWorkDir,
                        req.gitUrl(),
                        branch,
                        hasAskpass,
                        hasUserToml,
                        hasRepoToml,
                        repoOverrideMode,
                        req.ssh(),
                        cmdCheck.value()
                );
                sftpWriteText(sftp, remoteWorkDir + "/run.sh", runScript, 0700);
            } finally {
                sftp.disconnect();
            }

            String launchCmd = String.join(" ",
                    "setsid nohup bash " + shQuote(remoteWorkDir + "/run.sh")
                            + " > " + shQuote(remoteWorkDir + "/scan.log") + " 2>&1 < /dev/null &",
                    "PID=$!",
                    "echo \"$PID\" > " + shQuote(remoteWorkDir + "/run.pid"),
                    "echo \"$PID\""
            );
            ExecResult launchRes = execCommand(session, launchCmd, 10_000);
            String[] tokens = launchRes.stdout().trim().split("\\s+");
            long parsedPid = 0;
            if (tokens.length > 0 && !tokens[tokens.length - 1].isEmpty()) {
                try {
                    parsedPid = Long.parseLong(tokens[tokens.length - 1]);
                } catch (NumberFormatException ignored) {
                }
            }
            if (parsedPid <= 0) {
                throw new IllegalStateException("容器脱离启动失败，未获取到有效 PID："
                        + (launchRes.stderr().isBlank() ? launchRes.stdout() : launchRes.stderr()));
            }

            boolean cfgHasUser = req.tomlInjection() != null && req.tomlInjection().userToml() != null && !req.tomlInjection().userToml().isBlank();
            String cfgRepoMode = (req.tomlInjection() != null && req.tomlInjection().repoOverrideMode() != null && !req.tomlInjection().repoOverrideMode().isBlank())
                    ? req.tomlInjection().repoOverrideMode().trim() : "PLATFORM_OVERWRITE";
            boolean cfgHasRepo = !"DISABLED".equals(cfgRepoMode) && req.tomlInjection() != null && req.tomlInjection().repoToml() != null && !req.tomlInjection().repoToml().isBlank();

            String headerLog = String.join("\n",
                    "[DISPATCH] 已通过 SSH 连接执行机 " + req.ssh().sshUsername() + "@" + req.ssh().sshHost() + ":" + req.ssh().sshPort(),
                    "[DISPATCH] 工作目录: " + remoteWorkDir + " · 后台进程 PID: " + parsedPid,
                    "[DISPATCH] 目标算力模型: " + req.ssh().provider() + " / " + req.ssh().modelName() + " · Agent CLI: " + req.ssh().agentCli(),
                    "[DISPATCH] TOML 配置注入: 用户级=" + (cfgHasUser ? "~/.codeagent/secguard.toml" : "沿用容器默认")
                            + " · 仓库级=" + (cfgHasRepo ? ".codeagent/secguard-clang/secguard.toml (" + cfgRepoMode + ")" : "沿用仓库自带"),
                    "[DISPATCH] Agent Slash 扫描指令: " + cmdCheck.value() + " (detached setsid，支持 30–60 分钟断线续传日志追踪)\n"
            );

            return new LaunchDetachedResult(false, null, parsedPid, remoteWorkDir, "GIT_CLONE", headerLog);
        });
    }

    public static PollDetachedResult pollDetachedScan(PollDetachedRequest req) throws Exception {
        String wd = req.remoteWorkDir();
        List<String> secrets = new ArrayList<>();
        if (req.ssh().sshPassword() != null && !req.ssh().sshPassword().isBlank()) secrets.add(req.ssh().sshPassword());
        if (req.ssh().apiKey() != null && !req.ssh().apiKey().isBlank()) secrets.add(req.ssh().apiKey());
        if (req.extraSecrets() != null) secrets.addAll(req.extraSecrets());

        return withSshSession(req.ssh(), session -> {
            ChannelSftp sftp = openSftp(session);
            try {
                long nextOffset = Math.max(0L, req.logOffset());
                String newLogRaw = "";
                long logSize = sftpStatSize(sftp, wd + "/scan.log");
                if (logSize > nextOffset) {
                    int maxChunk = 512 * 1024;
                    int toRead = (int) Math.min(maxChunk, logSize - nextOffset);
                    newLogRaw = sftpReadSlice(sftp, wd + "/scan.log", nextOffset, toRead);
                    nextOffset = nextOffset + toRead;
                }

                String newLogChunk = sanitizeLogText(newLogRaw, secrets);
                String executionPhase = extractLatestExecutionPhase(newLogChunk);

                String exitRaw = sftpReadFullText(sftp, wd + "/out/exit.code", 64);
                boolean finished = false;
                Integer exitCode = null;

                if (exitRaw != null && !exitRaw.trim().isEmpty()) {
                    finished = true;
                    exitCode = parseExitCodeOrDefault(exitRaw.trim(), 1);
                } else if (req.remotePid() > 0) {
                    ExecResult psRes = execCommand(
                            session,
                            "ps -p " + req.remotePid() + " -o pid= >/dev/null 2>&1 && echo \"ALIVE\" || echo \"GONE\"",
                            8_000
                    );
                    if ("GONE".equals(psRes.stdout().trim())) {
                        String exitRetry = sftpReadFullText(sftp, wd + "/out/exit.code", 64);
                        finished = true;
                        exitCode = (exitRetry != null && !exitRetry.trim().isEmpty())
                                ? parseExitCodeOrDefault(exitRetry.trim(), 1)
                                : 137;
                    }
                }

                if (!finished) {
                    return new PollDetachedResult(false, null, null, null, newLogChunk, nextOffset, executionPhase);
                }

                long finalSize = sftpStatSize(sftp, wd + "/scan.log");
                String finalChunk = newLogChunk;
                if (finalSize > nextOffset) {
                    int restLen = (int) Math.min(512 * 1024, finalSize - nextOffset);
                    String restRaw = sftpReadSlice(sftp, wd + "/scan.log", nextOffset, restLen);
                    finalChunk += sanitizeLogText(restRaw, secrets);
                    nextOffset = finalSize;
                }

                String commitRaw = sftpReadFullText(sftp, wd + "/out/commit.sha", 128);
                String commitSha = (commitRaw != null && !commitRaw.trim().isEmpty())
                        ? commitRaw.trim().split("\\s+")[0]
                        : null;
                String sarifRaw = (exitCode != null && exitCode == 0)
                        ? sftpReadFullText(sftp, wd + "/out/result.sarif", 12 * 1024 * 1024)
                        : null;

                execQuiet(session, "rm -rf " + shQuote(wd), 10_000);

                String finalPhase = extractLatestExecutionPhase(finalChunk);
                if (finalPhase == null) {
                    finalPhase = (exitCode != null && exitCode == 0) ? "COMPLETED" : "FAILED";
                }
                return new PollDetachedResult(true, exitCode, commitSha, sarifRaw, finalChunk, nextOffset, finalPhase);
            } finally {
                sftp.disconnect();
            }
        });
    }

    public static void abortDetachedScan(ComputeSshConfig ssh, Long remotePid, String remoteWorkDir) throws Exception {
        if (ssh == null || ssh.sshHost() == null || ssh.sshHost().isBlank()) {
            return;
        }
        List<String> cmds = new ArrayList<>();
        if (remotePid != null && remotePid > 0) {
            long pid = remotePid;
            cmds.add("kill -TERM -- -" + pid + " 2>/dev/null || kill -TERM " + pid + " 2>/dev/null || true");
            cmds.add("sleep 1");
            cmds.add("kill -KILL -- -" + pid + " 2>/dev/null || kill -KILL " + pid + " 2>/dev/null || true");
        }
        if (remoteWorkDir != null && remoteWorkDir.startsWith("/")) {
            cmds.add("rm -rf " + shQuote(remoteWorkDir) + " 2>/dev/null || true");
        }
        if (cmds.isEmpty()) {
            return;
        }
        withSshSession(ssh, session -> execCommand(session, String.join(" ; ", cmds), 12_000));
    }

    private static String buildRemoteRunScript(
            String remoteWorkDir,
            String gitUrl,
            String branch,
            boolean hasAskpass,
            boolean hasUserToml,
            boolean hasRepoToml,
            String repoOverrideMode,
            ComputeSshConfig ssh,
            String secguardCmd
    ) throws Exception {
        String homeDir = remoteWorkDir + "/home";
        String outDir = remoteWorkDir + "/out";
        String repoDir = remoteWorkDir + "/repo";

        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put("provider", ssh.provider());
        cfg.put("model", ssh.modelName());
        cfg.put("base_url", ssh.apiBaseUrl());
        if (ssh.apiKey() != null && !ssh.apiKey().isBlank()) {
            cfg.put("api_key", ssh.apiKey());
        }
        String codeagentCfg = JSON_MAPPER.writeValueAsString(cfg);

        String askpassBlock = hasAskpass
                ? "export GIT_ASKPASS=\"$WORKDIR/git-askpass.sh\"\nexport GIT_TERMINAL_PROMPT=0"
                : "export GIT_TERMINAL_PROMPT=0";

        String apiKeyExports = (ssh.apiKey() != null && !ssh.apiKey().isBlank())
                ? String.join("\n",
                        "export SECGUARD_API_KEY=" + shQuote(ssh.apiKey()),
                        "export CODEAGENT_API_KEY=" + shQuote(ssh.apiKey()),
                        "export ANTHROPIC_API_KEY=" + shQuote(ssh.apiKey()),
                        "export OPENAI_API_KEY=" + shQuote(ssh.apiKey()))
                : "";

        String userTomlBlock = hasUserToml
                ? String.join("\n",
                        "cp \"$WORKDIR/user-secguard.toml\" \"$HOME/.codeagent/secguard.toml\"",
                        "cp \"$WORKDIR/user-secguard.toml\" \"$HOME/.claude/secguard.toml\" 2>/dev/null || true",
                        "export SECGUARD_USER_CONFIG=\"$HOME/.codeagent/secguard.toml\"",
                        "echo \"[SECGUARD_CFG] 已写入用户级配置: $HOME/.codeagent/secguard.toml\"")
                : String.join("\n",
                        "if [ -f \"$ORIG_HOME/.codeagent/secguard.toml\" ]; then",
                        "  ln -s \"$ORIG_HOME/.codeagent/secguard.toml\" \"$HOME/.codeagent/secguard.toml\" 2>/dev/null || true",
                        "  export SECGUARD_USER_CONFIG=\"$HOME/.codeagent/secguard.toml\"",
                        "  echo \"[SECGUARD_CFG] 未开启平台用户级覆盖，沿用容器预置: $ORIG_HOME/.codeagent/secguard.toml\"",
                        "fi");

        String repoTomlBlock;
        if (hasRepoToml && "PLATFORM_OVERWRITE".equals(repoOverrideMode)) {
            repoTomlBlock = String.join("\n",
                    "mkdir -p \"$REPO_DIR/.codeagent/secguard-clang\"",
                    "cp \"$WORKDIR/repo-secguard.toml\" \"$REPO_DIR/.codeagent/secguard-clang/secguard.toml\"",
                    "export SECGUARD_CONFIG=\"$REPO_DIR/.codeagent/secguard-clang/secguard.toml\"",
                    "echo \"[SECGUARD_CFG] 已按 PLATFORM_OVERWRITE 覆盖写入 .codeagent/secguard-clang/secguard.toml 并设置 SECGUARD_CONFIG\"");
        } else if (hasRepoToml && "FALLBACK_IF_MISSING".equals(repoOverrideMode)) {
            repoTomlBlock = String.join("\n",
                    "if [ -f \"$REPO_DIR/.codeagent/secguard.toml\" ]; then",
                    "  echo \"[SECGUARD_CFG] 检测到仓库自带 .codeagent/secguard.toml，按 FALLBACK_IF_MISSING 保留原仓文件\"",
                    "elif [ -f \"$REPO_DIR/.codeagent/secguard-clang/secguard.toml\" ]; then",
                    "  echo \"[SECGUARD_CFG] 检测到仓库自带 .codeagent/secguard-clang/secguard.toml，按 FALLBACK_IF_MISSING 保留原仓文件\"",
                    "else",
                    "  mkdir -p \"$REPO_DIR/.codeagent/secguard-clang\"",
                    "  cp \"$WORKDIR/repo-secguard.toml\" \"$REPO_DIR/.codeagent/secguard-clang/secguard.toml\"",
                    "  echo \"[SECGUARD_CFG] 仓库未自带 secguard.toml，已按 FALLBACK_IF_MISSING 策略注入 .codeagent/secguard-clang/secguard.toml\"",
                    "fi");
        } else {
            repoTomlBlock = String.join("\n",
                    "if [ -f \"$REPO_DIR/.codeagent/secguard.toml\" ]; then",
                    "  echo \"[SECGUARD_CFG] 使用代码仓库原生 .codeagent/secguard.toml\"",
                    "elif [ -f \"$REPO_DIR/.codeagent/secguard-clang/secguard.toml\" ]; then",
                    "  echo \"[SECGUARD_CFG] 使用代码仓库原生 .codeagent/secguard-clang/secguard.toml\"",
                    "else",
                    "  echo \"[SECGUARD_CFG] 原仓无 secguard.toml，将自动回落至用户级 ~/.codeagent/secguard.toml\"",
                    "fi");
        }

        String rawTemplate = """
                #!/usr/bin/env bash
                set -uo pipefail
                ORIG_HOME="$HOME"
                export PATH="$ORIG_HOME/.local/bin:$ORIG_HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin:$PATH"

                WORKDIR=%s
                OUT_DIR=%s
                REPO_DIR=%s
                export HOME=%s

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

                __SECGUARD_USER_TOML_BLOCK__

                cleanup_secrets() {
                  rm -f "$WORKDIR/git-askpass.sh" 2>/dev/null || true
                }
                trap cleanup_secrets EXIT

                echo "=== [PHASE:GIT_CLONE] ==="
                echo "[$(date -Iseconds)] 开始拉取仓库源码: %s (分支: %s)"
                %s
                if ! git clone --depth=1 --branch %s %s "$REPO_DIR"; then
                  echo "[ERROR] git clone 失败，请检查仓库地址、目标分支或 Git 凭证。"
                  echo 12 > "$OUT_DIR/exit.code"
                  exit 12
                fi
                rm -f "$WORKDIR/git-askpass.sh" 2>/dev/null || true
                COMMIT_SHA=$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo "unknown")
                echo "$COMMIT_SHA" > "$OUT_DIR/commit.sha"
                echo "[$(date -Iseconds)] 源码拉取完成，当前 Commit SHA: $COMMIT_SHA"

                __SECGUARD_REPO_TOML_BLOCK__

                echo "=== [PHASE:AGENT_MODEL_SWITCH] ==="
                export SECGUARD_AGENT_CLI=%s
                export SECGUARD_PROVIDER=%s
                export SECGUARD_MODEL=%s
                export SECGUARD_BASE_URL=%s
                export CODEAGENT_PROVIDER=%s
                export CODEAGENT_MODEL=%s
                export CODEAGENT_BASE_URL=%s
                export ANTHROPIC_BASE_URL=%s
                export ANTHROPIC_MODEL=%s
                export OPENAI_BASE_URL=%s
                export OPENAI_MODEL=%s
                %s

                cat > "$HOME/.codeagent/config.json" <<'JSON_EOF'
                %s
                JSON_EOF
                cp "$HOME/.codeagent/config.json" "$HOME/.claude/settings.json" 2>/dev/null || true
                cp "$HOME/.codeagent/config.json" "$HOME/.config/opencode/config.json" 2>/dev/null || true

                if [ "$SECGUARD_AGENT_CLI" != "secguard-only" ]; then
                  if command -v "$SECGUARD_AGENT_CLI" >/dev/null 2>&1; then
                    echo "[$(date -Iseconds)] 已检测到 $SECGUARD_AGENT_CLI ($(command -v "$SECGUARD_AGENT_CLI"))，已切换隔离配置至模型 %s/%s"
                  else
                    echo "[ERROR] 容器内未找到指定的 Agent CLI: $SECGUARD_AGENT_CLI"
                    echo 13 > "$OUT_DIR/exit.code"
                    exit 13
                  fi
                fi

                echo "=== [PHASE:SECGUARD_SCAN] ==="
                SECGUARD_CMD=%s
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
                  AGENT_PROMPT="${SECGUARD_CMD}
                请对当前代码仓库 ($REPO_DIR，分支 %s) 执行完整安全扫描，优先加载用户级配置 ~/.codeagent/secguard.toml 与仓库级配置 .codeagent/secguard-clang/secguard.toml（以及策略快照 $WORKDIR/secguard-policy.json），并在完成后将 SARIF 2.1.0 报告输出到 $SARIF_OUT（若默认输出至 .codeagent/secguard-clang/scans/latest/result.sarif 也可）。"

                  HELP_TEXT=$("$SECGUARD_AGENT_CLI" --help 2>&1 || true)
                  CLI_ARGS=()

                  if [ "$SECGUARD_AGENT_CLI" = "opencode" ]; then
                    if printf '%%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])run([[:space:]]|$)'; then
                      CLI_ARGS+=("run")
                    elif printf '%%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])-p([[:space:],]|$)'; then
                      CLI_ARGS+=("-p")
                    fi
                    if printf '%%s' "$HELP_TEXT" | grep -q -- "--model"; then
                      CLI_ARGS+=("--model" "$SECGUARD_MODEL")
                    fi
                    CLI_ARGS+=("$AGENT_PROMPT")
                  else
                    if printf '%%s' "$HELP_TEXT" | grep -q -- "--print"; then
                      CLI_ARGS+=("-p")
                    elif printf '%%s' "$HELP_TEXT" | grep -qE '(^|[[:space:]])-p([[:space:],]|$)'; then
                      CLI_ARGS+=("-p")
                    fi
                    if printf '%%s' "$HELP_TEXT" | grep -q -- "--model"; then
                      CLI_ARGS+=("--model" "$SECGUARD_MODEL")
                    fi
                    if printf '%%s' "$HELP_TEXT" | grep -q -- "--dangerously-skip-permissions"; then
                      CLI_ARGS+=("--dangerously-skip-permissions")
                    elif printf '%%s' "$HELP_TEXT" | grep -q -- "--permission-mode"; then
                      CLI_ARGS+=("--permission-mode" "bypassPermissions")
                    fi
                    CLI_ARGS+=("$AGENT_PROMPT")
                  fi

                  echo "[$(date -Iseconds)] 以非交互模式启动 $SECGUARD_AGENT_CLI 并发送 Slash 扫描指令: $SECGUARD_CMD (模型: $SECGUARD_MODEL)"
                  "$SECGUARD_AGENT_CLI" "${CLI_ARGS[@]}"
                  SCAN_RC=$?
                fi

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
                """.formatted(
                shQuote(remoteWorkDir),
                shQuote(outDir),
                shQuote(repoDir),
                shQuote(homeDir),
                gitUrl,
                branch,
                askpassBlock,
                shQuote(branch),
                shQuote(gitUrl),
                shQuote(ssh.agentCli()),
                shQuote(ssh.provider()),
                shQuote(ssh.modelName()),
                shQuote(ssh.apiBaseUrl()),
                shQuote(ssh.provider()),
                shQuote(ssh.modelName()),
                shQuote(ssh.apiBaseUrl()),
                shQuote(ssh.apiBaseUrl()),
                shQuote(ssh.modelName()),
                shQuote(ssh.apiBaseUrl()),
                shQuote(ssh.modelName()),
                apiKeyExports,
                codeagentCfg,
                ssh.provider(),
                ssh.modelName(),
                shQuote(secguardCmd),
                branch
        );
        return rawTemplate
                .replace("__SECGUARD_USER_TOML_BLOCK__", userTomlBlock)
                .replace("__SECGUARD_REPO_TOML_BLOCK__", repoTomlBlock);
    }

    @FunctionalInterface
    private interface SessionCallback<T> {
        T apply(Session session) throws Exception;
    }

    private static <T> T withSshSession(ComputeSshConfig ssh, SessionCallback<T> callback) throws Exception {
        ValidationResult hostCheck = validateSshHost(ssh.sshHost());
        if (!hostCheck.valid()) throw new IllegalArgumentException(hostCheck.reason());
        ValidationResult portCheck = validateSshPort(ssh.sshPort());
        if (!portCheck.valid()) throw new IllegalArgumentException(portCheck.reason());
        ValidationResult userCheck = validateSshUsername(ssh.sshUsername());
        if (!userCheck.valid()) throw new IllegalArgumentException(userCheck.reason());

        JSch jsch = new JSch();
        Session session = jsch.getSession(userCheck.value(), hostCheck.value(), Integer.parseInt(portCheck.value()));
        if (ssh.sshPassword() != null && !ssh.sshPassword().isEmpty()) {
            session.setPassword(ssh.sshPassword());
        }
        session.setConfig("StrictHostKeyChecking", "no");
        session.setServerAliveInterval(10_000);
        session.setServerAliveCountMax(2);
        session.connect(8_000);
        try {
            return callback.apply(session);
        } finally {
            if (session.isConnected()) {
                session.disconnect();
            }
        }
    }

    private static ExecResult execCommand(Session session, String command, int timeoutMs) throws Exception {
        ChannelExec channel = (ChannelExec) session.openChannel("exec");
        channel.setCommand(command);
        channel.setInputStream(null);
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        channel.setErrStream(errBuf);
        InputStream in = channel.getInputStream();
        channel.connect(Math.min(timeoutMs, 10_000));

        try {
            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (true) {
                while (in.available() > 0) {
                    int read = in.read(buf);
                    if (read < 0) break;
                    if (outBuf.size() < 256 * 1024) {
                        outBuf.write(buf, 0, read);
                    }
                }
                if (channel.isClosed()) {
                    if (in.available() > 0) continue;
                    break;
                }
                if (System.currentTimeMillis() > deadline) {
                    throw new IllegalStateException("远程命令执行超时 (" + timeoutMs + "ms)");
                }
                Thread.sleep(50);
            }
            return new ExecResult(
                    channel.getExitStatus(),
                    outBuf.toString(StandardCharsets.UTF_8),
                    errBuf.toString(StandardCharsets.UTF_8)
            );
        } finally {
            channel.disconnect();
        }
    }

    private static void execQuiet(Session session, String command, int timeoutMs) {
        try {
            execCommand(session, command, timeoutMs);
        } catch (Exception ignored) {
        }
    }

    private static ChannelSftp openSftp(Session session) throws Exception {
        ChannelSftp sftp = (ChannelSftp) session.openChannel("sftp");
        sftp.connect(10_000);
        return sftp;
    }

    private static void sftpWriteText(ChannelSftp sftp, String remotePath, String content, int mode) throws Exception {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        try (OutputStream os = sftp.put(remotePath, ChannelSftp.OVERWRITE)) {
            os.write(bytes);
        }
        sftp.chmod(mode, remotePath);
    }

    private static long sftpStatSize(ChannelSftp sftp, String remotePath) throws Exception {
        try {
            SftpATTRS attrs = sftp.stat(remotePath);
            return attrs != null ? attrs.getSize() : -1L;
        } catch (SftpException ex) {
            if (ex.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) {
                return -1L;
            }
            throw ex;
        }
    }

    private static String sftpReadSlice(ChannelSftp sftp, String remotePath, long startOffset, int length) throws Exception {
        if (length <= 0) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(length);
        try (InputStream is = sftp.get(remotePath, null, startOffset)) {
            byte[] buf = new byte[Math.min(8192, length)];
            int remaining = length;
            while (remaining > 0) {
                int read = is.read(buf, 0, Math.min(buf.length, remaining));
                if (read < 0) break;
                out.write(buf, 0, read);
                remaining -= read;
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String sftpReadFullText(ChannelSftp sftp, String remotePath, int maxBytes) throws Exception {
        long size = sftpStatSize(sftp, remotePath);
        if (size < 0) {
            return null;
        }
        if (size == 0) {
            return "";
        }
        int len = (int) Math.min(size, maxBytes);
        return sftpReadSlice(sftp, remotePath, 0L, len);
    }

    private static int parseExitCodeOrDefault(String raw, int fallback) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static ProbeCapabilities emptyCapabilities() {
        return new ProbeCapabilities(null, false, false, null, false, false, null);
    }
}
