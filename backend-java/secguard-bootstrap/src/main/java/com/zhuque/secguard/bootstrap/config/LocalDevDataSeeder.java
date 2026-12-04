package com.zhuque.secguard.bootstrap.config;

import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.model.token.GitToken;
import com.zhuque.secguard.asset.domain.repository.ComputeAccountRepository;
import com.zhuque.secguard.asset.domain.repository.GitTokenRepository;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.governance.domain.model.alert.AlertNotification;
import com.zhuque.secguard.governance.domain.model.audit.AuditLogEntry;
import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.model.scan.ScanRun;
import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.governance.domain.repository.AlertNotificationRepository;
import com.zhuque.secguard.governance.domain.repository.AuditLogRepository;
import com.zhuque.secguard.governance.domain.repository.DtsSettingsRepository;
import com.zhuque.secguard.governance.domain.repository.FindingRepository;
import com.zhuque.secguard.governance.domain.repository.ScanRunRepository;
import com.zhuque.secguard.governance.domain.repository.SecguardTomlConfigRepository;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.kernel.GitProvider;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.toml.SecguardTomlSupport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

/**
 * Seeds an idempotent starter dataset into H2 in-memory storage when running with the "local" profile.
 * Never active in MySQL production profiles.
 */
@Component
@Profile("local")
public class LocalDevDataSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(LocalDevDataSeeder.class);

    private final GitTokenRepository gitTokenRepository;
    private final ComputeAccountRepository computeAccountRepository;
    private final RepoBranchRepository repoBranchRepository;
    private final ScanRunRepository scanRunRepository;
    private final FindingRepository findingRepository;
    private final DtsSettingsRepository dtsSettingsRepository;
    private final SecguardTomlConfigRepository tomlConfigRepository;
    private final AlertNotificationRepository alertNotificationRepository;
    private final AuditLogRepository auditLogRepository;
    private final SecretCipher secretCipher;

    public LocalDevDataSeeder(
            GitTokenRepository gitTokenRepository,
            ComputeAccountRepository computeAccountRepository,
            RepoBranchRepository repoBranchRepository,
            ScanRunRepository scanRunRepository,
            FindingRepository findingRepository,
            DtsSettingsRepository dtsSettingsRepository,
            SecguardTomlConfigRepository tomlConfigRepository,
            AlertNotificationRepository alertNotificationRepository,
            AuditLogRepository auditLogRepository,
            SecretCipher secretCipher
    ) {
        this.gitTokenRepository = gitTokenRepository;
        this.computeAccountRepository = computeAccountRepository;
        this.repoBranchRepository = repoBranchRepository;
        this.scanRunRepository = scanRunRepository;
        this.findingRepository = findingRepository;
        this.dtsSettingsRepository = dtsSettingsRepository;
        this.tomlConfigRepository = tomlConfigRepository;
        this.alertNotificationRepository = alertNotificationRepository;
        this.auditLogRepository = auditLogRepository;
        this.secretCipher = secretCipher;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (!repoBranchRepository.findAllOrderByCreatedDesc().isEmpty()
                || computeAccountRepository.count() > 0) {
            return;
        }

        Instant now = Instant.now();
        Instant twoHoursAgo = now.minus(2, ChronoUnit.HOURS);

        // 1. Seed DTS settings & default user-level secguard.toml baseline
        dtsSettingsRepository.save(DtsSettings.defaultSettings());

        if (tomlConfigRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, "__default__").isEmpty()) {
            SecguardTomlSupport.StructuredConfig defaultCfg = SecguardTomlSupport.defaultUserConfig();
            SecguardTomlConfig userBaseline = SecguardTomlConfig.create(
                    "toml-user-default",
                    SecguardTomlConfig.ScopeType.USER,
                    "__default__",
                    SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE,
                    true,
                    SecguardTomlSupport.serialize(defaultCfg, "USER", "全局默认用户配置 (~/.codeagent/secguard.toml)"),
                    defaultCfg,
                    now,
                    "本地联调初始化"
            );
            tomlConfigRepository.save(userBaseline);
        }

        // 2. Seed Git Token
        GitToken gitToken = gitTokenRepository.save(GitToken.create(
                "CodeHub 黄区默认只读凭证 (Local)",
                GitProvider.CODEHUB_YELLOW,
                "codehub-y.internal.corp",
                "secguard-bot",
                "glpat-local-demo-token-0001",
                "read_repository",
                secretCipher,
                now
        ));

        // 3. Seed Compute Accounts (1 DEV_DEFAULT + 1 TEAM_SHARED)
        ComputeAccount defaultCompute = computeAccountRepository.save(ComputeAccount.create(
                "研发兜底算力池 · 默认容器 (Local)",
                ComputeAccountTier.DEV_DEFAULT,
                "DeepSeek",
                "DeepSeek-V3",
                "https://llm-gateway.internal.corp/v1",
                "zhangwei",
                "内核架构, 存储驱动, 通用模块",
                "sk-local-demo-default-0001",
                3,
                300,
                true,
                "本地 H2 联调预置全局兜底算力账号（含示例 SSH 执行机配置）",
                "10.10.20.11",
                22,
                "secguard",
                "local-demo-ssh-pass",
                "codeagent",
                "/secguard-clang/secguard",
                "/tmp/secguard-runs",
                secretCipher,
                now
        ));

        ComputeAccount netTeamCompute = computeAccountRepository.save(ComputeAccount.create(
                "网络协议团队共享算力池 (Local)",
                ComputeAccountTier.TEAM_SHARED,
                "Anthropic",
                "claude-sonnet-4",
                "https://llm-gateway.internal.corp/v1",
                "limin",
                "网络协议, 加密隧道",
                "sk-local-demo-net-0002",
                4,
                400,
                false,
                "匹配网络协议/加密隧道子系统仓库",
                "10.10.20.12",
                22,
                "secguard",
                "local-demo-ssh-pass",
                "claude",
                "/secguard-clang/secguard",
                "/tmp/secguard-runs",
                secretCipher,
                now
        ));

        // 4. Seed RepoBranches across V5.0-LTS & V4.2-LTS
        RepoBranch rtosRepo = RepoBranch.create(
                "rtos-kernel-core",
                "内核架构",
                "https://codehub-y.internal.corp/os/rtos-kernel-core.git",
                "main",
                "V5.0-LTS",
                "zhangwei",
                "sec-anjun",
                "DTS-RTOS-SEC",
                "zhangwei",
                gitToken.getId(),
                defaultCompute.getId(),
                true,
                Severity.CRITICAL,
                "0 2 * * *",
                "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                true,
                now
        );

        RepoBranch netRepo = repoBranchRepository.save(RepoBranch.create(
                "net-tunnel-crypto",
                "网络协议",
                "https://codehub-y.internal.corp/net/net-tunnel-crypto.git",
                "release/5.0",
                "V5.0-LTS",
                "limin",
                "sec-anjun",
                "DTS-NET-SEC",
                "limin",
                gitToken.getId(),
                netTeamCompute.getId(),
                true,
                Severity.HIGH,
                "0 3 * * *",
                "b2c3d4e5f60718293a4b5c6d7e8f901234567890",
                true,
                now
        ));

        RepoBranch halRepo = repoBranchRepository.save(RepoBranch.create(
                "hal-storage-drv",
                "存储驱动",
                "https://codehub-y.internal.corp/bsp/hal-storage-drv.git",
                "release/4.2",
                "V4.2-LTS",
                "zhangwei",
                "sec-anjun",
                "DTS-HAL-SEC",
                "zhangwei",
                gitToken.getId(),
                null,
                false,
                Severity.CRITICAL,
                "0 4 * * *",
                "c3d4e5f60718293a4b5c6d7e8f90123456789012",
                false,
                now
        ));

        // 5. Seed 1 completed ScanRun + 2 Findings for rtos-kernel-core
        rtosRepo = repoBranchRepository.save(rtosRepo);
        ScanRun sampleRun = scanRunRepository.save(ScanRun.completed(
                rtosRepo.getId(),
                rtosRepo.getRepoName(),
                rtosRepo.getBranch(),
                rtosRepo.getVersionCode(),
                "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                "0000000000000000000000000000000000000000",
                ScanTriggerMode.MANUAL_UPLOAD,
                2,
                2,
                0,
                0,
                0,
                48210L,
                "本地 H2 初始化示例扫描基线（检出 2 条待关注漏洞）",
                twoHoursAgo
        ));
        rtosRepo.recordScanExecution(
                "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                sampleRun.getId(),
                ScanRunStatus.COMPLETED,
                twoHoursAgo
        );
        repoBranchRepository.save(rtosRepo);

        Finding critFinding = Finding.createNew(
                rtosRepo.getId(),
                rtosRepo.getRepoName(),
                rtosRepo.getBranch(),
                rtosRepo.getVersionCode(),
                "fp-local-rtos-uaf-001",
                "secguard/use-after-free",
                Severity.CRITICAL,
                "kernel/ipc/msg_queue.c",
                142,
                156,
                "ipc_msg_dispatch",
                "消息队列异常释放后 msg_node->payload 仍被异步回调解引用，存在 UAF 风险。",
                "kfree(msg_node);\nif (ctx->async_notify) {\n    emit_event(msg_node->payload);\n}",
                "secguard-clang 跨过程指针分析确认 kfree(msg_node) 后未置空，且异步分支无条件访问 payload 字段。",
                sampleRun.getId(),
                twoHoursAgo
        );

        Finding highFinding = Finding.createNew(
                rtosRepo.getId(),
                rtosRepo.getRepoName(),
                rtosRepo.getBranch(),
                rtosRepo.getVersionCode(),
                "fp-local-rtos-overflow-002",
                "secguard/integer-overflow",
                Severity.HIGH,
                "kernel/mm/slab_alloc.c",
                88,
                96,
                "slab_bulk_reserve",
                "count * elem_size 乘法在传入 kmalloc_array 前未做上界溢出检查。",
                "size_t total = count * elem_size;\nvoid *buf = kmalloc(total, GFP_KERNEL);",
                "用户态 IOCTL 可控 count 参数，在 32 位构建下可能发生乘法回绕导致分配过小缓冲区。",
                sampleRun.getId(),
                twoHoursAgo
        );
        highFinding.confirmTruePositive("已核实 IOCTL 入口缺少 count 上限校验，准备排期修复。", "sec-anjun", now);

        findingRepository.save(critFinding);
        findingRepository.save(highFinding);

        // 6. Seed 1 AlertNotification & 1 AuditLogEntry
        alertNotificationRepository.save(AlertNotification.createNew(
                AlertNotificationCategory.CRITICAL_FINDING,
                AlertNotificationSeverity.CRITICAL,
                "rtos-kernel-core (V5.0-LTS) 检出严重漏洞",
                "kernel/ipc/msg_queue.c:142 存在 Use-After-Free（secguard/use-after-free），等待研判确认。",
                "SCAN_RUN",
                sampleRun.getId(),
                rtosRepo.getVersionCode(),
                rtosRepo.getId(),
                "/findings",
                "crit-open:" + rtosRepo.getId()
        ));

        auditLogRepository.append(AuditLogEntry.createNew(
                "secguard-admin",
                "ADMIN",
                "LOCAL_SEED_INIT",
                "本地内存数据库示例数据初始化",
                AuditModule.SYSTEM,
                "ENVIRONMENT",
                "local-h2",
                "secguard_local (H2 In-Memory)",
                AuditResult.SUCCESS,
                "127.0.0.1",
                "startup://local-seeder",
                "已初始化本地联调所需资产（3 仓库）、算力池（2 账号）、示例扫描结果（2 漏洞）与默认 secguard.toml 基线。",
                Map.of(),
                Map.of("repos", 3, "compute_accounts", 2, "findings", 2, "sample_net_repo", netRepo.getRepoName(), "sample_hal_repo", halRepo.getRepoName())
        ));

        log.info("[LocalDevDataSeeder] 已向 H2 本地内存数据库写入联调初始数据：3 个仓库、2 个算力账号、2 条示例漏洞。");
    }
}
