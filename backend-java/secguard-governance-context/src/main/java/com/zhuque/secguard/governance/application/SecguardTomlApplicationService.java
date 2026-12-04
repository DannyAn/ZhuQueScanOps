package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.governance.domain.repository.SecguardTomlConfigRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import com.zhuque.secguard.shared.toml.SecguardTomlSupport;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class SecguardTomlApplicationService {

    public static final String PLATFORM_DEFAULT_KEY = "__default__";

    private final SecguardTomlConfigRepository tomlRepository;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final GovernanceAuthorizationSupport authorizationSupport;
    private final AuditLogPort auditLogPort;

    public SecguardTomlApplicationService(
            SecguardTomlConfigRepository tomlRepository,
            RepoAssetQueryPort repoAssetQueryPort,
            GovernanceAuthorizationSupport authorizationSupport,
            AuditLogPort auditLogPort
    ) {
        this.tomlRepository = tomlRepository;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.authorizationSupport = authorizationSupport;
        this.auditLogPort = auditLogPort;
    }

    public record TomlConfigView(
            String id,
            String scopeType,
            String scopeKey,
            String overrideMode,
            boolean injectEnabled,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structured,
            Instant updatedAt,
            String updatedBy,
            Boolean customized
    ) {
        static TomlConfigView fromDomain(SecguardTomlConfig cfg, Boolean customized) {
            return new TomlConfigView(
                    cfg.getId(),
                    cfg.getScopeType().name(),
                    cfg.getScopeKey(),
                    cfg.getOverrideMode().name(),
                    cfg.isInjectEnabled(),
                    cfg.getRawToml(),
                    cfg.getStructured(),
                    cfg.getUpdatedAt(),
                    cfg.getUpdatedBy(),
                    customized
            );
        }
    }

    public record UserTomlBundle(
            String targetPath,
            TomlConfigView platformDefault,
            TomlConfigView personal,
            TomlConfigView effectiveUser,
            boolean canEditPersonal,
            boolean canEditPlatformDefault
    ) {}

    public record RepoSummary(
            String id,
            String repoName,
            String branch,
            String versionCode,
            String subsystem,
            String devOwner,
            String securityOwner
    ) {}

    public record MergedPreviewView(
            String effectiveToml,
            SecguardTomlSupport.StructuredConfig effectiveStructured,
            List<String> overriddenKeys
    ) {}

    public record RepoTomlBundle(
            String targetPath,
            RepoSummary repo,
            TomlConfigView repoConfig,
            TomlConfigView effectiveUserConfig,
            MergedPreviewView mergedPreview,
            boolean canEdit
    ) {}

    public record RepoTomlOverviewRow(
            String repoBranchId,
            String repoName,
            String branch,
            String versionCode,
            String subsystem,
            String devOwner,
            String securityOwner,
            boolean customized,
            String overrideMode,
            int excludePathsCount,
            int disabledTypesCount,
            int skipDetectorsCount,
            int contractsCount,
            boolean memoryPressureEnabled,
            Instant updatedAt,
            String updatedBy,
            boolean canEdit
    ) {}

    @Transactional(readOnly = true)
    public UserTomlBundle getUserBundle(String username, boolean canEditPlatformDefault) {
        String cleanUser = normalizeUsername(username);
        PlatformDefaultHolder defaultHolder = resolvePlatformDefault();
        Optional<SecguardTomlConfig> personalOpt =
                tomlRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, cleanUser);

        TomlConfigView platformDefaultView =
                TomlConfigView.fromDomain(defaultHolder.config(), defaultHolder.customized());

        TomlConfigView personalView = personalOpt
                .map(cfg -> TomlConfigView.fromDomain(cfg, Boolean.TRUE))
                .orElseGet(() -> new TomlConfigView(
                        "toml-user-" + cleanUser,
                        SecguardTomlConfig.ScopeType.USER.name(),
                        cleanUser,
                        SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE.name(),
                        defaultHolder.config().isInjectEnabled(),
                        SecguardTomlSupport.serialize(
                                defaultHolder.config().getStructured(),
                                "USER",
                                "个人配置 (" + cleanUser + ")"
                        ),
                        defaultHolder.config().getStructured(),
                        defaultHolder.config().getUpdatedAt(),
                        defaultHolder.config().getUpdatedBy(),
                        Boolean.FALSE
                ));

        TomlConfigView effectiveUser = personalOpt
                .filter(SecguardTomlConfig::isInjectEnabled)
                .map(cfg -> TomlConfigView.fromDomain(cfg, null))
                .orElseGet(() -> TomlConfigView.fromDomain(defaultHolder.config(), null));

        return new UserTomlBundle(
                SecguardTomlSupport.USER_TOML_PATH,
                platformDefaultView,
                personalView,
                effectiveUser,
                true,
                canEditPlatformDefault
        );
    }

    @Transactional
    public UserTomlBundle upsertUserConfig(
            String targetScope,
            Boolean injectEnabled,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structuredPatch
    ) {
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        if (principal == null) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "SECGUARD_TOML_USER_UPDATE",
                    "修改用户级 ~/.codeagent/secguard.toml",
                    AuditModule.RULE,
                    "SECGUARD_TOML_USER",
                    PLATFORM_DEFAULT_KEY,
                    SecguardTomlSupport.USER_TOML_PATH,
                    "请先登录后再修改个人或平台用户级 secguard.toml 配置。",
                    Map.of()
            ));
            throw new ForbiddenException("请先登录后再修改个人或平台用户级 secguard.toml 配置。");
        }

        boolean isPlatformDefault = "PLATFORM_DEFAULT".equalsIgnoreCase(targetScope);
        if (isPlatformDefault) {
            authorizationSupport.requireSkillOrSecurityAdmin(
                    "SECGUARD_TOML_USER_UPDATE",
                    "修改平台默认 ~/.codeagent/secguard.toml 基线",
                    AuditModule.RULE,
                    "SECGUARD_TOML_USER",
                    PLATFORM_DEFAULT_KEY,
                    "全局默认 ~/.codeagent/secguard.toml 基线",
                    "仅平台管理员或安全工程师可修改平台全局默认 ~/.codeagent/secguard.toml 基线。"
            );
        }

        String cleanUser = normalizeUsername(principal.username());
        String scopeKey = isPlatformDefault ? PLATFORM_DEFAULT_KEY : cleanUser;
        PlatformDefaultHolder defaultHolder = resolvePlatformDefault();

        ResolvedTomlPayload payload = resolveAndValidateToml(
                rawToml,
                structuredPatch,
                defaultHolder.config().getStructured(),
                "USER",
                isPlatformDefault ? "平台全局默认用户基线" : "个人配置 (" + cleanUser + ")"
        );

        SecguardTomlConfig existing = tomlRepository
                .findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, scopeKey)
                .orElse(null);
        String actor = UserContextHolder.currentActorOrDefault(principal.actorLabel());

        SecguardTomlConfig saved;
        if (existing != null) {
            existing.update(
                    SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE,
                    injectEnabled,
                    payload.rawToml(),
                    payload.structured(),
                    actor
            );
            saved = tomlRepository.save(existing);
        } else {
            boolean enabled = injectEnabled == null || injectEnabled;
            saved = tomlRepository.save(SecguardTomlConfig.create(
                    isPlatformDefault ? "toml-user-default" : "toml-user-" + cleanUser,
                    SecguardTomlConfig.ScopeType.USER,
                    scopeKey,
                    SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE,
                    enabled,
                    payload.rawToml(),
                    payload.structured(),
                    Instant.now(),
                    actor
            ));
        }

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                actor,
                isPlatformDefault ? "ADMIN" : "OWNER",
                "SECGUARD_TOML_USER_UPDATE",
                isPlatformDefault
                        ? "更新全局默认 ~/.codeagent/secguard.toml"
                        : "更新个人 ~/.codeagent/secguard.toml",
                AuditModule.RULE,
                "SECGUARD_TOML_USER",
                scopeKey,
                SecguardTomlSupport.USER_TOML_PATH,
                AuditResult.SUCCESS,
                "更新用户级配置 " + SecguardTomlSupport.USER_TOML_PATH + " ("
                        + (isPlatformDefault ? "全局默认基线" : cleanUser) + ")，注入开关="
                        + (saved.isInjectEnabled() ? "开启" : "关闭"),
                null,
                Map.of("scope_key", scopeKey, "inject_enabled", saved.isInjectEnabled())
        ));

        return getUserBundle(cleanUser, authorizationSupport.hasGlobalExecutionRights());
    }

    @Transactional
    public UserTomlBundle resetPersonalConfig() {
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        if (principal == null) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "SECGUARD_TOML_USER_RESET",
                    "重置个人 ~/.codeagent/secguard.toml",
                    AuditModule.RULE,
                    "SECGUARD_TOML_USER",
                    "anonymous",
                    SecguardTomlSupport.USER_TOML_PATH,
                    "请先登录后再执行重置。",
                    Map.of()
            ));
            throw new ForbiddenException("请先登录后再执行重置。");
        }
        String cleanUser = normalizeUsername(principal.username());
        Optional<SecguardTomlConfig> existing =
                tomlRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, cleanUser);
        if (existing.isPresent()) {
            tomlRepository.deleteByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, cleanUser);
            String actor = UserContextHolder.currentActorOrDefault(principal.actorLabel());
            auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                    actor,
                    "OWNER",
                    "SECGUARD_TOML_USER_RESET",
                    "重置个人 ~/.codeagent/secguard.toml",
                    AuditModule.RULE,
                    "SECGUARD_TOML_USER",
                    cleanUser,
                    SecguardTomlSupport.USER_TOML_PATH,
                    AuditResult.SUCCESS,
                    "清除个人用户级配置覆盖 (" + cleanUser + ")，恢复继承平台全局默认基线",
                    null,
                    Map.of("scope_key", cleanUser)
            ));
        }
        return getUserBundle(cleanUser, authorizationSupport.hasGlobalExecutionRights());
    }

    @Transactional(readOnly = true)
    public List<RepoTomlOverviewRow> listRepoOverview(String version) {
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        SecguardTomlSupport.StructuredConfig defaultUser = resolvePlatformDefault().config().getStructured();

        Map<String, SecguardTomlConfig> repoConfigMap = new HashMap<>();
        for (SecguardTomlConfig cfg : tomlRepository.findByScopeType(SecguardTomlConfig.ScopeType.REPO)) {
            repoConfigMap.put(cfg.getScopeKey(), cfg);
        }

        List<RepoAssetQueryPort.RepoAssetSnapshot> repos = (version != null && !version.isBlank())
                ? repoAssetQueryPort.findByVersion(version.trim())
                : repoAssetQueryPort.findAll();

        return repos.stream().map(rb -> {
            SecguardTomlConfig cfg = repoConfigMap.get(rb.id());
            SecguardTomlSupport.StructuredConfig eff = SecguardTomlSupport.normalizeConfig(
                    cfg != null ? cfg.getStructured() : defaultUser
            );
            boolean canEdit = OwnerIdentityMatcher.canAccessRepoExecution(
                    principal, rb.devOwner(), rb.securityOwner()
            );
            return new RepoTomlOverviewRow(
                    rb.id(),
                    rb.repoName(),
                    rb.branch(),
                    rb.versionCode(),
                    rb.subsystem(),
                    rb.devOwner(),
                    rb.securityOwner(),
                    cfg != null,
                    cfg != null ? cfg.getOverrideMode().name() : SecguardTomlConfig.RepoOverrideMode.FALLBACK_IF_MISSING.name(),
                    eff.exclude().paths().size(),
                    eff.disabledTypes().types().size(),
                    eff.scan().skipDetectors().size(),
                    SecguardTomlSupport.countContracts(eff),
                    eff.scan().memoryPressureEnabled(),
                    cfg != null ? cfg.getUpdatedAt() : null,
                    cfg != null ? cfg.getUpdatedBy() : null,
                    canEdit
            );
        }).toList();
    }

    @Transactional(readOnly = true)
    public RepoTomlBundle getRepoBundle(String repoBranchId) {
        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在。"));
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        String username = principal != null ? principal.username() : "secguard-admin";
        boolean canEdit = OwnerIdentityMatcher.canAccessRepoExecution(
                principal, rb.devOwner(), rb.securityOwner()
        );
        return buildRepoBundle(rb, username, canEdit);
    }

    @Transactional
    public RepoTomlBundle upsertRepoConfig(
            String repoBranchId,
            SecguardTomlConfig.RepoOverrideMode overrideMode,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structuredPatch
    ) {
        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在。"));

        authorizationSupport.requireRepoAccess(
                rb.id(),
                "SECGUARD_TOML_REPO_UPDATE",
                "修改仓库级 .codeagent/secguard-clang/secguard.toml",
                AuditModule.RULE,
                "REPO_BRANCH",
                rb.id()
        );

        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        String username = principal != null ? principal.username() : "secguard-admin";
        String actor = UserContextHolder.currentActorOrDefault(
                principal != null ? principal.actorLabel() : "安全治理管理员"
        );

        UserTomlBundle userBundle = getUserBundle(username, false);
        SecguardTomlSupport.StructuredConfig userBase = userBundle.effectiveUser().structured();
        SecguardTomlConfig existing = tomlRepository
                .findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.REPO, rb.id())
                .orElse(null);

        ResolvedTomlPayload payload = resolveAndValidateToml(
                rawToml,
                structuredPatch,
                existing != null ? existing.getStructured() : userBase,
                "REPO",
                rb.repoName() + " (" + rb.branch() + ")"
        );

        SecguardTomlConfig.RepoOverrideMode nextMode = overrideMode != null
                ? overrideMode
                : (existing != null ? existing.getOverrideMode() : SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE);

        SecguardTomlConfig saved;
        if (existing != null) {
            existing.update(nextMode, nextMode != SecguardTomlConfig.RepoOverrideMode.DISABLED,
                    payload.rawToml(), payload.structured(), actor);
            saved = tomlRepository.save(existing);
        } else {
            saved = tomlRepository.save(SecguardTomlConfig.create(
                    "toml-repo-" + rb.id(),
                    SecguardTomlConfig.ScopeType.REPO,
                    rb.id(),
                    nextMode,
                    nextMode != SecguardTomlConfig.RepoOverrideMode.DISABLED,
                    payload.rawToml(),
                    payload.structured(),
                    Instant.now(),
                    actor
            ));
        }

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                actor,
                "OWNER",
                "SECGUARD_TOML_REPO_UPDATE",
                "更新仓库级 .codeagent/secguard-clang/secguard.toml",
                AuditModule.RULE,
                "REPO_BRANCH",
                rb.id(),
                rb.repoName() + " (" + rb.branch() + ")",
                AuditResult.SUCCESS,
                "更新仓库「" + rb.repoName() + " (" + rb.branch() + ")」的 "
                        + SecguardTomlSupport.REPO_TOML_PATH + "，注入策略=" + saved.getOverrideMode().name()
                        + "，禁用类型=" + saved.getStructured().disabledTypes().types().size()
                        + "，跳过检测器=" + saved.getStructured().scan().skipDetectors().size()
                        + "，契约数=" + SecguardTomlSupport.countContracts(saved.getStructured()),
                null,
                Map.of("override_mode", saved.getOverrideMode().name())
        ));

        return buildRepoBundle(rb, username, true);
    }

    @Transactional
    public RepoTomlBundle resetRepoConfig(String repoBranchId) {
        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在。"));

        authorizationSupport.requireRepoAccess(
                rb.id(),
                "SECGUARD_TOML_REPO_RESET",
                "重置仓库级 secguard.toml 覆盖",
                AuditModule.RULE,
                "REPO_BRANCH",
                rb.id()
        );

        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        String username = principal != null ? principal.username() : "secguard-admin";
        String actor = UserContextHolder.currentActorOrDefault(
                principal != null ? principal.actorLabel() : "安全治理管理员"
        );

        Optional<SecguardTomlConfig> existing =
                tomlRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.REPO, rb.id());
        if (existing.isPresent()) {
            tomlRepository.deleteByScopeTypeAndKey(SecguardTomlConfig.ScopeType.REPO, rb.id());
            auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                    actor,
                    "OWNER",
                    "SECGUARD_TOML_REPO_RESET",
                    "清除仓库级 secguard.toml 覆盖",
                    AuditModule.RULE,
                    "REPO_BRANCH",
                    rb.id(),
                    rb.repoName() + " (" + rb.branch() + ")",
                    AuditResult.SUCCESS,
                    "清除仓库「" + rb.repoName() + " (" + rb.branch() + ")」平台托管的 "
                            + SecguardTomlSupport.REPO_TOML_PATH + "，恢复继承用户级基线或 Git 仓库自带配置",
                    null,
                    Map.of("repo_branch_id", rb.id())
            ));
        }
        return buildRepoBundle(rb, username, true);
    }

    private RepoTomlBundle buildRepoBundle(
            RepoAssetQueryPort.RepoAssetSnapshot rb,
            String username,
            boolean canEdit
    ) {
        UserTomlBundle userBundle = getUserBundle(username, false);
        SecguardTomlSupport.StructuredConfig userStructured = userBundle.effectiveUser().structured();
        Optional<SecguardTomlConfig> existingOpt =
                tomlRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.REPO, rb.id());

        TomlConfigView repoConfigView = existingOpt
                .map(cfg -> TomlConfigView.fromDomain(cfg, Boolean.TRUE))
                .orElseGet(() -> {
                    SecguardTomlSupport.StructuredConfig defRepo =
                            SecguardTomlSupport.defaultRepoConfig(rb.subsystem(), userStructured);
                    String defRaw = SecguardTomlSupport.serialize(
                            defRepo,
                            "REPO",
                            rb.repoName() + " (" + rb.branch() + ")"
                    );
                    return new TomlConfigView(
                            "toml-repo-" + rb.id(),
                            SecguardTomlConfig.ScopeType.REPO.name(),
                            rb.id(),
                            SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE.name(),
                            true,
                            defRaw,
                            defRepo,
                            Instant.now(),
                            "默认继承用户基线",
                            Boolean.FALSE
                    );
                });

        SecguardTomlSupport.MergeResult mergeResult = SecguardTomlSupport.computeEffectiveRepoPreview(
                userStructured,
                repoConfigView.structured(),
                existingOpt.isPresent(),
                repoConfigView.overrideMode()
        );

        String effectiveLabel = (existingOpt.isPresent()
                && !SecguardTomlConfig.RepoOverrideMode.DISABLED.name().equalsIgnoreCase(repoConfigView.overrideMode()))
                ? rb.repoName() + " (" + rb.branch() + ") · 仓库级整文件覆盖生效"
                : rb.repoName() + " (" + rb.branch() + ") · 沿用用户级基线";

        String mergedToml = SecguardTomlSupport.serialize(
                mergeResult.merged(),
                "REPO",
                effectiveLabel
        );

        return new RepoTomlBundle(
                SecguardTomlSupport.REPO_TOML_PATH,
                new RepoSummary(
                        rb.id(),
                        rb.repoName(),
                        rb.branch(),
                        rb.versionCode(),
                        rb.subsystem(),
                        rb.devOwner(),
                        rb.securityOwner()
                ),
                repoConfigView,
                userBundle.effectiveUser(),
                new MergedPreviewView(mergedToml, mergeResult.merged(), mergeResult.overriddenKeys()),
                canEdit
        );
    }

    private record PlatformDefaultHolder(SecguardTomlConfig config, boolean customized) {}

    private PlatformDefaultHolder resolvePlatformDefault() {
        Optional<SecguardTomlConfig> existing =
                tomlRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.USER, PLATFORM_DEFAULT_KEY);
        if (existing.isPresent()) {
            return new PlatformDefaultHolder(existing.get(), true);
        }
        SecguardTomlSupport.StructuredConfig def = SecguardTomlSupport.defaultUserConfig();
        SecguardTomlConfig fallback = SecguardTomlConfig.create(
                "toml-user-default",
                SecguardTomlConfig.ScopeType.USER,
                PLATFORM_DEFAULT_KEY,
                SecguardTomlConfig.RepoOverrideMode.PLATFORM_OVERWRITE,
                true,
                SecguardTomlSupport.serialize(def, "USER", "平台全局默认用户基线"),
                def,
                Instant.now(),
                "系统默认基线"
        );
        return new PlatformDefaultHolder(fallback, false);
    }

    private record ResolvedTomlPayload(String rawToml, SecguardTomlSupport.StructuredConfig structured) {}

    private ResolvedTomlPayload resolveAndValidateToml(
            String rawToml,
            SecguardTomlSupport.StructuredConfig structuredPatch,
            SecguardTomlSupport.StructuredConfig fallbackBase,
            String scopeType,
            String scopeLabel
    ) {
        if (rawToml != null && !rawToml.isBlank()) {
            SecguardTomlSupport.ParseResult parsed = SecguardTomlSupport.parse(rawToml, null);
            if (!parsed.valid()) {
                throw new DomainException("TOML 语法校验失败：" + parsed.errors().get(0));
            }
            validateStructuredBusinessRules(parsed.structured());
            String normalizedRaw = rawToml.stripTrailing() + "\n";
            return new ResolvedTomlPayload(normalizedRaw, parsed.structured());
        }
        if (structuredPatch != null) {
            SecguardTomlSupport.StructuredConfig merged = mergePatch(fallbackBase, structuredPatch);
            validateStructuredBusinessRules(merged);
            String generated = SecguardTomlSupport.serialize(merged, scopeType, scopeLabel);
            return new ResolvedTomlPayload(generated, merged);
        }
        throw new DomainException("请提供 raw_toml 或 structured 配置内容。");
    }

    private static void validateStructuredBusinessRules(SecguardTomlSupport.StructuredConfig cfg) {
        if (cfg != null && cfg.scan() != null
                && cfg.scan().memoryHighWatermarkMb() > 0
                && cfg.scan().memoryLowWatermarkMb() > cfg.scan().memoryHighWatermarkMb()) {
            throw new DomainException("低水位恢复阈值 (memory_low_watermark_mb) 不能大于高水位挂起阈值 (memory_high_watermark_mb)。");
        }
    }

    private SecguardTomlSupport.StructuredConfig mergePatch(
            SecguardTomlSupport.StructuredConfig base,
            SecguardTomlSupport.StructuredConfig patch
    ) {
        SecguardTomlSupport.StructuredConfig seed = SecguardTomlSupport.cloneConfig(
                base != null ? base : SecguardTomlSupport.defaultUserConfig()
        );
        SecguardTomlSupport.StructuredConfig combined = new SecguardTomlSupport.StructuredConfig(
                patch.trustedMacros() != null ? patch.trustedMacros() : seed.trustedMacros(),
                patch.iteratorMacros() != null ? patch.iteratorMacros() : seed.iteratorMacros(),
                patch.bannedFunctions() != null ? patch.bannedFunctions() : seed.bannedFunctions(),
                patch.exclude() != null ? patch.exclude() : seed.exclude(),
                patch.disabledTypes() != null ? patch.disabledTypes() : seed.disabledTypes(),
                patch.allocators() != null ? patch.allocators() : seed.allocators(),
                patch.deallocators() != null ? patch.deallocators() : seed.deallocators(),
                patch.ownershipTransferCalls() != null ? patch.ownershipTransferCalls() : seed.ownershipTransferCalls(),
                patch.nullability() != null ? patch.nullability() : seed.nullability(),
                patch.integerOverflow() != null ? patch.integerOverflow() : seed.integerOverflow(),
                patch.uninit() != null ? patch.uninit() : seed.uninit(),
                patch.scan() != null ? patch.scan() : seed.scan()
        );
        return SecguardTomlSupport.normalizeConfig(combined);
    }

    private static String normalizeUsername(String username) {
        if (username == null || username.isBlank()) {
            return "secguard-admin";
        }
        return username.trim().toLowerCase(Locale.ROOT);
    }
}
