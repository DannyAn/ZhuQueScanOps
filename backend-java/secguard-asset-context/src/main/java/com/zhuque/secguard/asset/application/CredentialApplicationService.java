package com.zhuque.secguard.asset.application;

import com.zhuque.secguard.asset.domain.model.token.GitToken;
import com.zhuque.secguard.asset.domain.repository.GitTokenRepository;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.GitProvider;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Service
public class CredentialApplicationService {

    private final GitTokenRepository gitTokenRepository;
    private final RepoBranchRepository repoBranchRepository;
    private final SecretCipher secretCipher;
    private final AuditLogPort auditLogPort;

    public CredentialApplicationService(
            GitTokenRepository gitTokenRepository,
            RepoBranchRepository repoBranchRepository,
            SecretCipher secretCipher,
            AuditLogPort auditLogPort
    ) {
        this.gitTokenRepository = gitTokenRepository;
        this.repoBranchRepository = repoBranchRepository;
        this.secretCipher = secretCipher;
        this.auditLogPort = auditLogPort;
    }

    public record GitTokenPublicDto(
            String id,
            String name,
            GitProvider provider,
            String hostDomain,
            String username,
            String maskedToken,
            String scope,
            Instant createdAt,
            Instant lastUsedAt
    ) {
        public static GitTokenPublicDto from(GitToken token) {
            return new GitTokenPublicDto(
                    token.getId(),
                    token.getName(),
                    token.getProvider(),
                    token.getHostDomain(),
                    token.getUsername(),
                    token.getMaskedToken(),
                    token.getScope(),
                    token.getCreatedAt(),
                    token.getLastUsedAt()
            );
        }
    }

    @Transactional(readOnly = true)
    public List<GitTokenPublicDto> listPublicTokens() {
        return gitTokenRepository.findAllOrderByCreatedDesc().stream()
                .map(GitTokenPublicDto::from)
                .toList();
    }

    @Transactional
    public GitTokenPublicDto createToken(
            String name,
            GitProvider provider,
            String hostDomain,
            String username,
            String rawToken,
            String scope
    ) {
        requireAdmin("CREDENTIAL_CREATE_DENIED", "越权新增访问凭证", "GIT_TOKEN", name);
        GitToken token = GitToken.create(name, provider, hostDomain, username, rawToken, scope, secretCipher, Instant.now());
        GitToken saved = gitTokenRepository.save(token);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "CREDENTIAL_CREATE",
                "新增访问凭证",
                AuditModule.CREDENTIAL,
                "GIT_TOKEN",
                saved.getId(),
                saved.getName(),
                "录入 " + saved.getProvider().name() + " 访问凭证（密钥已脱敏加密存储：" + saved.getMaskedToken() + "）",
                null,
                Map.of(
                        "provider", saved.getProvider().name(),
                        "host_domain", saved.getHostDomain(),
                        "masked_token", saved.getMaskedToken(),
                        "scope", saved.getScope()
                )
        ));
        return GitTokenPublicDto.from(saved);
    }

    @Transactional
    public void deleteToken(String id) {
        requireAdmin("CREDENTIAL_DELETE_DENIED", "越权删除访问凭证", "GIT_TOKEN", id);
        GitToken existing = gitTokenRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Token not found."));
        repoBranchRepository.clearTokenReference(id);
        gitTokenRepository.deleteById(id);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "CREDENTIAL_DELETE",
                "删除访问凭证",
                AuditModule.CREDENTIAL,
                "GIT_TOKEN",
                existing.getId(),
                existing.getName(),
                "移除凭证 " + existing.getName() + "（已解除关联仓库绑定）",
                Map.of(
                        "provider", existing.getProvider().name(),
                        "host_domain", existing.getHostDomain(),
                        "masked_token", existing.getMaskedToken()
                ),
                null
        ));
    }

    private void requireAdmin(String action, String label, String targetType, String targetId) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    action,
                    label,
                    AuditModule.CREDENTIAL,
                    targetType,
                    targetId == null ? "unknown" : targetId,
                    "访问凭证配置",
                    "仅系统管理员 (ADMIN) 可维护 Git 访问凭证",
                    Map.of("required_role", "ADMIN")
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 可维护 Git 访问凭证。");
        }
    }
}
