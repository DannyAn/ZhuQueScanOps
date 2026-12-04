package com.zhuque.secguard.asset.infrastructure.persistence.adapter;

import com.zhuque.secguard.asset.domain.model.token.GitToken;
import com.zhuque.secguard.asset.domain.repository.GitTokenRepository;
import com.zhuque.secguard.asset.infrastructure.persistence.entity.GitTokenJpaEntity;
import com.zhuque.secguard.asset.infrastructure.persistence.jpa.SpringDataGitTokenRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaGitTokenRepositoryAdapter implements GitTokenRepository {

    private final SpringDataGitTokenRepository jpaRepo;

    public JpaGitTokenRepositoryAdapter(SpringDataGitTokenRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<GitToken> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<GitToken> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public GitToken save(GitToken token) {
        return toDomain(jpaRepo.save(toEntity(token)));
    }

    @Override
    public void deleteById(String id) {
        jpaRepo.deleteById(id);
    }

    @Override
    public long count() {
        return jpaRepo.count();
    }

    private GitToken toDomain(GitTokenJpaEntity e) {
        return new GitToken(
                e.getId(), e.getName(), e.getProvider(), e.getHostDomain(),
                e.getUsername(), e.getMaskedToken(), e.getEncryptedSecret(),
                e.getScope(), e.getCreatedAt(), e.getLastUsedAt()
        );
    }

    private GitTokenJpaEntity toEntity(GitToken d) {
        GitTokenJpaEntity e = new GitTokenJpaEntity();
        e.setId(d.getId());
        e.setName(d.getName());
        e.setProvider(d.getProvider());
        e.setHostDomain(d.getHostDomain());
        e.setUsername(d.getUsername());
        e.setMaskedToken(d.getMaskedToken());
        e.setEncryptedSecret(d.getEncryptedSecret());
        e.setScope(d.getScope());
        e.setCreatedAt(d.getCreatedAt());
        e.setLastUsedAt(d.getLastUsedAt());
        return e;
    }
}
