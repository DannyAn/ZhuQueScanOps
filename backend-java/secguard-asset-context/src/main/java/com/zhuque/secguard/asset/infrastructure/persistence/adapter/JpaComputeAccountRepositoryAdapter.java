package com.zhuque.secguard.asset.infrastructure.persistence.adapter;

import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;
import com.zhuque.secguard.asset.domain.repository.ComputeAccountRepository;
import com.zhuque.secguard.asset.infrastructure.persistence.entity.ComputeAccountJpaEntity;
import com.zhuque.secguard.asset.infrastructure.persistence.jpa.SpringDataComputeAccountRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaComputeAccountRepositoryAdapter implements ComputeAccountRepository {

    private final SpringDataComputeAccountRepository jpaRepo;

    public JpaComputeAccountRepositoryAdapter(SpringDataComputeAccountRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<ComputeAccount> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<ComputeAccount> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<ComputeAccount> findByIdForUpdate(String id) {
        return jpaRepo.findByIdForUpdate(id).map(this::toDomain);
    }

    @Override
    public ComputeAccount save(ComputeAccount account) {
        return toDomain(jpaRepo.save(toEntity(account)));
    }

    @Override
    public List<ComputeAccount> saveAll(List<ComputeAccount> accounts) {
        return jpaRepo.saveAll(accounts.stream().map(this::toEntity).toList())
                .stream().map(this::toDomain).toList();
    }

    @Override
    public void deleteById(String id) {
        jpaRepo.deleteById(id);
    }

    @Override
    public void clearDefaultFlagForAll() {
        jpaRepo.clearDefaultFlagForAll();
    }

    @Override
    public long count() {
        return jpaRepo.count();
    }

    private ComputeAccount toDomain(ComputeAccountJpaEntity e) {
        return new ComputeAccount(
                e.getId(),
                e.getName(),
                e.getAccountTier(),
                e.getProvider(),
                e.getModelName(),
                e.getApiBaseUrl(),
                e.getOwnerName(),
                e.getTeamName(),
                e.getMaskedApiKey(),
                e.getEncryptedSecret(),
                e.getMaxConcurrency(),
                e.getDailyQuotaLimit(),
                e.getUsedToday(),
                e.getStatus(),
                e.isDefault(),
                e.getNote(),
                e.getSshHost(),
                e.getSshPort(),
                e.getSshUsername(),
                e.getMaskedSshPassword(),
                e.getEncryptedSshPassword(),
                e.getAgentCli(),
                e.getSecguardBin(),
                e.getSshWorkDir(),
                e.getSshVerifiedAt(),
                e.getSshProbeSummary(),
                e.getLastUsedAt(),
                e.getCreatedAt()
        );
    }

    private ComputeAccountJpaEntity toEntity(ComputeAccount d) {
        ComputeAccountJpaEntity e = new ComputeAccountJpaEntity();
        e.setId(d.getId());
        e.setName(d.getName());
        e.setAccountTier(d.getAccountTier());
        e.setProvider(d.getProvider());
        e.setModelName(d.getModelName());
        e.setApiBaseUrl(d.getApiBaseUrl());
        e.setOwnerName(d.getOwnerName());
        e.setTeamName(d.getTeamName());
        e.setMaskedApiKey(d.getMaskedApiKey());
        e.setEncryptedSecret(d.getEncryptedSecret());
        e.setMaxConcurrency(d.getMaxConcurrency());
        e.setDailyQuotaLimit(d.getDailyQuotaLimit());
        e.setUsedToday(d.getUsedToday());
        e.setStatus(d.getStatus());
        e.setDefault(d.isDefault());
        e.setNote(d.getNote());
        e.setSshHost(d.getSshHost());
        e.setSshPort(d.getSshPort());
        e.setSshUsername(d.getSshUsername());
        e.setMaskedSshPassword(d.getMaskedSshPassword());
        e.setEncryptedSshPassword(d.getEncryptedSshPassword());
        e.setAgentCli(d.getAgentCli());
        e.setSecguardBin(d.getSecguardBin());
        e.setSshWorkDir(d.getSshWorkDir());
        e.setSshVerifiedAt(d.getSshVerifiedAt());
        e.setSshProbeSummary(d.getSshProbeSummary());
        e.setLastUsedAt(d.getLastUsedAt());
        e.setCreatedAt(d.getCreatedAt());
        return e;
    }
}
