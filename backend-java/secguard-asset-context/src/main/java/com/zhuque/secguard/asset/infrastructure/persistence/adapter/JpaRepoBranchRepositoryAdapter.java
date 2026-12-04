package com.zhuque.secguard.asset.infrastructure.persistence.adapter;

import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.asset.infrastructure.persistence.entity.RepoBranchJpaEntity;
import com.zhuque.secguard.asset.infrastructure.persistence.jpa.SpringDataRepoBranchRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaRepoBranchRepositoryAdapter implements RepoBranchRepository {

    private final SpringDataRepoBranchRepository jpaRepo;

    public JpaRepoBranchRepositoryAdapter(SpringDataRepoBranchRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<RepoBranch> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public List<RepoBranch> findByVersionCode(String versionCode) {
        return jpaRepo.findByVersionCodeOrderByCreatedAtDesc(versionCode).stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<RepoBranch> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<RepoBranch> findByCoordinate(String repoName, String branch, String versionCode) {
        return jpaRepo.findByRepoNameAndBranchAndVersionCode(repoName, branch, versionCode).map(this::toDomain);
    }

    @Override
    public Optional<RepoBranch> findByRepoAndBranch(String repoName, String branch) {
        return jpaRepo.findFirstByRepoNameAndBranch(repoName, branch).map(this::toDomain);
    }

    @Override
    public Optional<RepoBranch> findFirstByRepoName(String repoName) {
        return jpaRepo.findFirstByRepoName(repoName).map(this::toDomain);
    }

    @Override
    public boolean existsByVersionCode(String versionCode) {
        return jpaRepo.existsByVersionCode(versionCode);
    }

    @Override
    public RepoBranch save(RepoBranch repoBranch) {
        return toDomain(jpaRepo.save(toEntity(repoBranch)));
    }

    @Override
    public List<RepoBranch> saveAll(List<RepoBranch> repoBranches) {
        return jpaRepo.saveAll(repoBranches.stream().map(this::toEntity).toList())
                .stream().map(this::toDomain).toList();
    }

    @Override
    public void deleteById(String id) {
        jpaRepo.deleteById(id);
    }

    @Override
    public void clearTokenReference(String tokenId) {
        jpaRepo.clearTokenReference(tokenId);
    }

    @Override
    public int clearComputeAccountReference(String computeAccountId) {
        return jpaRepo.clearComputeAccountReference(computeAccountId);
    }

    private RepoBranch toDomain(RepoBranchJpaEntity e) {
        return new RepoBranch(
                e.getId(), e.getRepoName(), e.getSubsystem(), e.getGitUrl(), e.getBranch(), e.getVersionCode(),
                e.getDevOwner(), e.getSecurityOwner(), e.getDtsProjectKey(), e.getDtsDefaultAssignee(),
                e.getTokenId(), e.getComputeAccountId(), e.isAutoDtsEnabled(), e.getAutoDtsMinSeverity(), e.getScanCron(),
                e.getLastCommitSha(), e.getLastScanId(), e.getLastScanAt(), e.getLastScanStatus(),
                e.isCiPushEnabled(), e.getInheritedFromVersion(), e.getInheritedFromRepoBranchId(),
                e.getInheritedAt(), e.getCreatedAt()
        );
    }

    private RepoBranchJpaEntity toEntity(RepoBranch d) {
        RepoBranchJpaEntity e = new RepoBranchJpaEntity();
        e.setId(d.getId());
        e.setRepoName(d.getRepoName());
        e.setSubsystem(d.getSubsystem());
        e.setGitUrl(d.getGitUrl());
        e.setBranch(d.getBranch());
        e.setVersionCode(d.getVersionCode());
        e.setDevOwner(d.getDevOwner());
        e.setSecurityOwner(d.getSecurityOwner());
        e.setDtsProjectKey(d.getDtsProjectKey());
        e.setDtsDefaultAssignee(d.getDtsDefaultAssignee());
        e.setTokenId(d.getTokenId());
        e.setComputeAccountId(d.getComputeAccountId());
        e.setAutoDtsEnabled(d.isAutoDtsEnabled());
        e.setAutoDtsMinSeverity(d.getAutoDtsMinSeverity());
        e.setScanCron(d.getScanCron());
        e.setLastCommitSha(d.getLastCommitSha());
        e.setLastScanId(d.getLastScanId());
        e.setLastScanAt(d.getLastScanAt());
        e.setLastScanStatus(d.getLastScanStatus());
        e.setCiPushEnabled(d.isCiPushEnabled());
        e.setInheritedFromVersion(d.getInheritedFromVersion());
        e.setInheritedFromRepoBranchId(d.getInheritedFromRepoBranchId());
        e.setInheritedAt(d.getInheritedAt());
        e.setCreatedAt(d.getCreatedAt());
        return e;
    }
}
