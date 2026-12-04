package com.zhuque.secguard.asset.domain.repository;

import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;

import java.util.List;
import java.util.Optional;

public interface RepoBranchRepository {
    List<RepoBranch> findAllOrderByCreatedDesc();
    List<RepoBranch> findByVersionCode(String versionCode);
    Optional<RepoBranch> findById(String id);
    Optional<RepoBranch> findByCoordinate(String repoName, String branch, String versionCode);
    Optional<RepoBranch> findByRepoAndBranch(String repoName, String branch);
    Optional<RepoBranch> findFirstByRepoName(String repoName);
    boolean existsByVersionCode(String versionCode);
    RepoBranch save(RepoBranch repoBranch);
    List<RepoBranch> saveAll(List<RepoBranch> repoBranches);
    void deleteById(String id);
    void clearTokenReference(String tokenId);
    int clearComputeAccountReference(String computeAccountId);
}
