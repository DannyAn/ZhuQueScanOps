package com.zhuque.secguard.asset.infrastructure.persistence.jpa;

import com.zhuque.secguard.asset.infrastructure.persistence.entity.RepoBranchJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface SpringDataRepoBranchRepository extends JpaRepository<RepoBranchJpaEntity, String> {
    List<RepoBranchJpaEntity> findAllByOrderByCreatedAtDesc();
    List<RepoBranchJpaEntity> findByVersionCodeOrderByCreatedAtDesc(String versionCode);
    Optional<RepoBranchJpaEntity> findByRepoNameAndBranchAndVersionCode(String repoName, String branch, String versionCode);
    Optional<RepoBranchJpaEntity> findFirstByRepoNameAndBranch(String repoName, String branch);
    Optional<RepoBranchJpaEntity> findFirstByRepoName(String repoName);
    boolean existsByVersionCode(String versionCode);

    @Modifying
    @Query("update RepoBranchJpaEntity r set r.tokenId = null where r.tokenId = :tokenId")
    void clearTokenReference(@Param("tokenId") String tokenId);

    @Modifying
    @Query("update RepoBranchJpaEntity r set r.computeAccountId = null where r.computeAccountId = :computeAccountId")
    int clearComputeAccountReference(@Param("computeAccountId") String computeAccountId);
}
