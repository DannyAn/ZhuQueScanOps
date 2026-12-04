package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.finding.Finding;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface FindingRepository {
    List<Finding> findAllOrderByUpdatedDesc();
    List<Finding> findByVersionCode(String versionCode);
    List<Finding> findByRepoBranchId(String repoBranchId);
    List<Finding> findByRepoBranchIdIn(Collection<String> repoBranchIds);
    Optional<Finding> findById(String id);
    Optional<Finding> findByRepoBranchIdAndFingerprint(String repoBranchId, String fingerprint);
    Finding save(Finding finding);
    List<Finding> saveAll(List<Finding> findings);
}
