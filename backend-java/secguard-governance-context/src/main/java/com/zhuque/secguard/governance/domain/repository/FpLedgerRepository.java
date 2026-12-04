package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.finding.FpLedgerEntry;

import java.util.List;
import java.util.Optional;

public interface FpLedgerRepository {
    List<FpLedgerEntry> findAllOrderByCreatedDesc();
    Optional<FpLedgerEntry> findByRepoNameAndFingerprint(String repoName, String fingerprint);
    FpLedgerEntry save(FpLedgerEntry entry);
    long count();
}
