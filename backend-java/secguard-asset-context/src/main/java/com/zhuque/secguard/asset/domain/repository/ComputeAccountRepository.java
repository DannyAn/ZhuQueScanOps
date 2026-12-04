package com.zhuque.secguard.asset.domain.repository;

import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;

import java.util.List;
import java.util.Optional;

public interface ComputeAccountRepository {
    List<ComputeAccount> findAllOrderByCreatedDesc();
    Optional<ComputeAccount> findById(String id);
    Optional<ComputeAccount> findByIdForUpdate(String id);
    ComputeAccount save(ComputeAccount account);
    List<ComputeAccount> saveAll(List<ComputeAccount> accounts);
    void deleteById(String id);
    void clearDefaultFlagForAll();
    long count();
}
