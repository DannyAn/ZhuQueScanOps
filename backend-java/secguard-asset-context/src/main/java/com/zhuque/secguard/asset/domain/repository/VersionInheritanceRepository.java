package com.zhuque.secguard.asset.domain.repository;

import com.zhuque.secguard.asset.domain.model.inheritance.VersionInheritanceRecord;

import java.util.List;

public interface VersionInheritanceRepository {
    List<VersionInheritanceRecord> findAllOrderByCreatedDesc();
    VersionInheritanceRecord save(VersionInheritanceRecord record);
}
