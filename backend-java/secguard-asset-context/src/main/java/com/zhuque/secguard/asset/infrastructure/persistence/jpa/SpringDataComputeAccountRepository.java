package com.zhuque.secguard.asset.infrastructure.persistence.jpa;

import com.zhuque.secguard.asset.infrastructure.persistence.entity.ComputeAccountJpaEntity;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface SpringDataComputeAccountRepository extends JpaRepository<ComputeAccountJpaEntity, String> {

    List<ComputeAccountJpaEntity> findAllByOrderByCreatedAtDesc();

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from ComputeAccountJpaEntity c where c.id = :id")
    Optional<ComputeAccountJpaEntity> findByIdForUpdate(@Param("id") String id);

    @Modifying
    @Query("update ComputeAccountJpaEntity c set c.isDefault = false where c.isDefault = true")
    void clearDefaultFlagForAll();
}
