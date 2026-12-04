package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;

import java.util.List;
import java.util.Optional;

public interface SecguardTomlConfigRepository {

    List<SecguardTomlConfig> findByScopeType(SecguardTomlConfig.ScopeType scopeType);

    Optional<SecguardTomlConfig> findByScopeTypeAndKey(SecguardTomlConfig.ScopeType scopeType, String scopeKey);

    SecguardTomlConfig save(SecguardTomlConfig config);

    void deleteByScopeTypeAndKey(SecguardTomlConfig.ScopeType scopeType, String scopeKey);
}
