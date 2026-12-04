package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;

public interface DtsSettingsRepository {
    DtsSettings getOrDefault();
    DtsSettings save(DtsSettings settings);
}
