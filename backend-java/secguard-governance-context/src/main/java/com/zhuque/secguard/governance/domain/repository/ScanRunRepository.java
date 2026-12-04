package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.scan.ScanRun;

import java.util.List;

public interface ScanRunRepository {
    List<ScanRun> findAllOrderByCreatedDesc();
    List<ScanRun> findByVersionCodeOrderByCreatedDesc(String versionCode);
    ScanRun save(ScanRun run);
}
