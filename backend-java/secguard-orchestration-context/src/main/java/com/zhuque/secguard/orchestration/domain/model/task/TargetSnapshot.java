package com.zhuque.secguard.orchestration.domain.model.task;

import java.time.Instant;

/**
 * Immutable Value Object capturing repository coordinates at task creation time.
 */
public record TargetSnapshot(
        String gitUrl,
        String branch,
        String versionCode,
        String commitShaAtCreation,
        Instant capturedAt
) {}
