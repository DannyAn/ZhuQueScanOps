package com.zhuque.secguard.shared.kernel;

public enum ScanTaskStatus {
    PENDING,
    QUEUED,
    RUNNING,
    SUCCEEDED,
    PARTIAL_FAILED,
    FAILED,
    CANCELLED;

    public boolean isActive() {
        return this == PENDING || this == QUEUED || this == RUNNING;
    }

    public boolean isTerminal() {
        return this == SUCCEEDED || this == PARTIAL_FAILED || this == FAILED || this == CANCELLED;
    }
}
