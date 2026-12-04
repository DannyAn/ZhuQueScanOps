package com.zhuque.secguard.shared.kernel;

public enum ScanTriggerMode {
    SCHEDULED_WORKER,
    CI_PUSH,
    MANUAL_UPLOAD,
    PRECHECK_SKIP
}
