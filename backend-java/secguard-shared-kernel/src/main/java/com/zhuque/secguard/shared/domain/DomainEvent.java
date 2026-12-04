package com.zhuque.secguard.shared.domain;

import java.time.Instant;

public interface DomainEvent {
    Instant occurredAt();
}
