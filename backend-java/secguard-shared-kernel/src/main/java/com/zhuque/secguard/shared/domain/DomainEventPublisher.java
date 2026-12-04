package com.zhuque.secguard.shared.domain;

public interface DomainEventPublisher {
    void publishAll(AggregateRoot<?> aggregate);
    void publish(DomainEvent event);
}
