package com.zhuque.secguard.shared.domain;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;

@Component
public class SpringDomainEventPublisher implements DomainEventPublisher {

    private final ApplicationEventPublisher delegate;

    public SpringDomainEventPublisher(ApplicationEventPublisher delegate) {
        this.delegate = delegate;
    }

    @Override
    public void publishAll(AggregateRoot<?> aggregate) {
        for (DomainEvent event : aggregate.pullDomainEvents()) {
            delegate.publishEvent(event);
        }
    }

    @Override
    public void publish(DomainEvent event) {
        delegate.publishEvent(event);
    }
}
