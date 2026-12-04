package com.zhuque.secguard;

import net.javacrumbs.shedlock.spring.annotation.EnableSchedulerLock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(scanBasePackages = "com.zhuque.secguard")
@EntityScan(basePackages = "com.zhuque.secguard")
@EnableJpaRepositories(basePackages = "com.zhuque.secguard")
@ConfigurationPropertiesScan(basePackages = "com.zhuque.secguard")
@EnableScheduling
@EnableSchedulerLock(defaultLockAtMostFor = "PT2M")
public class SecguardGovernanceApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecguardGovernanceApplication.class, args);
    }
}
