package com.zhuque.secguard.shared.domain;

import java.util.UUID;

public final class IdGenerator {
    private IdGenerator() {}

    public static String nextId(String prefix) {
        String raw = UUID.randomUUID().toString().replace("-", "");
        return prefix + "-" + raw.substring(0, 10);
    }
}
