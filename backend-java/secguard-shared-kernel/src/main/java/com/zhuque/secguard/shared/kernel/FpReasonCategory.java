package com.zhuque.secguard.shared.kernel;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum FpReasonCategory {
    MACRO_CONTRACT("macro_contract", "宏展开契约 (macro_contract)"),
    CALLER_INVARIANT("caller_invariant", "调用方前置不变量 (caller_invariant)"),
    UNREACHABLE_BRANCH("unreachable_branch", "不可达分支 (unreachable_branch)"),
    CUSTOM_ALLOCATOR("custom_allocator", "自定义内存池契约 (custom_allocator)"),
    HARDWARE_MMIO("hardware_mmio", "硬件寄存器 / MMIO (hardware_mmio)"),
    SANITIZED_UPSTREAM("sanitized_upstream", "上游已净化校验 (sanitized_upstream)"),
    OTHER("other", "其他误报归因 (other)");

    private final String code;
    private final String label;

    FpReasonCategory(String code, String label) {
        this.code = code;
        this.label = label;
    }

    @JsonValue
    public String getCode() {
        return code;
    }

    public String getLabel() {
        return label;
    }

    @JsonCreator
    public static FpReasonCategory fromCode(String raw) {
        if (raw == null || raw.isBlank()) {
            return OTHER;
        }
        for (FpReasonCategory value : values()) {
            if (value.code.equalsIgnoreCase(raw) || value.name().equalsIgnoreCase(raw)) {
                return value;
            }
        }
        return OTHER;
    }
}
