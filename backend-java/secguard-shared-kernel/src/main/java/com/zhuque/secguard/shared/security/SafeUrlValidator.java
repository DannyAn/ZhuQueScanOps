package com.zhuque.secguard.shared.security;

import java.net.URI;
import java.util.Locale;

public final class SafeUrlValidator {

    private SafeUrlValidator() {}

    public record ValidationResult(boolean valid, String reason) {
        public static ValidationResult ok() {
            return new ValidationResult(true, null);
        }

        public static ValidationResult fail(String reason) {
            return new ValidationResult(false, reason);
        }
    }

    public static ValidationResult validateRepoUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return ValidationResult.fail("git_url 不能为空。");
        }
        String trimmed = rawUrl.trim();
        if (trimmed.startsWith("git@")) {
            if (!trimmed.contains(":")) {
                return ValidationResult.fail("SSH Git 地址格式不正确。");
            }
            return ValidationResult.ok();
        }
        try {
            URI uri = URI.create(trimmed);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) && !"http".equals(scheme) && !"ssh".equals(scheme)) {
                return ValidationResult.fail("仅支持 https/http/ssh/git@ 协议仓库地址。");
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                return ValidationResult.fail("仓库地址缺少合法主机名。");
            }
            return ValidationResult.ok();
        } catch (IllegalArgumentException e) {
            return ValidationResult.fail("仓库地址不是有效的 URI。");
        }
    }

    public static ValidationResult validateWebhookUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return ValidationResult.fail("Webhook URL 不能为空。");
        }
        try {
            URI uri = URI.create(rawUrl.trim());
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) && !"http".equals(scheme)) {
                return ValidationResult.fail("DTS Webhook 地址仅支持 http/https 协议。");
            }
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            if (host.isBlank() || "169.254.169.254".equals(host) || "metadata.google.internal".equals(host)) {
                return ValidationResult.fail("禁止配置云元数据等受限地址。");
            }
            return ValidationResult.ok();
        } catch (IllegalArgumentException e) {
            return ValidationResult.fail("Webhook URL 格式无效。");
        }
    }
}
