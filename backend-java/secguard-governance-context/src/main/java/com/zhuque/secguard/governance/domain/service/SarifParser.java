package com.zhuque.secguard.governance.domain.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.kernel.Severity;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Parses SARIF 2.1.0 payloads emitted by Go secguard-clang into normalized domain issues
 * with semantic fingerprints resilient to line-number shifts across commits.
 */
@Component
public class SarifParser {

    public record ParsedSarifIssue(
            String ruleId,
            Severity severity,
            String filePath,
            int startLine,
            int endLine,
            String functionName,
            String message,
            String codeSnippet,
            String agentReasoning,
            String fingerprint
    ) {}

    public List<ParsedSarifIssue> parse(JsonNode root) {
        if (root == null || root.isNull()) {
            throw new DomainException("SARIF 内容为空。");
        }
        JsonNode runs = root.get("runs");
        if (runs == null || !runs.isArray()) {
            throw new DomainException("无效的 SARIF 2.1.0 结构：缺少 runs 数组。");
        }

        List<ParsedSarifIssue> issues = new ArrayList<>();
        for (JsonNode run : runs) {
            JsonNode results = run.get("results");
            if (results == null || !results.isArray()) {
                continue;
            }
            for (JsonNode res : results) {
                String ruleId = textOr(res, "ruleId", "secguard/unknown-rule");
                String level = textOr(res, "level", "warning");
                Severity severity = mapSeverity(level, res.path("properties").path("severity").asText(""));
                String message = res.path("message").path("text").asText("潜在安全缺陷");

                JsonNode loc = res.path("locations").isArray() && !res.path("locations").isEmpty()
                        ? res.path("locations").get(0)
                        : null;
                String filePath = loc != null
                        ? loc.path("physicalLocation").path("artifactLocation").path("uri").asText("src/unknown.c")
                        : "src/unknown.c";
                int startLine = loc != null
                        ? Math.max(1, loc.path("physicalLocation").path("region").path("startLine").asInt(1))
                        : 1;
                int endLine = loc != null
                        ? Math.max(startLine, loc.path("physicalLocation").path("region").path("endLine").asInt(startLine))
                        : startLine;
                String snippet = loc != null
                        ? loc.path("physicalLocation").path("region").path("snippet").path("text").asText("")
                        : "";
                String functionName = "unknown_fn";
                if (loc != null && loc.path("logicalLocations").isArray() && !loc.path("logicalLocations").isEmpty()) {
                    functionName = loc.path("logicalLocations").get(0).path("name").asText("unknown_fn");
                }

                String reasoning = res.path("properties").path("agentReasoning").asText(
                        res.path("properties").path("ai_reasoning").asText("由 secguard-clang AI Agent 自动识别。")
                );

                String fp = res.path("partialFingerprints").path("primaryLocationLineHash").asText("");
                if (fp.isBlank()) {
                    fp = res.path("fingerprints").path("secguard/v1").asText("");
                }
                if (fp.isBlank()) {
                    fp = computeSemanticFingerprint(ruleId, filePath, functionName, snippet);
                }

                issues.add(new ParsedSarifIssue(
                        ruleId, severity, filePath, startLine, endLine,
                        functionName, message, snippet, reasoning, fp
                ));
            }
        }
        return issues;
    }

    public static String computeSemanticFingerprint(
            String ruleId, String filePath, String functionName, String snippet
    ) {
        try {
            String normalizedSnippet = (snippet == null ? "" : snippet).replaceAll("\\s+", " ").trim();
            String raw = String.join("|",
                    ruleId == null ? "" : ruleId,
                    filePath == null ? "" : filePath,
                    functionName == null ? "" : functionName,
                    normalizedSnippet
            );
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return "sgfp-" + HexFormat.of().formatHex(hash).substring(0, 24);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Severity mapSeverity(String sarifLevel, String propSeverity) {
        if (propSeverity != null && !propSeverity.isBlank()) {
            try {
                return Severity.valueOf(propSeverity.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return switch (sarifLevel.toLowerCase(Locale.ROOT)) {
            case "error" -> Severity.CRITICAL;
            case "warning" -> Severity.HIGH;
            case "note" -> Severity.MEDIUM;
            default -> Severity.LOW;
        };
    }

    private static String textOr(JsonNode node, String field, String fallback) {
        JsonNode v = node.get(field);
        return (v != null && v.isTextual() && !v.asText().isBlank()) ? v.asText() : fallback;
    }
}
