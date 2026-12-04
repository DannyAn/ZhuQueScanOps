package com.zhuque.secguard.shared.toml;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Zero-external-dependency TOML parser, serializer, validator, and effective preview helper
 * aligned with secguard-clang docs/config.md:
 *   1. --config &lt;path&gt;
 *   2. SECGUARD_CONFIG env var
 *   3. &lt;cwd&gt;/.codeagent/secguard.toml
 *   4. &lt;cwd&gt;/.codeagent/secguard-clang/secguard.toml
 *   5. ~/.codeagent/secguard.toml
 *   6. built-in defaults
 * Project-level configs use whole-file override semantics.
 */
public final class SecguardTomlSupport {

    public static final String USER_TOML_PATH = "~/.codeagent/secguard.toml";
    public static final String REPO_TOML_PATH = ".codeagent/secguard-clang/secguard.toml";
    public static final String REPO_ALT_TOML_PATH = ".codeagent/secguard.toml";

    private static final Pattern SECTION_PATTERN = Pattern.compile("^[a-zA-Z0-9_.-]+$");
    private static final Pattern KEY_PATTERN = Pattern.compile("^[a-zA-Z0-9_.-]+$");
    private static final Pattern NUMBER_PATTERN = Pattern.compile("^-?\\d+(\\.\\d+)?$");

    private static final ObjectMapper SNAKE_MAPPER = new ObjectMapper()
            .setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private SecguardTomlSupport() {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TrustedMacrosSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record IteratorMacrosSection(Map<String, List<Integer>> macros) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record BannedFunctionsSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ExcludeSection(List<String> paths) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DisabledTypesSection(List<String> types) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AllocatorsSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DeallocatorsSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OwnershipTransferCallsSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record NonNullReturnsSection(List<String> names) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record NullabilitySection(NonNullReturnsSection nonNullReturns) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record IntegerOverflowSection(Map<String, Integer> truncatingWrappers) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record UninitSection(List<String> initializationMacros) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ScanSection(
            List<String> skipDetectors,
            boolean memoryPressureEnabled,
            int memoryHighWatermarkMb,
            int memoryLowWatermarkMb,
            int maxCachedTrees,
            int cfgCacheMaxEntries,
            int cfgCacheMaxTotalNodes,
            int goMemLimitMb,
            int goGcPercent,
            int sqliteCacheMb,
            int sqliteMmapMb,
            int graphBuildersConcurrency,
            int detectorConcurrency,
            int planConcurrency
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record StructuredConfig(
            TrustedMacrosSection trustedMacros,
            IteratorMacrosSection iteratorMacros,
            BannedFunctionsSection bannedFunctions,
            ExcludeSection exclude,
            DisabledTypesSection disabledTypes,
            AllocatorsSection allocators,
            DeallocatorsSection deallocators,
            OwnershipTransferCallsSection ownershipTransferCalls,
            NullabilitySection nullability,
            IntegerOverflowSection integerOverflow,
            UninitSection uninit,
            ScanSection scan
    ) {}

    public record ParseResult(
            boolean valid,
            List<String> errors,
            StructuredConfig structured,
            List<String> presentSections,
            List<String> presentKeys
    ) {}

    public record MergeResult(
            StructuredConfig merged,
            List<String> overriddenKeys
    ) {}

    public static StructuredConfig defaultUserConfig() {
        return new StructuredConfig(
                new TrustedMacrosSection(List.of()),
                new IteratorMacrosSection(Map.of()),
                new BannedFunctionsSection(List.of()),
                new ExcludeSection(List.of("third_party/**", "vendor/**")),
                new DisabledTypesSection(List.of()),
                new AllocatorsSection(List.of()),
                new DeallocatorsSection(List.of()),
                new OwnershipTransferCallsSection(List.of()),
                new NullabilitySection(new NonNullReturnsSection(List.of())),
                new IntegerOverflowSection(Map.of()),
                new UninitSection(List.of()),
                new ScanSection(
                        List.of(),
                        false,
                        0,
                        0,
                        4000,
                        4000,
                        400000,
                        0,
                        0,
                        0,
                        0,
                        7,
                        8,
                        8
                )
        );
    }

    public static StructuredConfig presetConfig(String presetId, StructuredConfig base) {
        StructuredConfig seed = defaultUserConfig();
        if ("large_repo_budget".equals(presetId)) {
            return new StructuredConfig(
                    seed.trustedMacros(),
                    seed.iteratorMacros(),
                    seed.bannedFunctions(),
                    new ExcludeSection(List.of("third_party/**", "vendor/**", "build/**", "src/generated")),
                    seed.disabledTypes(),
                    seed.allocators(),
                    seed.deallocators(),
                    seed.ownershipTransferCalls(),
                    seed.nullability(),
                    seed.integerOverflow(),
                    seed.uninit(),
                    new ScanSection(
                            List.of("unchecked_return"),
                            true,
                            26000,
                            20000,
                            1000,
                            1000,
                            200000,
                            24000,
                            50,
                            64,
                            256,
                            4,
                            4,
                            4
                    )
            );
        }
        if ("kernel_driver".equals(presetId)) {
            Map<String, List<Integer>> iter = new LinkedHashMap<>();
            iter.put("POOL_FOR", List.of(1));
            iter.put("LIST_FOR_EACH_SAFE", List.of(0, 1));
            return new StructuredConfig(
                    new TrustedMacrosSection(List.of("HAL_DEV_EXT", "REG_FIELD_PTR")),
                    new IteratorMacrosSection(Collections.unmodifiableMap(iter)),
                    new BannedFunctionsSection(List.of("legacy_dma_memcpy")),
                    new ExcludeSection(List.of("third_party/**", "build/**", "scripts/**", "./tests/")),
                    seed.disabledTypes(),
                    new AllocatorsSection(List.of("hal_kmalloc", "VOS_MALLOC", "VOS_MALLOC_F")),
                    new DeallocatorsSection(List.of("hal_kfree", "VOS_FREE")),
                    new OwnershipTransferCallsSection(List.of("devm_add_action", "hal_ring_push")),
                    new NullabilitySection(new NonNullReturnsSection(List.of("hal_panic_alloc"))),
                    seed.integerOverflow(),
                    new UninitSection(List.of("CMD_MSG_INIT", "HAL_DESC_ZERO")),
                    new ScanSection(
                            List.of(),
                            false,
                            0,
                            0,
                            2000,
                            2000,
                            400000,
                            0,
                            0,
                            0,
                            0,
                            7,
                            8,
                            8
                    )
            );
        }
        if ("net_protocol".equals(presetId)) {
            Map<String, List<Integer>> iter = new LinkedHashMap<>();
            iter.put("PKT_FRAG_FOR_EACH", List.of(1));
            Map<String, Integer> trunc = new LinkedHashMap<>();
            trunc.put("nlog_syslog_add_pri", 1);
            trunc.put("nlog_syslog_add_hostname", 1);
            return new StructuredConfig(
                    new TrustedMacrosSection(List.of("PKT_CTX_PTR")),
                    new IteratorMacrosSection(Collections.unmodifiableMap(iter)),
                    seed.bannedFunctions(),
                    new ExcludeSection(List.of("third_party/**", "fuzz/**", "tests/**", "build/**")),
                    seed.disabledTypes(),
                    new AllocatorsSection(List.of("nat_malloc", "pkt_buf_alloc")),
                    new DeallocatorsSection(List.of("nat_free", "pkt_buf_free")),
                    new OwnershipTransferCallsSection(List.of("list_push_back", "dict_set", "buffer_append")),
                    new NullabilitySection(new NonNullReturnsSection(List.of("xmalloc", "sdsnew"))),
                    new IntegerOverflowSection(Collections.unmodifiableMap(trunc)),
                    new UninitSection(List.of("msg_ctx_fill")),
                    seed.scan()
            );
        }
        return base != null ? cloneConfig(base) : seed;
    }

    public static StructuredConfig defaultRepoConfig(String subsystem, StructuredConfig userBaseline) {
        StructuredConfig base = userBaseline != null ? userBaseline : defaultUserConfig();
        String sub = subsystem == null ? "" : subsystem.toLowerCase(Locale.ROOT);
        if (sub.contains("驱动") || sub.contains("内核") || sub.contains("hal") || sub.contains("bsp")) {
            return presetConfig("kernel_driver", base);
        }
        if (sub.contains("网络") || sub.contains("隧道") || sub.contains("协议") || sub.contains("加密")) {
            return presetConfig("net_protocol", base);
        }
        return cloneConfig(base);
    }

    public static StructuredConfig cloneConfig(StructuredConfig cfg) {
        if (cfg == null) return defaultUserConfig();
        StructuredConfig norm = normalizeConfig(cfg);
        Map<String, List<Integer>> iterCopy = new LinkedHashMap<>();
        for (Map.Entry<String, List<Integer>> e : norm.iteratorMacros().macros().entrySet()) {
            iterCopy.put(e.getKey(), List.copyOf(e.getValue()));
        }
        return new StructuredConfig(
                new TrustedMacrosSection(List.copyOf(norm.trustedMacros().names())),
                new IteratorMacrosSection(Collections.unmodifiableMap(iterCopy)),
                new BannedFunctionsSection(List.copyOf(norm.bannedFunctions().names())),
                new ExcludeSection(List.copyOf(norm.exclude().paths())),
                new DisabledTypesSection(List.copyOf(norm.disabledTypes().types())),
                new AllocatorsSection(List.copyOf(norm.allocators().names())),
                new DeallocatorsSection(List.copyOf(norm.deallocators().names())),
                new OwnershipTransferCallsSection(List.copyOf(norm.ownershipTransferCalls().names())),
                new NullabilitySection(new NonNullReturnsSection(List.copyOf(norm.nullability().nonNullReturns().names()))),
                new IntegerOverflowSection(Collections.unmodifiableMap(new LinkedHashMap<>(norm.integerOverflow().truncatingWrappers()))),
                new UninitSection(List.copyOf(norm.uninit().initializationMacros())),
                new ScanSection(
                        List.copyOf(norm.scan().skipDetectors()),
                        norm.scan().memoryPressureEnabled(),
                        norm.scan().memoryHighWatermarkMb(),
                        norm.scan().memoryLowWatermarkMb(),
                        norm.scan().maxCachedTrees(),
                        norm.scan().cfgCacheMaxEntries(),
                        norm.scan().cfgCacheMaxTotalNodes(),
                        norm.scan().goMemLimitMb(),
                        norm.scan().goGcPercent(),
                        norm.scan().sqliteCacheMb(),
                        norm.scan().sqliteMmapMb(),
                        norm.scan().graphBuildersConcurrency(),
                        norm.scan().detectorConcurrency(),
                        norm.scan().planConcurrency()
                )
        );
    }

    public static String toJson(StructuredConfig cfg) {
        try {
            return SNAKE_MAPPER.writeValueAsString(normalizeConfig(cfg));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to serialize secguard structured config JSON", ex);
        }
    }

    public static StructuredConfig fromJson(String json, StructuredConfig fallback) {
        if (json == null || json.isBlank()) {
            return cloneConfig(fallback != null ? fallback : defaultUserConfig());
        }
        try {
            JsonNode root = SNAKE_MAPPER.readTree(json);
            if (root == null || !root.isObject()) {
                return cloneConfig(fallback != null ? fallback : defaultUserConfig());
            }
            StructuredConfig parsed = SNAKE_MAPPER.treeToValue(root, StructuredConfig.class);
            StructuredConfig def = defaultUserConfig();

            // Migrate legacy schema fields (skills.disabled_skills / scan.exclude_paths) if present
            List<String> migratedExclude = null;
            if (!root.has("exclude") && root.path("scan").has("exclude_paths")) {
                migratedExclude = readStringArrayNode(root.path("scan").path("exclude_paths"));
            }
            List<String> migratedDisabledTypes = null;
            if (!root.has("disabled_types") && root.path("skills").has("disabled_skills")) {
                migratedDisabledTypes = readStringArrayNode(root.path("skills").path("disabled_skills"));
            }

            JsonNode scanNode = root.path("scan");
            ScanSection rawScan = parsed != null ? parsed.scan() : null;
            ScanSection resolvedScan = new ScanSection(
                    rawScan != null ? safeList(rawScan.skipDetectors()) : def.scan().skipDetectors(),
                    rawScan != null && rawScan.memoryPressureEnabled(),
                    rawScan != null ? rawScan.memoryHighWatermarkMb() : def.scan().memoryHighWatermarkMb(),
                    rawScan != null ? rawScan.memoryLowWatermarkMb() : def.scan().memoryLowWatermarkMb(),
                    scanNode.has("max_cached_trees") && rawScan != null ? rawScan.maxCachedTrees() : def.scan().maxCachedTrees(),
                    scanNode.has("cfg_cache_max_entries") && rawScan != null ? rawScan.cfgCacheMaxEntries() : def.scan().cfgCacheMaxEntries(),
                    scanNode.has("cfg_cache_max_total_nodes") && rawScan != null ? rawScan.cfgCacheMaxTotalNodes() : def.scan().cfgCacheMaxTotalNodes(),
                    rawScan != null ? rawScan.goMemLimitMb() : def.scan().goMemLimitMb(),
                    rawScan != null ? rawScan.goGcPercent() : def.scan().goGcPercent(),
                    rawScan != null ? rawScan.sqliteCacheMb() : def.scan().sqliteCacheMb(),
                    rawScan != null ? rawScan.sqliteMmapMb() : def.scan().sqliteMmapMb(),
                    scanNode.has("graph_builders_concurrency") && rawScan != null ? rawScan.graphBuildersConcurrency() : def.scan().graphBuildersConcurrency(),
                    scanNode.has("detector_concurrency") && rawScan != null ? rawScan.detectorConcurrency() : def.scan().detectorConcurrency(),
                    scanNode.has("plan_concurrency") && rawScan != null ? rawScan.planConcurrency() : def.scan().planConcurrency()
            );

            StructuredConfig combined = new StructuredConfig(
                    parsed != null && parsed.trustedMacros() != null ? parsed.trustedMacros() : def.trustedMacros(),
                    parsed != null && parsed.iteratorMacros() != null ? parsed.iteratorMacros() : def.iteratorMacros(),
                    parsed != null && parsed.bannedFunctions() != null ? parsed.bannedFunctions() : def.bannedFunctions(),
                    migratedExclude != null
                            ? new ExcludeSection(migratedExclude)
                            : (parsed != null && parsed.exclude() != null ? parsed.exclude() : def.exclude()),
                    migratedDisabledTypes != null
                            ? new DisabledTypesSection(migratedDisabledTypes)
                            : (parsed != null && parsed.disabledTypes() != null ? parsed.disabledTypes() : def.disabledTypes()),
                    parsed != null && parsed.allocators() != null ? parsed.allocators() : def.allocators(),
                    parsed != null && parsed.deallocators() != null ? parsed.deallocators() : def.deallocators(),
                    parsed != null && parsed.ownershipTransferCalls() != null ? parsed.ownershipTransferCalls() : def.ownershipTransferCalls(),
                    parsed != null && parsed.nullability() != null ? parsed.nullability() : def.nullability(),
                    parsed != null && parsed.integerOverflow() != null ? parsed.integerOverflow() : def.integerOverflow(),
                    parsed != null && parsed.uninit() != null ? parsed.uninit() : def.uninit(),
                    resolvedScan
            );
            return normalizeConfig(combined);
        } catch (Exception ex) {
            return cloneConfig(fallback != null ? fallback : defaultUserConfig());
        }
    }

    public static StructuredConfig normalizeConfig(StructuredConfig cfg) {
        StructuredConfig def = defaultUserConfig();
        if (cfg == null) return def;

        TrustedMacrosSection trusted = cfg.trustedMacros() != null ? cfg.trustedMacros() : def.trustedMacros();
        IteratorMacrosSection iterRaw = cfg.iteratorMacros() != null ? cfg.iteratorMacros() : def.iteratorMacros();
        Map<String, List<Integer>> iterClean = new LinkedHashMap<>();
        if (iterRaw.macros() != null) {
            for (Map.Entry<String, List<Integer>> entry : iterRaw.macros().entrySet()) {
                String k = entry.getKey() == null ? "" : entry.getKey().trim();
                if (k.isEmpty()) continue;
                List<Integer> rawNums = entry.getValue();
                Set<Integer> sortedUnique = new TreeSet<>();
                if (rawNums != null) {
                    for (Integer n : rawNums) {
                        if (n != null) {
                            sortedUnique.add(clampInt(n, 0, 32));
                        }
                    }
                }
                iterClean.put(k, List.copyOf(sortedUnique));
            }
        }

        BannedFunctionsSection banned = cfg.bannedFunctions() != null ? cfg.bannedFunctions() : def.bannedFunctions();
        ExcludeSection exclude = cfg.exclude() != null ? cfg.exclude() : def.exclude();
        DisabledTypesSection disabledTypes = cfg.disabledTypes() != null ? cfg.disabledTypes() : def.disabledTypes();
        AllocatorsSection allocators = cfg.allocators() != null ? cfg.allocators() : def.allocators();
        DeallocatorsSection deallocators = cfg.deallocators() != null ? cfg.deallocators() : def.deallocators();
        OwnershipTransferCallsSection ownership = cfg.ownershipTransferCalls() != null
                ? cfg.ownershipTransferCalls()
                : def.ownershipTransferCalls();
        NonNullReturnsSection nonNull = (cfg.nullability() != null && cfg.nullability().nonNullReturns() != null)
                ? cfg.nullability().nonNullReturns()
                : def.nullability().nonNullReturns();

        IntegerOverflowSection intOverflowRaw = cfg.integerOverflow() != null ? cfg.integerOverflow() : def.integerOverflow();
        Map<String, Integer> truncClean = new LinkedHashMap<>();
        if (intOverflowRaw.truncatingWrappers() != null) {
            for (Map.Entry<String, Integer> entry : intOverflowRaw.truncatingWrappers().entrySet()) {
                String k = entry.getKey() == null ? "" : entry.getKey().trim();
                if (k.isEmpty() || entry.getValue() == null) continue;
                truncClean.put(k, clampInt(entry.getValue(), 0, 32));
            }
        }

        UninitSection uninit = cfg.uninit() != null ? cfg.uninit() : def.uninit();
        ScanSection scan = cfg.scan() != null ? cfg.scan() : def.scan();

        return new StructuredConfig(
                new TrustedMacrosSection(safeList(trusted.names())),
                new IteratorMacrosSection(Collections.unmodifiableMap(iterClean)),
                new BannedFunctionsSection(safeList(banned.names())),
                new ExcludeSection(exclude.paths() != null ? safeList(exclude.paths()) : def.exclude().paths()),
                new DisabledTypesSection(safeList(disabledTypes.types())),
                new AllocatorsSection(safeList(allocators.names())),
                new DeallocatorsSection(safeList(deallocators.names())),
                new OwnershipTransferCallsSection(safeList(ownership.names())),
                new NullabilitySection(new NonNullReturnsSection(safeList(nonNull.names()))),
                new IntegerOverflowSection(Collections.unmodifiableMap(truncClean)),
                new UninitSection(safeList(uninit.initializationMacros())),
                new ScanSection(
                        safeList(scan.skipDetectors()),
                        scan.memoryPressureEnabled(),
                        clampInt(scan.memoryHighWatermarkMb(), 0, 524288),
                        clampInt(scan.memoryLowWatermarkMb(), 0, 524288),
                        clampInt(scan.maxCachedTrees(), -1, 100000),
                        clampInt(scan.cfgCacheMaxEntries() == 0 ? def.scan().cfgCacheMaxEntries() : scan.cfgCacheMaxEntries(), 10, 100000),
                        clampInt(scan.cfgCacheMaxTotalNodes() == 0 ? def.scan().cfgCacheMaxTotalNodes() : scan.cfgCacheMaxTotalNodes(), 1000, 10000000),
                        clampInt(scan.goMemLimitMb(), 0, 524288),
                        clampInt(scan.goGcPercent(), 0, 1000),
                        clampInt(scan.sqliteCacheMb(), 0, 32768),
                        clampInt(scan.sqliteMmapMb(), 0, 65536),
                        clampInt(scan.graphBuildersConcurrency() == 0 ? def.scan().graphBuildersConcurrency() : scan.graphBuildersConcurrency(), 1, 64),
                        clampInt(scan.detectorConcurrency() == 0 ? def.scan().detectorConcurrency() : scan.detectorConcurrency(), 1, 64),
                        clampInt(scan.planConcurrency() == 0 ? def.scan().planConcurrency() : scan.planConcurrency(), 1, 64)
                )
        );
    }

    public static String serialize(StructuredConfig rawCfg, String scopeType, String scopeLabel) {
        StructuredConfig cfg = normalizeConfig(rawCfg);
        String scopeDesc = "REPO".equals(scopeType)
                ? "仓库级整文件覆盖 (" + REPO_TOML_PATH + ")" + (scopeLabel != null && !scopeLabel.isBlank() ? " · " + scopeLabel.trim() : "")
                : "用户级默认配置 (" + USER_TOML_PATH + ")" + (scopeLabel != null && !scopeLabel.isBlank() ? " · " + scopeLabel.trim() : "");

        List<String> lines = new ArrayList<>();
        lines.add("# secguard-clang 配置文件 — " + scopeDesc);
        lines.add("# 格式规范参考: https://github.com/DannyAn/secguard-clang/blob/main/docs/config.md");
        lines.add("");
        lines.add("# 可信访问宏白名单（定义在扫描树外时，直接解引用不报空指针）");
        lines.add("[trusted_macros]");
        lines.add("names = " + formatTomlStringArray(cfg.trustedMacros().names()));
        lines.add("");
        lines.add("# 项目自定义迭代器宏（键=宏名，值=0-based 迭代器参数下标数组）");
        lines.add("[iterator_macros.macros]");
        if (cfg.iteratorMacros().macros().isEmpty()) {
            lines.add("# SAMPLE_Scan = [1]");
        } else {
            for (Map.Entry<String, List<Integer>> entry : cfg.iteratorMacros().macros().entrySet()) {
                lines.add(entry.getKey() + " = " + formatTomlIntArray(entry.getValue()));
            }
        }
        lines.add("");
        lines.add("# 企业自定义禁用函数清单（追加到内置 CWE-676 策略清单）");
        lines.add("[banned_functions]");
        lines.add("names = " + formatTomlStringArray(cfg.bannedFunctions().names()));
        lines.add("");
        lines.add("# 索引阶段排除目录（相对路径相对于扫描目标解析）");
        lines.add("[exclude]");
        lines.add("paths = " + formatTomlStringArray(cfg.exclude().paths()));
        lines.add("");
        lines.add("# 漏洞类型开关（kebab-case，关闭后不产出 candidate，Skill 自动跳过）");
        lines.add("[disabled_types]");
        lines.add("types = " + formatTomlStringArray(cfg.disabledTypes().types()));
        lines.add("");
        lines.add("# 树外项目分配 / 释放函数（精确层等价于 malloc / free）");
        lines.add("[allocators]");
        lines.add("names = " + formatTomlStringArray(cfg.allocators().names()));
        lines.add("");
        lines.add("[deallocators]");
        lines.add("names = " + formatTomlStringArray(cfg.deallocators().names()));
        lines.add("");
        lines.add("# 接管指针参数所有权的函数（传入即视为已逃逸）");
        lines.add("[ownership_transfer_calls]");
        lines.add("names = " + formatTomlStringArray(cfg.ownershipTransferCalls().names()));
        lines.add("");
        lines.add("# 永不返回 NULL 的分配/断言函数");
        lines.add("[nullability.non_null_returns]");
        lines.add("names = " + formatTomlStringArray(cfg.nullability().nonNullReturns().names()));
        lines.add("");
        lines.add("# 返回值有界的截断式包装函数（键=函数名，值=容量实参 0-based 下标）");
        lines.add("[integer_overflow.truncating_wrappers]");
        if (cfg.integerOverflow().truncatingWrappers().isEmpty()) {
            lines.add("# nlog_syslog_add_pri = 1");
        } else {
            for (Map.Entry<String, Integer> entry : cfg.integerOverflow().truncatingWrappers().entrySet()) {
                lines.add(entry.getKey() + " = " + clampInt(entry.getValue(), 0, 32));
            }
        }
        lines.add("");
        lines.add("# 树外初始化宏白名单（抑制 init@none 误报）");
        lines.add("[uninit]");
        lines.add("initialization_macros = " + formatTomlStringArray(cfg.uninit().initializationMacros()));
        lines.add("");
        lines.add("# 扫描检测器开关与大仓内存/并发预算 (v0.12.1+)");
        lines.add("[scan]");
        lines.add("skip_detectors = " + formatTomlStringArray(cfg.scan().skipDetectors()));
        lines.add("memory_pressure_enabled = " + cfg.scan().memoryPressureEnabled());
        lines.add("memory_high_watermark_mb = " + clampInt(cfg.scan().memoryHighWatermarkMb(), 0, 524288));
        lines.add("memory_low_watermark_mb = " + clampInt(cfg.scan().memoryLowWatermarkMb(), 0, 524288));
        lines.add("max_cached_trees = " + clampInt(cfg.scan().maxCachedTrees(), -1, 100000));
        lines.add("cfg_cache_max_entries = " + clampInt(cfg.scan().cfgCacheMaxEntries(), 10, 100000));
        lines.add("cfg_cache_max_total_nodes = " + clampInt(cfg.scan().cfgCacheMaxTotalNodes(), 1000, 10000000));
        lines.add("go_mem_limit_mb = " + clampInt(cfg.scan().goMemLimitMb(), 0, 524288));
        lines.add("go_gc_percent = " + clampInt(cfg.scan().goGcPercent(), 0, 1000));
        lines.add("sqlite_cache_mb = " + clampInt(cfg.scan().sqliteCacheMb(), 0, 32768));
        lines.add("sqlite_mmap_mb = " + clampInt(cfg.scan().sqliteMmapMb(), 0, 65536));
        lines.add("graph_builders_concurrency = " + clampInt(cfg.scan().graphBuildersConcurrency(), 1, 64));
        lines.add("detector_concurrency = " + clampInt(cfg.scan().detectorConcurrency(), 1, 64));
        lines.add("plan_concurrency = " + clampInt(cfg.scan().planConcurrency(), 1, 64));
        lines.add("");

        return String.join("\n", lines);
    }

    public static ParseResult parse(String rawToml, StructuredConfig fallbackBase) {
        StructuredConfig base = cloneConfig(fallbackBase != null ? fallbackBase : defaultUserConfig());
        List<String> errors = new ArrayList<>();
        Set<String> presentSections = new LinkedHashSet<>();
        Set<String> presentKeys = new LinkedHashSet<>();

        List<String> trustedMacros = new ArrayList<>(base.trustedMacros().names());
        Map<String, List<Integer>> iteratorMacros = new LinkedHashMap<>(base.iteratorMacros().macros());
        List<String> bannedFunctions = new ArrayList<>(base.bannedFunctions().names());
        List<String> excludePaths = new ArrayList<>(base.exclude().paths());
        List<String> disabledTypes = new ArrayList<>(base.disabledTypes().types());
        List<String> allocators = new ArrayList<>(base.allocators().names());
        List<String> deallocators = new ArrayList<>(base.deallocators().names());
        List<String> ownershipCalls = new ArrayList<>(base.ownershipTransferCalls().names());
        List<String> nonNullReturns = new ArrayList<>(base.nullability().nonNullReturns().names());
        Map<String, Integer> truncWrappers = new LinkedHashMap<>(base.integerOverflow().truncatingWrappers());
        List<String> uninitMacros = new ArrayList<>(base.uninit().initializationMacros());

        List<String> skipDetectors = new ArrayList<>(base.scan().skipDetectors());
        boolean memoryPressureEnabled = base.scan().memoryPressureEnabled();
        int memoryHighWatermarkMb = base.scan().memoryHighWatermarkMb();
        int memoryLowWatermarkMb = base.scan().memoryLowWatermarkMb();
        int maxCachedTrees = base.scan().maxCachedTrees();
        int cfgCacheMaxEntries = base.scan().cfgCacheMaxEntries();
        int cfgCacheMaxTotalNodes = base.scan().cfgCacheMaxTotalNodes();
        int goMemLimitMb = base.scan().goMemLimitMb();
        int goGcPercent = base.scan().goGcPercent();
        int sqliteCacheMb = base.scan().sqliteCacheMb();
        int sqliteMmapMb = base.scan().sqliteMmapMb();
        int graphBuildersConcurrency = base.scan().graphBuildersConcurrency();
        int detectorConcurrency = base.scan().detectorConcurrency();
        int planConcurrency = base.scan().planConcurrency();

        boolean clearedIteratorMap = false;
        boolean clearedTruncWrappers = false;

        String[] lines = (rawToml == null ? "" : rawToml).split("\\r?\\n", -1);
        String currentSection = "";

        for (int idx = 0; idx < lines.length; idx++) {
            int lineNo = idx + 1;
            String rawLine = lines[idx];
            String clean = stripTomlComment(rawLine).trim();
            if (clean.isEmpty()) continue;

            if (clean.startsWith("[") && clean.endsWith("]")) {
                String sec = clean.substring(1, clean.length() - 1).trim();
                if (!SECTION_PATTERN.matcher(sec).matches()) {
                    errors.add("第 " + lineNo + " 行 Section 名称不合法: [" + sec + "]");
                } else {
                    currentSection = sec;
                    presentSections.add(sec);
                    if ("iterator_macros.macros".equals(sec) && !clearedIteratorMap) {
                        iteratorMacros.clear();
                        clearedIteratorMap = true;
                    }
                    if ("integer_overflow.truncating_wrappers".equals(sec) && !clearedTruncWrappers) {
                        truncWrappers.clear();
                        clearedTruncWrappers = true;
                    }
                }
                continue;
            }

            int eqIdx = clean.indexOf('=');
            if (eqIdx <= 0) {
                errors.add("第 " + lineNo + " 行语法错误，期望 key = value 格式");
                continue;
            }

            String key = clean.substring(0, eqIdx).trim();
            if (!KEY_PATTERN.matcher(key).matches()) {
                errors.add("第 " + lineNo + " 行配置键名不合法: " + key);
                continue;
            }

            String expr = clean.substring(eqIdx + 1).trim();
            if (expr.startsWith("\"\"\"") && !(expr.length() >= 6 && expr.endsWith("\"\"\""))) {
                StringBuilder buf = new StringBuilder();
                int rawEq = rawLine.indexOf('=');
                buf.append(rawEq >= 0 ? rawLine.substring(rawEq + 1).stripLeading() : expr);
                boolean closed = false;
                while (idx + 1 < lines.length) {
                    idx++;
                    String nextRaw = lines[idx];
                    buf.append("\n").append(nextRaw);
                    if (nextRaw.stripTrailing().endsWith("\"\"\"")) {
                        closed = true;
                        break;
                    }
                }
                if (!closed) {
                    errors.add("第 " + lineNo + " 行多行字符串 \"\"\" 未闭合");
                    continue;
                }
                expr = buf.toString().trim();
            } else if (expr.startsWith("[") && !isBracketClosed(expr)) {
                List<String> buf = new ArrayList<>();
                buf.add(expr);
                boolean closed = false;
                while (idx + 1 < lines.length) {
                    idx++;
                    String nextClean = stripTomlComment(lines[idx]).trim();
                    if (!nextClean.isEmpty()) buf.add(nextClean);
                    String joined = String.join(" ", buf);
                    if (isBracketClosed(joined)) {
                        expr = joined;
                        closed = true;
                        break;
                    }
                }
                if (!closed) {
                    errors.add("第 " + lineNo + " 行多行数组 [ 未闭合");
                    continue;
                }
            }

            ValueParseResult valRes = parseTomlValue(expr, lineNo);
            if (!valRes.ok) {
                errors.add(valRes.error);
                continue;
            }

            String fullKey = currentSection.isEmpty() ? key : currentSection + "." + key;
            presentKeys.add(fullKey);
            Object val = valRes.value;

            if ("iterator_macros.macros".equals(currentSection)) {
                if (!(val instanceof List<?> rawList)) {
                    errors.add("第 " + lineNo + " 行 [iterator_macros.macros] 期望整数数组，例如 " + key + " = [1]");
                } else {
                    Set<Integer> sortedUnique = new TreeSet<>();
                    for (Object item : rawList) {
                        Integer n = asExactIntOrNull(item);
                        if (n == null || n < 0) {
                            errors.add("第 " + lineNo + " 行迭代器参数下标必须为 >= 0 的整数: " + item);
                        } else {
                            sortedUnique.add(clampInt(n, 0, 32));
                        }
                    }
                    iteratorMacros.put(key, List.copyOf(sortedUnique));
                }
                continue;
            }

            if ("integer_overflow.truncating_wrappers".equals(currentSection)) {
                if (val instanceof List<?> || asExactIntOrNull(val) == null || asExactIntOrNull(val) < 0) {
                    errors.add("第 " + lineNo + " 行 [integer_overflow.truncating_wrappers] 期望 0-based 非负整数下标，例如 " + key + " = 1");
                } else {
                    truncWrappers.put(key, clampInt(asExactIntOrNull(val), 0, 32));
                }
                continue;
            }

            switch (fullKey) {
                case "trusted_macros.names" -> trustedMacros = asStringList(val);
                case "banned_functions.names" -> bannedFunctions = asStringList(val);
                case "exclude.paths" -> excludePaths = asStringList(val);
                case "disabled_types.types" -> disabledTypes = asStringList(val);
                case "allocators.names" -> allocators = asStringList(val);
                case "deallocators.names" -> deallocators = asStringList(val);
                case "ownership_transfer_calls.names" -> ownershipCalls = asStringList(val);
                case "nullability.non_null_returns.names" -> nonNullReturns = asStringList(val);
                case "uninit.initialization_macros" -> uninitMacros = asStringList(val);
                case "scan.skip_detectors" -> skipDetectors = asStringList(val);
                case "scan.memory_pressure_enabled" -> memoryPressureEnabled = asBoolean(val, false);
                case "scan.memory_high_watermark_mb" -> memoryHighWatermarkMb = clampInt(asInt(val, 0), 0, 524288);
                case "scan.memory_low_watermark_mb" -> memoryLowWatermarkMb = clampInt(asInt(val, 0), 0, 524288);
                case "scan.max_cached_trees" -> maxCachedTrees = clampInt(asInt(val, 4000), -1, 100000);
                case "scan.cfg_cache_max_entries" -> cfgCacheMaxEntries = clampInt(asInt(val, 4000), 10, 100000);
                case "scan.cfg_cache_max_total_nodes" -> cfgCacheMaxTotalNodes = clampInt(asInt(val, 400000), 1000, 10000000);
                case "scan.go_mem_limit_mb" -> goMemLimitMb = clampInt(asInt(val, 0), 0, 524288);
                case "scan.go_gc_percent" -> goGcPercent = clampInt(asInt(val, 0), 0, 1000);
                case "scan.sqlite_cache_mb" -> sqliteCacheMb = clampInt(asInt(val, 0), 0, 32768);
                case "scan.sqlite_mmap_mb" -> sqliteMmapMb = clampInt(asInt(val, 0), 0, 65536);
                case "scan.graph_builders_concurrency" -> graphBuildersConcurrency = clampInt(asInt(val, 7), 1, 64);
                case "scan.detector_concurrency" -> detectorConcurrency = clampInt(asInt(val, 8), 1, 64);
                case "scan.plan_concurrency" -> planConcurrency = clampInt(asInt(val, 8), 1, 64);
                default -> {
                    // ignore unknown forward-compatible keys
                }
            }
        }

        StructuredConfig resultCfg = new StructuredConfig(
                new TrustedMacrosSection(List.copyOf(trustedMacros)),
                new IteratorMacrosSection(Collections.unmodifiableMap(iteratorMacros)),
                new BannedFunctionsSection(List.copyOf(bannedFunctions)),
                new ExcludeSection(List.copyOf(excludePaths)),
                new DisabledTypesSection(List.copyOf(disabledTypes)),
                new AllocatorsSection(List.copyOf(allocators)),
                new DeallocatorsSection(List.copyOf(deallocators)),
                new OwnershipTransferCallsSection(List.copyOf(ownershipCalls)),
                new NullabilitySection(new NonNullReturnsSection(List.copyOf(nonNullReturns))),
                new IntegerOverflowSection(Collections.unmodifiableMap(truncWrappers)),
                new UninitSection(List.copyOf(uninitMacros)),
                new ScanSection(
                        List.copyOf(skipDetectors),
                        memoryPressureEnabled,
                        memoryHighWatermarkMb,
                        memoryLowWatermarkMb,
                        maxCachedTrees,
                        cfgCacheMaxEntries,
                        cfgCacheMaxTotalNodes,
                        goMemLimitMb,
                        goGcPercent,
                        sqliteCacheMb,
                        sqliteMmapMb,
                        graphBuildersConcurrency,
                        detectorConcurrency,
                        planConcurrency
                )
        );
        return new ParseResult(errors.isEmpty(), List.copyOf(errors), resultCfg,
                List.copyOf(presentSections), List.copyOf(presentKeys));
    }

    /**
     * Per docs/config.md, project-level secguard.toml uses whole-file override semantics
     * (does NOT merge field-by-field with ~/.codeagent/secguard.toml).
     */
    public static MergeResult computeEffectiveRepoPreview(
            StructuredConfig userCfg,
            StructuredConfig repoCfg,
            boolean repoCustomized,
            String overrideMode
    ) {
        StructuredConfig cleanUser = normalizeConfig(userCfg);
        StructuredConfig cleanRepo = normalizeConfig(repoCfg);
        List<String> diffKeys = new ArrayList<>();

        checkDiff(diffKeys, "trusted_macros.names", cleanUser.trustedMacros().names(), cleanRepo.trustedMacros().names());
        checkDiff(diffKeys, "iterator_macros.macros", cleanUser.iteratorMacros().macros(), cleanRepo.iteratorMacros().macros());
        checkDiff(diffKeys, "banned_functions.names", cleanUser.bannedFunctions().names(), cleanRepo.bannedFunctions().names());
        checkDiff(diffKeys, "exclude.paths", cleanUser.exclude().paths(), cleanRepo.exclude().paths());
        checkDiff(diffKeys, "disabled_types.types", cleanUser.disabledTypes().types(), cleanRepo.disabledTypes().types());
        checkDiff(diffKeys, "allocators.names", cleanUser.allocators().names(), cleanRepo.allocators().names());
        checkDiff(diffKeys, "deallocators.names", cleanUser.deallocators().names(), cleanRepo.deallocators().names());
        checkDiff(diffKeys, "ownership_transfer_calls.names", cleanUser.ownershipTransferCalls().names(), cleanRepo.ownershipTransferCalls().names());
        checkDiff(diffKeys, "nullability.non_null_returns.names", cleanUser.nullability().nonNullReturns().names(), cleanRepo.nullability().nonNullReturns().names());
        checkDiff(diffKeys, "integer_overflow.truncating_wrappers", cleanUser.integerOverflow().truncatingWrappers(), cleanRepo.integerOverflow().truncatingWrappers());
        checkDiff(diffKeys, "uninit.initialization_macros", cleanUser.uninit().initializationMacros(), cleanRepo.uninit().initializationMacros());
        checkDiff(diffKeys, "scan.skip_detectors", cleanUser.scan().skipDetectors(), cleanRepo.scan().skipDetectors());
        checkDiff(diffKeys, "scan.memory_pressure_enabled", cleanUser.scan().memoryPressureEnabled(), cleanRepo.scan().memoryPressureEnabled());
        checkDiff(diffKeys, "scan.max_cached_trees", cleanUser.scan().maxCachedTrees(), cleanRepo.scan().maxCachedTrees());
        checkDiff(diffKeys, "scan.cfg_cache_max_entries", cleanUser.scan().cfgCacheMaxEntries(), cleanRepo.scan().cfgCacheMaxEntries());

        if (!repoCustomized || "DISABLED".equalsIgnoreCase(overrideMode)) {
            return new MergeResult(cloneConfig(cleanUser), List.of());
        }
        return new MergeResult(cloneConfig(cleanRepo), List.copyOf(diffKeys));
    }

    public static int countContracts(StructuredConfig rawCfg) {
        StructuredConfig cfg = normalizeConfig(rawCfg);
        return cfg.trustedMacros().names().size()
                + cfg.iteratorMacros().macros().size()
                + cfg.bannedFunctions().names().size()
                + cfg.allocators().names().size()
                + cfg.deallocators().names().size()
                + cfg.ownershipTransferCalls().names().size()
                + cfg.nullability().nonNullReturns().names().size()
                + cfg.integerOverflow().truncatingWrappers().size()
                + cfg.uninit().initializationMacros().size();
    }

    private static void checkDiff(List<String> diffKeys, String key, Object a, Object b) {
        if (!Objects.equals(a, b)) {
            diffKeys.add(key);
        }
    }

    private static List<String> readStringArrayNode(JsonNode node) {
        if (node == null || !node.isArray()) return List.of();
        List<String> out = new ArrayList<>();
        for (JsonNode item : node) {
            String s = item.asText("").trim();
            if (!s.isEmpty()) out.add(s);
        }
        return List.copyOf(out);
    }

    private record ValueParseResult(boolean ok, Object value, String error) {}

    private static ValueParseResult parseTomlValue(String rawExpr, int lineNo) {
        String s = rawExpr.trim();
        if (s.isEmpty()) {
            return new ValueParseResult(false, null, "第 " + lineNo + " 行配置值为空");
        }
        if ("true".equals(s)) return new ValueParseResult(true, Boolean.TRUE, null);
        if ("false".equals(s)) return new ValueParseResult(true, Boolean.FALSE, null);

        if (s.startsWith("\"\"\"") && s.endsWith("\"\"\"") && s.length() >= 6) {
            String inner = s.substring(3, s.length() - 3);
            if (inner.startsWith("\n")) inner = inner.substring(1);
            return new ValueParseResult(true, unescapeTomlString(inner), null);
        }
        if (s.startsWith("\"") && s.endsWith("\"") && s.length() >= 2) {
            return new ValueParseResult(true, unescapeTomlString(s.substring(1, s.length() - 1)), null);
        }
        if (s.startsWith("'") && s.endsWith("'") && s.length() >= 2) {
            return new ValueParseResult(true, s.substring(1, s.length() - 1), null);
        }
        if (s.startsWith("[") && s.endsWith("]")) {
            String inner = s.substring(1, s.length() - 1).trim();
            if (inner.isEmpty()) return new ValueParseResult(true, List.<Object>of(), null);
            List<Object> items = new ArrayList<>();
            StringBuilder cur = new StringBuilder();
            boolean inD = false;
            boolean inS = false;
            boolean esc = false;
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                if (esc) {
                    cur.append(ch);
                    esc = false;
                    continue;
                }
                if (inD) {
                    cur.append(ch);
                    if (ch == '\\') esc = true;
                    else if (ch == '"') inD = false;
                    continue;
                }
                if (inS) {
                    cur.append(ch);
                    if (ch == '\'') inS = false;
                    continue;
                }
                if (ch == '"') {
                    inD = true;
                    cur.append(ch);
                } else if (ch == '\'') {
                    inS = true;
                    cur.append(ch);
                } else if (ch == ',') {
                    String tok = cur.toString().trim();
                    if (!tok.isEmpty()) {
                        ValueParseResult item = parseTomlValue(tok, lineNo);
                        if (!item.ok) return item;
                        if (item.value instanceof List<?>) {
                            return new ValueParseResult(false, null, "第 " + lineNo + " 行暂不支持嵌套二维数组");
                        }
                        items.add(item.value);
                    }
                    cur.setLength(0);
                } else {
                    cur.append(ch);
                }
            }
            if (inD || inS) {
                return new ValueParseResult(false, null, "第 " + lineNo + " 行数组元素引号未闭合");
            }
            String lastTok = cur.toString().trim();
            if (!lastTok.isEmpty()) {
                ValueParseResult item = parseTomlValue(lastTok, lineNo);
                if (!item.ok) return item;
                if (item.value instanceof List<?>) {
                    return new ValueParseResult(false, null, "第 " + lineNo + " 行暂不支持嵌套二维数组");
                }
                items.add(item.value);
            }
            return new ValueParseResult(true, items, null);
        }
        if (NUMBER_PATTERN.matcher(s).matches()) {
            try {
                if (!s.contains(".")) {
                    return new ValueParseResult(true, Long.parseLong(s), null);
                }
                return new ValueParseResult(true, Double.parseDouble(s), null);
            } catch (NumberFormatException ex) {
                return new ValueParseResult(false, null, "第 " + lineNo + " 行数字格式非法: " + s);
            }
        }
        return new ValueParseResult(false, null, "第 " + lineNo + " 行无法解析的 TOML 值: " + s);
    }

    private static String stripTomlComment(String line) {
        boolean inD = false;
        boolean inS = false;
        boolean esc = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (esc) {
                esc = false;
                continue;
            }
            if (inD) {
                if (ch == '\\') esc = true;
                else if (ch == '"') inD = false;
                continue;
            }
            if (inS) {
                if (ch == '\'') inS = false;
                continue;
            }
            if (ch == '"') inD = true;
            else if (ch == '\'') inS = true;
            else if (ch == '#') return line.substring(0, i);
        }
        return line;
    }

    private static boolean isBracketClosed(String expr) {
        int depth = 0;
        boolean inD = false;
        boolean inS = false;
        boolean esc = false;
        for (int i = 0; i < expr.length(); i++) {
            char ch = expr.charAt(i);
            if (esc) {
                esc = false;
                continue;
            }
            if (inD) {
                if (ch == '\\') esc = true;
                else if (ch == '"') inD = false;
                continue;
            }
            if (inS) {
                if (ch == '\'') inS = false;
                continue;
            }
            if (ch == '"') inD = true;
            else if (ch == '\'') inS = true;
            else if (ch == '[') depth++;
            else if (ch == ']') depth--;
        }
        return !inD && !inS && depth <= 0;
    }

    private static String formatTomlString(String value) {
        String s = value == null ? "" : value;
        if (s.contains("\n")) {
            String escaped = s.replace("\\", "\\\\").replace("\"\"\"", "\\\"\\\"\\\"");
            return "\"\"\"\n" + escaped + "\"\"\"";
        }
        String escaped = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\t", "\\t");
        return "\"" + escaped + "\"";
    }

    private static String formatTomlStringArray(List<String> items) {
        if (items == null || items.isEmpty()) return "[]";
        List<String> cleaned = items.stream()
                .map(s -> s == null ? "" : s.trim())
                .filter(s -> !s.isEmpty())
                .toList();
        if (cleaned.isEmpty()) return "[]";
        if (cleaned.size() <= 3) {
            return "[" + String.join(", ", cleaned.stream().map(SecguardTomlSupport::formatTomlString).toList()) + "]";
        }
        StringBuilder sb = new StringBuilder("[\n");
        for (String item : cleaned) {
            sb.append("  ").append(formatTomlString(item)).append(",\n");
        }
        sb.append("]");
        return sb.toString();
    }

    private static String formatTomlIntArray(List<Integer> values) {
        if (values == null || values.isEmpty()) return "[]";
        return "[" + String.join(", ", values.stream().map(String::valueOf).toList()) + "]";
    }

    private static String unescapeTomlString(String raw) {
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch == '\\' && i + 1 < raw.length()) {
                char next = raw.charAt(++i);
                switch (next) {
                    case 'n' -> sb.append('\n');
                    case 't' -> sb.append('\t');
                    case 'r' -> sb.append('\r');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    default -> sb.append(next);
                }
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static int clampInt(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    private static int asInt(Object val, int def) {
        if (val instanceof Number n) return (int) Math.round(n.doubleValue());
        try {
            return (int) Math.round(Double.parseDouble(String.valueOf(val)));
        } catch (Exception ex) {
            return def;
        }
    }

    private static Integer asExactIntOrNull(Object val) {
        if (val instanceof Long l) return l.intValue();
        if (val instanceof Integer i) return i;
        if (val instanceof Double d) {
            if (Double.isFinite(d) && d == Math.rint(d)) {
                return (int) d.doubleValue();
            }
            return null;
        }
        try {
            String s = String.valueOf(val).trim();
            if (!s.matches("^-?\\d+$")) return null;
            return Integer.parseInt(s);
        } catch (Exception ex) {
            return null;
        }
    }

    private static boolean asBoolean(Object val, boolean def) {
        if (val instanceof Boolean b) return b;
        String s = String.valueOf(val).trim().toLowerCase(Locale.ROOT);
        if ("true".equals(s)) return true;
        if ("false".equals(s)) return false;
        return def;
    }

    private static List<String> asStringList(Object val) {
        if (val instanceof List<?> list) {
            return list.stream().map(x -> String.valueOf(x).trim()).filter(s -> !s.isEmpty()).toList();
        }
        String single = String.valueOf(val).trim();
        return single.isEmpty() ? List.of() : List.of(single);
    }

    private static List<String> safeList(List<String> list) {
        if (list == null) return List.of();
        return list.stream().map(s -> s == null ? "" : s.trim()).filter(s -> !s.isEmpty()).toList();
    }
}
