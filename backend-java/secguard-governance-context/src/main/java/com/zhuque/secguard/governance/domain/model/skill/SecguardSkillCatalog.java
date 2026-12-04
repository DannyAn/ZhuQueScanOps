package com.zhuque.secguard.governance.domain.model.skill;

import com.zhuque.secguard.shared.kernel.Severity;

import java.util.*;

public final class SecguardSkillCatalog {

    public enum DomainCategory {
        MEMORY_SAFETY,
        BOUNDS_ARITHMETIC,
        CONCURRENCY_SIGNAL,
        INJECTION_CRYPTO,
        CONTRACT_RESOURCE
    }

    public enum ExecutionMode {
        ENFORCED,
        SHADOW,
        DISABLED
    }

    public record SkillSpec(
            String skillId,
            String skillName,
            String ruleId,
            DomainCategory domain,
            List<String> cweIds,
            Severity defaultSeverity,
            String summary,
            String treesitterStage,
            String agentSkillStage,
            double defaultConfidenceThreshold,
            List<String> defaultExemptMacros,
            String defaultPromptHint
    ) {}

    public static final List<SkillSpec> ALL_SKILLS = List.of(
            // 1. MEMORY_SAFETY (7)
            new SkillSpec("null-deref", "空指针解引用检测", "secguard.null-deref", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-476"), Severity.HIGH,
                    "识别可空返回值、条件判空缺失及解引用前置断言缺口导致的空指针崩溃风险。",
                    "sgre 提取 pointer_expression / field_expression 解引用点与上游赋值表达式，过滤显式 if (!ptr) 保护块。",
                    "Skill 沿控制流核实 SECGUARD_ASSERT / BUG_ON 等断言宏语义及调用方不可空契约，排除误报。",
                    0.78, List.of("SECGUARD_ASSERT", "BUG_ON", "RTOS_ASSERT", "LIKELY"),
                    "核实项目断言宏是否具备 noreturn/abort 语义；若前置存在断言且不可继续执行，则降级排除。"),
            new SkillSpec("use-after-free", "释放后使用 (UAF)", "secguard.use-after-free", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-416"), Severity.CRITICAL,
                    "检测堆对象或链表节点在 free / slab_free 释放后仍被读取、解引用或二次入链。",
                    "sgre 匹配 free / kfree / slab_free_obj 调用后同作用域内的标识符引用与成员访问 AST 节点。",
                    "Skill 追踪对象所有权转移与自定义 arena/RCU 延迟回收边界，确认释放后访问是否真实可达。",
                    0.84, List.of("RCU_READ_LOCK", "SLAB_DEFER_FREE"),
                    "区分标准堆释放与自定义 arena/RCU 延迟回收契约，核查释放后指针是否立即置 NULL 或处于不可达错误分支。"),
            new SkillSpec("double-free", "双重释放检测", "secguard.double-free", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-415"), Severity.CRITICAL,
                    "捕捉错误回滚 goto 标签、异常分支与正常路径对同一指针重复调用释放函数。",
                    "sgre 定位单函数及 goto 错误标签内的多处释放调用点，构建同符号释放候选集合。",
                    "Skill 验证多条路径间的互斥条件（如 ptr = NULL 置空或错误码分支互斥），防止静态路径爆炸误报。",
                    0.85, List.of("SAFE_FREE"),
                    "检查首次释放后是否伴随指针置空或直接 return/goto 跳转越过后续 cleanup 标签。"),
            new SkillSpec("invalid-free", "非法指针释放检测", "secguard.invalid-free", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-590", "CWE-761"), Severity.CRITICAL,
                    "识别对栈数组地址、全局静态区、偏移后子指针或非堆分配对象调用 free()。",
                    "sgre 检查 free 系列调用实参的声明来源（栈数组、取址 &x、指针算术表达式）。",
                    "Skill 结合跨函数返回指针来源推理，确认传入 free 的指针是否为偏移子指针或非配套分配器产物。",
                    0.85, List.of(),
                    "确认 container_of 等结构体基址反推宏是否已正确还原原始堆分配首地址。"),
            new SkillSpec("memory-leak", "堆内存泄漏检测", "secguard.memory-leak", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-401"), Severity.MEDIUM,
                    "发现异常早返回、覆盖赋值或循环分配分支未归还动态申请的堆内存。",
                    "sgre 扫描 malloc/calloc/kalloc 返回指针与 return / 赋值覆盖语句的配对关系。",
                    "Skill 推理出参指针托管、全局链表挂载与所有权转移（Ownership Move），排除合法移交场景。",
                    0.76, List.of("OWNERSHIP_TRANSFER"),
                    "重点审查错误早返回分支；若指针已通过出参、全局注册表或队列转移所有权，则不判定为泄漏。"),
            new SkillSpec("stack-address-escape", "栈地址逃逸检测", "secguard.stack-address-escape", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-562"), Severity.HIGH,
                    "检测局部栈变量地址通过 return、全局指针或出参逃逸到函数作用域之外。",
                    "sgre 匹配 return &local_var 或将局部数组/变量地址写入指针参数、全局结构体字段的模式。",
                    "Skill 验证目标指针是否在函数返回前即完成同步消费（如回调内临时传参），排除合法借用。",
                    0.82, List.of(),
                    "区分同步回调函数内的短生命周期栈指针传递与跨函数持久化悬垂指针逃逸。"),
            new SkillSpec("uninit", "未初始化内存/变量使用", "secguard.uninit", DomainCategory.MEMORY_SAFETY,
                    List.of("CWE-457", "CWE-908"), Severity.MEDIUM,
                    "识别未赋初值的栈标量、结构体填充或分支条件遗漏导致的未初始化读取。",
                    "sgre 提取无初始化器的 declaration 及其后条件分支中的读取表达式与输出参数调用。",
                    "Skill 判断硬件 MMIO 寄存器读入宏、out 参数初始化函数及必然覆盖的条件分支。",
                    0.75, List.of("MMIO_READ32", "memset_s"),
                    "核实封装的 init_* / parse_* 出参函数是否在成功路径下保证全字段写入。"),

            // 2. BOUNDS_ARITHMETIC (7)
            new SkillSpec("buffer-overflow", "缓冲区溢出检测", "secguard.buffer-overflow", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-120", "CWE-121", "CWE-122"), Severity.CRITICAL,
                    "识别写操作长度或索引超出栈/堆缓冲区实际分配容量导致的内存破坏。",
                    "sgre 提取定长数组、malloc 分配点及 memcpy/memmove/memset 长度参数构造候选集。",
                    "Skill 沿污点路径验证上界校验、协议头长度字段约束及调用方前置不变量是否完备。",
                    0.84, List.of("BUILD_BUG_ON"),
                    "追踪长度参数来源，确认在写入前是否存在 <= sizeof(dst) 或等效 min() 截断保护。"),
            new SkillSpec("out-of-bounds", "数组/切片越界读写", "secguard.out-of-bounds", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-125", "CWE-787"), Severity.CRITICAL,
                    "捕捉下标索引、游标指针自增或偏移计算越过数组或报文切片有效边界。",
                    "sgre 定位 subscript_expression 与连续指针步进游标（如 *cursor++）访问。",
                    "Skill 评估循环边界条件、TLV/ASN.1 解码步长与剩余长度检查，判定真实越界可达性。",
                    0.82, List.of("ARRAY_SIZE"),
                    "针对报文解析循环，核实每次解引用前是否均检验了 cursor + need_bytes <= end_ptr。"),
            new SkillSpec("unbounded-length-copy", "无界长度拷贝检测", "secguard.unbounded-length-copy", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-120", "CWE-676"), Severity.CRITICAL,
                    "识别未以目标缓冲区上界约束的 strcpy / strcat / sprintf / memcpy 长度拷贝。",
                    "sgre 扫描字符串及内存拷贝函数族，比对长度表达式是否关联目标变量容量而非源长度。",
                    "Skill 检查上游是否已通过静态常量字符串或严格定长报文确保不会超出目标容量。",
                    0.80, List.of("strlcpy", "memcpy_s"),
                    "若源参数为编译期确定短字面量且小于目标定长数组，可判定安全并排除。"),
            new SkillSpec("integer-overflow", "整数溢出与回绕检测", "secguard.integer-overflow", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-190", "CWE-191"), Severity.HIGH,
                    "识别用于内存分配、数组索引或边界比较的整型加乘运算存在回绕与截断风险。",
                    "sgre 定位流向 malloc/kalloc 或边界判断的 binary_expression（+ / * / <<）。",
                    "Skill 推理操作数取值范围（ioctl/网络报文外部输入 vs 受控常量）与安全溢出检查宏。",
                    0.78, List.of("check_mul_overflow", "SIZE_MAX"),
                    "优先关注乘法结果直接传入内存分配函数且乘数受外部报文控制的场景。"),
            new SkillSpec("signed-compare", "有符号/无符号混用比较", "secguard.signed-compare", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-195", "CWE-196"), Severity.MEDIUM,
                    "捕捉负值在有符号转无符号比较时隐式提升为超大数从而绕过长度上界校验。",
                    "sgre 匹配比较表达式与参数传递中的 int / ssize_t 与 size_t / uint32_t 混用。",
                    "Skill 检查前置是否已做 >= 0 判正或返回值仅为非负语义，避免纯编码风格噪音。",
                    0.74, List.of(),
                    "仅当有符号变量可能取负值并导致绕过上界校验或超大 memcpy 拷贝时报告缺陷。"),
            new SkillSpec("divide-by-zero", "除零与取模零异常", "secguard.divide-by-zero", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-369"), Severity.MEDIUM,
                    "检测除法或取模运算的分母来自外部参数或条件分支且缺失零值防护。",
                    "sgre 提取 / 和 % 运算符右侧非字面量非零常量的表达式及相邻判零分支。",
                    "Skill 验证分母是否在跨函数校验、配置常量或非零不变量保护之下。",
                    0.76, List.of(),
                    "区分编译期非零宏常量除数与运行时可受外部配置控制的零值路径。"),
            new SkillSpec("sizeof-misuse", "sizeof 误用与指针大小混淆", "secguard.sizeof-misuse", DomainCategory.BOUNDS_ARITHMETIC,
                    List.of("CWE-467", "CWE-468"), Severity.MEDIUM,
                    "发现对指针变量误用 sizeof(ptr) 代替目标结构体或数组大小，以及指针步长误算。",
                    "sgre 匹配 sizeof(ident) 中 ident 为指针形参/指针变量，及 memset(ptr, 0, sizeof(ptr))。",
                    "Skill 确认期望清零或拷贝的对象是否为结构体本身而非仅指针大小（4/8 字节）。",
                    0.80, List.of(),
                    "若确实仅需获取指针自身字节宽度（如指针数组序列化），则结合上下文排除。"),

            // 3. CONCURRENCY_SIGNAL (3)
            new SkillSpec("deadlock", "锁未配对与死锁风险", "secguard.deadlock", DomainCategory.CONCURRENCY_SIGNAL,
                    List.of("CWE-833", "CWE-764"), Severity.HIGH,
                    "识别 spin_lock / pthread_mutex 在异常早返回分支遗漏解锁或双锁加锁顺序反转。",
                    "sgre 扫描加锁/解锁调用对及中间所有 return / goto / break 控制流出口。",
                    "Skill 构建持锁状态机并识别 RAII/cleanup 宏契约与嵌套锁序一致性。",
                    0.82, List.of("GUARD_LOCK", "DEFINE_GUARD"),
                    "核实异常 return 分支前是否遗漏 spin_unlock/mutex_unlock，或由调用方统一解锁。"),
            new SkillSpec("race-condition", "并发竞态与 TOCTOU 检测", "secguard.race-condition", DomainCategory.CONCURRENCY_SIGNAL,
                    List.of("CWE-362", "CWE-367"), Severity.HIGH,
                    "检测共享全局状态读写缺锁保护以及文件系统/权限检查后使用的 TOCTOU 窗口。",
                    "sgre 标注全局变量读写、stat/access + open 序列及持锁上下文边界。",
                    "Skill 判断代码是否运行于单线程初始化阶段、中断禁能区或原子原语保护之下。",
                    0.77, List.of("ATOMIC_READ", "INIT_ONCE"),
                    "区分启动初始化阶段单线程写入与运行时多线程/ISR 并发访问。"),
            new SkillSpec("signal-handler", "信号处理器异步重入风险", "secguard.signal-handler", DomainCategory.CONCURRENCY_SIGNAL,
                    List.of("CWE-479", "CWE-828"), Severity.MEDIUM,
                    "捕捉注册于 signal/sigaction 的处理函数内部调用 malloc、printf 等非异步信号安全函数。",
                    "sgre 追踪 signal/sigaction 回调注册函数体内的非 async-signal-safe 函数调用。",
                    "Skill 评估调用路径是否必然执行于异步信号上下文，确认重入死锁或堆破坏风险。",
                    0.80, List.of(),
                    "重点确认注册给 SIGINT/SIGTERM/SIGSEGV 的 handler 是否仅置 sig_atomic_t 标志位。"),

            // 4. INJECTION_CRYPTO (5)
            new SkillSpec("injection", "命令与输入注入检测", "secguard.injection", DomainCategory.INJECTION_CRYPTO,
                    List.of("CWE-78", "CWE-89"), Severity.CRITICAL,
                    "追踪外部配置/报文输入经拼接进入 system()、popen()、exec* 或 SQL 执行接口的注入链路。",
                    "sgre 匹配 system/popen/execl 等 Sink 点及前置 snprintf/strcat 字符串构造语句。",
                    "Skill 端到端评估输入是否经过严格字符白名单或参数化接口净化（Sanitizer）。",
                    0.86, List.of(),
                    "检查字符串拼接源头是否已通过白名单校验（如仅允许字母数字和连字符的接口名校验）。"),
            new SkillSpec("format-string", "格式化字符串漏洞检测", "secguard.format-string", DomainCategory.INJECTION_CRYPTO,
                    List.of("CWE-134"), Severity.HIGH,
                    "检测非字面量字符串直接作为 printf / snprintf / syslog 格式化参数导致的泄露或任意写。",
                    "sgre 筛选格式函数族中 format 参数非 string_literal 的所有调用点。",
                    "Skill 追溯非常量格式串是否由内部静态表选出，抑或受外部输入/配置污染。",
                    0.84, List.of(),
                    "若 format 参数来自只读静态常量查表（const char * const tbl[]），则判定为安全。"),
            new SkillSpec("path-traversal", "路径穿越访问检测", "secguard.path-traversal", DomainCategory.INJECTION_CRYPTO,
                    List.of("CWE-22", "CWE-23"), Severity.HIGH,
                    "识别外部文件名直接拼接至路径并传入 open/fopen/unlink 且未阻断 ../ 穿越。",
                    "sgre 捕获文件操作 Sink 与动态路径格式化/拼接参数构造路径。",
                    "Skill 检查路径规范化（realpath + 前缀校验）或路径分隔符过滤是否真实生效。",
                    0.80, List.of(),
                    "核实调用前是否已禁止 \"/\"、\"..\" 或校验 realpath() 落于授权根目录前缀之下。"),
            new SkillSpec("crypto-misuse", "密码算法与密钥用法误用", "secguard.crypto-misuse", DomainCategory.INJECTION_CRYPTO,
                    List.of("CWE-327", "CWE-328", "CWE-330"), Severity.HIGH,
                    "识别不安全的 MD5/SHA1/RC4/ECB 模式、固定 IV、弱随机数 rand() 用于安全场景。",
                    "sgre 匹配加密库（OpenSSL/mbedTLS/国密适配层）算法枚举、ECB/CBC 常量及 rand() 调用。",
                    "Skill 区分非安全用途校验和（如文件 CRC/哈希索引）与认证/密钥派生等安全敏感场景。",
                    0.78, List.of(),
                    "区分仅用于哈希表散列/缓存 Key 的 MD5/CRC 与口令、签名、会话密钥生成用途。"),
            new SkillSpec("hardcoded-secret", "硬编码凭据与密钥检测", "secguard.hardcoded-secret", DomainCategory.INJECTION_CRYPTO,
                    List.of("CWE-798", "CWE-259"), Severity.HIGH,
                    "捕捉源码中硬编码的私钥、API Token、默认口令及固定加密盐值/对称密钥数组。",
                    "sgre 提取高熵字符串字面量、密钥字节数组及 key/secret/passwd 命名赋值。",
                    "Skill 结合文件路径（排除单元测试/Mock 用例）与实际传参去向，排除占位示例串。",
                    0.82, List.of("TEST_CASE", "MOCK_KEY"),
                    "自动识别并降低 *_test.c / mock_* 中的测试固定密钥优先级，聚焦生产代码硬编码密钥。"),

            // 5. CONTRACT_RESOURCE (7)
            new SkillSpec("argument-type", "函数参数类型与宽度失配", "secguard.argument-type", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-686", "CWE-704"), Severity.MEDIUM,
                    "发现变参函数（ioctl/printf/fcntl）实参与格式/期望位宽不符或枚举/指针隐式截断。",
                    "sgre 比对函数调用实参类型、printf 格式说明符以及指针级别差异。",
                    "Skill 评估跨平台 32/64 位宽度（long vs uint32_t）下是否会造成栈读取错位或数据截断。",
                    0.75, List.of(),
                    "重点关注变参接口与跨 32/64 位平台下指针/size_t 误传为 int 的类型失配。"),
            new SkillSpec("data-representation", "数据表示、字节序与对齐误用", "secguard.data-representation", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-704", "CWE-188"), Severity.MEDIUM,
                    "识别网络报文/硬件结构体的主机序与网络序混淆、未打包结构体强转及有符号位域溢出。",
                    "sgre 提取结构体强制指针转换、位域定义以及 ntoh*/hton* 缺失的网络字段读取。",
                    "Skill 判断特定驱动/协议栈架构大小端约定及 __attribute__((packed)) 对齐契约。",
                    0.75, List.of("__packed", "__be32", "__le32"),
                    "核实网络协议解析字段是否均经过字节序转换，以及跨结构体强转是否存在越界读风险。"),
            new SkillSpec("implicit-contract", "隐式前置/后置契约违背", "secguard.implicit-contract", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-754", "CWE-248"), Severity.MEDIUM,
                    "发现违反函数隐式约定（如未以 NUL 结尾的字符串、DMA 缓存未刷新、状态机前置未就绪）。",
                    "sgre 识别 strncpy/snprintf 截断返回值及成对生命周期接口调用序列。",
                    "Skill 结合模块注释与同类兄弟调用习惯归纳隐式契约，研判违约影响面。",
                    0.74, List.of(),
                    "重点审查 strncpy 后未显式补 \"\\0\" 以及状态机前提条件未校验即进入后续处理的路径。"),
            new SkillSpec("resource-leak", "文件描述符与系统资源泄漏", "secguard.resource-leak", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-775", "CWE-404"), Severity.MEDIUM,
                    "检测 open / socket / fopen / mmap 等系统资源句柄在异常分支中遗漏 close/munmap。",
                    "sgre 配对追踪句柄获取接口与 close/fclose/munmap 在各控制流出口的闭合情况。",
                    "Skill 识别 FD 传递转移、守护进程长生命周期持有及析构统一释放机制。",
                    0.78, List.of(),
                    "核实句柄是否通过返回值或注册表交由上层长期持有，仅在未移交且提前 return 时告警。"),
            new SkillSpec("switch-fallthrough", "switch 分支意外穿透", "secguard.switch-fallthrough", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-484"), Severity.LOW,
                    "捕捉 switch case 非空语句块末尾遗漏 break/return/goto 导致的逻辑意外穿透。",
                    "sgre 遍历 switch_statement 中含可执行语句但未以控制流跳转结束的 case 分支。",
                    "Skill 识别 /* fallthrough */、[[fallthrough]] 属性与注释意图，过滤故意合并处理。",
                    0.72, List.of("fallthrough", "__fallthrough"),
                    "若源码注释或宏明确标记 fallthrough 意图，则直接判定为合法并排除。"),
            new SkillSpec("unchecked-return", "关键函数返回值未检查", "secguard.unchecked-return", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-252", "CWE-253"), Severity.MEDIUM,
                    "识别 malloc、copy_from_user、setuid、pthread_mutex_lock 等关键调用返回值被忽略。",
                    "sgre 定位高危系统/库函数被作为独立 expression_statement 丢弃返回值的节点。",
                    "Skill 评估忽略返回值是否导致后续状态失真、空指针崩溃或提权失败继续执行。",
                    0.75, List.of("(void)"),
                    "忽略 (void) 显式抑制的无害日志调用；聚焦内存分配、权限降级与内核拷贝接口。"),
            new SkillSpec("dangerous-function", "高危禁用 C 库函数检测", "secguard.dangerous-function", DomainCategory.CONTRACT_RESOURCE,
                    List.of("CWE-676", "CWE-242"), Severity.HIGH,
                    "识别 gets、mktemp、strtok（非可重入）、rand/srand（安全场景）等禁止使用的危险函数。",
                    "sgre 精确匹配黑名单高危 C 标准库及 POSIX 过时函数 call_expression。",
                    "Skill 结合上下文判定替换成本与实际可利用性（如多线程环境使用 strtok vs 单线程 CLI）。",
                    0.80, List.of(),
                    "针对 gets/mktemp 等绝对禁用函数直接高危确认；对 strtok 等结合是否处于并发路径分级。")
    );

    private static final Map<String, SkillSpec> BY_ID = new LinkedHashMap<>();
    private static final Map<String, String> LEGACY_RULE_ALIASES = Map.of(
            "secguard.oob-write", "out-of-bounds",
            "secguard.oob-read", "out-of-bounds",
            "oob-write", "out-of-bounds",
            "oob-read", "out-of-bounds",
            "secguard.uninit-var", "uninit",
            "uninit-var", "uninit",
            "secguard.lock-mismatch", "deadlock",
            "lock-mismatch", "deadlock",
            "secguard.cmd-injection", "injection",
            "cmd-injection", "injection"
    );

    static {
        for (SkillSpec spec : ALL_SKILLS) {
            BY_ID.put(spec.skillId(), spec);
        }
    }

    private SecguardSkillCatalog() {}

    public static Optional<SkillSpec> findById(String skillId) {
        return Optional.ofNullable(BY_ID.get(skillId));
    }

    public static String mapRuleIdToSkillId(String ruleId) {
        String raw = ruleId == null ? "" : ruleId.trim().toLowerCase(Locale.ROOT);
        if (raw.isEmpty()) return "implicit-contract";
        if (LEGACY_RULE_ALIASES.containsKey(raw)) return LEGACY_RULE_ALIASES.get(raw);
        String stripped = raw.startsWith("secguard.") ? raw.substring("secguard.".length()) : raw;
        if (LEGACY_RULE_ALIASES.containsKey(stripped)) return LEGACY_RULE_ALIASES.get(stripped);
        return stripped;
    }
}
