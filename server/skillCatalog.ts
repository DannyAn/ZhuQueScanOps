import * as yaml from 'js-yaml';
import type {
  AgentSkillConfig,
  RuleAnalyticsRow,
  Severity,
  SkillDomainCategory,
} from '../src/shared/types';

export interface SecguardSkillSpec {
  skill_id: string;
  skill_name: string;
  rule_id: string;
  domain: SkillDomainCategory;
  cwe_ids: string[];
  default_severity: Severity;
  summary: string;
  treesitter_stage: string;
  agent_skill_stage: string;
  default_confidence_threshold: number;
  default_exempt_macros: string[];
  default_prompt_hint: string;
}

export const SECGUARD_SKILL_CATALOG: SecguardSkillSpec[] = [
  // 1. MEMORY_SAFETY (7)
  {
    skill_id: 'null-deref',
    skill_name: '空指针解引用检测',
    rule_id: 'secguard.null-deref',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-476'],
    default_severity: 'HIGH',
    summary: '识别可空返回值、条件判空缺失及解引用前置断言缺口导致的空指针崩溃风险。',
    treesitter_stage: 'sgre 提取 pointer_expression / field_expression 解引用点与上游赋值表达式，过滤显式 if (!ptr) 保护块。',
    agent_skill_stage: 'Skill 沿控制流核实 SECGUARD_ASSERT / BUG_ON 等断言宏语义及调用方不可空契约，排除误报。',
    default_confidence_threshold: 0.78,
    default_exempt_macros: ['SECGUARD_ASSERT', 'BUG_ON', 'RTOS_ASSERT', 'LIKELY'],
    default_prompt_hint: '核实项目断言宏是否具备 noreturn/abort 语义；若前置存在断言且不可继续执行，则降级排除。',
  },
  {
    skill_id: 'use-after-free',
    skill_name: '释放后使用 (UAF)',
    rule_id: 'secguard.use-after-free',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-416'],
    default_severity: 'CRITICAL',
    summary: '检测堆对象或链表节点在 free / slab_free 释放后仍被读取、解引用或二次入链。',
    treesitter_stage: 'sgre 匹配 free / kfree / slab_free_obj 调用后同作用域内的标识符引用与成员访问 AST 节点。',
    agent_skill_stage: 'Skill 追踪对象所有权转移与自定义 arena/RCU 延迟回收边界，确认释放后访问是否真实可达。',
    default_confidence_threshold: 0.84,
    default_exempt_macros: ['RCU_READ_LOCK', 'SLAB_DEFER_FREE'],
    default_prompt_hint: '区分标准堆释放与自定义 arena/RCU 延迟回收契约，核查释放后指针是否立即置 NULL 或处于不可达错误分支。',
  },
  {
    skill_id: 'double-free',
    skill_name: '双重释放检测',
    rule_id: 'secguard.double-free',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-415'],
    default_severity: 'CRITICAL',
    summary: '捕捉错误回滚 goto 标签、异常分支与正常路径对同一指针重复调用释放函数。',
    treesitter_stage: 'sgre 定位单函数及 goto 错误标签内的多处释放调用点，构建同符号释放候选集合。',
    agent_skill_stage: 'Skill 验证多条路径间的互斥条件（如 ptr = NULL 置空或错误码分支互斥），防止静态路径爆炸误报。',
    default_confidence_threshold: 0.85,
    default_exempt_macros: ['SAFE_FREE'],
    default_prompt_hint: '检查首次释放后是否伴随指针置空或直接 return/goto 跳转越过后续 cleanup 标签。',
  },
  {
    skill_id: 'invalid-free',
    skill_name: '非法指针释放检测',
    rule_id: 'secguard.invalid-free',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-590', 'CWE-761'],
    default_severity: 'CRITICAL',
    summary: '识别对栈数组地址、全局静态区、偏移后子指针或非堆分配对象调用 free()。',
    treesitter_stage: 'sgre 检查 free 系列调用实参的声明来源（栈数组、取址 &x、指针算术表达式）。',
    agent_skill_stage: 'Skill 结合跨函数返回指针来源推理，确认传入 free 的指针是否为偏移子指针或非配套分配器产物。',
    default_confidence_threshold: 0.85,
    default_exempt_macros: [],
    default_prompt_hint: '确认 container_of 等结构体基址反推宏是否已正确还原原始堆分配首地址。',
  },
  {
    skill_id: 'memory-leak',
    skill_name: '堆内存泄漏检测',
    rule_id: 'secguard.memory-leak',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-401'],
    default_severity: 'MEDIUM',
    summary: '发现异常早返回、覆盖赋值或循环分配分支未归还动态申请的堆内存。',
    treesitter_stage: 'sgre 扫描 malloc/calloc/kalloc 返回指针与 return / 赋值覆盖语句的配对关系。',
    agent_skill_stage: 'Skill 推理出参指针托管、全局链表挂载与所有权转移（Ownership Move），排除合法移交场景。',
    default_confidence_threshold: 0.76,
    default_exempt_macros: ['OWNERSHIP_TRANSFER'],
    default_prompt_hint: '重点审查错误早返回分支；若指针已通过出参、全局注册表或队列转移所有权，则不判定为泄漏。',
  },
  {
    skill_id: 'stack-address-escape',
    skill_name: '栈地址逃逸检测',
    rule_id: 'secguard.stack-address-escape',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-562'],
    default_severity: 'HIGH',
    summary: '检测局部栈变量地址通过 return、全局指针或出参逃逸到函数作用域之外。',
    treesitter_stage: 'sgre 匹配 return &local_var 或将局部数组/变量地址写入指针参数、全局结构体字段的模式。',
    agent_skill_stage: 'Skill 验证目标指针是否在函数返回前即完成同步消费（如回调内临时传参），排除合法借用。',
    default_confidence_threshold: 0.82,
    default_exempt_macros: [],
    default_prompt_hint: '区分同步回调函数内的短生命周期栈指针传递与跨函数持久化悬垂指针逃逸。',
  },
  {
    skill_id: 'uninit',
    skill_name: '未初始化内存/变量使用',
    rule_id: 'secguard.uninit',
    domain: 'MEMORY_SAFETY',
    cwe_ids: ['CWE-457', 'CWE-908'],
    default_severity: 'MEDIUM',
    summary: '识别未赋初值的栈标量、结构体填充或分支条件遗漏导致的未初始化读取。',
    treesitter_stage: 'sgre 提取无初始化器的 declaration 及其后条件分支中的读取表达式与输出参数调用。',
    agent_skill_stage: 'Skill 判断硬件 MMIO 寄存器读入宏、out 参数初始化函数及必然覆盖的条件分支。',
    default_confidence_threshold: 0.75,
    default_exempt_macros: ['MMIO_READ32', 'memset_s'],
    default_prompt_hint: '核实封装的 init_* / parse_* 出参函数是否在成功路径下保证全字段写入。',
  },

  // 2. BOUNDS_ARITHMETIC (7)
  {
    skill_id: 'buffer-overflow',
    skill_name: '缓冲区溢出检测',
    rule_id: 'secguard.buffer-overflow',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-120', 'CWE-121', 'CWE-122'],
    default_severity: 'CRITICAL',
    summary: '识别写操作长度或索引超出栈/堆缓冲区实际分配容量导致的内存破坏。',
    treesitter_stage: 'sgre 提取定长数组、malloc 分配点及 memcpy/memmove/memset 长度参数构造候选集。',
    agent_skill_stage: 'Skill 沿污点路径验证上界校验、协议头长度字段约束及调用方前置不变量是否完备。',
    default_confidence_threshold: 0.84,
    default_exempt_macros: ['BUILD_BUG_ON'],
    default_prompt_hint: '追踪长度参数来源，确认在写入前是否存在 <= sizeof(dst) 或等效 min() 截断保护。',
  },
  {
    skill_id: 'out-of-bounds',
    skill_name: '数组/切片越界读写',
    rule_id: 'secguard.out-of-bounds',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-125', 'CWE-787'],
    default_severity: 'CRITICAL',
    summary: '捕捉下标索引、游标指针自增或偏移计算越过数组或报文切片有效边界。',
    treesitter_stage: 'sgre 定位 subscript_expression 与连续指针步进游标（如 *cursor++）访问。',
    agent_skill_stage: 'Skill 评估循环边界条件、TLV/ASN.1 解码步长与剩余长度检查，判定真实越界可达性。',
    default_confidence_threshold: 0.82,
    default_exempt_macros: ['ARRAY_SIZE'],
    default_prompt_hint: '针对报文解析循环，核实每次解引用前是否均检验了 cursor + need_bytes <= end_ptr。',
  },
  {
    skill_id: 'unbounded-length-copy',
    skill_name: '无界长度拷贝检测',
    rule_id: 'secguard.unbounded-length-copy',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-120', 'CWE-676'],
    default_severity: 'CRITICAL',
    summary: '识别未以目标缓冲区上界约束的 strcpy / strcat / sprintf / memcpy 长度拷贝。',
    treesitter_stage: 'sgre 扫描字符串及内存拷贝函数族，比对长度表达式是否关联目标变量容量而非源长度。',
    agent_skill_stage: 'Skill 检查上游是否已通过静态常量字符串或严格定长报文确保不会超出目标容量。',
    default_confidence_threshold: 0.80,
    default_exempt_macros: ['strlcpy', 'memcpy_s'],
    default_prompt_hint: '若源参数为编译期确定短字面量且小于目标定长数组，可判定安全并排除。',
  },
  {
    skill_id: 'integer-overflow',
    skill_name: '整数溢出与回绕检测',
    rule_id: 'secguard.integer-overflow',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-190', 'CWE-191'],
    default_severity: 'HIGH',
    summary: '识别用于内存分配、数组索引或边界比较的整型加乘运算存在回绕与截断风险。',
    treesitter_stage: 'sgre 定位流向 malloc/kalloc 或边界判断的 binary_expression（+ / * / <<）。',
    agent_skill_stage: 'Skill 推理操作数取值范围（ioctl/网络报文外部输入 vs 受控常量）与安全溢出检查宏。',
    default_confidence_threshold: 0.78,
    default_exempt_macros: ['check_mul_overflow', 'SIZE_MAX'],
    default_prompt_hint: '优先关注乘法结果直接传入内存分配函数且乘数受外部报文控制的场景。',
  },
  {
    skill_id: 'signed-compare',
    skill_name: '有符号/无符号混用比较',
    rule_id: 'secguard.signed-compare',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-195', 'CWE-196'],
    default_severity: 'MEDIUM',
    summary: '捕捉负值在有符号转无符号比较时隐式提升为超大数从而绕过长度上界校验。',
    treesitter_stage: 'sgre 匹配比较表达式与参数传递中的 int / ssize_t 与 size_t / uint32_t 混用。',
    agent_skill_stage: 'Skill 检查前置是否已做 >= 0 判正或返回值仅为非负语义，避免纯编码风格噪音。',
    default_confidence_threshold: 0.74,
    default_exempt_macros: [],
    default_prompt_hint: '仅当有符号变量可能取负值并导致绕过上界校验或超大 memcpy 拷贝时报告缺陷。',
  },
  {
    skill_id: 'divide-by-zero',
    skill_name: '除零与取模零异常',
    rule_id: 'secguard.divide-by-zero',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-369'],
    default_severity: 'MEDIUM',
    summary: '检测除法或取模运算的分母来自外部参数或条件分支且缺失零值防护。',
    treesitter_stage: 'sgre 提取 / 和 % 运算符右侧非字面量非零常量的表达式及相邻判零分支。',
    agent_skill_stage: 'Skill 验证分母是否在跨函数校验、配置常量或非零不变量保护之下。',
    default_confidence_threshold: 0.76,
    default_exempt_macros: [],
    default_prompt_hint: '区分编译期非零宏常量除数与运行时可受外部配置控制的零值路径。',
  },
  {
    skill_id: 'sizeof-misuse',
    skill_name: 'sizeof 误用与指针大小混淆',
    rule_id: 'secguard.sizeof-misuse',
    domain: 'BOUNDS_ARITHMETIC',
    cwe_ids: ['CWE-467', 'CWE-468'],
    default_severity: 'MEDIUM',
    summary: '发现对指针变量误用 sizeof(ptr) 代替目标结构体或数组大小，以及指针步长误算。',
    treesitter_stage: 'sgre 匹配 sizeof(ident) 中 ident 为指针形参/指针变量，及 memset(ptr, 0, sizeof(ptr))。',
    agent_skill_stage: 'Skill 确认期望清零或拷贝的对象是否为结构体本身而非仅指针大小（4/8 字节）。',
    default_confidence_threshold: 0.80,
    default_exempt_macros: [],
    default_prompt_hint: '若确实仅需获取指针自身字节宽度（如指针数组序列化），则结合上下文排除。',
  },

  // 3. CONCURRENCY_SIGNAL (3)
  {
    skill_id: 'deadlock',
    skill_name: '锁未配对与死锁风险',
    rule_id: 'secguard.deadlock',
    domain: 'CONCURRENCY_SIGNAL',
    cwe_ids: ['CWE-833', 'CWE-764'],
    default_severity: 'HIGH',
    summary: '识别 spin_lock / pthread_mutex 在异常早返回分支遗漏解锁或双锁加锁顺序反转。',
    treesitter_stage: 'sgre 扫描加锁/解锁调用对及中间所有 return / goto / break 控制流出口。',
    agent_skill_stage: 'Skill 构建持锁状态机并识别 RAII/cleanup 宏契约与嵌套锁序一致性。',
    default_confidence_threshold: 0.82,
    default_exempt_macros: ['GUARD_LOCK', 'DEFINE_GUARD'],
    default_prompt_hint: '核实异常 return 分支前是否遗漏 spin_unlock/mutex_unlock，或由调用方统一解锁。',
  },
  {
    skill_id: 'race-condition',
    skill_name: '并发竞态与 TOCTOU 检测',
    rule_id: 'secguard.race-condition',
    domain: 'CONCURRENCY_SIGNAL',
    cwe_ids: ['CWE-362', 'CWE-367'],
    default_severity: 'HIGH',
    summary: '检测共享全局状态读写缺锁保护以及文件系统/权限检查后使用的 TOCTOU 窗口。',
    treesitter_stage: 'sgre 标注全局变量读写、stat/access + open 序列及持锁上下文边界。',
    agent_skill_stage: 'Skill 判断代码是否运行于单线程初始化阶段、中断禁能区或原子原语保护之下。',
    default_confidence_threshold: 0.77,
    default_exempt_macros: ['ATOMIC_READ', 'INIT_ONCE'],
    default_prompt_hint: '区分启动初始化阶段单线程写入与运行时多线程/ISR 并发访问。',
  },
  {
    skill_id: 'signal-handler',
    skill_name: '信号处理器异步重入风险',
    rule_id: 'secguard.signal-handler',
    domain: 'CONCURRENCY_SIGNAL',
    cwe_ids: ['CWE-479', 'CWE-828'],
    default_severity: 'MEDIUM',
    summary: '捕捉注册于 signal/sigaction 的处理函数内部调用 malloc、printf 等非异步信号安全函数。',
    treesitter_stage: 'sgre 追踪 signal/sigaction 回调注册函数体内的非 async-signal-safe 函数调用。',
    agent_skill_stage: 'Skill 评估调用路径是否必然执行于异步信号上下文，确认重入死锁或堆破坏风险。',
    default_confidence_threshold: 0.80,
    default_exempt_macros: [],
    default_prompt_hint: '重点确认注册给 SIGINT/SIGTERM/SIGSEGV 的 handler 是否仅置 sig_atomic_t 标志位。',
  },

  // 4. INJECTION_CRYPTO (5)
  {
    skill_id: 'injection',
    skill_name: '命令与输入注入检测',
    rule_id: 'secguard.injection',
    domain: 'INJECTION_CRYPTO',
    cwe_ids: ['CWE-78', 'CWE-89'],
    default_severity: 'CRITICAL',
    summary: '追踪外部配置/报文输入经拼接进入 system()、popen()、exec* 或 SQL 执行接口的注入链路。',
    treesitter_stage: 'sgre 匹配 system/popen/execl 等 Sink 点及前置 snprintf/strcat 字符串构造语句。',
    agent_skill_stage: 'Skill 端到端评估输入是否经过严格字符白名单或参数化接口净化（Sanitizer）。',
    default_confidence_threshold: 0.86,
    default_exempt_macros: [],
    default_prompt_hint: '检查字符串拼接源头是否已通过白名单校验（如仅允许字母数字和连字符的接口名校验）。',
  },
  {
    skill_id: 'format-string',
    skill_name: '格式化字符串漏洞检测',
    rule_id: 'secguard.format-string',
    domain: 'INJECTION_CRYPTO',
    cwe_ids: ['CWE-134'],
    default_severity: 'HIGH',
    summary: '检测非字面量字符串直接作为 printf / snprintf / syslog 格式化参数导致的泄露或任意写。',
    treesitter_stage: 'sgre 筛选格式函数族中 format 参数非 string_literal 的所有调用点。',
    agent_skill_stage: 'Skill 追溯非常量格式串是否由内部静态表选出，抑或受外部输入/配置污染。',
    default_confidence_threshold: 0.84,
    default_exempt_macros: [],
    default_prompt_hint: '若 format 参数来自只读静态常量查表（const char * const tbl[]），则判定为安全。',
  },
  {
    skill_id: 'path-traversal',
    skill_name: '路径穿越访问检测',
    rule_id: 'secguard.path-traversal',
    domain: 'INJECTION_CRYPTO',
    cwe_ids: ['CWE-22', 'CWE-23'],
    default_severity: 'HIGH',
    summary: '识别外部文件名直接拼接至路径并传入 open/fopen/unlink 且未阻断 ../ 穿越。',
    treesitter_stage: 'sgre 捕获文件操作 Sink 与动态路径格式化/拼接参数构造路径。',
    agent_skill_stage: 'Skill 检查路径规范化（realpath + 前缀校验）或路径分隔符过滤是否真实生效。',
    default_confidence_threshold: 0.80,
    default_exempt_macros: [],
    default_prompt_hint: '核实调用前是否已禁止 "/"、".." 或校验 realpath() 落于授权根目录前缀之下。',
  },
  {
    skill_id: 'crypto-misuse',
    skill_name: '密码算法与密钥用法误用',
    rule_id: 'secguard.crypto-misuse',
    domain: 'INJECTION_CRYPTO',
    cwe_ids: ['CWE-327', 'CWE-328', 'CWE-330'],
    default_severity: 'HIGH',
    summary: '识别不安全的 MD5/SHA1/RC4/ECB 模式、固定 IV、弱随机数 rand() 用于安全场景。',
    treesitter_stage: 'sgre 匹配加密库（OpenSSL/mbedTLS/国密适配层）算法枚举、ECB/CBC 常量及 rand() 调用。',
    agent_skill_stage: 'Skill 区分非安全用途校验和（如文件 CRC/哈希索引）与认证/密钥派生等安全敏感场景。',
    default_confidence_threshold: 0.78,
    default_exempt_macros: [],
    default_prompt_hint: '区分仅用于哈希表散列/缓存 Key 的 MD5/CRC 与口令、签名、会话密钥生成用途。',
  },
  {
    skill_id: 'hardcoded-secret',
    skill_name: '硬编码凭据与密钥检测',
    rule_id: 'secguard.hardcoded-secret',
    domain: 'INJECTION_CRYPTO',
    cwe_ids: ['CWE-798', 'CWE-259'],
    default_severity: 'HIGH',
    summary: '捕捉源码中硬编码的私钥、API Token、默认口令及固定加密盐值/对称密钥数组。',
    treesitter_stage: 'sgre 提取高熵字符串字面量、密钥字节数组及 key/secret/passwd 命名赋值。',
    agent_skill_stage: 'Skill 结合文件路径（排除单元测试/Mock 用例）与实际传参去向，排除占位示例串。',
    default_confidence_threshold: 0.82,
    default_exempt_macros: ['TEST_CASE', 'MOCK_KEY'],
    default_prompt_hint: '自动识别并降低 *_test.c / mock_* 中的测试固定密钥优先级，聚焦生产代码硬编码密钥。',
  },

  // 5. CONTRACT_RESOURCE (7)
  {
    skill_id: 'argument-type',
    skill_name: '函数参数类型与宽度失配',
    rule_id: 'secguard.argument-type',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-686', 'CWE-704'],
    default_severity: 'MEDIUM',
    summary: '发现变参函数（ioctl/printf/fcntl）实参与格式/期望位宽不符或枚举/指针隐式截断。',
    treesitter_stage: 'sgre 比对函数调用实参类型、printf 格式说明符以及指针级别差异。',
    agent_skill_stage: 'Skill 评估跨平台 32/64 位宽度（long vs uint32_t）下是否会造成栈读取错位或数据截断。',
    default_confidence_threshold: 0.75,
    default_exempt_macros: [],
    default_prompt_hint: '重点关注变参接口与跨 32/64 位平台下指针/size_t 误传为 int 的类型失配。',
  },
  {
    skill_id: 'data-representation',
    skill_name: '数据表示、字节序与对齐误用',
    rule_id: 'secguard.data-representation',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-704', 'CWE-188'],
    default_severity: 'MEDIUM',
    summary: '识别网络报文/硬件结构体的主机序与网络序混淆、未打包结构体强转及有符号位域溢出。',
    treesitter_stage: 'sgre 提取结构体强制指针转换、位域定义以及 ntoh*/hton* 缺失的网络字段读取。',
    agent_skill_stage: 'Skill 判断特定驱动/协议栈架构大小端约定及 __attribute__((packed)) 对齐契约。',
    default_confidence_threshold: 0.75,
    default_exempt_macros: ['__packed', '__be32', '__le32'],
    default_prompt_hint: '核实网络协议解析字段是否均经过字节序转换，以及跨结构体强转是否存在越界读风险。',
  },
  {
    skill_id: 'implicit-contract',
    skill_name: '隐式前置/后置契约违背',
    rule_id: 'secguard.implicit-contract',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-754', 'CWE-248'],
    default_severity: 'MEDIUM',
    summary: '发现违反函数隐式约定（如未以 NUL 结尾的字符串、DMA 缓存未刷新、状态机前置未就绪）。',
    treesitter_stage: 'sgre 识别 strncpy/snprintf 截断返回值及成对生命周期接口调用序列。',
    agent_skill_stage: 'Skill 结合模块注释与同类兄弟调用习惯归纳隐式契约，研判违约影响面。',
    default_confidence_threshold: 0.74,
    default_exempt_macros: [],
    default_prompt_hint: '重点审查 strncpy 后未显式补 "\\0" 以及状态机前提条件未校验即进入后续处理的路径。',
  },
  {
    skill_id: 'resource-leak',
    skill_name: '文件描述符与系统资源泄漏',
    rule_id: 'secguard.resource-leak',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-775', 'CWE-404'],
    default_severity: 'MEDIUM',
    summary: '检测 open / socket / fopen / mmap 等系统资源句柄在异常分支中遗漏 close/munmap。',
    treesitter_stage: 'sgre 配对追踪句柄获取接口与 close/fclose/munmap 在各控制流出口的闭合情况。',
    agent_skill_stage: 'Skill 识别 FD 传递转移、守护进程长生命周期持有及析构统一释放机制。',
    default_confidence_threshold: 0.78,
    default_exempt_macros: [],
    default_prompt_hint: '核实句柄是否通过返回值或注册表交由上层长期持有，仅在未移交且提前 return 时告警。',
  },
  {
    skill_id: 'switch-fallthrough',
    skill_name: 'switch 分支意外穿透',
    rule_id: 'secguard.switch-fallthrough',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-484'],
    default_severity: 'LOW',
    summary: '捕捉 switch case 非空语句块末尾遗漏 break/return/goto 导致的逻辑意外穿透。',
    treesitter_stage: 'sgre 遍历 switch_statement 中含可执行语句但未以控制流跳转结束的 case 分支。',
    agent_skill_stage: 'Skill 识别 /* fallthrough */、[[fallthrough]] 属性与注释意图，过滤故意合并处理。',
    default_confidence_threshold: 0.72,
    default_exempt_macros: ['fallthrough', '__fallthrough'],
    default_prompt_hint: '若源码注释或宏明确标记 fallthrough 意图，则直接判定为合法并排除。',
  },
  {
    skill_id: 'unchecked-return',
    skill_name: '关键函数返回值未检查',
    rule_id: 'secguard.unchecked-return',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-252', 'CWE-253'],
    default_severity: 'MEDIUM',
    summary: '识别 malloc、copy_from_user、setuid、pthread_mutex_lock 等关键调用返回值被忽略。',
    treesitter_stage: 'sgre 定位高危系统/库函数被作为独立 expression_statement 丢弃返回值的节点。',
    agent_skill_stage: 'Skill 评估忽略返回值是否导致后续状态失真、空指针崩溃或提权失败继续执行。',
    default_confidence_threshold: 0.75,
    default_exempt_macros: ['(void)'],
    default_prompt_hint: '忽略 (void) 显式抑制的无害日志调用；聚焦内存分配、权限降级与内核拷贝接口。',
  },
  {
    skill_id: 'dangerous-function',
    skill_name: '高危禁用 C 库函数检测',
    rule_id: 'secguard.dangerous-function',
    domain: 'CONTRACT_RESOURCE',
    cwe_ids: ['CWE-676', 'CWE-242'],
    default_severity: 'HIGH',
    summary: '识别 gets、mktemp、strtok（非可重入）、rand/srand（安全场景）等禁止使用的危险函数。',
    treesitter_stage: 'sgre 精确匹配黑名单高危 C 标准库及 POSIX 过时函数 call_expression。',
    agent_skill_stage: 'Skill 结合上下文判定替换成本与实际可利用性（如多线程环境使用 strtok vs 单线程 CLI）。',
    default_confidence_threshold: 0.80,
    default_exempt_macros: [],
    default_prompt_hint: '针对 gets/mktemp 等绝对禁用函数直接高危确认；对 strtok 等结合是否处于并发路径分级。',
  },
];

const LEGACY_RULE_ALIAS_TO_SKILL: Record<string, string> = {
  'secguard.oob-write': 'out-of-bounds',
  'secguard.oob-read': 'out-of-bounds',
  'oob-write': 'out-of-bounds',
  'oob-read': 'out-of-bounds',
  'secguard.uninit-var': 'uninit',
  'uninit-var': 'uninit',
  'secguard.lock-mismatch': 'deadlock',
  'lock-mismatch': 'deadlock',
  'secguard.cmd-injection': 'injection',
  'cmd-injection': 'injection',
};

const SKILL_BY_ID = new Map(SECGUARD_SKILL_CATALOG.map((s) => [s.skill_id, s]));

export function mapRuleIdToSkillId(ruleId: string): string {
  const raw = (ruleId || '').trim().toLowerCase();
  if (!raw) return 'implicit-contract';
  if (LEGACY_RULE_ALIAS_TO_SKILL[raw]) {
    return LEGACY_RULE_ALIAS_TO_SKILL[raw];
  }
  const stripped = raw.startsWith('secguard.') ? raw.slice('secguard.'.length) : raw;
  if (LEGACY_RULE_ALIAS_TO_SKILL[stripped]) {
    return LEGACY_RULE_ALIAS_TO_SKILL[stripped];
  }
  if (SKILL_BY_ID.has(stripped)) {
    return stripped;
  }
  return stripped;
}

export function getSkillSpec(skillId: string): SecguardSkillSpec | undefined {
  return SKILL_BY_ID.get(skillId);
}

export function createDefaultSkillConfigs(nowIso = new Date().toISOString()): Record<string, AgentSkillConfig> {
  const map: Record<string, AgentSkillConfig> = {};
  for (const spec of SECGUARD_SKILL_CATALOG) {
    map[spec.skill_id] = {
      skill_id: spec.skill_id,
      mode: spec.skill_id === 'switch-fallthrough' ? 'SHADOW' : 'ENFORCED',
      confidence_threshold: spec.default_confidence_threshold,
      custom_prompt_hint: spec.default_prompt_hint,
      treesitter_exempt_macros: [...spec.default_exempt_macros],
      updated_at: nowIso,
      updated_by: '系统默认基线',
    };
  }
  return map;
}

export function buildSkillsOverrideYaml(rows: RuleAnalyticsRow[]): string {
  const tunedSkills = rows.filter(
    (r) =>
      r.fp_rate >= 30 ||
      r.mode !== 'ENFORCED' ||
      r.treesitter_exempt_macros.length > 0 ||
      r.total_findings > 0,
  );

  return yaml.dump({
    schema_version: 'secguard-clang/skills-override/v2',
    generated_at: new Date().toISOString(),
    architecture: 'sgre-prefilter + ai-agent-skills-triage',
    tree_sitter_filters: {
      assume_noreturn_macros: ['SECGUARD_ASSERT', 'BUG_ON', 'RTOS_ASSERT', 'LIKELY'],
      custom_allocators: [{ alloc: 'slab_alloc_obj', free: 'slab_free_obj' }],
      mmio_exempt_paths: ['hal/**', 'drv/**'],
    },
    skill_policies: tunedSkills.map((r) => ({
      skill_id: r.skill_id,
      sarif_rule_id: r.rule_id,
      domain: r.domain,
      mode: r.mode,
      confidence_threshold: r.confidence_threshold,
      observed_fp_rate_pct: r.fp_rate,
      dominant_fp_category: r.top_fp_category,
      treesitter_exempt_macros: r.treesitter_exempt_macros,
      agent_prompt_hint: r.custom_prompt_hint,
      recommended_action: r.tuning_recommendation,
    })),
  });
}
