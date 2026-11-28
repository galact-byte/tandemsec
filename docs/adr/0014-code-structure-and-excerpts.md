# ADR 0014：代码结构提取与按需代码片段

- 状态：已采纳
- 日期：2026-11-28
- 相关：PLAN §12 M3；`docs/whitebox-data-protection.md` §5、§7、§8；ADR 0006、ADR 0010；实现 `crates/tandem-project/src/code.rs`、`crates/tandem-agent/src/context.rs`、`crates/tandem-agent/src/reply.rs`、`crates/tandemsec/src/agent.rs`，用例 `crates/tandem-project/tests/code.rs`、`crates/tandem-agent/tests/reply.rs`、`crates/tandemsec/tests/agent.rs`、`crates/tandemsec/tests/cli.rs`

## 实际问题

白盒数据保护要求本地先做结构分析，只把漏洞候选位置所在的函数交给模型，上下文不够时由模型申请、人决定是否补充，不能默认发送整个文件或整个项目。这需要在本地知道某一行属于哪个函数，并且要防止模型借源码里的指令或多轮请求逐步拿走整个仓库。

## 决定

- 用 tree-sitter 0.26 解析 Java、Python、JavaScript（语法 crate 为 tree-sitter-java 0.23、tree-sitter-python 0.25、tree-sitter-javascript 0.25，均为 MIT，C 代码在构建时编译进程序）。按扩展名识别语言，其它文件不解析；超过 1 MiB 的文件视为压缩或生成文件，不解析。源码不是 UTF-8 时按有损方式解码，保证行号不错位。
- `Project::code_outline` 列出仓库快照中的类（含接口、枚举、record）与函数/方法及其行范围；`Project::code_snippet` 取包含指定行的最内层函数，超过 80 行时截成该行附近的 80 行，不在函数内或无法解析时取前后各 20 行；单行超过 400 字符截断。只读快照内的普通文件，路径经规范化，`..` 和链接都会被拒绝。CLI 为 `repo outline <仓库> [文件]` 与 `repo snippet <仓库> <文件> <行>`，只在本地显示。
- `agent ask --code <仓库>:<文件>:<行>`（可重复，每轮最多 5 段）把对应片段放进模型上下文的 `<untrusted-data>` 块，带文件、行号和所在函数。片段在发送前读取并校验，任何一段出错都直接报错，不放行、不写外发记录。请求仍走 ADR 0006 的外发网关：严格级别拒绝远端服务，受控级别脱敏后按级别放行或交人工审批，已登记密钥和模式命中照常替换成占位符。
- 模型回复的 JSON 块可以带 `code` 列表（仓库、文件、行、理由），每次最多读取 5 条，其余记为忽略。程序只把这些申请列出来，并提示用 `--code` 在下一轮附上，不自动读取、不自动发送；是否补充由人决定。
- 模型的 AI 观察可以用仓库、文件、行代替 URL 指向源码，记录为代码位置，并在观察详情里显示该行所在的源码。指向快照里不存在的文件或超出文件行数的观察记为忽略，同一轮的其他内容照常记录；同时给出 URL 和代码位置的观察也记为忽略。

## 不采用的方案

- 模型申请后自动取片段并发下一轮：等于让目标内容和模型输出决定外发范围，违背「模型输出不能改变外发」的约束。
- 用正则或缩进识别函数边界：Java 匿名类、Python 装饰器和嵌套函数、JavaScript 箭头函数都难以可靠处理。
- 整文件或按固定行窗口发送：暴露范围大，且常把函数截断在中间，分析效果更差。
- Joern 等调用图工具：依赖 JVM，体积大；本块只需要函数边界，调用链分析留到后续按需评估。

## 后果

- 目前只支持三种语言；其它语言按行窗口取片段，没有函数边界。
- 上游调用、下游处理这类跨函数上下文仍要靠人或模型逐段申请；累计外发量沿用外发记录中的字节统计，没有单独的“扩展深度”计数。
- 模型的代码申请只出现在本轮输出和已记录的回复原文里，没有单独的数据表；`agent show` 不单独列出。
- 新增依赖 tree-sitter 及三个语法 crate，已登记 `LICENSES.md`；构建需要 C 编译器（项目已因 SQLite、ring 需要）。
