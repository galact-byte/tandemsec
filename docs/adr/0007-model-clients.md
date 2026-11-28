# ADR 0007：模型适配层自写，不采用 rig

- 状态：已采纳（Ollama、OpenAI 兼容、Anthropic 三种接口，非流式与流式）
- 日期：2026-11-27
- 相关：[设计文档](../design.md) §12 M2；ADR 0006；实现 `crates/tandem-model`

## 实际问题

M2 需要把外发网关放行的内容发给云端或本地模型。设计文档原定先评估 rig（`rig-core`），不满足再自写 OpenAI 兼容、Anthropic、Ollama 三种接口。评估要回答两件事：能否在当前工具链上用，以及能否保证外发网关是唯一通道、发出去的内容与审批时所见一致。

## 评估（2026-11-26，一次性探测工程，查完已删除）

1. **编译不了。** rig-core 最新 0.47.1 要求 Rust ≥ 1.97.1；项目声明 `rust-version = 1.89`，本机为 1.91。
2. **依赖面大。** 只加 rig-core 就比当前锁文件多出 76 个包（reqwest、quinn/QUIC、tower、schemars、jni、平台证书验证器等），大多与“发一个 JSON、收一个 JSON”无关，且每个都要登记许可。
3. **与网关模型冲突。** rig 自带 HTTP 客户端和 agent/工具调用抽象，会自行组装请求并多轮往返；本项目要求每次外发都先经网关预览、放行并留痕。
4. **未到 1.0。** 0.x 版本频繁变动，跟随成本持续存在。

第 1 条已足以否决；rig 源码未逐行审读。

## 决策

1. 新建 `tandem-model` crate，自写模型客户端。第一步实现 Ollama（`POST {endpoint}/api/chat`）与 OpenAI 兼容（`POST {endpoint}/chat/completions`，适用于 OpenAI、vLLM、LM Studio、llama.cpp 等），非流式。第二步加入 Anthropic（`POST {endpoint}/v1/messages`）与三种接口的流式输出。
2. **只能发送网关放行的内容。** 发送入口只接受 `Sendable`，它只能由 `Project::release_outbound` 产生，且每次发送会消费掉它。请求体只由放行的模型名与消息逐条构成，不额外加入任何项目数据；`prepare` 可在不发送的情况下得到完整的 URL 与请求体，供核对与测试。
3. **端点。** 使用网关登记的端点，按协议在路径后追加固定路径；带查询串或片段的端点拒绝发送。不跟随重定向：3xx 按错误返回，网关只批准了登记的那个端点。
4. **网络底座复用已有依赖。** hyper 1 + hyper-util 的 legacy 客户端 + hyper-rustls，TLS 使用 rustls 的 aws-lc-rs 后端与 webpki-roots 内置根证书，与 tandem-proxy 一致；锁文件除新 crate 本身外没有新增包。普通 http 只可能用于本地服务，因为网关要求外部服务一律 https。
5. **API Key。** `ApiKey` 只接受可见 ASCII 字符（防止请求头注入），调试输出不显示内容。Ollama 与 OpenAI 兼容接口以 `Authorization: Bearer` 发送；Anthropic 以 `x-api-key` 发送，并固定带 `anthropic-version: 2023-06-01`。密钥的存储（系统凭据存储，设计文档 §14）尚未实现。
6. **失败处理。** 整个请求（连接、发送、读完响应）受单一超时约束，默认 120 秒；响应超过上限（默认 4 MiB）直接报错而不截断；非 2xx 返回状态码与服务给出的错误说明（截断到 500 字符）；响应不是预期结构时报错，不猜测内容。暂不自动重试：重试会让同一份放行内容发出多次，需要先在网关层定义计数方式。
7. **Anthropic 的请求格式。** 系统消息不能放进 `messages`，按顺序以空行连接后放入顶层 `system` 字段，其余消息原样保留；接口要求输出上限，固定 `max_tokens = 4096`。这两处只是格式转换与固定参数，不加入项目数据。回复只取 `text` 块，没有任何文本块视为格式错误。
8. **流式输出。** `complete_streaming` 与 `complete` 消费同一种 `Sendable`，请求体只多出 `stream: true`（OpenAI 兼容接口另加 `stream_options.include_usage`，否则流里没有用量）。OpenAI 兼容与 Anthropic 解析 Server-Sent Events，Ollama 解析逐行 JSON；按整行解码，跨帧的多字节字符不会被拆坏。每段文本到达时回调一次，结束后返回完整文本与用量。必须见到结束标志（OpenAI 兼容为 `[DONE]` 或 `finish_reason`，Anthropic 为 `message_stop`，Ollama 为 `done: true`）才算完成，中途断开按错误返回，不当作简短回答；流中出现的错误事件按服务端错误返回。超时与大小上限按整个流计算，与非流式一致。
9. **服务登记接口类型。** 外发服务登记时必须声明接口：`ollama`、`openai`（OpenAI 兼容）或 `anthropic`，存在 `outbound_service.protocol`，数据层以 `CHECK` 限定取值（`crates/tandem-project/schema/project-v2.sql`）。v1 项目打开时迁移，已有服务按 `openai` 处理。接口类型登记后不可修改，需要更换时停用旧服务、登记新服务。

## 取舍

- 每种接口的格式差异、错误结构和流式解析要自己维护，接入更多厂商的成本按数量线性增长。
- 模型回复中的占位符不在客户端还原，由调用方用 `Project::restore_placeholders` 还原后再展示给人；回复本身暂不写入项目库，费用统计与回复留存随后续块实现。
- `tandemsec outbound send` 用非流式调用：占位符可能被拆在两段流式文本之间，拿到完整回复再还原最简单可靠；流式展示留到 TUI 接入时再处理。命令把会拒绝的检查（服务不存在、缺少审批原因、外部服务没有 Key）都放在放行之前，放行记录与实际发出的请求一一对应；放行后网络失败的请求仍计入已用字节，因为无法确认对方没有收到。
- 内置根证书不包含企业自建 CA；需要经企业 TLS 代理访问模型时，另行评估读取系统证书库。
