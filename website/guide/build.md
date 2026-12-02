# 从源码构建与许可

如果你希望自行编译、参与开发或审查代码，可以直接从 GitHub 仓库构建。

## 构建环境要求

- **Rust 1.89 或更高版本**
- 构建 Linux 桌面窗口时，需额外安装 `libwebkit2gtk-4.1-dev`
- 运行 Web 前端回归测试时需 Node.js 22+（最终用户运行已编译程序不需要 Node.js）

## 编译与测试命令

```sh
# 编译命令行、终端界面与本地 Web 服务
cargo build --release -p tandemsec

# 编译桌面窗口（Tauri）
cargo build --release -p tandemsec-desktop

# 运行全部 Rust 测试
cargo test --workspace --locked

# 代码格式与静态检查
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# 运行 Web 前端回归测试
node --test crates/tandemsec/web/app.test.mjs
```

## 仓库目录结构

| 目录 | 职责 |
|---|---|
| `crates/tandemsec` | 命令行、终端界面（TUI）与本地 Web 界面 |
| `crates/tandemsec-desktop` | 桌面窗口（Tauri，复用同一套本地 Web 界面） |
| `crates/tandem-project` | 项目数据、授权判定、工具导入、代码快照与审计日志 |
| `crates/tandem-proxy` | 本机 HTTPS 拦截代理与请求重放 |
| `crates/tandem-model` | 模型客户端（仅接受外发网关放行后的内容） |
| `crates/tandem-agent` | Copilot 与 Autonomous 会话的上下文组装与回复解析 |
| `crates/tandem-report` / `crates/tandem-docx` | 报告数据整理与 DOCX 模板渲染 |
| `crates/tandem-isolation` | 仅 Windows：进阶扫描模式用到的可选隔离组件（基于 Sandboxie），普通使用和构建都用不到 |
| `website` | 本文档站（VitePress） |
| `docs/adr` | 架构决策记录（ADR） |

## 许可协议与设计文档

- 许可协议：[Apache License 2.0](https://github.com/galact-byte/tandemsec/blob/main/LICENSE)
- 第三方依赖许可清单：[docs/third-party-licenses.md](https://github.com/galact-byte/tandemsec/blob/main/docs/third-party-licenses.md)，新增直接依赖登记见 [LICENSES.md](https://github.com/galact-byte/tandemsec/blob/main/LICENSES.md)
- 总体设计文档：[docs/design.md](https://github.com/galact-byte/tandemsec/blob/main/docs/design.md)
- 架构决策记录：[docs/adr](https://github.com/galact-byte/tandemsec/tree/main/docs/adr)
