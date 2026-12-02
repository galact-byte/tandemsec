# 依赖许可证

完整依赖与随附许可要求见 [第三方许可证记录](docs/third-party-licenses.md)。以下登记第三方外发与 Windows 隔离适配新增的直接引用；均复用锁文件中的既有依赖版本。

| 依赖 | 版本 | 许可 | 新增用途 |
|---|---|---|---|
| serde（derive） | 1.0.229 | MIT OR Apache-2.0 | tandemsec 解析结构化 HTTP、资产检索和 Interactsh 请求及逐页审批计划 |
| base64 | 0.22.1 | MIT OR Apache-2.0 | tandemsec 返回第三方响应的无损编码 |
| url | 2.5.9 | MIT OR Apache-2.0 | tandem-proxy 为已批准请求注入查询凭据 |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | tandem-isolation 调用 Windows 驱动、注册表、进程句柄和提权接口 |
| uuid | 1.26.1 | Apache-2.0 OR MIT | tandem-isolation 生成任务专用身份 |
| serde_json / serde（derive） | 1.0.154 / 1.0.229 | MIT OR Apache-2.0 | tandem-isolation 序列化不含扫描命令或密钥的监督请求与状态 |

Sandboxie-Plus 是用户另行安装的可选外部组件，不链接、不打包其 GPL 实现；调用边界与核对版本见完整记录。

外部扫描器、固定源码副本及系统组件的许可证和分发边界仍以完整记录及对应来源文件为准。
