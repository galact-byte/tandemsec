# ADR 0008：API Key 存入系统凭据存储

- 状态：已采纳
- 日期：2026-11-26
- 相关：[设计文档](../design.md) §14（API 密钥使用系统凭据存储，不写入明文配置）；ADR 0006、ADR 0007；实现 `crates/tandemsec/src/keys.rs`

## 实际问题

接入云端模型需要 API Key。Key 一旦写进项目数据库、审计日志、配置文件或命令行参数，就会随项目目录备份、出现在 shell 历史或进程列表里。需要一个三个平台都能用、不额外要求用户维护密码文件的存放位置。

## 决定

1. 用 `keyring` 4.2.0（MIT OR Apache-2.0）的默认 `v1` 特性，按平台使用系统凭据存储：Windows 凭据管理器（`windows-native-keyring-store`）、macOS 钥匙串（`apple-native-keyring-store`）、Linux Secret Service（`zbus-secret-service-keyring-store`，纯 Rust 的 zbus，不链接 libdbus）。平台在编译期确定。锁文件新增 60 个包，均为 MIT / Apache-2.0，byteorder 为 Unlicense OR MIT，已登记 [第三方许可清单](../third-party-licenses.md)。
2. 凭据的服务名固定为 `tandemsec`，账户名为 `<项目 id>/<外发服务 id>`：同名服务在不同项目里各有各的 Key。
3. 只有 `tandemsec outbound service set-key` 写入 Key：从标准输入读一行。标准输入是终端时关闭回显读取（Enter 结束，Esc 或 Ctrl+C 取消，读取失败也会恢复终端状态）；不是终端时读管道中的一行。Key 不作为命令行参数出现。写入前按模型客户端同样的规则校验（去掉首尾空白，非空，只含可见 ASCII），非法 Key 当场报错。`clear-key` 删除 Key，没有存过时如实说明。
4. 凭据存储不可用时（如 Linux 没有运行 Secret Service）命令报错，项目数据不变；不退回明文文件或环境变量。
5. 命令层通过 `KeyStore` 接口访问存储。命令行用例换成内存实现，检查 Key 只进入存储、数据目录里任何文件（含数据库与审计日志）都不含 Key、存储失败时如实报错；真实存储的读写删往返是一个默认跳过的用例（`cargo test -p tandemsec --lib -- --ignored`），因为它会写入运行者的凭据存储。

## 没有采用的做法

- 直接用 `keyring-core` 自行注册各平台存储：用到的存储与 `v1` 相同，只是多一层自己维护的平台选择代码。
- 用口令加密的本地文件：每次使用都要输入口令，口令本身又需要存放，设计文档 §14 也已要求使用系统凭据存储。
- 环境变量：会被所有子进程继承，外部工具（nuclei、nmap 等）也能读到。

## 验证与限制

- Windows：2026-11-26 在本机跑通真实存储往返用例，用后 `cmdkey /list` 中没有残留的 `tandemsec` 条目。
- macOS、Linux：只经过 CI 编译与内存实现的用例，真实存储未实机验证。macOS 首次访问钥匙串可能弹出授权提示；Linux 需要已解锁的 GNOME 钥匙环、KWallet 等 Secret Service 实现。
- 停用外发服务不会删除 Key，需要时用 `clear-key`。目前没有删除外发服务或项目的命令，日后加入时要同时删除对应 Key。
- 脱敏映射仍以明文存放在项目库中，加密另行处理。
