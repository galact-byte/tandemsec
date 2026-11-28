# ADR 0017：Android 模拟器一键挂证书与代理

- 状态：已采纳
- 日期：2026-11-28
- 相关：[设计文档](../design.md) 抓包章节；实现 `crates/tandemsec/src/android.rs`、`crates/tandem-proxy/src/ca.rs`（`android_cert_name`）；用例 `crates/tandemsec/tests/android.rs`、`crates/tandem-proxy/tests/android_cert.rs`

## 实际问题

测试 App 时要让模拟器里的流量经过 tandemsec 代理并能解开 HTTPS。手工做法步骤多且容易留残余：Android 7 起 App 默认不信任用户安装的 CA，只信任系统证书目录 `/system/etc/security/cacerts`，而该目录在只读分区上；全局代理设置也常在测试结束后忘记清掉，导致模拟器之后无法上网。

## 决定

- 新增 `tandemsec android setup` 与 `tandemsec android restore`，只通过 adb 操作设备，adb 以参数数组调用，不经过本机 shell。
- 证书文件名按 Android 的规则计算：证书 subject 原始 DER 编码的 MD5 前 4 字节按小端序取 8 位十六进制，加 `.0` 后缀（与 `openssl x509 -subject_hash_old` 相同）。计算放在 `tandem-proxy`，复用已有的 `x509-parser` 解析，新增 `md-5`。
- 系统证书目录不改分区：把目录内容复制一份，在原位置挂载 tmpfs 后放回原证书和代理 CA，再设置属主、权限与 SELinux 标签。设备重启后挂载自然消失，不会永久改动系统镜像。已经挂过 tmpfs（例如重复执行 setup）时直接追加证书，不重复挂载。
- 需要 root（`su`）。先检查 Android 版本和 root，不满足时不推送文件、不改任何设置。Android 14（API 34）起系统 CA 改从 Conscrypt APEX 读取，tmpfs 覆盖原目录不再生效，直接拒绝并说明原因。
- 代理通过 `settings put global http_proxy <主机>:<端口>` 设置，默认 `10.0.2.2:8899`（模拟器访问宿主机的地址）。主机参数会进入设备 shell 命令行，只接受字母、数字、点和连字符。
- 证书安装脚本最后输出固定标记，tandemsec 只有看到标记才设置代理，避免出现“代理已设但证书没装上”的半成品状态。
- `restore` 先清除代理，再仅在 tmpfs 中存在本程序的 CA 时卸载，不卸载其他工具挂上的覆盖层。
- `--device` 为 `主机:端口` 形式（如 MuMu 的 `127.0.0.1:16416`）时先执行 `adb connect`；`adb connect` 连接失败也返回 0，因此以输出中的 `connected to` 判定。

## 不采用的方案

- 安装为用户证书：多数 App 不信任用户 CA，达不到抓包目的。
- `adb remount` 后直接写入 system 分区：需要关闭 dm-verity 或可写系统镜像，属于永久改动，还原依赖手工删除。
- Magisk 模块：要求设备装有 Magisk，且同样是持久改动，超出“一键还原”的范围。
- 支持 Android 14 的 APEX 覆盖：需要在 zygote 及每个 App 进程的挂载命名空间里重复挂载，复杂度和风险都明显更高，留待确有需求时另行决定。

## 后果

- 只支持已 root 的 Android 7–13 设备，主要面向 MuMu 等模拟器。
- 设备重启会撤销证书，但不会撤销全局代理；用户仍应在结束时执行 `restore`。
- 自动化用例使用模拟 adb，验证命令顺序、拒绝分支和失败时不留半成品；脚本在真实设备上的效果需要实机验证。
