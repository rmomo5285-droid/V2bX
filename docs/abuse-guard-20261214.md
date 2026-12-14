# 防误封及 UDP 策略修复

本地审查与验证日期为 2026-12-14。本次源码修改基于 `7731899`，没有发布或部署到节点。

## 默认行为

| 项目 | 原行为 | 本次行为 |
| --- | --- | --- |
| 统计窗口 | 固定窗口 | 最近 10 秒滑动窗口 |
| TCP 目标端口 | 与 UDP 合并，16 个 | 独立统计，16 个 |
| UDP 目标端口 | 与 TCP 合并，16 个 | 默认不统计，可单独配置 |
| 不同 IP | TCP/UDP 合并，32 个 | TCP/UDP 各 128 个 |
| 不同目标主机 | TCP/UDP 合并，128 个 | TCP/UDP 各 256 个，同一主机不同端口不重复计主机 |
| 冷却 | 整个账号 600 秒 | TCP 与 UDP 分开，各 60 秒 |
| UDP 单会话 | 终身累计，触发后不恢复 | 滑动窗口及可恢复的冷却 |

`MaxClientConnections` 仍为原生 Hysteria2 的认证连接速率限制，默认 10 秒 20 次。
`MaxOutboundConnections` 分别限制 TCP 出站连接和 UDP 会话创建，默认各 10 秒 300 次，
UDP 数据包不按新建连接计数。认证连接速率封禁仍影响该用户认证连接及请求，不能与
TCP 或 UDP 的局部扫描封禁混淆。

现有显式配置优先。例如原配置指定 `BlockSeconds: 600`，更新程序后仍使用 600 秒。
`AbuseGuardConfig` 未启用时不启动行为统计。各计数阈值为 `0` 时选择默认值，为负数时
关闭该项计数；窗口、冷却和容量字段不使用负值关闭语义。

## 配置示例

将下面字段合并进现有节点 `AbuseGuardConfig`，不要覆盖整份节点配置。

```json
{
  "Enable": true,
  "WindowSeconds": 10,
  "MaxClientConnections": 20,
  "MaxOutboundConnections": 300,
  "MaxDistinctDestinations": 256,
  "MaxDistinctIPTargets": 128,
  "MaxDistinctPorts": 16,
  "MaxUDPDistinctDestinations": 256,
  "MaxUDPDistinctIPTargets": 128,
  "MaxUDPDistinctPorts": -1,
  "BlockSeconds": 60,
  "MaxTrackedUsers": 10000
}
```

UDP 主机和 IP 阈值仍用于限制大范围目标扩散。合法应用也可能在一个窗口内超出这些
阈值，不能保证任何配置下都绝无误报。需要结合脱敏后的实际拒绝原因调整参数。

## 核心修复

共享状态回收与使用采用同一锁顺序，避免更新已经从表中移除的状态。空闲超过统计
窗口且没有冷却的用户可以回收；容量全被有效状态占用时仍返回 `tracker_capacity`。
同 UID、同 UUID 的速度和设备配置更新保留已有行为记录、动态限速和活动设备引用。

设备准入与席位占用合为原子操作，多个并发新 IP 不能共同抢过一个席位。设备关闭后
短暂记住该用户最后一个 IP，缓解面板在线数量尚未刷新的同 IP 重连误拒绝，记录最长
一分钟、最多一万个用户，不放宽本机活动 IP 数量限制。用户删除会清除此记录。跨节点
设备数量仍依赖面板汇总更新周期。

Sing 的 UDP 连接接入同一用户的字节令牌桶，双向共享预算，关闭或 deadline 可以
打断等待。后续包继续检查安全目标、域名、协议、UID 目标扩散及单会话目标扩散。
拒绝包不会交给出站写入。Sing 自有规则日志使用 UID 或短哈希，避免打印完整认证值。

Xray 的出站行为计数移到路由选择之后，`blackhole` 拒绝不计入扫描。XUDP 包中携带
的新目标继续检查安全目标、域名和 UID 目标扩散。连接回收保留原有计费结束等待。

原生 Hysteria2 使用本地 `third_party/hysteria`，基于 core v2.13.0 增加可选认证身份
检查接口，兼容原有 RequestHook。身份检查在 UDP 重组、嗅探和目标重写之后、实际
发送之前执行，覆盖触发包和之后的包。UDP 扫描冷却不会通过 TrafficLogger 踢掉
同 QUIC 连接上的正常 TCP。设备席位在认证返回成功前占用，IP 迁移原子转移引用。
移除共享 `OverLimit` 异步断连标记，日志改用面板 UID。
用户身份删除再添加后旧 QUIC 不会复活，TCP 嗅探后会再次验证身份，缓存首包参与
计费。每条 QUIC 连接最多保留 1024 条 UDP 会话，包含等待分片的未完成会话，
达到容量后丢弃新会话的包，已有会话继续转发，空闲清理后可以创建新会话。

Hysteria2 的 DNS 解析共享有界缓存，成功最多缓存 30 秒，失败或空结果缓存 1 秒，
最多 4096 个主机，合并同一主机的并发解析。保留绝对域名结尾点号的查找语义，
每次返回独立地址副本；实际发送仍检查同一份解析地址，保留私网和元数据地址拦截。
上游接口不提供 DNS TTL，所以这里使用明确的应用缓存有效期。

## v2node 提交对照

参考 [98c86b2](https://github.com/wyx2685/v2node/commit/98c86b21fe82fbc1b973d24af345c1850e4b115d)。
该提交升级到 Xray fork `8b958a12d3cb`，把 block 出站改为 freedom firewall，移除
blackhole/reverse 导入，并对 TUIC/AnyTLS 采用用户对象身份校验的连接回收。

当前 V2bX 仍锁定 fork `dcfae7c4776b`，其 blackhole/reverse API 可用。本次保留该版本，
没有机械删除现有出站，亦不宣称已升级到该提交的依赖组合。V2bX 原本已有各协议的
连接取消、socket/pipe 中断和计费结束等待；本次补上旧认证用户对象与新注册对象的
身份核对，并强化自定义出站构建失败日志。

## 验证范围

按生产 CI 构建标签和 `GOEXPERIMENT=jsonv2` 执行全仓库测试及 `go vet`。Hysteria
嵌套模块测试需从根模块运行 `go test github.com/apernet/hysteria/core/v2/server`。
新增回归覆盖 TCP/UDP 隔离、UDP 媒体高端口、冷却恢复、滑动窗口边界、容量回收、
用户元数据更新、并发设备席位、限速取消和发送前拒绝。
最终全仓库与嵌套 Hysteria server 测试、`go vet`、`git diff --check` 和修改文件的
gofmt 校验通过，Linux amd64/arm64 交叉编译通过。

本机回环代理测试覆盖 Xray/Sing 的 VLESS TCP 和原生 Hysteria2 QUIC 承载 TCP，
每核心各跑持续连接与连接反复建立，8 并发、每项 2 秒、连接变化速率上限 100/秒。
六项均无失败，双向计数均与预期字节完全一致，关闭后连接任务回落。该短测试没有
测量 VPS/WAN 带宽，也没有验证 TikTok、Discord 或其他应用的真实业务流量。

本地 Windows 缺少 C 编译器，未运行 race detector；CI 已加入新增包及 Hysteria
发送策略的 race 检查。Linux 运行和线上兼容性应以之后实际 CI/部署结果为准。

同 UID/UUID 元数据变化仍可能触发控制器对核心的删除、重新添加，这会主动关闭
已有连接；保留 limiter 状态不等于连接无感更新。Sing 第三方协议组件自带的连接
日志可能仍包含认证用户名，本次脱敏覆盖自有规则日志与原生 Hysteria2 日志。
本次不宣称全仓库所有日志路径或全部第三方协议均已完成审计。
