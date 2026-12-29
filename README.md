# opkg-via · Entware 借道更新

[![CI](https://github.com/erosionemelinda5993-a11y/opkg-via/actions/workflows/ci.yml/badge.svg)](https://github.com/erosionemelinda5993-a11y/opkg-via/actions/workflows/ci.yml)

Keenetic 路由器 Entware 插件：临时选择出口网口（或本地代理），
只为这一次 opkg 安装/更新借道，结束后自动恢复默认。
离线安装、零依赖、带中文 Web UI 与常用插件清单。

下载：[Releases](https://github.com/erosionemelinda5993-a11y/opkg-via/releases)
（按芯片选 ipk，见下表）

Keenetic 路由器本机流量不走 LAN 连接策略，`opkg update` / 安装 / 升级插件时
实际直连物理 WAN。在中国网络环境下，即使 VPN 已连接，Entware 插件更新也
经常中途断开（network error、connection dropped）。

opkg-via 让您**临时**选择一个出口网口（或本地代理），只为这一次
opkg 安装/更新借道；操作结束后自动恢复系统默认出口，不改变路由器分流、
不做常驻出口切换。插件本身可**离线安装**：零依赖静态二进制，安装过程
不联网。

## 按芯片选包（重要）

| 路由器芯片 | Entware 架构 | 应装的 ipk |
|---|---|---|
| MT7628 / MT7621（Mipsel） | mipsel-3.4 | `opkg-via_0.4.1_mipsel-3.4.ipk` |
| MT7622 / MT7981 / MT7988（Aarch，ARM） | aarch64-3.10 | `opkg-via_0.4.1_aarch64-3.10.ipk` |
| MIPS 大端机型（本包附带，未实测、非必需） | mips-3.4 | `opkg-via_0.4.1_mips-3.4.ipk` |

不确定架构时，在 Entware SSH 里执行 `opkg print-architecture`，
看输出中带 `3.4` 或 `3.10` 的那一行：`mipsel-3.4` 选 Mipsel 包，
`aarch64-3.10` 选 Aarch 包。选错架构 opkg 会直接拒绝安装，不会装坏。

空间需求：/opt 至少预留约 30 MiB（二进制约 6–9 MiB，另加下载缓存与
待确认 ipk 暂存）。MT7628 小内存机型已做限制（Web UI 轻量、
Go 运行时内存上限 32 MiB），运行时内存占用约 15–30 MiB。

## 离线安装步骤

前提：路由器已装好 Entware（OPKG 组件 + /opt 可用）。Entware 本身还没装
不在本插件范围内。

1. 在电脑上按上表选好 ipk，用 SMB / U 盘 / SCP 拷到路由器，
   例如拷到 `/opt/tmp/`（或 U 盘根目录后在 SSH 里 cd 过去）。
2. SSH 登录 Entware（通常端口 222，root），执行：
   `opkg install /opt/tmp/opkg-via_0.4.1_<架构>.ipk`
   安装不联网；postinst 会生成配置与初始密码并启动 Web UI，
   并打印 Web UI 地址与初始密码文件位置。
3. 浏览器打开 `http://<路由器LAN地址>:8931`
   （通常 http://192.168.1.1:8931；插件默认只绑 br0 的 LAN 地址）。
4. 初始密码在路由器上查看：
   `cat /opt/etc/opkg-via/initial-password`
   登录后建议立即改密码：SSH 执行 `/opt/bin/opkg-via passwd`
   （输入新密码一行），或 `/opt/bin/opkg-via passwd --random`
   生成新随机密码写入 initial-password 文件。

校验下载完整性：ZIP 内含 `SHA256SUMS`，可与 ipk 文件比对。

## 使用方法（临时选择语义）

每次操作都从「系统默认出口」开始，需要借道时当次选择：

- **指定网口**：WireGuard/AmneziaWG（nwg0 等）、OpenVPN、PPPoE、WAN
  以太网口。下载 socket 绑定该网口，DNS 也经该网口解析，
  并自动钳制 MSS 防止隧道黑洞吞大包。
- **本地代理**：Keenetic Proxy 连接、sing-box/mihomo 的本地 mixed
  端口，填 `socks5://127.0.0.1:1080` 或 `http://127.0.0.1:1080`
  （端口以您的引擎配置为准），域名由代理解析。
- 先点「出口预检」确认该出口能通（显示源地址与解析 IP），
  再执行更新软件源 / 安装 / 升级指定包 / 升级全部。
- 全部包先下载完再安装，避免升级 AWG Manager 时隧道重启打断下载。
- 操作结束（成功、失败、取消、超时都一样）自动删除临时规则并核对，
  日志会报告「已恢复默认」；UI 上的出口选择器也重置为默认。
- 选了网口绝不静默回退直连：隧道不通就明确报错。

其他功能：

- **常用插件清单**：内置 72 条常用 Entware 插件（代理与 VPN、DNS 与广告
  过滤、下载与文件共享、系统工具、开发运行环境、中文汉化项目），
  显示已装/可升级/未装状态与架构匹配。官方源条目一键经所选出口安装；
  第三方源（AWG Manager）先展示将写入的 feed 配置、确认后才写入并安装，
  已有不同配置绝不覆盖；ipk 直链条目两步确认（下载后核对 SHA256）；
  脚本类条目（XKeen 等）给链接与风险说明，并可把官方安装命令
  「填入自定义命令」借所选出口运行（填入不自动执行，核对后手动点运行）。
  「更新清单」经当次所选出口从 GitHub 拉取新版清单，校验通过才替换，
  失败继续用现有清单、绝不静默回退直连。清单文件 catalog.json 随包附带，
  也可在仓库查看。

- **URL 安装 ipk**：填 GitHub Release 等 ipk 直链，先经所选出口下载，
  显示文件名/大小/SHA256 与包信息，确认后才安装（依赖也经所选出口拉取）。
- **上传 ipk**：从电脑上传 ipk（上限 64 MiB），校验结构与 SHA256 后
  确认安装，完全离线（依赖除外）。
- **自定义命令（高级）**：以 root 经 `sh -c` 运行任意命令（如
  `curl -fsSL https://…/install.sh | sh`），运行前强确认并显示命令全文
  与所选出口，日志实时输出、可取消、30 分钟超时。网口模式下任务期间
  在本机回环起临时 HTTP 代理（随机端口+令牌、结束即关），出站绑定
  所选网口、钳制 MSS、DNS 经隧道解析并拒绝 fake-IP 等异常答案；
  命令环境注入 http_proxy/https_proxy/all_proxy 指向它，PATH 前置
  wget shim。代理模式注入所选代理（SOCKS 用 socks5h 远端解析）；
  默认出口不注入、直连运行并明示。最近命令只存浏览器 localStorage：
  命令若含密钥/令牌/密码，任何能使用此浏览器的人都可能看到，
  共享浏览器请勿在命令中放密钥，用完点「清除命令历史」。
- 高级选项：自定义 DNS（网口模式）、当次允许不校验证书（默认关，
  仅当次有效）、跳过 opkg update。

命令行同样可用：`/opt/bin/opkg-via run --iface nwg0 -- upgrade awg-manager`、
`/opt/bin/opkg-via ifaces`、`/opt/bin/opkg-via probe --iface nwg0`、
`/opt/bin/opkg-via cleanup`。

## 覆盖范围与边界

能覆盖：Entware 官方源与第三方 opkg feed 的 update/install/upgrade；
ipk 直链下载安装；上传 ipk 安装。已知 http 源（bin.entware.net、
*.github.io、github.com、raw.githubusercontent.com）自动升 https。

不能覆盖（请勿误解）：

- 各插件**面板内自更新**不经过 opkg，本插件拦截不了。
- **自定义命令的借道边界**：遵守代理环境变量的下载（curl/wget/git、
  opkg 经 wget shim）会借所选出口；脚本若硬编码 DNS、直连 IP、
  自带下载器忽略代理环境、或改路由/防火墙，其流量可能不走所选出口，
  无法像 opkg 下载那样保证全部 fail-closed，选了网口不等于全部流量
  必经隧道。隧道不通时借道代理连接失败、命令报错，不静默直连。
  命令若以 setsid/nohup/& 后台化或守护化，取消/超时后该进程仍
  可能以 root 继续运行、不在管控内（临时代理随任务关闭），其后续
  下载不保证借道、可能直连——不要指望取消能停掉守护化进程。
- **OpkgTun / t2s 类接口不适合绑定**（sing-box/mihomo 引擎口），
  UI 已明确警告并禁用；这类出口请用代理模式填引擎本地 mixed 端口。
- Keenetic Proxy 连接没有内核网口，同样用代理模式。
- Entware 本身未安装时，本插件帮不上忙，需先按 Keenetic 官方方式装 Entware。
- 仅 IPv4。ftp:// 源不支持（会明确报错）。

## 安全说明

- Web UI 以 root 运行、能安装任意包，等于管理权限：只绑 LAN 地址、
  需密码登录、会话 cookie HttpOnly+SameSite=Strict、POST 带 CSRF token、
  登录失败限速。请勿把 8931 端口转发到公网。
- 密码只存加盐哈希（PBKDF2）；日志不记录密码，代理 URL 中的
  user:password 在任务日志/快照中打码（只留 scheme/host/port）。
- 包名白名单校验，opkg 路径不拼 shell 命令；同一时间只允许一个
  操作（会话锁）。自定义命令是显式的高级功能：登录+CSRF 后以 root
  经 sh -c 执行用户自己输入的命令，运行前强确认；临时借道代理只监听
  回环、带随机令牌、拒绝非回环来源、任务结束立即关闭，令牌不进日志。

## 卸载

```
opkg remove opkg-via
rm -rf /opt/etc/opkg-via /opt/var/lib/opkg-via /opt/var/log/opkg-via.log
```

卸载时会自动停服务并清理残留临时规则。删除配置目录后初始密码一并消失。

## 故障排查

- **预检失败 / 解析失败**：确认隧道已连接且有握手；网口名是否选对
  （`opkg-via ifaces`）；DNS 是否被 fake-IP 污染（日志会明说拒绝原因），
  可在高级选项换 DNS，如填隧道提供的 DNS。
- **预检无路由**：插件会自动添加临时 oif 规则重试并在结束后删除；
  若仍失败，确认该连接在 Keenetic 里已启用且勾选「用于访问互联网」。
- **以太 WAN 口借道失败**：找不到该口默认网关时会明确报错，
  确认该 WAN 连接已拨号/获取地址。
- **下载中途断**：插件自动断点续传重试（最多 5 次）；仍失败多为隧道
  本身不稳定，换节点或时段重试，不会回退直连。
- **Web UI 打不开**：SSH 执行 `/opt/etc/init.d/S99opkg-via status`，
  看 `/opt/var/log/opkg-via.log`；确认访问的是 LAN 地址而非 WAN 地址。
- **忘了密码**：SSH 执行 `/opt/bin/opkg-via passwd --random`，
  再 `cat /opt/etc/opkg-via/initial-password`。
- **怀疑临时规则残留**：SSH 执行 `/opt/bin/opkg-via cleanup`，
  并对比 `ip rule`（不应有 pref 20000–20099 的 oif 规则残留）。

## 验证状态（如实说明）

本地已验证：单元测试与集成测试（wget shim 拦截、断线续传、失败不回退、
DNS 编解码与污染答案拒绝、SOCKS5 代理下载、ipk 结构校验、Web 登录与
任务流程）、三架构交叉编译与 ELF 架构核对、ZIP 打包预检。

待实机验证：Keenetic 真机上的网口绑定下载、临时 oif 规则添加/删除、
AWG Manager 升级、重启自启等，见《实机验收单.md》。在验收通过前，
请勿把本插件当作已在路由器上跑通的成品；首次使用建议先更新软件源、
装一个小包验证，再做大升级。

## 更新日志

- v0.4.1：审计修复版（v0.4.0 作废、不要再装，装本版覆盖即可，
  配置与初始密码不重置）。①清单 shell 注入：installer_url 增加
  shell 元字符黑名单（空格/制表/换行及 ; | & $ 等），条目
  name/description 等文本拒绝控制字符（含换行，防注释注入），UI
  填入命令时 URL 加单引号——被篡改的远程清单不能再注入额外 root
  命令。②临时代理生命周期：任务结束/取消时主动切断已建立的隧道
  连接，关闭不再被开放隧道拖住（会话锁及时释放）；隧道改为真空闲
  超时（读写活动刷新），活跃的长下载不再在 10 分钟被硬切。
  ③后台/守护进程边界明示（UI 三语、本文档、验收单）：setsid/
  nohup/& 后台化进程取消/超时后仍可能以 root 继续运行、不在管控
  内，其后续下载不保证借道；命令输出超长单行改为截断记日志并
  继续排空，不再静默堵管道。④代理凭据打码：任务日志/快照中的
  代理 URL 隐藏 user:password（保留 scheme/host/port）。
  ⑤命令历史警告：UI 明示历史存浏览器 localStorage、含密钥命令
  在共享浏览器可见，并新增「清除命令历史」按钮。
  ⑥wget shim 补齐安装脚本常用参数（-T/--tries/--spider/
  --bind-address，-O - 输出到标准输出）：keenetic-entware-extras
  等脚本在 opkg update 失败时走自己的 wget 兜底下载，此前会被
  shim 以「不支持的参数」拒绝；--bind-address 在已选借道出口时
  明示忽略并按所选出口走，默认出口下拒绝（避免静默直连）。
- v0.4.0：新增「自定义命令借道运行」——面板内以 root 运行任意命令
  （如 curl … | sh 安装脚本），网口模式下临时回环代理出站绑所选网口
  （MSS 钳制、隧道 DNS 拒异常答案），代理环境变量与 wget shim 让
  curl/wget/git/opkg 下载真实借道；代理模式注入所选代理，默认出口
  直连明示。边界如实标注：忽略代理环境的脚本流量可能不走所选出口，
  无法保证全部 fail-closed。清单 script-link 等条目新增「填入自定义
  命令」按钮（9 条补齐核实过的官方 installer_url，填入不自动执行）。

- v0.3.1：ipk 两步确认体验修复——下载完成自动滚动到确认区并高亮
  「第二步」按钮，确认区与日志均有三语提示；确认安装沿用下载时选的
  出口（补依赖走同一出口，仍可改选，装完或取消后恢复默认，不常驻）；
  清单 ipk 条目下载后按钮变为「已下载，待确认安装 ↓」，点击直达确认区；
  刷新页面可恢复待确认 ipk 与其出口（24 小时内有效），也可取消待确认。
  内置清单更新至 72 条（参考 RouterForge App Center 新增 Keenetic
  专用项目）。注：已在实机验证经 nwg1 借道下载并安装 AWG Manager
  中文版 v2.22.2-zh.1 成功，中文 UI 正常。
  注：GitHub 上 v0.3.1 Release 作废不要用——其 tag 指错了提交
  （指到 v0.3.1 代码提交之前的提交），Release 资产实际是 v0.3.0
  代码盖 0.3.1 版本号；两步确认体验修复实际随 v0.4.0 起交付。
- v0.3.0：Web UI 三语（简体中文默认 / English / Русский），顶部切换、
  选择存 localStorage、首次按浏览器语言猜测；界面、任务日志中的插件
  提示、预检与错误信息、插件清单 58 条的分类/简介/风险/来源全部三语，
  opkg 本身输出不译。清单字段改为多语言对象，旧版单字符串清单仍可解析。
  注：v0.2.0 已在实机验证借道下载安装 ttyd 成功，达到预期效果。
- v0.2.1：清单防覆盖修正——上游 AWG Manager 条目标明「上游俄语
  原版」并警告已装中文版时切勿启用上游源（opkg 会覆盖回俄语原版）；
  中文版条目补包名以显示已装版本。v0.2.0 清单缺此警告，作废不要用。
- v0.2.0：新增常用插件清单（58 条，官方源包名经 bin.entware.net
  三架构索引核对）、清单远程更新、GitHub 仓库与 Release 自动构建。
- v0.1.1：修复实机启动失败——Keenetic/Entware 基础环境没有 `nohup`，
  init 脚本改为用 `trap '' HUP` 后台启动（v0.1.0 在实机报
  `nohup: not found`，服务起不来；直接装 v0.4.1 覆盖即可，
  配置与初始密码不重置）。

## 从源码构建

需要 Go 1.23+ 与 python3。单二进制、仅标准库，无外部依赖：

```sh
go vet ./...
go test ./...
bash scripts/build.sh dist   # 交叉编译三架构 ipk + 交付 ZIP 到 dist/
```

`VERSION=v0.4.1 bash scripts/build.sh dist` 可指定版本号；
推送 `v*` tag 会由 GitHub Actions 自动构建并创建带 ipk 资产的 Release。

## 插件清单维护

清单数据在仓库根目录 [catalog.json](catalog.json)，同时内嵌进二进制
离线可用；路由器上点「更新清单」经所选出口从本仓库拉取新版。
新增条目前请核对包名在 Entware 官方源（bin.entware.net）对应架构
Packages 索引中真实存在；脚本类项目只收链接、不做一键执行。

## 许可证

[MIT](LICENSE)
