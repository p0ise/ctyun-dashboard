# v3.0.0-beta.2 组件来源与分发核对表

## 实现来源和运行环境

维护者确认，Go 后端由其独立实现。仓库保留与原项目 [muyicn/ctyun-dashboard](https://github.com/muyicn/ctyun-dashboard/tree/827a07d770c7e39b277787c62557ec18a15c645e) 的 Fork 关系，以 `827a07d` 为功能对照基线。本表评估当前源码。以下分别记录维护者的说明、可核验的依赖和第三方许可。

- **服务端**　`go list -m all` 只列出 `ctyun-dashboard`。对 `./cmd/ctyun-dashboard` 执行 `go list -deps`，标准库以外的包都在本模块中。构建及运行服务无需 Node.js 或 Python。
- **浏览器**　[嵌入清单](assets.go) 包含 HTML、CSS、SVG 和 10 个 JavaScript 文件。浏览器执行控制台和移动公众桌面脚本。[天翼桌面启动页](app/static/desktop.html) 负责加载、心跳和关闭通知。官方页面在不授予同源权限的沙箱内运行，使用本次桌面的内存存储。[天翼网页代理](internal/web/proxy.go) 还会向官方页面注入浏览器脚本。网页代理运行时加载的官方资源不在此嵌入清单内。
- **分发范围**　上游基线没有仓库整体许可证，`package.json` 也未声明许可证。[MIT 许可证](LICENSE)适用于此版中 p0ise 创作并有权授权的部分。第三方材料适用各自的条款，旧版和上游作品不因本次声明改变许可。带历史记录的仓库、当前源码快照、可执行文件和容器镜像包含的内容不同，公开分发前需按各自的文件清单核对。

## 组件和声明

| 范围 | 已有证据 | 分发前的处理 |
|---|---|---|
| 控制台、图标和插画 | 新版界面位于 [app/static](app/static)。二维码和远程桌面模块单独列出 | 保留项目 MIT 声明与变更记录 |
| 二维码 | [qr.js](app/static/qr.js) 与 `qrcode-generator@2.0.4` 的 `dist/qrcode.mjs` 逐字节比对，末尾追加 MIT 许可文本 | 保留 Kazuhiko Arase 的版权及许可声明 |
| Go 编译器运行库与标准库 | `go list -m all` 只列出当前模块，本次预编译程序使用 Go 1.25.6 | 各程序包附带 `notices/Go-LICENSE` 和 `notices/Go-PATENTS`，所用工具链中 x/crypto、x/net 和 x/text 的相应声明与这两份文件相同 |
| 原移动公众引擎 | [原有 MIT 声明](app/ecloud_engine/LICENSE) 与基线一致。此目录当前仅保留该声明，原 Python 引擎未随服务构建 | 保留历史组件声明。其 MIT 许可不自动覆盖 Go 后端、整个仓库或平台资料 |
| Go 后端 | 维护者确认独立实现，覆盖鉴权、任务、平台客户端和桌面网关。下文列出原注释涉及的兼容行为 | 保留项目 MIT 声明以及所用第三方材料的声明 |
| 移动公众浏览器桌面 | Go 版增加了桌面网关。本版按网关接口重写[浏览器端](app/static/ecloud_remote.js) | 核对远程客户端、协议材料的来源、服务条款与分发权限 |
| 构建和部署 | 根据 Go 服务入口、静态嵌入清单和现有部署约定重新编写 [Dockerfile](Dockerfile)、[Compose 配置](docker-compose.yml)、[Windows 启动器](start_dashboard.bat)、[手动发布流程](.github/workflows/docker-build.yml)及文件过滤规则。保留既有服务名、挂载点和默认端口 | 使用标准工具的配置语法和官方 Actions，曾对照既有配置核验行为 |
| 容器 | 运行层使用 Debian。证书包和时区数据来自 Go 构建镜像，配套声明位于 `/usr/share/doc/`。项目 MIT、Go、二维码和原移动公众引擎声明位于 `/app/notices/` | 公开前按实际基础镜像版本复核再分发义务。仅在本地验证，未发布镜像 |

## 兼容性验证

| 改动 | 行为依据 | 验证范围 |
|---|---|---|
| 浏览器桌面 | [会话](app/static/ecloud_remote.js)、[输入](app/static/desktop_input.js)、[视频](app/static/desktop_video.js) 对接 Go 网关的 `RemoteEvents`、`PackRemoteVideoFrame` 和 `forwardRemoteInput`。使用浏览器原生 WebSocket、Canvas、Pointer Events 和 WebCodecs | 本机 Chrome 用合成帧核对 JPEG 局部更新、MJPEG、H.264、H.265、键鼠、只读切换、全屏和重连。浏览器测试模拟网关消息，另以本地 Go 回环测试验证协议协商与会话鉴权 |
| 天翼桌面握手 | [握手应答](internal/ctyun/encryption.go) 改用 Go 标准库 `crypto/rsa`，删除原手写 OAEP 和掩码生成实现 | 用临时生成的密钥分别检验新旧版本，确认 132 字节应答和单个零字节载荷，另检查报文截断和无效公钥。既有协议要求的 RSA-1024 与 SHA-1 参数仅用于兼容该接口 |
| 任务与日志 | [任务开关](internal/config/task_rules.go) 根据六类任务和账号、设备开关统一决策。[日志归类](internal/logstore/logstore.go) 保持来源优先级和旧日志读取行为 | Go 测试覆盖账号禁用、旧签到字段、保活与设备任务隔离、公众 L1/L2 总开关、历史日志读取和归类 |

在 `827a07d` 的 `app/static` 和 `server.js` 中检索 `VideoDecoder`、`WebCodecs`、`EncodedVideoChunk`、`openEcloudRemoteDesktop` 及 `/remote/ws`，均无匹配。浏览器桌面是在 Go 版中加入的。重写时核对过旧版入口、控件和兼容行为，不能据此宣称完全隔离开发。未检出相同名称或接口也不能证明没有第三方权利。

## 旧版对照与行为兼容

开发过程中的三处注释曾用 `1:1 port`、`verbatim` 和 `mirrors` 描述与旧实现的关系。这些注释记录了与旧版的对应关系。仅凭措辞、功能一致或依赖列表，无法独立判断代码的创作过程。下面列出维护者需要保留的兼容行为。

| 当前代码 | 历史对照 | 需保持的行为 |
|---|---|---|
| [移动公众 HTTP 客户端](internal/ecloud/config.go) | `app/ecloud_engine/ecloud_client.py` 中的 `EcloudHttpUtil` | 请求字段合并顺序、旧签名的查询参数顺序、令牌更新和指定登录接口的备用域名切换 |
| [爱家 CAG 客户端](internal/ydpc/cag_client.go) | `app/ydpc/cag_client.js` | 按现有协议保留字段顺序、大小写和固定格式，使用合成输入测试 |
| [爱家保活状态](internal/ydpc/ydpc_client.go) | `YdpcClient.describeVmKeepAlive` | 分别报告服务端是否受理和保活是否已验证，`keepaliveProven` 保持为 `false` |

上述行为是维护时的对照项，真实云端的端到端兼容性仍待使用获授权的设备验证。

## 平台材料与报文来源

在旧版中按值比对上游对应文件，曾发现下列相同项。表中只列位置，不记录密钥或数据内容。相同常量只能证明两版包含相同数据，无法单独判断著作权归属或是否有使用许可。

| 当前实现 | 上游对应位置 | 涉及内容 |
|---|---|---|
| [天翼客户端](internal/ctyun/client.go) | `server.js` | SPICE 2.2 MAIN 探测帧按字段生成 |
| [移动爱家 SOHO](internal/ydpc/soho_client.go) | `app/ydpc/soho_client.js` | 应用标识和应用密钥 |
| [爱家 CAG](internal/ydpc/cag_boot.go)、[公众桌面](internal/ecloud/spice_gateway.go) | `app/ydpc/cag_boot.js` | 两个模块原有相同的协议密钥和初始化向量，现分开配置 |
| [爱家 ZTE](internal/ydpc/zte_cag_tls.go)、[爱家 SCG](internal/ydpc/scg_keepalive.go) | `app/ydpc/zte_cag_tls.js`、`app/ydpc/scg_keepalive.js` | 终端标识改为本地生成。控制帧按字段生成，SCG 密钥和计数器外置 |

旧凭据文件、安装信息和七份二进制模板已从新版构建中移除。新版将公众接口凭据、CSAP 请求密钥、爱家 SOHO、CEM 标识和公钥、各平台应用密钥与 SCG 加密参数改为[按功能读取的外部配置](README.md#平台配置)。这部分补充项目来自 Go 代码审查，未对每一项作上游归属判断。测试使用合成数据。构建时不需要部署者的配置。

天翼探测帧和爱家控制帧使用旧 Go 版输出的摘要核对布局。ZTE 在迷你头与载荷之间有 5 字节保留区。公众版 ZTEC 的短头和会话字段参照已有 Go 实现，保留公众版标志，分别为 4 字节和 128 字节的区域生成新随机值。旧样本和本地回环可验证格式，无法证明平台接受该随机化方式。厂商扩展不视为已获公开规范或再分发授权。

外置资料不授予使用或分发许可。旧提交、旧构建和已有副本不随本次变更清理，仍应视其中的凭据为已暴露。由有权管理相关密钥的一方评估撤销或轮换。平台资料、官方桌面资源的使用和分发还受对应服务条款约束。

本表不代表已取得授权，也不覆盖历史提交、既有发布物或所有平台服务条款。
