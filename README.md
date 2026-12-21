# 云栈 · CTYun Dashboard Go 版

**[v3.0.0-beta.2 · 预发布](https://github.com/p0ise/ctyun-dashboard/releases/tag/v3.0.0-beta.2)**

用同一个控制台管理天翼云电脑、移动云电脑公众版和移动爱家。服务端使用 Go 独立实现，只有 Go 标准库和项目内代码。一个可执行文件包含服务端和 Web 控制台，无需在服务器安装 Node.js、Python 或浏览器。

浏览器需要启用 JavaScript 才能使用控制台和远程桌面。控制台可以单独运行，部分云端功能需要部署者提供[已授权的平台配置](#平台配置)。

[上一个公开版本 beta.1](https://github.com/p0ise/ctyun-dashboard/releases/tag/v3.0.0-beta.1)　·　[更新日志](CHANGELOG.md)　·　[路线图](ROADMAP.md)　·　[反馈问题](https://github.com/p0ise/ctyun-dashboard/issues)

本次提供源码及 macOS、Linux 和 Windows 预编译程序。请按系统和处理器选择一个包，使用随附的 `SHA256SUMS` 核对文件。仓库默认分支仍保留旧版。建议先用空数据目录试运行，并阅读[启动与升级说明](#启动前先读)。本次未做真实云设备联调，未发布容器镜像。

| 系统 | 选择文件名后缀 | 本次验证 |
|---|---|---|
| macOS · Apple Silicon | `darwin-arm64.zip` | 本机运行，验证初始化、自检、登录、重启和配置往返 |
| macOS · Intel | `darwin-amd64.zip` | 在 Apple Silicon 转译环境验证初始化、自检、健康检查和重启 |
| Linux · x86-64 / ARM64 | `linux-amd64.tar.gz` / `linux-arm64.tar.gz` | 在隔离容器中验证初始化、自检、健康检查和重启 |
| Windows · x64 / ARM64 | `windows-amd64.zip` / `windows-arm64.zip` | 交叉编译，核对 PE 架构及包内容，未在 Windows 系统运行 |

macOS 包未经 Apple Developer ID 签名或公证，系统可能阻止打开。Windows 程序未签名。若系统无法验证程序来源，请先核对校验值，也可从源码构建。

## Go 版的主要变化

- **部署**　从源码构建需要 Go 1.25 或更高版本。程序启动时从指定的数据目录读取配置，无需前端构建步骤。
- **远程桌面**　为移动公众 CMSSZTE 桌面增加内置网关。浏览器可接收画面、发送键鼠输入和组合键，输入通道断开后会尝试重连。
- **连接恢复**　移动公众会话过期时尝试重新登录，改进了分段数据处理和连接阶段日志。
- **新版控制台**　从设备总览进入桌面，按平台、账号或设备名查找，切换卡片、列表和深色模式。云账号管理连接方式，任务调度管理保活、开机和积分计划。设备和日志页面在前台每 10 秒刷新，编辑弹窗打开时暂停。手机上可从左上角打开导航。
- **使用提醒**　开机和任务可能消耗套餐时长。天翼关机会关闭整个账号的保活，开机或唤醒会重新开启。添加账号、导入配置后请核对任务开关。

| 功能 | 天翼云电脑 | 移动公众 | 移动爱家 |
|---|---|---|---|
| 浏览器桌面 | 官方 Web 桌面 | CMSSZTE 内置网关 | 暂不支持 |
| 电源操作 | 开机、唤醒、关机、重启 | 开机、关机、重启 | 关机、重启，SCG 和配置完整的 ZTE 另支持开机 |
| 设备调度 | 按设备设置 | 新账号默认每 12 小时短连一次 | 按桌面类型处理 |

远程画面解码受浏览器、操作系统及设备支持的编码格式影响。使用 WebCodecs 时请通过 HTTPS 或本机回环地址访问。平台服务变更可能影响登录、连接与任务执行。

### 天翼浏览器桌面

从「设备总览」点击「连接桌面」，并允许控制台打开新窗口。新版窗口通过 `/desktop` 加载官方桌面。启动请求 `web-launch`、页面请求 `/desktop-view`、心跳 `web-active` 和关闭通知 `web-close` 均要求 `Authorization: Bearer …` 请求头，拒绝 URL 中的 `token`。升级后请刷新控制台并重新打开桌面，旧链接失效。

桌面每 5 秒发送一次心跳。服务端返回未登录、无权限或账号不存在时，窗口退出桌面。关闭窗口时浏览器会尝试通知服务端恢复后台保活。若通知未送达，首次打开后最多等待 60 秒，收到心跳后为 15 秒，到期后由调度器接管。

请使用 HTTPS，配置反向代理转发 `Authorization` 并在日志中排除该请求头。请求路径和查询参数仍可能包含账号或设备标识。请勿分享完整链接或日志。旧链接和历史日志不会自动清除，曾泄露链接时请退出对应的控制台会话。

天翼页面在独立的沙箱框架中运行。控制台窗口负责会话和心跳，框架只在内存中保存本次桌面使用的平台登录信息。关闭窗口后，这份临时存储随页面释放。旧版写入浏览器的站点数据不会自动清除。官方脚本仍能使用提供给它的天翼账号登录信息，请仅在信任该服务时使用。

本地 Chrome 已用模拟页面验证存储隔离、代理请求、经典 Worker 加载、心跳与关窗。尚未用真实云设备验证官方页面、视频解码和键鼠操作。若反向代理设置了内容安全策略，请注意桌面需要在沙箱内运行脚本，并用 Blob Worker 加载解码资源。

### 移动公众浏览器桌面

点击画面后可向云电脑发送键鼠输入。按 `Shift + Esc` 可将焦点移回本地工具栏，点击“断开”结束连接。画面仍在但显示“只读”时，键鼠通道暂不可用。切换页面或重连前，请先保存云电脑上正在编辑的内容。支持 JPEG 局部画面、MJPEG 及浏览器能够解码的 H.264 和 H.265 视频。当前验证使用合成视频，真实设备的编码配置和网关兼容性待验证。

新版浏览器通过 WebSocket 握手的 `Sec-WebSocket-Protocol` 请求头传递会话令牌，桌面地址仍含账号和设备标识。反向代理要转发此头及 WebSocket 升级请求，日志应排除该请求头并遮盖路径和查询参数。服务端只选择 `ctyun.desktop.v1`，不会把令牌回传给浏览器。未声明子协议的旧客户端仍可以使用原认证方式，包括 URL 令牌。此处的 WebSocket 子协议仅用于移动公众远程桌面，请继续使用 HTTPS。

## 启动前先读

- **管理员**　首次安装的用户名是 `admin`。支持 `/bin/stty` 的终端可直接运行 `init`。Docker 部署及仍使用旧版通用密码的管理员可[提供密码文件](#准备管理员密码)。原有自定义密码、用户名和用户 ID 会保留。升级旧默认密码时，该管理员需要重新登录。
- **网络范围**　本机程序和 Compose 发布的端口默认仅允许本机访问。面板使用 HTTP，远程使用前请配置可信的 HTTPS 反向代理、访问控制和防火墙。
- **平台连接**　TLS 校验证书链和主机名。证书不可信或主机名不匹配时连接失败，程序不会自动关闭校验重试。移动公众的 CSAP 票据请求使用 HTTP，部分桌面通道使用原生 TCP 或先交换协议数据再升级 TLS，请仅在可信环境中试用。
- **旧版升级**　先停止旧服务，完整备份 `data/`，包括隐藏文件 `.master.key`。用备份的副本试运行，核对账号、任务和通知后再切换。不要让两版服务同时运行同一批任务或写入同一个数据目录。需要回退时，停止新版并用旧版程序和原始备份恢复。
- **隐私**　配置、会话、日志和密钥只保留在本机。提交问题时请遮盖账号、令牌、设备标识、网关地址和截图中的个人信息。

## 从本地程序或源码运行

**Windows 首次使用**　解压到仅当前用户可访问的目录，按[管理员密码文件说明](#准备管理员密码)创建 `data\admin-password`，不要加 `.txt` 后缀。运行 `start_dashboard.bat`，登录成功后删除临时密码文件。Windows 终端不支持本版交互式 `init` 的隐藏输入，可改用密码管理器管道。

macOS 和 Linux 预编译包用户请在解压后的程序目录中打开终端，跳过下方的 Go 编译命令。首次使用请先执行 `./ctyun-dashboard init`。如果误先运行主程序，全新目录在缺少有效管理员密码文件时会直接退出，不会生成密钥或配置，可以接着执行 `init`。

**早期测试包已经留下密钥和空用户备份时**，先停止服务并备份整个数据目录，保留隐藏文件。如果确认这是此前首次启动未完成的目录，按[密码文件方式](#准备管理员密码)提供初始密码，运行 `./ctyun-dashboard -check-config`，确认提示管理员引导文件有效后正常启动。成功登录后移除临时密码文件。请勿删除已有密钥、覆盖配置或重复执行 `init`。若曾有账号或无法确定目录来源，应先从完整备份恢复。


首次体验建议使用空数据目录。源码用户在新版项目根目录执行命令。

### 初始化与自检

使用 Go 1.25 或更高版本构建。首次安装时在私有数据目录初始化管理员，已有部署跳过 `init`。

```sh
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ctyun-dashboard ./cmd/ctyun-dashboard
./ctyun-dashboard init
./ctyun-dashboard -check-config
./ctyun-dashboard
```

- `init` 在支持 `/bin/stty` 的终端关闭回显，也可从密码管理器通过管道读一行密码。至少 12 个字符，输入最多 4096 字节。密码不写入参数或明文文件。默认路径为 `./data`，可先导出 `CTYUN_DATA_DIR`。Unix 目录需为私有（0700），新文件为 0600，文件系统需支持硬链接。已有空目录权限过宽时，请选择新的专用目录，例如先执行 `export CTYUN_DATA_DIR="$HOME/.ctyun-dashboard"`。Windows 请另外设置用户专属 ACL。已有主备配置、密钥、密码文件或会话时拒绝覆盖。初始化期间不要同时启动服务。
- `-check-config` 只读检查本地配置、主密钥、管理员引导条件和各平台材料，不写入文件、不联网、不启动调度。缺少未选用的平台材料只列为 `missing`。尚无管理员或仍使用旧默认密码且缺少有效引导文件时，检查会失败。有效密码文件可供首次启动或迁移，自检不会提前创建用户。密钥不可恢复、显式指定的凭据或安装文件不存在，或平台材料格式无效时返回非零。检查结果不证明管理员能登录、云端接受凭据或已有长连接已刷新。
- **丢失密钥时请停服**。主备配置包含加密账号密码且两份密钥均丢失或损坏时，启动会停止。主备密钥不一致或只剩旧版 `accounts.json` 时也会阻断。请从同一次备份恢复 `.master.key`、`.master.key.bak` 和对应的配置文件。仅缺失一份密钥且另一份有效时，正常启动可补齐，自检不会修复。
- 在「系统设置 → 平台能力」重新检查。管理员可查看逻辑配置名，成员只看到可用性、处理提示和自己账号的设备状态。`GET /api/capabilities` 需要登录。`ready` 表示本地条件满足，`conditional` 需结合设备或连接阶段判断，`unsupported` 表示不适用，`missing` 和 `invalid` 分别表示缺失和无效。开关已打开时仍允许关闭。检查不会触发开机或改变任务。

### 准备管理员密码

若已运行 `init` 或已有自定义管理员密码，跳过这一步。新安装或升级旧默认密码时，使用密码管理器生成至少 12 个字符的唯一密码，并先保存到密码管理器。密码文件使用单行 UTF-8 文本，文件末尾可有一个换行。密码不会通过启动日志打印。缺少可用的密码文件时，程序会在监听端口和启动调度前退出。

在 macOS 或 Linux 的 Bash 中执行以下命令。输入时不回显，已有文件不会被覆盖。示例适用于默认的 `./data` 目录。

```bash
(
  set -euC
  umask 077
  mkdir -p ./data
  read -r -s -p '输入初始管理员密码：' initial_password
  printf '\n'
  printf '%s\n' "$initial_password" > ./data/admin-password
)
```

也可以通过 `CTYUN_ADMIN_PASSWORD_FILE` 指向只有服务账户可读的文件。Windows 可在数据目录中创建无扩展名的 `admin-password` 文件。使用 Compose 时，默认通过数据卷读取 `/app/data/admin-password`。首次登录成功后，移除临时明文文件。后续启动使用已保存的密码摘要，修改或重新放入文件不会重置自定义密码。

### Docker Compose

需要支持 BuildKit 的 Docker 和 Compose 插件。在项目根目录运行以下命令，使用 `./data` 持久化数据。构建阶段需要获取 Go 和 Debian 基础镜像，Go 编译本身不访问网络。

```sh
docker compose up -d --build
docker compose ps
```

镜像在容器内监听 `0.0.0.0`，Compose 只将端口发布到主机 `127.0.0.1:8571`。同一容器网络中的其他服务仍可能访问面板。启动后打开 [本机面板](http://127.0.0.1:8571)。使用 `docker compose down` 停止服务。

### 密码文件方式启动

```sh
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ctyun-dashboard ./cmd/ctyun-dashboard
./ctyun-dashboard -version
PORT=8571 CTYUN_DATA_DIR=./data ./ctyun-dashboard
```

`-version` 只显示程序版本，随后退出。启动服务后，在另一个终端中运行 `PORT=8571 ./ctyun-dashboard -healthcheck` 检查服务是否响应。健康检查不验证云端账号或桌面连接。Windows 可运行 `start_dashboard.bat`，更新源码后需重新编译已有的 EXE。

## 常用配置

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `PORT` | `8571` | 面板和 WebSocket 端口 |
| `CTYUN_BIND` | 本机 `127.0.0.1`，镜像内 `0.0.0.0` | 服务监听地址，不含端口 |
| `CTYUN_ADMIN_PASSWORD_FILE` | 数据目录下的 `admin-password` | 初始密码文件路径，仅初始化和旧默认密码迁移时读取 |
| `CTYUN_GATEWAY_CA_FILE` | 未设置，使用系统信任库 | 为移动公众 CAG 和移动爱家 ZTE CAG、SCG 桌面网关追加可信 PEM 证书 |
| `CTYUN_DATA_DIR` | `./data`，容器内为 `/app/data` | 配置、会话、日志和密钥目录 |
| `CTYUN_LOG_RETENTION_DAYS` | `7` | 历史日志保留天数 |
| `CTYUN_LOG_BOOT_LINES` | `400` | 启动时回读的日志行数 |

### 网关证书

仅使用经独立渠道确认来源的根证书。配置额外的证书不会跳过主机名、IP 地址或有效期检查。通过 IP 访问的 CAG 网关需要证书包含匹配的 IP SAN。运营方只提供不匹配的证书时，需由运营方修复。上述网关配置不会扩展天翼代理、MQTT 和普通平台 HTTPS 接口的信任范围。

## 平台配置

**天翼无需额外平台文件**。官方 Web 桌面和后台保活是独立链路。天翼探测帧、移动公众三段 ZTEC 前置报文、爱家桌面控制帧均由程序按字段生成。beta.1 的 `ctyun.json`、`ydpc-zte-desktop.json`、`config/pre/` 和 `ECLOUD_PREAMBLE_DIR` 不再读取。升级不删除旧文件，回退前请保留隔离备份。

从旧版升级时，先暂停可能开机或消耗时长的任务。新版不再内置下表的资料，也不会从旧版本或其他平台自动提取。没有这些文件也能登录控制台、查看本地配置和管理任务。平台功能按需读取，缺少配置时请按错误中的文件名排查。

默认目录为 `$CTYUN_DATA_DIR/config/platform/`，未指定数据目录时为 `./data/config/platform/`。可用 `CTYUN_PLATFORM_DIR` 指向另一处受保护的目录。Compose 默认通过数据卷读取 `/app/data/config/platform/`。仅使用获准的资料，目录和文件建议分别限制为 `0700` 和 `0600`，不要放入静态目录、源码、镜像或演示包。

可选用下列聚合文件。每个分段的值为下表对应旧文件的 JSON 对象。只需配置实际使用的分段。

| 聚合文件 | 可选分段 | 独立的安装信息 |
|---|---|---|
| `ydpc.json` | `soho`、`zte`、`cem`、`scg` | ZTE 使用 `config/ydpc/installinfo.ini` |
| `ecloud.json` | `credentials`（公众接口凭据）、`csap`、`desktop` | CMSSZTE 票据使用 `config/installinfo.ini` |

聚合文件存在时，对应平台不再回退到旧分文件。缺少分段仅影响用到该分段的功能，无法解析或出现未知顶层分段时整个聚合文件不可用。只有聚合文件不存在时才读取旧文件。移动公众显式环境变量和 `ECLOUD_CRED_FILE` 的优先级更高。建议先在私有目录准备完整文件，再原子替换。两个平台的安装信息独立提供，不互相回退。

平台目录中每个文件是一个 UTF-8 JSON 对象，最大 16 KiB。表内字段均必填。除注明文本的字段外，每个值都是使用标准 Base64 编码的字符串，数字为解码后的字节数。Base64 仅用于编码，请按明文密钥保护文件。程序能检查格式和长度，无法验证来源和使用权限。

| 文件 | 字段 | 依赖此文件的操作 |
|---|---|---|
| `ydpc-soho.json` | `app_key` 为 64 位十六进制文本，`secret` 32 | 移动爱家验证码、登录和 SOHO 接口，包括获取设备及连接信息 |
| `ydpc-zte.json` | `key` 32，`iv` 16 | 爱家 ZTE 开机及获取桌面连接信息，另需专用安装文件 |
| `ydpc-cem.json` | `client_id` 为 16 个可见 ASCII 字符，`public_key` 为 RSA 公钥的 SPKI DER 数据 | 爱家 SCG 的 CEM 开机及连接准备 |
| `ydpc-scg.json` | `key` 16，`counter` 8（小端序） | 爱家 SCG 桌面保活，另需 CEM 配置 |
| `ecloud-csap.json` | `key` 16 | 移动公众 CMSSZTE 连接票据，另需公众版安装文件 |
| `ecloud-desktop.json` | `key` 32，`iv` 16 | 公众桌面登录字段解码。平台明确指定明文或字段无需解码时不读取 |

**爱家开机与连接**　SCG 开机需要 SOHO 和 CEM，数据通道另需 SCG 参数。旧 SCG 文件中长度正确的整套 `ext/client/attach/mouse` 仍可读取，发送时使用程序生成的报文。ZTE 开机需 SOHO、ZTE 和爱家专用安装文件。内层地址要取得连接信息后才能确认，此时可能已产生开机费用。IPv6 使用原生 TCP，IPv4 TLS 首次连接会生成大写的 `data/terminal.uuid`，已有 UUID 保持原值和大小写，损坏时需恢复。首次升级后终端身份会变化。若数据通道已因配置错误暂停，请补齐配置后关闭对应任务，等一次巡检再启用，或重启服务。控制面保活独立判断。

## 移动公众的运行时资源

程序和容器构建不再携带旧版凭据、安装信息或连接模板。未配置这些材料时，控制台仍能运行，天翼和移动爱家 SCG 不依赖这些文件。移动公众登录和需要其凭据的接口、相应桌面连接或保活会受限。仅在有权使用这些材料时配置。请勿将材料放入静态目录、构建上下文或版本库。

下表的相对路径均以 `CTYUN_DATA_DIR` 为基准。容器使用挂载的 `./data`。

| 用途 | 默认路径 | 可指定的环境变量 |
|---|---|---|
| 移动公众接口凭据 | `ecloud_credentials.json` | `ECLOUD_CRED_FILE` |
| 安装信息 | `config/installinfo.ini` | `INSTALLINFO_PATH`，其次为 `ECLOUD_INSTALLINFO` |

- JSON 字段为 `rsaPublicPem`、`rsaPrivatePem`，旧版签名还需要 `accessKey`、`secretKey`。独立变量 `ECLOUD_RSA_PUBLIC_PEM`、`ECLOUD_RSA_PRIVATE_PEM` 及其对应的 `_FILE` 路径优先于 JSON。旧版签名还支持 `ECLOUD_ACCESS_KEY` 和 `ECLOUD_SECRET_KEY`。显式指定的密钥文件不可读或为空时会报错。限制文件读取权限。新请求会重新读取凭据文件，修改进程环境变量需重启。现有会话不会自动重建。
- `ECLOUD_SESSION_FILE` 和 `ECLOUD_LOGIN_RATE_LIMIT_FILE` 分别指定会话和登录限频文件。

### 移动爱家 ZTE

ZTE 开机和数据面保活原来还在代码中保存了一份与旧安装文件相同的值。新版只从 `CTYUN_DATA_DIR/config/ydpc/installinfo.ini` 或 `YDPC_INSTALLINFO` 指定的文件读取。请为此平台单独提供有权使用的文件。缺少配置时，相关操作会停止并提示配置路径。移动公众的安装文件不会被自动复用。

## 开发与验证

```sh
go vet ./...
go test -race ./...
```

服务入口在 [cmd/ctyun-dashboard](cmd/ctyun-dashboard)，静态资源在 [app/static](app/static)，平台适配、调度、鉴权和 Web 服务在 [internal](internal)。[Docker 构建清单](.dockerignore)只放行编译所需的 Go 文件、静态资源和许可声明。新增控制台资源时，请同时更新 [嵌入清单](assets.go) 和构建清单。

### 维护者发布镜像

[发布工作流](.github/workflows/docker-build.yml)仅由维护者在 GitHub Actions 中手动触发。推送代码或创建标签不会自动上传镜像。手动运行会先执行上述检查，再同时构建 Linux AMD64 和 ARM64 镜像并推送到 GHCR。它会更新 `latest`，并为分支或语义化版本生成标签。只做本地验证时请使用 Docker Compose。

如需同时推送到 Docker Hub，请配置仓库机密 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`。为兼容旧配置，工作流依次选用 `LEARYCN`、`DOCKERHUB_TOKEN`、`DOCKER_PASSWORD` 中第一个非空值。未配置、配置不完整或 Docker Hub 登录失败时只推送到 GHCR。

## 反馈 Go 版问题

先在[本仓库的 Issues](https://github.com/p0ise/ctyun-dashboard/issues) 搜索已有记录。提交时请注明版本、部署方式、系统架构、云平台和复现步骤。桌面显示异常时，请补充浏览器版本和是否使用 HTTPS。

Issues 对所有人公开。请勿粘贴账号、设备标识、会话、网关地址、密钥、未经处理的截图或完整日志。不要上传 `data/` 目录。

## 致谢与使用范围

Go 版中由 p0ise 创作并有权授权的代码、界面、文档和构建文件采用 [MIT 许可证](LICENSE)。允许商用、修改和再分发。分发软件副本或其中实质性部分时，须保留版权与许可声明。第三方组件遵循各自的许可。该授权不涵盖原项目的其他作品、平台凭据、官方桌面资源或服务使用权。

Go 版的功能设计参考了 [muyicn/ctyun-dashboard](https://github.com/muyicn/ctyun-dashboard)（[v2.3.1](https://github.com/muyicn/ctyun-dashboard/tree/827a07d770c7e39b277787c62557ec18a15c645e)）。感谢原作者和贡献者，也感谢原项目提及的 ecloud-cmsszte-alive 和 leleji/CtYun。

[组件来源与分发核对表](COMPONENTS.md)记录了已核实的版本、许可声明及尚待确认的范围。

新版控制台依据 Go 服务的接口重新实现页面、样式和交互，图标、标志与风景插画均使用本地 SVG。移动公众远程桌面按 Go 网关的事件与视频帧格式重新实现了浏览器端会话、画面和输入。扫码图形由浏览器本地生成，使用 [qrcode-generator 2.0.4](https://www.npmjs.com/package/qrcode-generator/v/2.0.4)，MIT 许可和版权声明保留在 [qr.js](app/static/qr.js)。控制台静态资源无需第三方 CDN。使用云服务、打开天翼官方桌面或发送通知仍需连接相应服务。

仓库保留[原 ecloud_engine 的许可声明](app/ecloud_engine/LICENSE)，其适用范围限于对应组件。请仅管理有权使用的设备，并遵守服务提供方的条款。
