# CTYun Dashboard · Go 版

在一个 Web 面板里管理天翼云电脑、移动云电脑公众版和移动爱家。Go 版把服务端、任务调度、前端和协议资源打包到一个可执行文件里，运行时无需安装 Node.js、Python 或浏览器引擎。

**当前版本**　[v2.4.0-go.1 · 源码预发布](https://github.com/p0ise/ctyun-dashboard/releases/tag/v2.4.0-go.1)　·　[更新日志](CHANGELOG.md)　·　[路线图](ROADMAP.md)　·　[反馈问题](https://github.com/p0ise/ctyun-dashboard/issues)

本仓库保留与 [muyicn/ctyun-dashboard](https://github.com/muyicn/ctyun-dashboard) 的 Fork 关系。Go 版从上游 [v2.3.1 时的代码](https://github.com/muyicn/ctyun-dashboard/tree/827a07d770c7e39b277787c62557ec18a15c645e) 起独立维护，单独跟踪问题、安排版本和验证平台兼容性。上游修复会按 Go 版的实际需要评估和移植。

当前仅提供源码。请从版本页下载源码并按下方说明本地构建。仓库暂未发布预编译程序或容器镜像。

## Go 版的主要变化

- **部署**　用 Go 1.25 标准库重写后端，移除 Node.js 服务和 Python 侧车。程序启动时从指定的数据目录读取配置。
- **远程桌面**　为移动公众 CMSSZTE 桌面增加内置网关。浏览器可接收画面、发送键鼠输入和组合键，输入通道断开后会尝试重连。
- **连接恢复**　移动公众会话过期时尝试重新登录，改进了分段数据处理和连接阶段日志。
- **保留原有面板**　继续支持多账号、按设备调度、电源管理、状态日志和通知。自动开机、定时任务可能消耗套餐时长，添加账号后请核对开关。

| 功能 | 天翼云电脑 | 移动公众 | 移动爱家 |
|---|---|---|---|
| 浏览器桌面 | 官方 Web 桌面 | CMSSZTE 内置网关 | 暂不支持 |
| 电源操作 | 开机、唤醒、关机、重启 | 开机、关机、重启 | 关机、重启，SCG 另支持开机 |
| 设备调度 | 按设备设置 | 新账号默认每 12 小时短连一次 | 按桌面类型处理 |

远程画面解码受浏览器、操作系统及设备支持的编码格式影响。使用 WebCodecs 时请通过 HTTPS 或本机回环地址访问。平台服务变更可能影响登录、连接与任务执行。

## 启动前先读

- **首次登录**　默认账号为 `admin`，初始密码为 `admin123`。服务默认监听所有网络接口。请先用防火墙限制访问，通过本机登录并立即更改密码。不要将默认配置直接暴露到公网。
- **连接安全**　部分平台连接未校验证书，或在校验失败后允许降级，存在中间人风险。仅在可信、隔离的环境中评估本版本。面板前的 HTTPS 不能替代后端对平台证书的校验。
- **旧版升级**　先停止旧服务，完整备份 `data/`，包括隐藏文件 `.master.key`。用备份的副本试运行，核对账号、任务和通知后再切换。不要让两版服务同时运行同一批任务或写入同一个数据目录。需要回退时，停止新版并用旧版程序和原始备份恢复。
- **隐私**　配置、会话、日志和密钥只保留在本机。提交问题时请遮盖账号、令牌、设备标识、网关地址和截图中的个人信息。

## 从源码运行

下载并解压本版本的源码，在项目根目录选择以下任一方式。

### Docker Compose

需要 Docker 和 Compose 插件。此命令在本机构建镜像，使用 `./data` 持久化数据。

```sh
docker compose up -d --build
docker compose ps
```

Compose 默认将容器端口映射到主机的所有接口。仅需本机访问时，先将 `docker-compose.yml` 的端口映射改为 `"127.0.0.1:8571:8571"`。启动后打开 [本机面板](http://127.0.0.1:8571)。使用 `docker compose down` 停止服务。

### Go 1.25 或更高版本

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ctyun-dashboard ./cmd/ctyun-dashboard
PORT=8571 CTYUN_DATA_DIR=./data ./ctyun-dashboard
```

在另一个终端中运行 `PORT=8571 ./ctyun-dashboard -healthcheck` 检查服务是否响应。健康检查不验证云端账号或桌面连接。Windows 可运行 `start_dashboard.bat`，更新源码后需重新编译已有的 EXE。

## 常用配置

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `PORT` | `8571` | 面板和 WebSocket 端口 |
| `CTYUN_DATA_DIR` | `./data`，容器内为 `/app/data` | 配置、会话、日志和密钥目录 |
| `CTYUN_LOG_RETENTION_DAYS` | `7` | 历史日志保留天数 |
| `CTYUN_LOG_BOOT_LINES` | `400` | 启动时回读的日志行数 |

移动公众的凭据覆盖、会话和登录限频文件可分别由 `ECLOUD_CRED_FILE`、`ECLOUD_SESSION_FILE` 和 `ECLOUD_LOGIN_RATE_LIMIT_FILE` 指定。容器默认路径见 [Dockerfile](Dockerfile)。请勿把个人凭据写入内嵌资源。

## 开发与验证

```sh
go vet ./...
go test -race ./...
```

服务入口在 [cmd/ctyun-dashboard](cmd/ctyun-dashboard)，静态资源在 [app/static](app/static)，平台适配、调度、鉴权和 Web 服务在 [internal](internal)。仓库的镜像构建工作流只允许手动触发。

## 反馈 Go 版问题

先在[本仓库的 Issues](https://github.com/p0ise/ctyun-dashboard/issues) 搜索已有记录。提交时请注明版本、部署方式、系统架构、云平台和复现步骤。桌面显示异常时，请补充浏览器版本和是否使用 HTTPS。

Issues 对所有人公开。请勿粘贴账号、设备标识、会话、网关地址、密钥、未经处理的截图或完整日志。不要上传 `data/` 目录。

## 来源与使用范围

感谢 [muyicn/ctyun-dashboard](https://github.com/muyicn/ctyun-dashboard) 的原始实现和前端，以及原项目致谢的 ecloud-cmsszte-alive、leleji/CtYun。保留 [ecloud_engine 的许可声明](app/ecloud_engine/LICENSE)，该声明仅适用于相应组件。请仅管理有权使用的设备，并遵守服务提供方的使用条款。
