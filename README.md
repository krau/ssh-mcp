# ssh-mcp

极简、单二进制、零 CGO 依赖的 Go 多机 SSH MCP Server。  
基于官方 MCP Go SDK（`github.com/modelcontextprotocol/go-sdk`），原生同时支持 **stdio** 与 **Streamable HTTP (`/mcp`)** 传输层。

## 特性

- **单二进制静态编译**：纯 Go 实现（`CGO_ENABLED=0`），无外部运行时或 Docker Compose 依赖。
- **多机连接池**：基于 `golang.org/x/crypto/ssh` 与 `sftp`，按主机复用连接，支持空闲自动回收与断链自动重连。
- **分级安全策略**：
  - 每台主机独立配置模式：`readonly`（默认）/ `allowlist` / `full`。
  - 内置高危命令黑名单（拦截 `rm -rf /`、`mkfs`、`dd of=/dev/*`、`shutdown/reboot`、fork bomb 等），支持全局和单机追加自定义正则黑名单。
  - 默认强制校验 `known_hosts`（可按主机显式设置 `insecure_ignore_host_key: true` 跳过）。
  - 远端文件读写受 `allowed_paths` 路径白名单、大小上限和主机模式约束。
- **可观测与鉴权**：
  - `log/slog` JSON 结构化审计日志（时间戳、工具、主机、命令/路径、退出码、耗时），严禁记录私钥/口令/Token。
  - HTTP 模式支持可选 Bearer Token 中间件与 `/healthz` 健康检查，方便直接部署在 `cloudflared` Tunnel 后。

## 核心 MCP Tools

| Tool | 说明 |
| --- | --- |
| `list_hosts` | 列出已配置主机及标签、模式、允许路径（自动剔除密钥/凭据字段） |
| `exec_command` | 执行非交互命令，支持 `timeout_seconds`（默认 30s）与 `stdout`/`stderr` 字节截断 |
| `host_status` | 一键采集目标主机的 `uptime`、load average、内存与磁盘使用率快照 |
| `read_file` | 通过 SFTP 读取受 `allowed_paths` 和 `max_file_bytes` 限制的远端文件 |
| `write_file` | 通过 SFTP 写入远端文件（`readonly` 主机禁止，受路径白名单和大小限制） |

## 构建与测试

```bash
# 运行全部单元测试
go test -race ./...

# 静态编译单二进制（Linux amd64 示例）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ssh-mcp ./cmd/ssh-mcp
```

## 快速开始

1. 复制并编辑主机配置：

```bash
cp hosts.example.yaml hosts.yaml
```

2. 确保目标主机指纹已写入 `~/.ssh/known_hosts`（例如 `ssh-keyscan -H <host> >> ~/.ssh/known_hosts`）。

### 方式一：stdio 模式（本地 MCP 客户端）

```bash
./ssh-mcp --config ./hosts.yaml --transport stdio
```

MCP 客户端配置示例（如 Claude Desktop / Cursor）：

```json
{
  "mcpServers": {
    "ssh-mcp": {
      "command": "/usr/local/bin/ssh-mcp",
      "args": ["--config", "/etc/ssh-mcp/hosts.yaml", "--transport", "stdio"]
    }
  }
}
```

### 方式二：Streamable HTTP 模式 + `cloudflared` Tunnel

本地仅监听回环地址并启用 Bearer Token 鉴权与独立审计日志：

```bash
export SSH_MCP_AUTH_TOKEN="$(openssl rand -hex 32)"

./ssh-mcp \
  --config ./hosts.yaml \
  --transport http \
  --listen 127.0.0.1:8080 \
  --stateless \
  --disable-localhost-protection \
  --audit-log /var/log/ssh-mcp-audit.jsonl
```

> 说明：官方 Go MCP SDK 默认开启 localhost DNS Rebinding 保护，会拒绝 `127.0.0.1` 收到非 `localhost` `Host` 头的请求。使用 `cloudflared` 转发公网域名时，请开启 `--disable-localhost-protection`（或在 `cloudflared` ingress 中设置 `httpHostHeader: localhost`），并务必启用 `--auth-token`（或配合 Cloudflare Access）。

`cloudflared` 配置示例（`~/.cloudflared/config.yml`）：

```yaml
tunnel: <YOUR-TUNNEL-ID>
credentials-file: /etc/cloudflared/<YOUR-TUNNEL-ID>.json

ingress:
  - hostname: ssh-mcp.example.com
    service: http://127.0.0.1:8080
    originRequest:
      httpHostHeader: localhost
  - service: http_status:404
```

启动 Tunnel：

```bash
cloudflared tunnel run <YOUR-TUNNEL-NAME>
```

远程 MCP 客户端连接地址为 `https://ssh-mcp.example.com/mcp`，请求头携带：

```http
Authorization: Bearer <SSH_MCP_AUTH_TOKEN>
```

## 常用 CLI 参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--config` | `SSH_MCP_CONFIG` | `hosts.yaml` | YAML 配置文件路径 |
| `--transport` | `SSH_MCP_TRANSPORT` | `stdio` | 传输层：`stdio` 或 `http` |
| `--listen` | `SSH_MCP_LISTEN` | `127.0.0.1:8080` | HTTP 监听地址 |
| `--auth-token` | `SSH_MCP_AUTH_TOKEN` | 空（不鉴权） | HTTP 静态 Bearer Token |
| `--oauth` | `SSH_MCP_OAUTH` | `false` | 启用内置 MCP OAuth 2.1（RFC 9728/8414/7591 + PKCE），兼容 Gemini / Claude 等连接器 |
| `--oauth-password` | `SSH_MCP_OAUTH_PASSWORD` | 回退 `auth-token` | OAuth 授权确认页管理员口令 |
| `--oauth-signing-secret` | `SSH_MCP_OAUTH_SIGNING_SECRET` | 从口令 scrypt 派生 | 可选独立 OAuth 令牌签名密钥 |
| `--oauth-state-file` | `SSH_MCP_OAUTH_STATE_FILE` | 空（仅内存） | 可选 `0600` 状态文件，持久化动态客户端与 Refresh Token 轮换状态 |
| `--oauth-refresh-leeway` | `SSH_MCP_OAUTH_REFRESH_LEEWAY` | `3m` | Refresh Token 轮换宽限期，允许紧邻上一代令牌在窗口内幂等重放（设为 `0s` 关闭） |
| `--oauth-disable-dcr` | `SSH_MCP_OAUTH_DISABLE_DCR` | `false` | 禁用公开的动态客户端注册（`/oauth/register`） |
| `--public-url` | `SSH_MCP_PUBLIC_URL` | 按请求 `Host` 推导 | OAuth 元数据对外展示的公网基址（生产反代下强烈建议配置） |
| `--trust-proxy-headers` | `SSH_MCP_TRUST_PROXY_HEADERS` | `false` | 信任反代传入的 `X-Forwarded-*` / `CF-*` 头（未配 `--public-url` 时用于反代） |
| `--oauth-client-id` | `SSH_MCP_OAUTH_CLIENT_ID` | 空（仅 DCR） | 可选预注册 OAuth Client ID |
| `--oauth-client-secret` | `SSH_MCP_OAUTH_CLIENT_SECRET` | 空 | 可选预注册 OAuth Client Secret |
| `--oauth-redirect-uris` | `SSH_MCP_OAUTH_REDIRECT_URIS` | 空 | 预注册客户端允许的回调 URI（逗号分隔，配了 `--oauth-client-id` 时必填） |
| `--audit-log` | `SSH_MCP_AUDIT_LOG` | 空（输出到 `stderr`） | JSON 审计日志文件路径 |
| `--web` | `SSH_MCP_WEB` | `false` | 启用内嵌 Web 管理控制台（挂载在 `/`，API 在 `/api/*`） |
| `--web-password` | `SSH_MCP_WEB_PASSWORD` | 回退 `oauth-password`/`auth-token` | Web 控制台管理员登录口令 |
| `--stateless` | `SSH_MCP_STATELESS` | `false` | Streamable HTTP 无状态模式 |
| `--disable-localhost-protection` | `SSH_MCP_DISABLE_LOCALHOST_PROTECTION` | `false` | 允许回环监听接收反向代理的外部 `Host` 头 |
