# CloudPanel · 云服务器管理面板（v0.3.0 · 站点管理版）

一个轻量级云服务器管理面板：**Go Agent + Go Server + gRPC(mTLS) + React**，个人/小团队自用定位。

> v0.3.0 新增：登录鉴权、站点管理（Agent 自动发现 + 人工纳管、健康探针 + 证书倒计时 + 站点告警、启停/配置、上传部署 + 一键回滚）。设计详见 `docs/站点管理设计.md`。

## 当前部署状态（实机已跑通）

| 项 | 值 |
|---|---|
| 面板地址 | **http://154.89.153.169:8080** |
| 服务端 | 云服务器 Debian 12（systemd 托管 `cloudpanel-server`） |
| Agent | 同机自监控（systemd 托管 `cloudpanel-agent`） |
| Host ID | `host-154-89-153-169` |
| gRPC(mTLS) | `0.0.0.0:9090`（Agent 主动外连，目标机零入站端口要求） |
| 数据库 | `/opt/cloudpanel/data/cloudpanel.db`（SQLite） |
| 登录密码 | 部署时通过 systemd 启动参数 `-password` 设置（**不入库**，请自行保管；改密码需同步改 service 并 restart） |

> 访问面板需要云服务器安全组放行 **8080** 端口（实测已放行）。v0.3 起**必须先登录**（密码 Cookie，会话 7 天）。未登录访问 API 返回 401、页面跳转 `/login`。

## 已实现功能

1. **资源监控**：Agent 用 gopsutil 每 5s 采集 CPU/内存/磁盘/网络，gRPC 双向流上报；SQLite 入库 + 前端自绘 SVG 实时曲线（WebSocket 推送），15 天数据保留。
2. **服务与进程管理**：通过 systemd D-Bus 等价的 `systemctl` 列出/启停/重启服务、查看进程列表，全量审计日志。
3. **文件管理器**：在线浏览/读取/编辑白名单目录文件，支持目录导航与文件复制；**路径白名单 + 敏感文件黑名单双重防护**（`/etc/shadow`、SSH 私钥、`.env`、CA 私钥等均拒绝）。
4. **告警中心**：可视化配置规则（指标/阈值/持续时长/通道），持续越界触发，5 分钟冷却，Webhook 推送（企微/钉钉/飞书/邮件），告警记录留存。
5. **站点管理（v0.3）**：Agent 自动发现四类站点（Nginx/systemd/Docker/传统栈）→ 发现候选人工纳管（未纳管只读、禁止写操作）；每 60s 健康探针（HTTP 状态 + 响应耗时 + HTTPS 证书倒计时）；站点告警（不可用/超时/证书过期 + 恢复通知）；纳管站点的启停/重载、配置在线编辑（写前自动备份）、上传文件部署 + 一键回滚。
6. **安全**：自建 CA + mTLS 双向认证，证书 CN 即主机身份；Agent 上报的 host_id 必须与证书 CN 一致，防止节点冒充；TLS 1.3；**登录鉴权**（单密码 + HttpOnly Cookie 会话，保护 REST/WS/首页）。

## 界面交互（v0.2 手帐贴纸版）

- **主题**：淡奶油纸张底 + 纸纤维噪点纹理 + 奶油白贴纸卡片（浮起阴影/微旋转/和纸胶带）+ 陶土/砖红/沙金/柔绿柔和点缀 + 手写楷体标题，去黄处理更清爽。
- **图标**：全站统一 SVG 自绘图标（`src/Icons.tsx`），灰墨主体 + 少量主题点缀色，圆润可爱风，无 emoji。
- **移动端自适应**：<900px 自动切换为顶部品牌条 + 底部四标签导航，卡片单/双列自适应，表格可横向滚动，无横向溢出（已用 390px 真实视口验证）。
- **两级视图**：首页只保留服务器卡片列表；点击某台服务器才进入它的详情页，详情页内用「总览监控 / 服务进程 / 文件管理 / 告警中心」四个标签切换配置。
- **全局服务器跟随**：进入详情页后四个标签共享同一台服务器，无需逐页选择；侧栏/手机顶部都有「返回服务器列表」，HostBar 显示当前服务器，选择持久化到 localStorage。

## 静态资源与缓存（重要）

- **缓存策略**：带 hash 的 `/assets/*` 设 `Cache-Control: max-age=31536000, immutable`；`index.html` 设 `no-cache, no-store, must-revalidate`，避免用户缓存到引用旧资源的旧 HTML。
- **404 兜底修复**：缺失的静态资源（如旧 hash 的 JS）返回 404，不再回退 `index.html`——否则浏览器会把 HTML 当 JS 解析导致白屏（曾引发移动端白屏）。
- **加载占位**：JS 下载期间显示「正在翻开手帐…」，慢网下不再纯白屏。
- **体积优化**：自绘 SVG 折线图替代 ECharts（首屏 JS 从 1.2MB→161KB），四个详情页按需懒加载。
- **预压缩（关键）**：构建时由 `scripts/precompress.mjs` 生成 `.gz` 文件，Server 直接发送并带准确 `Content-Length`，同时支持 GET/HEAD。**不要改回运行时 gzip 中间件**——它对较大 JS 的 chunked 输出曾在部分链路上导致 JS 卡住数分钟（白屏/一直加载）。改用预压缩后，实测同一链路该阶段从 ~114s 降到 ~0.4s。
- **服务端首屏直出（SSR-lite）**：`server/ssr.go` 在返回 `/` 时直接从 SQLite 读取主机与最新指标，把服务器卡片烘进 HTML，并内嵌 `window.__BOOT__`。浏览器一次请求即可见首屏内容（实测 0.2s），不必等 JS 下载 + 两次 API 往返；JS 后台加载后 React 复用内嵌数据并平滑接管（无重复、无空白闪）。
- **缓存收益**：带 hash 资源 immutable 长缓存，同一浏览器二次加载实测 0.2s（首屏仅 HTML+API 走网络）。
- **部署注意**：更新前端后务必刷新浏览器缓存（Ctrl/Cmd+Shift+R）；html 已设不缓存，正常刷新即可拿新版本。

## 目录结构

```
cloudpanel/
├── proto/agent.proto        # gRPC 双向流协议定义
├── gen/agentv1/             # protoc 生成的 Go 代码
├── agent/                   # Agent：采集器、命令执行器、主程序
├── server/                  # Server：gRPC接入、SQLite存储、REST/WS API、告警引擎
├── web/                     # React + TS 前端（自绘 SVG 图表，dist/ 为构建产物）
├── scripts/                 # gen-certs.sh / sign-agent.sh 证书签发
├── certs/                   # 本地测试证书（ca.key/server.key 为私钥，注意保管）
├── bin/                     # 交叉编译的 linux/amd64 二进制
├── screenshots/             # 实机面板截图
└── README.md
```

## 本地开发

```bash
# 1. 改协议后重新生成（需 protoc + protoc-gen-go + protoc-gen-go-grpc）
protoc -I proto --go_out=. --go_opt=module=cloudpanel \
  --go-grpc_out=. --go-grpc_opt=module=cloudpanel proto/agent.proto

# 2. 生成证书（把 IP 换成你的 Server IP）
cd scripts && ./gen-certs.sh 154.89.153.169 && ./sign-agent.sh <host_id>

# 3. 编译（CGO_ENABLED=0 出纯静态单文件）
go mod tidy
CGO_ENABLED=0 go build -o bin/cloudpanel-server ./server
CGO_ENABLED=0 go build -o bin/cloudpanel-agent ./agent

# 4. 前端
cd web && npm install && npm run build   # 产物在 web/dist

# 5. 本地跑（参考 smoke 测试的启动参数）
./bin/cloudpanel-server -grpc 127.0.0.1:9090 -http 127.0.0.1:8080 \
  -cert certs/server.crt -key certs/server.key -ca certs/ca.crt \
  -db data/test.db -web web/dist
./bin/cloudpanel-agent -server 127.0.0.1:9090 -host-id <host_id> \
  -cert certs/agents/<host_id>/agent.crt -key certs/agents/<host_id>/agent.key \
  -ca certs/agents/<host_id>/ca.crt
```

## 实机运维（已部署在 154.89.153.169）

```bash
# 服务管理
systemctl status cloudpanel-server cloudpanel-agent
systemctl restart cloudpanel-server

# 日志
tail -f /opt/cloudpanel/logs/server.log
tail -f /opt/cloudpanel/logs/agent.log

# 新增一台被管理主机：签发证书 → 上传 agent 二进制+证书 → 装成 systemd 服务
./scripts/sign-agent.sh <新host_id>
```

## 迭代建议（下一版）

- Web SSH（浏览器终端）—— 注意安全面大，需先加固鉴权
- 站点自动发现的准确率提升（自定义路径配置、compose file 解析）
- 指标存储从 SQLite 换成 VictoriaMetrics（更大机群、更长留存）
- 多用户/RBAC（当前为单密码登录，自用足够）

## 安全提醒

- v0.3 起已有单密码登录鉴权，但该密码写在 systemd 启动参数里（`ps aux` 可见），自用可接受。要更严格请改用环境变量文件 + 文件权限控制。
- 站点管理引入远程写能力。上传部署限制在站点根目录白名单内、单文件 2MB、写前自动备份；配置编辑复用 `safePath` 黑名单。**未纳管的站点禁止一切写操作**。
- 公网部署仍建议配合防火墙限制来源 IP，或反向代理 + HTTPS。
- `certs/ca.key`、`server.key`、各 `agent.key` 是私钥，请勿外泄。
