# 腾讯热门桌面应用安全测试 —— TSRC 提单清单

- 测试日期：2026-12-05
- 测试环境：本机 Windows 侧已安装应用（用户授权测试），WSL 侧被动探测（仅 GET/OPTIONS/少量无害 POST 变体）
- 方法：安装目录枚举 + 监听端口/进程交叉定位 → 二进制白盒路由提取（strings）→ 被动黑盒验证 → AppHunter 平台自动扫描闭环（任务 605f6eff）
- 测试对象（按热度）：微信 4.2.0.52、腾讯会议 3.43.21.403、腾讯视频 11.189.7537.0（QQ/TIM/企业微信/Foxmail 未安装）

## 提单状态总览

| 编号 | 应用 | 问题 | 是否建议提单 | 自评等级 |
|---|---|---|---|---|
| TV-01 | 腾讯视频 | TVK P2P 调试服务器（P2PMonitor）生产默认开启：绑定所有接口 + 无鉴权 + CORS 全通配（指纹泄露 + 无鉴权配置命令端点） | **建议提单** | 低危 |
| TV-02 | 腾讯视频 | LocalHttpsServer CORS \* + /launch 唤起端点 | 不建议（证书域名绑定有效，远程不可达） | — |
| TV-03 | 腾讯视频 | PAC 服务器绑定 0.0.0.0（LAN 暴露） | 不建议单独提（可并入 TV-01 备注或长期跟踪） | 极低 |
| WX-01 | 微信 | 回环 protobuf RPC（14013-14023 等 5 端口）无 HTTP 攻击面 | 不建议 | — |
| WM-01 | 腾讯会议 | WMExternal TLS-only 本地服务（5284） | 不建议（暂无实锤，留档跟踪） | — |

**结论：本轮唯一建议提交 TSRC 的为 TV-01**（与已获官方确认的 WorkBuddy 漏洞 106657 同一问题类，属"客户端本地服务无鉴权暴露 + 通配 CORS"）；其余为有效加固确认或留档项。

---

## TV-01（建议提单）：腾讯视频客户端 TVK P2P 调试服务器生产环境默认开启 —— 绑定所有接口、无鉴权、CORS 全通配

### 基本信息
- 应用：腾讯视频 Windows 客户端（QQLive 11.189.7537.0，2026-11 版本）
- 组件：TVK 下载引擎（TPDataTransport / DownloadProxy.dll）内置调试服务器 `tpdlproxy::Debugger`（日志品牌名 P2PMonitor），源码路径（PDB 泄露）：`src/TPDataTransport/src/downloadcore/src/DebugTool/debugger.cpp`
- 监听：`::`（所有接口，IPv4/IPv6 双栈可达），端口在固定范围内动态选择（本轮会话 50006；日志格式 "no available port in [%d, %d)"）
- 触发条件：腾讯视频客户端运行期间（含后台服务驻留时也长期存活）

### 漏洞描述
腾讯视频客户端内置的 TVK 下载引擎调试服务器（P2PMonitor）在生产构建中默认启用，监听所有网络接口（`::` 双栈），无任何鉴权，且对任意来源返回硬编码的全通配 CORS 头（`Access-Control-Allow-Origin: *` / `Access-Control-Allow-Headers: *` / `Access-Control-Allow-Methods: *`）。暴露三类面：

1. **无鉴权指纹接口 `GET /process-info`**：返回 `{"process":"QQLive.exe","pid":51160,"port":50006}` —— 精确泄露进程名、PID（可用于后续本地提权类利用的侦察）与调试服务器端口（便于攻击者直接定位动态端口）。
2. **无鉴权配置命令端点 `POST /debug-config`**：接受任意 JSON 即返回 `{"status":"ok"}`（实测 `{"command":"version"}` 及任意 command 值均返回 ok），将攻击者提交的配置命令送入 P2P 下载引擎。端点同时承载 SSE 调试流（`text/event-stream`，字段含 `debug_info`/`peer_info`/`piece_info`/`stats`/`bit_map`/`key_id`），存在被用于读取引擎内部状态（含下载任务的 peer/分片/密钥标识信息）的可能。
3. **全通配 CORS 预检**：任意网站可对两个端点发起跨源读取与配置下发（preflight 204 全放行，含 `content-type` 请求头）。

绑定所有接口 + Windows 防火墙对"腾讯视频客户端"存在入站放行规则，同网段主机可直接访问上述端点（无需浏览器）。

### 复现步骤
1. Windows 安装腾讯视频客户端并运行（版本 11.189.7537.0，登录前后均可复现，后台服务 QQLiveService.exe 驻留时同样复现）。
2. 管理员执行 `Get-NetTCPConnection -State Listen`，可见 QQLive.exe 进程监听 `::`（本轮端口 50006；客户端每次启动在固定范围内变化，可通过本漏洞第 1 步的 /process-info 或全端口段枚举获取）。
3. 无鉴权指纹：`curl -i http://127.0.0.1:50006/process-info` → `200 OK`，`Access-Control-Allow-Origin: *`，JSON 返回进程名/PID/端口。
4. 恶意网页跨源读取（Firefox 直接成功；新版 Chrome 受 Private Network Access preflight 限制，该服务未返回 `Access-Control-Allow-Private-Network: true`，会拦截公网→本机请求，见"缓解因素"）：
   ```js
   // 任意外部网页
   fetch('http://127.0.0.1:50006/process-info')
     .then(r => r.json()).then(console.log)  // {"process":"QQLive.exe","pid":51160,"port":50006}
   fetch('http://127.0.0.1:50006/debug-config', {
     method: 'POST', headers: {'Content-Type': 'application/json'},
     body: JSON.stringify({command: 'version'})
   }).then(r => r.json()).then(console.log)  // {"status":"ok"}
   ```
5. 跨源预检验证：`curl -i -X OPTIONS -H 'Origin: http://evil.example' -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: content-type' http://127.0.0.1:50006/debug-config` → `204 No Content`，`ACAO/ACAH/ACAM` 全部 `*`。
6. LAN 直达验证：同网段主机直接访问 `http://<受害者IP>:50006/process-info`（防火墙对腾讯视频存在入站放行规则）。

### 危害
- 任意网站可对腾讯视频用户做安装指纹（进程名+PID+端口），用于针对性利用前的侦察（与 TSRC 已收录的 WorkBuddy LocalProbeServer 指纹问题 106657 同类危害面）
- 任意网站/同网段主机可向 P2P 下载引擎下发无鉴权配置命令（`/debug-config` POST 恒返回 ok），可改变引擎调试行为、尝试开启 SSE 状态流读取下载任务的 peer/分片/key_id 等内部信息
- 服务绑定所有接口扩大了暴露面（LAN 内任意主机可达，无需浏览器参与）

### 缓解因素（如实说明，供官方评级参考）
- Chrome（新版）因 PNA preflight 拦截公网页面→localhost 的读取；Firefox 及未强制 PNA 的场景可完整利用
- `/process-info` 仅返回进程名/PID/端口，无直接账号信息；`/debug-config` 具体可下发的配置项集合未完全逆向（已实证任意 JSON 被 ack）
- LAN 可达性受防火墙配置影响（本机实测存在"腾讯视频客户端"入站放行规则）

### 修复建议
1. 生产构建中默认关闭该调试服务器（Debugger/P2PMonitor 仅限内部 debug 构建启用）
2. 必须保留时：仅绑定 127.0.0.1；增加一次性 token 鉴权；CORS 改为白名单 Origin；`/debug-config` 增加命令白名单与参数校验
3. 审计 `debugger.cpp` 的 HandleConfigRequest 对 JSON 的处理面（任意 JSON 即 ok 的 ack 行为应收敛）

### 证据链
- `qqlive/manual-evidence/50006-evidence.txt`：/process-info 无鉴权响应 + 两组恶意网站预检 204 全通配 + POST /debug-config {"status":"ok"}
- `qqlive/manual-evidence/pac-and-debugconfig.txt`：POST /debug-config 重试证据
- `qqlive/netstat-snapshot.txt`：`::` 绑定证明（`:: 50006 QQLive`）
- `qqlive/apphunter-605f6eff/evidence.jsonl`：AppHunter 平台自动扫描完整请求/响应证据（9 请求 3 findings，cors_wildcard conf 88%）
- `qqlive/apphunter-605f6eff/apphunter-report-605f6eff.html`：平台自动报告
- 白盒定位：`Program Files (x86)/Tencent/QQLive/11.189.7537.0/DownloadProxy.dll` strings（`tpdlproxy::Debugger::HandleOptionsRequest`、硬编码 `Access-Control-Allow-Origin: *` ×3、SSE 字段 `key_id/piece_info/peer_info`、PDB 路径 `DebugTool/debugger.cpp`）

### 截图要求说明（提单时需人工补齐）
- 按上述复现步骤 3/5/6 各截 1 张（终端 curl 200 响应、预检 204 响应、LAN 侧主机直达响应）
- 附一张 `Get-NetTCPConnection` 显示 `::` 监听的截图
- 按 TPSA26-03 附人工验证声明（本单所有步骤均已人工复现）

### TSRC 细分类型建议
"客户端软件漏洞 - 本地敏感信息泄露/未授权访问"（与 WB-01 单一致选"内部敏感接口暴露"）

---

## 留档项（不建议提单，理由如下）

### TV-02 QQLive LocalHttpsServer（127.0.0.1:5283）
- 路由 `/ping` `/prelaunch` `/launch`，OPTIONS 预检 `ACAO/ACAH: *`，`/launch` 接受 JSON `{"schema":"qqlive://sso..."}`（白盒校验：schema 必须含且以 `qqlive://sso` 开头）
- **有效防御**：该 TLS 服务使用 DigiCert 签发的正式证书（CN=ql.njmapp.com，SAN 含 ql-test.njmapp.com）→ 任意网页以 `https://127.0.0.1:5283` 连接时证书域名不匹配被浏览器拦截，DNS rebinding 同样失效；仅本地进程可调用（而本地进程本可直接启动 QQLive.exe）
- 证据：`qqlive/manual-evidence/5283-evidence.txt`
- 跟踪点：`/launch` 的 schema 前缀校验是否存在 argv 注入（若服务改用无证书 HTTP 或校验放宽，风险将升级）

### TV-03 QQLive PAC 服务器（0.0.0.0:54362）+ SOCKS5 登录代理（127.0.0.1:54363）
- 任意路径返回 PAC（`FindProxyForURL`，将 v.qq.com 等登录域指向 `SOCKS5 127.0.0.1:54363`），绑定 0.0.0.0 对 LAN 暴露
- 内容低敏感（域名列表），SOCKS5 仅回环；AppHunter 扫描 0 findings（判定正确）
- 建议：如官方对 TV-01 修复时顺带收敛 0.0.0.0 绑定

### WX-01 微信 4.2.0.52（Weixin，Chromium 内核架构）
- 回环 5 端口（14013/14016/14019/14022/14023）均为主进程 Weixin.exe 的私有二进制协议（strings 证实 `mmremoting.wxpublic.protocol` protobuf RPC 族），对 HTTP/OPTIONS 一律挂断连接，无浏览器可读面
- 无明文 HTTP 本地服务、无 CORS 面 → 本轮无可提单发现
- 留档观察项：OCR/utility 子进程以 `--no-sandbox` 运行（微信自身进程模型，需配合渲染层漏洞才有价值）；`wcprobe.dll` 属 ExtensibleSecuritySDK 无监听

### WM-01 腾讯会议 3.43.21.403（wemeetapp，Qt 6 架构）
- 唯一网络面：WMExternal.exe 的 TLS-only 服务（动态占用 5284 段），对无证书 TLS/任意 SNI 静默挂断，明文 HTTP 返回 400——白盒（WMExternal.exe strings）为 IPC 架构（tencent_meeting_service），无路由/无 CORS 实锤；WeMeetWebBroker.dll 含 CORS 字符串但无路由无监听
- 主进程无监听端口。结论：本地网络面收敛良好，无提单项

### 其他确认
- 0.0.0.0:11200/16422 为爱奇艺 QiyiService（非腾讯，超出本次范围）
- QQLiveService ::50005 / 127.0.0.1:11180/18954 为私有二进制协议（对探测一律静默挂断），暂无被动实证面
- 全程被动探测（GET/OPTIONS/无害 POST JSON 变体），未触发应用崩溃、未影响系统；曾观察到 WMExternal 辅助进程自愈重启，主应用功能正常

---

## 附：测试覆盖矩阵

| 应用 | 版本 | 监听面 | HTTP 可测面 | 工具扫描 | 结果 |
|---|---|---|---|---|---|
| 腾讯视频 QQLive | 11.189.7537.0 | 8 端口（50006/5283/5284/54362/54363/12354/11180/18954/50005） | 50006/54362/12354 | 任务 605f6eff | **3 洞（TV-01）** |
| 微信 Weixin | 4.2.0.52 | 5 回环端口（protobuf） | 无 | 未注册（非 HTTP） | 架构观察项 WX-01 |
| 腾讯会议 WeMeet | 3.43.21.403 | WMExternal TLS-only | 无明文 | 未注册 | 留档 WM-01 |
| （对照）WorkBuddy | 5.12.3 | 前轮已闭环 | 前轮已闭环 | 前轮 19604b0d | WB-01=106657 已结案 |
