# TSRC 提单材料：WorkBuddy Desktop 本地探测接口未鉴权指纹暴露与 CORS 通配（WB-01）

> 提交渠道：security.tencent.com/index.php/report/add（PC 客户端 / 大模型产品方向）
> 附件要求：截图不能外链；附件转 PDF（<10MB）或 ZIP（<100MB）
> 红线：未经腾讯授权不得公开漏洞细节

## 一、漏洞标题

WorkBuddy Desktop 本地探测服务未鉴权返回应用指纹，且响应 Access-Control-Allow-Origin: * 导致任意网页可跨源精确指纹已安装用户

## 二、基本信息

- 漏洞URL：http://127.0.0.1:18488/workbuddy/probe
- 漏洞类型：PC客户端漏洞 / 信息泄漏（信息泄露 / CORS 配置不当，CWE-200 / CWE-942）
- APP名称：腾讯 WorkBuddy Desktop
- APP版本：5.12.3
- APP描述：腾讯出品的 AI 编程助手桌面客户端（Electron 应用）
- 危害等级：低危
- 补充：5.9.3 与 5.12.3 均实测复现；攻击前提为受害者安装并运行 WorkBuddy 且浏览器访问攻击者可控网页；白盒定位 `main/main-bootstrap.js` `LocalProbeServer`（默认端口 LOCAL_PROBE_DEFAULT_PORTS=[18488,18489,18490]，startup 平台步骤常驻启动）

## 三、漏洞描述

WorkBuddy 安装后会在本机回环地址常驻一个 LocalProbeServer（默认 `127.0.0.1:18488`，备用 18489/18490）。其 `GET /workbuddy/probe` 接口：

1. **无任何鉴权**：无需 token/会话即返回 200，响应体包含应用名、精确版本、操作系统平台；
2. **CORS 通配**：响应头 `Access-Control-Allow-Origin: *`，任意网页可跨源读取该响应。

两者组合的后果：用户浏览任意攻击者网页时，网页内的 JavaScript 可静默探测
`http://127.0.0.1:18488/workbuddy/probe` 并读取返回，从而确认“该用户安装了
WorkBuddy 且精确版本为 5.12.3”，为后续针对性攻击（版本匹配的漏洞利用、钓鱼
定向等）提供侦察信息。

缓解因素（如实说明）：新版 Chrome 的 Private Network Access preflight 会拦截
公网页面到 localhost 的部分读取（该服务未返回 `Access-Control-Allow-Private-Network:
true`）；Firefox 及未强制 PNA 的环境可完整读取。

## 四、复现步骤（已人工验证）

**步骤 1：无鉴权指纹（命令行）**

```
curl -i http://127.0.0.1:18488/workbuddy/probe
```

响应（实测原文）：

```
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, OPTIONS
Access-Control-Max-Age: 600
Content-Type: application/json; charset=utf-8

{"ok":true,"app":"workbuddy-desktop","version":"5.12.3","platform":"win32"}
```

（截图见附件 1：workbuddy-probe-18488.jpg，浏览器直接访问的返回）

**步骤 2：模拟恶意网页跨源读取（PoC 页）**

本地 8899 端口起一个与目标完全不同源的页面，仅用浏览器原生 fetch：

```js
const resp = await fetch("http://127.0.0.1:18488/workbuddy/probe", { mode: "cors" });
const data = await resp.json();   // 跨源读取成功 = CORS 通配放行
```

结果：跨源 fetch 成功，页面读取到完整 JSON 响应体
`{"ok":true,"app":"workbuddy-desktop","version":"5.12.3","platform":"win32"}`。
（截图见附件 2：wb01-cross-origin-read-poc-final-evidence.jpg，绿色"跨源读取成功"
徽章 + 读取到的响应内容）

**步骤 3（可选）：跨源预检放行**

```
curl -i -X OPTIONS -H "Origin: https://attacker-evil.example.com" \
     -H "Access-Control-Request-Method: GET" http://127.0.0.1:18488/workbuddy/probe
```

响应 204 且 `Access-Control-Allow-Origin: *`——预检同样放行任意 Origin。

## 五、危害说明

1. **精确指纹侦察**：攻击者网页可批量探测访客是否安装 WorkBuddy 及其精确版本
   （5.12.3），构成针对性攻击（已知版本漏洞利用、社会工程定向）的前置情报；
2. **安装隐私泄露**：企业部署情况（是否安装该 AI 编程助手）本身属用户/企业
   环境信息，可被第三方网页无感知采集；
3. **组合放大风险**：该服务为常驻设计（startup 启动、端口固定且公开于源码），
   指纹探测稳定可靠，适合大规模网页挂马式探测脚本集成。

综合评估为低危（信息泄露类，无直接代码执行/数据窃取），如实说明。

## 六、修复建议

1. LocalProbeServer 收紧 CORS：移除 `Access-Control-Allow-Origin: *`，如确需
   网页探测，改为可信 Origin 白名单并校验请求来源；
2. 移除或脱敏响应中的精确版本字段（`version`），仅返回布尔存在性（如探测
   场景确需）；
3. 可选加固：端口随机化、探测路由增加随机会话 token（安装时生成，仅自家
   页面持有），并保留 Host 头校验防 DNS rebinding。

## 七、人工验证声明（TPSA26-03 要求）

本报告的初始发现由自研自动化安全测试平台（AppHunter，本地部署）辅助产出，
但**已全部人工验证**：

- 所有 PoC 均在本机真实执行的原始请求/响应（证据链 JSONL 存档，含毫秒级
  时间戳与完整响应头）；
- 跨源读取经真实浏览器（PoC 页面 fetch）复现成功并截图（附件 2）；
- 白盒定位基于 app.asar 解包源码人工审计复核（LocalProbeServer 实现逻辑）。

## 八、附件清单

1. `workbuddy-probe-18488.jpg` —— 步骤 1 浏览器直接访问截图（无鉴权 200 + 指纹 JSON）
2. `wb01-cross-origin-read-poc-final-evidence.jpg` —— 步骤 2 跨源读取成功截图

提交时按 TSRC 附件规则打包为 PDF（<10MB）。

## 九、留档索引（本地，勿提交附件外内容）

- 人工审计报告：`findings/workbuddy/审计报告.md`（WB-01~04 全量）
- 平台自动扫描证据链：`findings/workbuddy/apphunter/evidence.jsonl`（4 条原始请求-响应）
- 平台 HTML 报告：`findings/workbuddy/apphunter/apphunter-report-c0299ad4.html`
- PoC 演示页：`findings/workbuddy/poc/poc.html`（`python3 -m http.server 8899` 后访问）
