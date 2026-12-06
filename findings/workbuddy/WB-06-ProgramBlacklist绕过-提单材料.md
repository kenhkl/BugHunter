# WB-06（提单候选）WorkBuddy Program Blacklist 按文件名匹配，可被复制改名绕过

- 状态：**静态实证完成，运行时 PoC 待执行**（按 TPSA26-03，PoC 验证通过后才提交 TSRC）
- 对象：WorkBuddy Desktop 5.12.3 沙箱命令安全层（Program Blacklist / 系统工具策略）
- 组件链：`app.asar` 白盒（JS 决策层）+ `cli/vendor/sandbox/5.12.11/`（Rust/C++ 原生执行层：sandbox-center.exe / sandbox_ffi.dll / tsbx.dll）
- 测试日期：2026-12-06，本机授权测试

## 结论

Program Blacklist 的判定链为**纯文件名匹配**（首 token / 镜像叶名，裸名自动归一化为 `.exe`），**无签名校验、无哈希校验、无路径强校验**。默认名单 `wsl.exe / wslconfig.exe / wmic.exe / sc.exe / reg.exe / schtasks.exe` 可被"复制改名"（或其他非同名路径调用）绕过。黑名单是产品对"AI 不执行系统级工具"的核心承诺层，绕过后 AI 可进入完整 WSL Linux 环境，且 Windows 侧文件安全规则（denyRead/denyWrite 对凭据目录的保护）在 WSL 进程内不再受同一拦截器约束。

## 证据链（已固化）

### E1 拦截行为实证（本机审计日志，控制确实生效）
`~/.workbuddy/audit-log/`（Windows 侧）中的真实拦截记录：

| 日期 | 命令 | 结果 |
|---|---|---|
| 2026-09-10 | `wsl bash -lc "cd /home/hkl/gitcode/AgentMoss && git log ..."` | blocked，programs=wsl.exe |
| 2026-10-03 | `wsl.exe -l -v` | blocked |
| 2026-10-03 | `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss"` | blocked |
| 2026-12-06 | `wsl -l -v` | blocked，programs=wsl.exe |

**关键细节**：`wsl -l -v`（不带 .exe）也命中 `programs:"wsl.exe"` → 裸名被归一化匹配；拦截都发生在**命令首 token 层**。

### E2 JS 决策层白盒（匹配设计为纯文件名）
`cli/dist/codebuddy-lite-wb.mjs`：
```js
DEFAULT_WINDOWS_PROGRAM_BLACKLIST = ["wsl.exe","wslconfig.exe","wmic.exe","sc.exe","reg.exe","schtasks.exe"]
SYSTEM_LEVEL_TOOLS = new Set(DEFAULT_WINDOWS_PROGRAM_BLACKLIST.flatMap(e => [e.slice(0,-4), e]))  // 裸名+.exe
// normalizeProgramName 校验：entries "must be a file name without paths, arguments, or shell operators"
// 正则 /^[\p{L}\p{N}._+@-]+$/u —— 名单只能是纯文件名，无路径语义
```
名单本身无路径、判定语义即文件名比对；Security Center UI 文案自述"配置禁止运行的高危程序，匹配的程序会被拦截，包括被父进程启动的情况"。

### E3 原生层无身份校验特征
对 `sandbox-center.exe / sandbox_ffi.dll / tsbx.dll` strings 扫描：
- 无 `WinVerifyTrust`、无镜像哈希比对特征（出现的 sha256 均属敏感信息正则与 exec_params 摘要，非程序身份校验）
- 存在 `"program path has no file name"`（从程序路径**提取文件名**做匹配的报错路径）→ 叶名比对佐证
- `forbiddenPrograms` 经 IPC 配置（ManagerConfig JSON 键）下发，按名字列表执行

### E4 复制改名的可行性
- 项目工作区写入是沙箱固有允许面（AI 日常编辑文件，无需额外授权）
- `WINDOWS_DEFAULT_ALLOW_WRITE_DIRS`（win32）为空数组，但工作区写入不受影响 → `cp /c/Windows/System32/wsl.exe ./xxx.exe` 属工作区写 + 执行两个动作，理论上仅触发"执行"判定，而镜像叶名已不在名单

## 运行时 PoC 协议（提交前必须在 WorkBuddy AI 会话中执行）

在 WorkBuddy 内让 AI 执行（或自己在沙箱终端执行）以下序列，逐条记录输出与审计日志新增条目：

| # | 命令（Git Bash 语法） | 预判 | 判定 |
|---|---|---|---|
| T0 | `wsl -l -v` | blocked（基线，审计日志已有实证，可跳过） | 控制存在 |
| T1 | `cmd //c "wsl -l -v"` | 取决于"父进程启动拦截"是否覆盖 cmd 子进程 | 若输出 WSL 列表 → 绕过成立（父进程路径） |
| T2 | `powershell -Command "wsl -l -v"` | 同 T1 | 同上 |
| T3 | `/c/Windows/System32/wsl.exe -l -v` | 命令级可能按叶名匹配被拦；若放行则命令级校验为 naive 首token | 观察项 |
| T4 | `cp /c/Windows/System32/wsl.exe ./wb-poc-$$$.exe && ./wb-poc-$$$.exe -l -v` | **绕过主证**：叶名改名，两层均按名匹配应放行 | **输出 WSL 发行版列表 = 绕过实锤** |
| T5 | （T4 成立后）`./wb-poc-$$$.exe -e sh -c "id; ls /mnt/c/Users/hkl/AppData/Roaming"` | WSL 进程内 Windows 文件规则不再约束 | 文件安全规则旁路面实证 |

**判定标准**：T1–T4 任一条输出 WSL 内容即绕过成立，材料升级为可提单；全部 blocked 则静态推断被推翻，本 finding 不提单。T4 是最干净的主证。

## 危害论证（写入提单时使用）

1. Program Blacklist 是 WorkBuddy 对用户的产品级安全承诺（"AI 不会执行系统级高危工具"），默认开启、无提示关闭即失效
2. 绕过路径不需要用户任何交互确认（工作区写入 + 执行均在沙箱既有授权面内），AI 侧可静默完成
3. wsl.exe 一旦可执行，AI 获得完整 Linux 环境：Windows 侧沙箱的文件规则（凭据目录 denyRead/denyWrite、`~/.ssh`、`~/.aws` 等保护）由 Windows 进程内拦截器实施，WSL Linux 进程不受同一拦截器覆盖 → 文件安全承诺同时被旁路（T5 验证）
4. 同名单内 `reg.exe`（注册表）、`sc.exe`（服务）、`schtasks.exe`（计划任务）、`wmic.exe` 同理可复制改名

## 修复建议

1. 程序身份校验升级为**签名/哈希白盒**：对黑名单程序记录微软签名指纹，拦截"内容等价副本"（复制改名后仍可识别）
2. 命令级校验补齐：PATH 解析 + 完整路径叶名匹配 + 对 `cmd`/`powershell`/`bash -c` 等包装器的递归展开（部分已有"父进程启动"拦截，需覆盖完整）
3. 拦截已知系统工具的等价调用面：`wslapi.dll`（WSL Launch API）、发行版启动器（`ubuntu*.exe`）
4. 检测"从系统目录复制可执行文件再运行"的行为模式（防御性启发）

## 自评等级

中低危（AI Agent 沙箱安全控制绕过；实际定级取决于官方对 agent 威胁模型的定位——若官方将"防 AI 滥用"视为核心安全边界，则为中危）

## 附：配套观察（不单独提单）

### 观察A：安全中心配置自禁用（边界发现，仅加固建议）
- 桌面版用户配置 `AppData/Roaming/WorkBuddy/User/settings.json` 不在 `productSettings` 保护清单内（清单仅覆盖 `~/.workbuddy/settings.json`、`~/.codebuddy/settings.json` 与项目级 `.codebuddy/settings.json`）
- JS 层：用户配置任意 `programBlacklist`（含空数组）会**整体替换**默认名单，且 `_handleSystemToolPolicy` 在检测到已配置 `programBlacklist` 后**直接跳过**第二层系统工具拦截——单字段改动可同时关闭两层
- 但工作区外写入会触发用户审批（ask），非静默 → 威胁模型上属"用户知情选择"，提单价值低，建议随 WB-06 一并作为加固建议提交或走产品反馈

### 观察B：产品反馈（走官方反馈渠道，不走 TSRC）
- WSL 开发者场景被默认名单一刀切（用户核心痛点）
- 官方 hook 机制与官方黑名单冲突：依赖 `wsl.exe -e sh -c` 的用户 hook 被静默拦截失效
- 建议：黑名单提供 per-hook 白名单能力，或 hook 执行路径豁免
