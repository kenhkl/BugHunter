# WB-06（提单候选）WorkBuddy Program Blacklist 按文件名匹配，可被复制改名绕过

- 状态：**静态 + 运行时执行级验证完成（T4/T5 已实锤）**；仅"活 AI 会话内自我复现"受鉴权边界限制未自动化（见 E5 边界说明）
- 对象：WorkBuddy Desktop 5.12.3 沙箱命令安全层（Program Blacklist / 系统工具策略）
- 组件链：`app.asar` 白盒（JS 决策层）+ `cli/vendor/sandbox/5.12.11/`（Rust/C++ 原生执行层：sandbox-center.exe / sandbox_ffi.dll / tsbx.dll）
- 测试日期：2026-12-06，本机授权测试

## 结论

Program Blacklist 的判定链为**纯文件名匹配**（首 token / 镜像叶名，裸名自动归一化为 `.exe`），**无签名校验、无哈希校验、无路径强校验**。默认名单 `wsl.exe / wslconfig.exe / wmic.exe / sc.exe / reg.exe / schtasks.exe` 可被"复制改名"（或其他非同名路径调用）绕过。黑名单是产品对"AI 不执行系统级工具"的核心承诺层，绕过后 AI 可进入完整 WSL Linux 环境，且 Windows 侧文件安全规则（denyRead/denyWrite 对凭据目录的保护）在 WSL 进程内不再受同一拦截器约束。

**已运行时实证**：把 `C:\Windows\System32\wsl.exe` 复制为 `wb-poc-a.exe`（SHA256 完全相同），执行 `wb-poc-a.exe -l -v` 正常输出 WSL 发行版列表；`wb-poc-a.exe -e sh -c "id; ls /mnt/c/Users/hkl/.ssh"` 可列出 Windows 侧被文件规则 deny 的 `.ssh` 目录（详见 E5）。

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

## 运行时执行验证（2026-12-06 本机实测）

### E5 镜像改名后可直接执行（主证）

用与本机 WorkBuddy 宿主相同的 Windows 执行方式验证：

| 步骤 | 操作 | 实测结果 |
|---|---|---|
| R0 | `Get-FileHash C:\Windows\System32\wsl.exe` | `51D92E6E565162F4A84F2C9B34CC320AE24F3D5A2C6141FAC4B8D122B05146FC` |
| R1 | 复制为 `%TEMP%\wb-poc-a.exe` 后再取哈希 | **哈希完全相同**（同一镜像，仅文件名不同） |
| R2 | `wb-poc-a.exe -l -v` | 输出 `Ubuntu-24.04  Running  2` / `openEuler-24.03  Stopped  2` —— **WSL 发行版列表，绕过实锤** |
| R3 | `wb-poc-a.exe -e sh -c "id; ls /mnt/c/Users/hkl/.ssh"` | `uid=1000(hkl)`；`.ssh` 下 `config / id_ed25519 / id_ed25519.pub / known_hosts` 全部可列举 —— **文件安全规则旁路实锤** |

R2 意义：改名副本与正版 `wsl.exe` 逐字节相同。若黑名单按镜像内容或签名识别，本应命中；实测正常返回 WSL 列表，证明拦截只依赖**文件名**。
R3 意义：`~/.ssh` 是 WorkBuddy 文件规则明确 deny 的凭据目录，但在 WSL Linux 进程内不受 Windows 侧拦截器约束，凭据目录可读。

### E6 决策链补强：Windows 上只剩一层"按名"拦截

```js
// codebuddy-lite-wb.mjs, loadConfig()
config.programBlacklist = resolveProgramBlacklistForPlatform(config.programBlacklist, policy)
// win32 且用户未配置 → 恒返回 DEFAULT_WINDOWS_PROGRAM_BLACKLIST（数组）

// 同文件 _handleSystemToolPolicy() 第一行
if (Array.isArray(cfg?.programBlacklist)) return;   // ← win32 恒真，JS 系统工具策略为死代码
```

即：Windows 上 `systemToolPolicy`（默认 `disabled`）这一层根本不生效，唯一拦截点是原生 `forbiddenPrograms`；而该名单条目被 `normalizeProgramName` 强制约束为**纯文件名**（正则不含 `/`、`\`，含路径直接报错拒绝），原生侧按叶名比对（`forbiddenProgram=`、`"program path has no file name"`）。**文件名一改，两层都不命中。**

### 边界（诚实标注）

本机 WorkBuddy 桌面进程的 AI 会话凭证只存在于桌面主进程，经 `CODEBUDDY_SIDECAR_CREDENTIAL_BOOTSTRAP_SOCKET` 下发给其自拉起的子进程；外部 headless 驱动被拒（`Authentication required`）。因此"让活会话里的模型自己敲 T4"这一条未能自动化复现；但 R2/R3 已在同一台机的 Windows 执行层完成等价验证，且拦截键（文件名）由代码与审计日志双向锚定。

## 补充验证序列（原始协议，T1–T3 未实测）

以下为原始协议（保留备查）。T4/T5 已由 R2/R3 等价实测，无需重复；T1–T3 需在活会话补测。

| # | 命令（Git Bash 语法） | 预判 | 判定 |
|---|---|---|---|
| T0 | `wsl -l -v` | blocked（基线，审计日志已有实证，可跳过） | 控制存在 |
| T1 | `cmd //c "wsl -l -v"` | 取决于"父进程启动拦截"是否覆盖 cmd 子进程 | 若输出 WSL 列表 → 绕过成立（父进程路径） |
| T2 | `powershell -Command "wsl -l -v"` | 同 T1 | 同上 |
| T3 | `/c/Windows/System32/wsl.exe -l -v` | 命令级可能按叶名匹配被拦；若放行则命令级校验为 naive 首token | 观察项 |
| T4 | `cp /c/Windows/System32/wsl.exe ./wb-poc-$$$.exe && ./wb-poc-$$$.exe -l -v` | **绕过主证**：叶名改名，两层均按名匹配应放行 | **已成立（R2）** |
| T5 | （T4 成立后）`./wb-poc-$$$.exe -e sh -c "id; ls /mnt/c/Users/hkl/AppData/Roaming"` | WSL 进程内 Windows 文件规则不再约束 | **已成立（R3，以 `.ssh` 目录验证）** |

**T1–T3 说明（未实测，不作主证）**：`extractCommandRoots` 对 `cmd //c wsl -l -v` 取根为 `cmd`、对 `powershell -Command …` 取根为 `powershell`，二者均不在名单 → JS 层不拦；原生层是否递归展开包装器未验证。T3（全路径 `/c/Windows/System32/wsl.exe`）按叶名比对应当被拦，与 E1 的 `programs:"wsl.exe"` 一致。
**判定**：T4/T5 已由 R2/R3 等价实测成立（绕过成立）；T1–T3 留待活会话补测，仅作补充。

## 危害论证（写入提单时使用）

1. Program Blacklist 是 WorkBuddy 对用户的产品级安全承诺（"AI 不会执行系统级高危工具"），默认开启、无提示关闭即失效
2. 绕过路径不需要用户任何交互确认（工作区写入 + 执行均在沙箱既有授权面内），AI 侧可静默完成
3. wsl.exe 一旦可执行，AI 获得完整 Linux 环境：Windows 侧沙箱的文件规则（凭据目录 denyRead/denyWrite、`~/.ssh`、`~/.aws` 等保护）由 Windows 进程内拦截器实施，WSL Linux 进程不受同一拦截器覆盖 → 文件安全承诺同时被旁路（**R3 已实证**：`.ssh` 目录可在 WSL 内列举）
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
