# CVERC-2026-12-28 · 针对 Windows AI 开发环境的复合型木马只读自查脚本

> **属性**：纯只读应急排查脚本（Detection / IoC Hunter），非漏洞利用 PoC。  
> **来源区分**：严格区分「国家计算机病毒应急处理中心（CVERC）2026-12-28 官方通报原文」与「公开样本分析报道（`mlq.ai`、`net.coffee`、`blocktempo.com` 等）披露的 IoC」。完整官方样本哈希与最新特征请以国家计算机病毒协同分析平台（`https://virus.cverc.org.cn`）附件 1 为准。

---

## 快速使用（Windows PowerShell 5.1 / 7+）

1. 右键开始菜单 → 打开 **终端（管理员）** 或 **PowerShell（管理员）**（普通权限也可运行，仅第 6 项 Defender 排除路径需要管理员权限）。
2. 执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\check_ai_dev_trojan.ps1
```

可选参数：

| 参数 | 用途 |
|---|---|
| `-ExtraScanDir <路径>` | 同步只读扫描额外目录（如可疑下载目录 / 离线镜像） |
| `-JsonOut <文件路径>` | 导出脱敏 JSON 巡检报告 |
| `-Pause` | 运行结束后等待按回车退出 |

---

## 安全承诺

- **100% 只读**：不修改任何系统设置、注册表、证书、计划任务或防火墙规则，不删除任何文件，不发起任何外网请求。
- **绝不读取凭据内容**：第 9 项仅使用 `Test-Path` 检查 `%USERPROFILE%\.claude\.credentials.json` 与 `%APPDATA%\Cursor\User\globalStorage\state.vscdb` 是否存在，绝不打开或读取文件内容。
- **脱敏输出**：控制台输出中会对 C2 域名做防误点脱敏（如 `2-shared-ai[.]com`）。

---

## 9 项检测覆盖明细

| # | 检查项 | 依据来源与主要特征 |
|---|---|---|
| 1 | 可疑进程、矿工组件与改名变体 | `NtSvcF753`、`RuntimeBroker6A2D`、`WindowsHostService`；7 款矿工同名进程（`lolMiner` / `SRBMiner-MULTI` / `GMiner` / `BzMiner` / `miniZ` / `KRig` / `PeakMiner`）；PE `OriginalFilename=WindowsHostService.exe` 或 `FileVersion=1.2.875` 的改名变体；并提示正在运行的 `InstallUtil` / `MSBuild` / `RegAsm`（仅提示不误报） |
| 2 | 缓存目录、落地文件与伪造证书文件 | `%LOCALAPPDATA%\Microsoft\Windows\Caches\1C212048`、`%TEMP%` / `%LOCALAPPDATA%` / `%APPDATA%` 下特征 exe、`ClrBase*.exe` 与 `csroot_*.cer`（命中时自动计算 `SHA256`） |
| 3 | 可疑计划任务 | 兼容带空格与不带空格双变体：`Windows Update Monitor` / `WindowsUpdate Monitor`、`Windows Update Background Worker` / `WindowsUpdate Background Worker`、`Windows Update Health Handler` / `WindowsUpdate Health Handler`、`System Security Initialization`；同时核查任务 Action 是否含强特征关键字 |
| 4 | 启动项与注册表 Run / RunOnce | 只读检查 `HKCU` / `HKLM`（含 `WOW6432Node`）的 `Run` / `RunOnce` 及用户/公共 `Startup` 文件夹 |
| 5 | 受信任根证书存储 | 只读扫描 `Cert:\LocalMachine\Root` 与 `Cert:\CurrentUser\Root`，重点检测 `OU=WUBE40` 或自签名仿冒 `NVIDIA Corporation` 的根证书 |
| 6 | Windows Defender 排除路径 | 检查是否出现全盘级排除（如 `C:\`）或特征目录排除（需管理员权限） |
| 7 | UAC 用户账户控制级别 | 只读检查 `EnableLUA`、`ConsentPromptBehaviorAdmin`、`PromptOnSecureDesktop` 是否被降到关闭或“从不通知” |
| 8 | 本机 DNS 缓存与活跃连接 | 只读检查 `Get-DnsClientCache` 是否命中 `2-shared-ai[.]com`、`*2-ai-*.giize[.]com`（并提示 `giize[.]com` 动态域名），以及上述可疑进程是否存在活跃 TCP 外联 |
| 9 | 目标 AI 工具凭据存在性盘点 | 仅提示 Claude Code / Cursor 默认凭据文件是否存在（绝不读内容），方便命中异常时快速吊销 |

---

## 实测验证记录（2026-12-29，Windows PowerShell 5.1）

1. **AST 语法解析**：`ParseErrors: 0`（文件为 UTF-8 with BOM 编码，确保 PS 5.1 下中文输出零乱码）。
2. **真机只读实跑**：`exit 0`，全部 9 项顺利执行、零误报、零系统改动。
3. **无害假样本沙盒阳性测试**（`-ExtraScanDir` 指向临时空目录，内含假文本文件并测完立即删除）：**4 / 4 命中**（`ClrBase999.exe`、`csroot_fake_test.cer`、`NtSvcF753.exe`、`1C212048\` 目录），并正常计算 SHA256；无关文件 `legit_readme.txt` 零误报。
4. **正则正负用例单测**：**14 / 14 通过**（覆盖有无空格计划任务名、C2 主域/子域/`giize` 规则、合法域名不误报、`OU=WUBE40`、全盘排除 `C:\` vs 普通项目路径、注册表 `Run` 键）。

---

## 命中异常后的应急顺序

1. **先断网隔离**，阻断继续外传数据；
2. **换另一台干净设备**，远端吊销并重置 Claude Code / Anthropic、Cursor、API Key、代码托管平台及浏览器重要账号会话（切勿只在中毒机上改密码）；
3. 核对官方附件 1 完整特征后清理，重要开发机建议备份纯代码并重装系统。

## 参考资料

- 国家计算机病毒协同分析平台：`https://virus.cverc.org.cn`
- 公开技术分析：`mlq.ai`（2026-12-28 报告）、`net.coffee`、`blocktempo.com`（完整细节以官方附件 1 为准）

## 免责声明

本脚本仅用于**个人与授权设备的防御性只读自查**。未命中已知公开特征不代表绝对安全，请结合官方最新通报、系统日志与杀毒软件综合判断。
