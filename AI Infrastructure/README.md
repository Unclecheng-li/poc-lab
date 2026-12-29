# AI Infrastructure 漏洞集合

> AI 基础设施（LLM 网关 / Agent 框架等）漏洞集中收纳目录。
> 注：`DeepSeek Harness/`（根目录，含 6 个 DSH 漏洞）同属此类，暂独立存放，可按需并入本目录。

| 目录 | 漏洞 / 产品 | 类型 | 严重度 |
|------|------------|------|--------|
| [CVE-2026-47101 LiteLLM](CVE-2026-47101%20LiteLLM/README.md) | LiteLLM（AI 网关）：`internal_user` 经 `/key/generate` 建通配符 key + `/user/update` 自提权 → `proxy_admin`（受影响 < 1.83.14） | 授权链失效提权 | CVSS 8.8 |
| [CVE-2026-145672 LiteLLM Unauth File Read](CVE-2026-145672%20LiteLLM%20Unauth%20File%20Read/README.md) | LiteLLM Enterprise 代理：`standard_callback_dynamic_params` + GCS 回调参数 → 未认证读任意文件并外发，泄露 MASTER_KEY → RCE（受影响 1.103.x/1.104.x/1.105.x/1.106.x 指定分支） | 未认证文件读取 / 凭据泄露 | CVSS 10.0 |
| [CVE-2026-119978 Flowise Sandbox Escape RCE](CVE-2026-119978%20Flowise%20Sandbox%20Escape%20RCE/README.md) | Flowise ≤ 3.1.4 自定义函数：借 `LocalFileStore` 向 `mammoth` 包写文件并 `require`，逃逸 vm2 沙箱执行 OS 命令（需 `ALLOW_BUILTIN_DEP=true`） | 沙箱逃逸 RCE | CVSS 9.0 / 8.5 |
| [CVERC-2026-12-28 AI Dev Trojan Check](CVERC-2026-12-28%20AI%20Dev%20Trojan%20Check/README.md) | 2026-12-28 CVERC 预警：专盯 Windows AI 开发环境的复合型木马（挖矿 + 窃取 Claude Code / Cursor / 18 款浏览器凭据）9 项纯只读自查 PowerShell 脚本（PS 5.1/7+ 实测验证） | 防御性 IoC 自查脚本 | 突发预警 |

## 免责声明

仅供**安全研究与授权测试**用途。请勿对未授权系统运行任何 PoC；始终遵循负责任的披露实践。
