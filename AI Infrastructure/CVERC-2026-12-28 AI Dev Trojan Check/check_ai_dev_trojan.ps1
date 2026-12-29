# ==============================================================================
# AI 开发环境复合型木马（2026-12-28 CVERC 预警）只读自查脚本 v2.0
#
# 安全与只读声明：
#   1. 100% 只读：不修改任何系统设置/注册表/证书/任务，不删除文件，不联网上传。
#   2. 绝不读取 Claude Code / Cursor / 浏览器凭证文件的任何内容，仅用 Test-Path 提示存在性。
#   3. 依据官方通报（https://virus.cverc.org.cn）及公开样本分析报道（mlq.ai / net.coffee /
#      blocktempo.com 等）披露的 IoC 特征编制；未命中不代表绝对安全，完整样本哈希与特征请以
#      国家计算机病毒协同分析平台官方附件 1 为准。
#
# 建议用法（Windows PowerShell 5.1 / 7+ 通用）：
#   右键开始菜单 -> 终端(管理员) / PowerShell(管理员) -> 执行：
#     powershell -ExecutionPolicy Bypass -File .\check_ai_dev_trojan.ps1
# ==============================================================================

[CmdletBinding()]
param(
    # 可选：额外指定需要一并排查的只读目录（例如可疑下载文件夹或离线镜像目录）
    [string]$ExtraScanDir = "",
    # 可选：将脱敏排查摘要导出为 JSON 文件，便于留档或内网巡检
    [string]$JsonOut = "",
    # 运行结束是否等待回车（双击/bat 启动时友好；脚本/自动化调用可不加）
    [switch]$Pause
)

$ErrorActionPreference = 'SilentlyContinue'
$script:findings = New-Object System.Collections.Generic.List[object]
$script:infos    = New-Object System.Collections.Generic.List[object]
$script:hitCount = 0

function Add-Finding {
    param([string]$Category, [string]$Detail, [string]$Severity = 'HIGH')
    $script:findings.Add([pscustomobject]@{
        Severity = $Severity
        Category = $Category
        Detail   = $Detail
    })
    if ($Severity -eq 'HIGH') { $script:hitCount++ }
}

function Add-Info {
    param([string]$Category, [string]$Detail)
    $script:infos.Add([pscustomobject]@{
        Category = $Category
        Detail   = $Detail
    })
}

function Format-DefangedDomain {
    param([string]$Domain)
    if ([string]::IsNullOrWhiteSpace($Domain)) { return $Domain }
    return ($Domain -replace '\.', '[.]')
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p  = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# 公开披露的特征常量（集中定义，方便核验与审计）
$SuspiciousProcNames = @(
    'NtSvcF753',
    'RuntimeBroker6A2D',
    'WindowsHostService'
)
$MinerProcNames = @(
    'lolMiner',
    'SRBMiner-MULTI',
    'GMiner',
    'BzMiner',
    'miniZ',
    'KRig',
    'PeakMiner'
)
$InjectionHostNames = @('InstallUtil', 'MSBuild', 'RegAsm')

# 兼容不同公开报道中带空格与不带空格的任务名变体
$SuspiciousTaskNames = @(
    'Windows Update Monitor',
    'WindowsUpdate Monitor',
    'Windows Update Background Worker',
    'WindowsUpdate Background Worker',
    'Windows Update Health Handler',
    'WindowsUpdate Health Handler',
    'System Security Initialization'
)

# 强特征关键字（用于计划任务 Action、启动项、Run 键匹配）
$StrongKeywordRegex = '(?i)(1C212048|NtSvcF753|RuntimeBroker6A2D|WindowsHostService|csroot_)'
$C2DomainRegex      = '(?i)(^|\.)(2-shared-ai\.com|.*2-ai-.*\.giize\.com)$'
$AnyGiizeRegex      = '(?i)(^|\.)giize\.com$'

$isAdmin = Test-IsAdmin
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  AI 开发环境复合型木马 30 秒只读自查 v2.0（纯检测 / 零修改）" -ForegroundColor Cyan
Write-Host "  运行权限: $(if ($isAdmin) { '管理员（可完整检查 Defender / 系统证书 / 全部进程路径）' } else { '普通用户（部分项需管理员权限）' })" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# ------------------------------------------------------------------------------
# [1/9] 检查可疑运行进程、内嵌矿工名与伪装元数据（含改名变体）
# ------------------------------------------------------------------------------
Write-Host "[1/9] 检查可疑运行进程、矿工组件与改名伪装元数据..." -ForegroundColor Yellow
$allProcs = @()
try {
    $allProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
} catch {
    $allProcs = @()
}
$procObjects = Get-Process -ErrorAction SilentlyContinue
$hitProc = $false
$hitMiner = $false
$injectReview = @()

foreach ($p in $procObjects) {
    $pn = $p.ProcessName
    if ($SuspiciousProcNames -contains $pn) {
        $hitProc = $true
        $pth = $p.Path
        Write-Host "  [!! 高危] 发现公开特征进程: $pn (PID=$($p.Id)) $pth" -ForegroundColor Red
        Add-Finding -Category 'Process' -Detail "Matched known process: $pn (PID=$($p.Id)) Path=$pth" -Severity 'HIGH'
        continue
    }
    if ($MinerProcNames -contains $pn) {
        $hitMiner = $true
        $pth = $p.Path
        Write-Host "  [!! 警惕] 发现挖矿程序同名进程: $pn (PID=$($p.Id)) $pth" -ForegroundColor Red
        Add-Finding -Category 'MinerProcess' -Detail "Miner process name: $pn (PID=$($p.Id)) Path=$pth" -Severity 'HIGH'
        continue
    }
    # 检查改名变体（例如 ClrBase*.exe 但 PE 元数据仍保留 WindowsHostService.exe / 1.2.875）
    if ($p.Path -and ($p.Path -notmatch '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64|WinSxS)\\')) {
        $vi = $null
        try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p.Path) } catch {}
        if ($vi) {
            if (($vi.OriginalFilename -match '(?i)WindowsHostService\.exe') -or
                ($vi.FileVersion -eq '1.2.875' -and $vi.ProductName -match '(?i)Windows\s*Host')) {
                $hitProc = $true
                Write-Host "  [!! 高危] 发现改名伪装进程: $pn (OriginalFilename=$($vi.OriginalFilename), Ver=$($vi.FileVersion), PID=$($p.Id)) $($p.Path)" -ForegroundColor Red
                Add-Finding -Category 'RenamedProcess' -Detail "Renamed match: $pn OriginalFilename=$($vi.OriginalFilename) Ver=$($vi.FileVersion) Path=$($p.Path)" -Severity 'HIGH'
            }
        }
    }
    # 进程镂空常见宿主（开发构建时可能正常出现，仅作提示不误报）
    if ($InjectionHostNames -contains $pn) {
        $injectReview += "$pn (PID=$($p.Id)) Path=$($p.Path)"
    }
}
if (-not $hitProc -and -not $hitMiner) {
    Write-Host "  [OK] 未发现公开特征木马进程、挖矿同名进程或改名变体。" -ForegroundColor Green
}
if ($injectReview.Count -gt 0) {
    Write-Host "  [提示] 检测到以下合法系统/构建宿主正在运行（编译时常见，若未在编译请人工核查）：" -ForegroundColor DarkYellow
    $injectReview | ForEach-Object {
        Write-Host "    -> $_" -ForegroundColor DarkYellow
        Add-Info -Category 'InjectionHostReview' -Detail $_
    }
}

# ------------------------------------------------------------------------------
# [2/9] 检查公开披露的可疑缓存目录、落地文件与伪造证书文件
# ------------------------------------------------------------------------------
Write-Host "[2/9] 检查可疑缓存目录、可执行文件与 csroot_*.cer..." -ForegroundColor Yellow
$cacheDir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Caches\1C212048'
$scanFiles = @(
    $cacheDir,
    (Join-Path $cacheDir 'NtSvcF753.exe'),
    (Join-Path $env:TEMP 'NtSvcF753.exe'),
    (Join-Path $env:TEMP 'RuntimeBroker6A2D.exe'),
    (Join-Path $env:TEMP 'WindowsHostService.exe'),
    (Join-Path $env:LOCALAPPDATA 'NtSvcF753.exe'),
    (Join-Path $env:LOCALAPPDATA 'RuntimeBroker6A2D.exe'),
    (Join-Path $env:LOCALAPPDATA 'WindowsHostService.exe'),
    (Join-Path $env:APPDATA 'NtSvcF753.exe'),
    (Join-Path $env:APPDATA 'RuntimeBroker6A2D.exe'),
    (Join-Path $env:APPDATA 'WindowsHostService.exe')
)
$hitPath = $false
foreach ($fp in $scanFiles) {
    if ($fp -and (Test-Path -LiteralPath $fp)) {
        $hitPath = $true
        $hashStr = ""
        if (-not (Test-Path -LiteralPath $fp -PathType Container)) {
            try { $hashStr = " [SHA256=$((Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash)]" } catch {}
        }
        Write-Host "  [!! 高危] 发现可疑路径: $fp$hashStr" -ForegroundColor Red
        Add-Finding -Category 'FilePath' -Detail "$fp$hashStr" -Severity 'HIGH'
    }
}

$wildcardDirs = @($env:TEMP, (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Caches'), $env:LOCALAPPDATA, $env:APPDATA)
if ($ExtraScanDir -and (Test-Path -LiteralPath $ExtraScanDir -PathType Container)) {
    $wildcardDirs += $ExtraScanDir
    Write-Host "  [信息] 同步只读扫描额外目录: $ExtraScanDir" -ForegroundColor Cyan
}
$checkedDirs = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
foreach ($d in $wildcardDirs) {
    if (-not $d -or -not (Test-Path -LiteralPath $d -PathType Container) -or -not $checkedDirs.Add($d)) { continue }
    $matches = Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '(?i)^(NtSvcF753\.exe|RuntimeBroker6A2D\.exe|WindowsHostService\.exe|ClrBase.*\.exe|csroot_.*\.cer)$' -or
        ($ExtraScanDir -and $d -eq $ExtraScanDir -and $_.Name -match '(?i)(1C212048|NtSvcF753|RuntimeBroker6A2D|WindowsHostService|csroot_)')
    }
    foreach ($m in $matches) {
        $hitPath = $true
        $hashStr = ""
        try { $hashStr = " [SHA256=$((Get-FileHash -LiteralPath $m.FullName -Algorithm SHA256).Hash)]" } catch {}
        Write-Host "  [!! 高危] 发现可疑文件: $($m.FullName)$hashStr" -ForegroundColor Red
        Add-Finding -Category 'FilePattern' -Detail "$($m.FullName)$hashStr" -Severity 'HIGH'
    }
    # 若在额外目录里存在 1C212048 子目录也一并检测
    if ($ExtraScanDir -and $d -eq $ExtraScanDir) {
        $subHit = Join-Path $d '1C212048'
        if (Test-Path -LiteralPath $subHit) {
            $hitPath = $true
            Write-Host "  [!! 高危] 发现可疑缓存目录: $subHit" -ForegroundColor Red
            Add-Finding -Category 'FilePath' -Detail $subHit -Severity 'HIGH'
        }
    }
}
if (-not $hitPath) {
    Write-Host "  [OK] 未发现上述公开特征目录、可执行文件或 csroot_*.cer。" -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# [3/9] 检查可疑计划任务（兼容带空格/不带空格双版本及 Action 关键字）
# ------------------------------------------------------------------------------
Write-Host "[3/9] 检查可疑计划任务（含双拼写变体与执行路径）..." -ForegroundColor Yellow
$hitTask = $false
$allTasks = Get-ScheduledTask -ErrorAction SilentlyContinue
foreach ($t in $allTasks) {
    $nameHit = $SuspiciousTaskNames -contains $t.TaskName
    $actionText = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
    $actHit = $actionText -match $StrongKeywordRegex
    if ($nameHit -or $actHit) {
        $hitTask = $true
        Write-Host "  [!! 高危] 发现可疑计划任务: $($t.TaskPath)$($t.TaskName) [$($t.State)] -> $actionText" -ForegroundColor Red
        Add-Finding -Category 'ScheduledTask' -Detail "$($t.TaskPath)$($t.TaskName) [$($t.State)] -> $actionText" -Severity 'HIGH'
    }
}
if (-not $hitTask) {
    Write-Host "  [OK] 未发现公开特征计划任务。" -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# [4/9] 检查启动项与注册表 Run / RunOnce（只读）
# ------------------------------------------------------------------------------
Write-Host "[4/9] 检查注册表 Run / RunOnce 与启动文件夹..." -ForegroundColor Yellow
$hitPersist = $false
$runKeys = @(
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($rk in $runKeys) {
    if (-not (Test-Path -LiteralPath $rk)) { continue }
    $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($pr in $props.PSObject.Properties) {
        if ($pr.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
        $val = "$($pr.Value)"
        if ($pr.Name -match $StrongKeywordRegex -or $val -match $StrongKeywordRegex) {
            $hitPersist = $true
            Write-Host "  [!! 高危] 发现可疑注册表自启动: $rk [$($pr.Name)] = $val" -ForegroundColor Red
            Add-Finding -Category 'RegistryRun' -Detail "$rk [$($pr.Name)] = $val" -Severity 'HIGH'
        }
    }
}
$startupDirs = @(
    [Environment]::GetFolderPath('Startup'),
    [Environment]::GetFolderPath('CommonStartup')
)
foreach ($sd in $startupDirs) {
    if (-not $sd -or -not (Test-Path -LiteralPath $sd)) { continue }
    foreach ($f in (Get-ChildItem -LiteralPath $sd -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -match $StrongKeywordRegex) {
            $hitPersist = $true
            Write-Host "  [!! 高危] 发现可疑启动文件夹文件: $($f.FullName)" -ForegroundColor Red
            Add-Finding -Category 'StartupFile' -Detail $f.FullName -Severity 'HIGH'
        }
    }
}
if (-not $hitPersist) {
    Write-Host "  [OK] 未发现命中强特征的注册表自启动或启动文件。" -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# [5/9] 检查受信任根证书（重点查 OU=WUBE40 或自签名仿冒 NVIDIA Corporation）
# ------------------------------------------------------------------------------
Write-Host "[5/9] 检查受信任根证书存储（OU=WUBE40 / 自签名仿冒 NVIDIA）..." -ForegroundColor Yellow
$hitCert = $false
foreach ($storePath in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
    if (-not (Test-Path -LiteralPath $storePath)) { continue }
    $certs = Get-ChildItem -LiteralPath $storePath -ErrorAction SilentlyContinue
    foreach ($c in $certs) {
        $subj = "$($c.Subject)"
        $iss  = "$($c.Issuer)"
        $isSelfSigned = ($subj -eq $iss)
        $isWube = ($subj -match '(?i)OU\s*=\s*WUBE40') -or ($iss -match '(?i)OU\s*=\s*WUBE40')
        $isFakeNvidia = $isSelfSigned -and ($subj -match '(?i)NVIDIA\s+Corporation')
        if ($isWube -or $isFakeNvidia) {
            $hitCert = $true
            Write-Host "  [!! 高危] 发现可疑根证书 ($storePath): Subject=[$subj] Thumbprint=$($c.Thumbprint) NotBefore=$($c.NotBefore)" -ForegroundColor Red
            Add-Finding -Category 'RootCert' -Detail "$storePath Subject=[$subj] Thumbprint=$($c.Thumbprint)" -Severity 'HIGH'
        }
    }
}
if (-not $hitCert) {
    Write-Host "  [OK] 未发现 OU=WUBE40 或自签名仿冒 NVIDIA 的受信任根证书。" -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# [6/9] 检查 Windows Defender 排除项
# ------------------------------------------------------------------------------
Write-Host "[6/9] 检查 Windows Defender 排除路径..." -ForegroundColor Yellow
$mpPref = Get-MpPreference -ErrorAction SilentlyContinue
if ($null -eq $mpPref) {
    Write-Host "  [提示] 无法读取 Defender 配置（可能使用了第三方杀软或 Defender 服务未启用）。" -ForegroundColor DarkGray
    Add-Info -Category 'Defender' -Detail 'Get-MpPreference unavailable'
} else {
    $excl = $mpPref.ExclusionPath
    if ($excl -and (($excl -join ' ') -match 'Must be an administrator')) {
        Write-Host "  [提示] 查看 Defender 排除项需要【管理员身份】运行 PowerShell（推荐右键终端 -> 以管理员身份运行）。" -ForegroundColor DarkYellow
        Add-Info -Category 'Defender' -Detail 'Admin rights required to read ExclusionPath'
    } elseif ($excl -and $excl.Count -gt 0) {
        $badExcl = $excl | Where-Object {
            $_ -match '^[A-Za-z]:\\?$' -or $_ -match '(?i)(1C212048|NtSvcF753|RuntimeBroker6A2D|WindowsHostService)'
        }
        if ($badExcl) {
            Write-Host "  [!! 高危] 发现异常全盘级或特征路径 Defender 排除项：" -ForegroundColor Red
            $badExcl | ForEach-Object {
                Write-Host "    -> $_" -ForegroundColor Red
                Add-Finding -Category 'DefenderExclusion' -Detail "Suspicious exclusion: $_" -Severity 'HIGH'
            }
        } else {
            Write-Host "  [提示] 检测到以下排除路径，请人工确认是否本人添加：" -ForegroundColor DarkYellow
            $excl | ForEach-Object { Write-Host "    -> $_" -ForegroundColor DarkYellow }
        }
    } else {
        Write-Host "  [OK] 未配置 Defender 排除路径。" -ForegroundColor Green
    }
}

# ------------------------------------------------------------------------------
# [7/9] 检查 UAC 提示级别
# ------------------------------------------------------------------------------
Write-Host "[7/9] 检查 UAC 用户账户控制级别..." -ForegroundColor Yellow
$uac = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($null -ne $uac) {
    if ($uac.EnableLUA -eq 0 -or ($uac.ConsentPromptBehaviorAdmin -eq 0 -and $uac.PromptOnSecureDesktop -eq 0)) {
        Write-Host "  [!! 警告] UAC 当前疑似处于关闭或“从不通知”状态 (EnableLUA=$($uac.EnableLUA), Consent=$($uac.ConsentPromptBehaviorAdmin), SecureDesktop=$($uac.PromptOnSecureDesktop))。" -ForegroundColor Red
        Add-Finding -Category 'UAC' -Detail "UAC lowered/disabled: EnableLUA=$($uac.EnableLUA) Consent=$($uac.ConsentPromptBehaviorAdmin) SecureDesktop=$($uac.PromptOnSecureDesktop)" -Severity 'HIGH'
    } else {
        Write-Host "  [OK] UAC 处于启用状态 (EnableLUA=$($uac.EnableLUA), Consent=$($uac.ConsentPromptBehaviorAdmin))。" -ForegroundColor Green
    }
}

# ------------------------------------------------------------------------------
# [8/9] 检查本机 DNS 缓存与可疑进程活跃连接（只读，不发任何外网请求）
# ------------------------------------------------------------------------------
Write-Host "[8/9] 检查本机 DNS 缓存中的公开 C2 域名特征..." -ForegroundColor Yellow
$hitNet = $false
$dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue
foreach ($entry in $dnsCache) {
    $dn = "$($entry.Entry)"
    if ($dn -match $C2DomainRegex) {
        $hitNet = $true
        $safeDn = Format-DefangedDomain $dn
        Write-Host "  [!! 高危] DNS 缓存命中公开 C2 特征域名: $safeDn -> $($entry.Data)" -ForegroundColor Red
        Add-Finding -Category 'DnsCache' -Detail "Matched C2 pattern: $safeDn" -Severity 'HIGH'
    } elseif ($dn -match $AnyGiizeRegex) {
        $safeDn = Format-DefangedDomain $dn
        Write-Host "  [提示] DNS 缓存存在 giize[.]com 动态域名记录（如非本人使用请核查）: $safeDn" -ForegroundColor DarkYellow
        Add-Info -Category 'DnsReview' -Detail "giize[.]com entry: $safeDn"
    }
}
$conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
if ($conns) {
    foreach ($cn in $conns) {
        $owner = $procObjects | Where-Object { $_.Id -eq $cn.OwningProcess } | Select-Object -First 1
        if ($owner -and (($SuspiciousProcNames -contains $owner.ProcessName) -or ($MinerProcNames -contains $owner.ProcessName))) {
            $hitNet = $true
            Write-Host "  [!! 高危] 可疑进程存在活跃外联: $($owner.ProcessName) (PID=$($owner.Id)) -> $($cn.RemoteAddress):$($cn.RemotePort)" -ForegroundColor Red
            Add-Finding -Category 'NetworkConn' -Detail "$($owner.ProcessName) (PID=$($owner.Id)) -> $($cn.RemoteAddress):$($cn.RemotePort)" -Severity 'HIGH'
        }
    }
}
if (-not $hitNet) {
    Write-Host "  [OK] 本机当前 DNS 缓存与活跃连接中未发现公开 C2 特征命中。" -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# [9/9] 检查目标 AI 编程助手凭证文件是否存在（绝不读取文件内容！）
# ------------------------------------------------------------------------------
Write-Host "[9/9] 盘点本机 AI 开发工具凭据位置（仅检测是否存在，绝不读取内容）..." -ForegroundColor Yellow
$claudeCred = Join-Path $env:USERPROFILE '.claude\.credentials.json'
$cursorDb   = Join-Path $env:APPDATA 'Cursor\User\globalStorage\state.vscdb'
$exposedTargets = @()
if (Test-Path -LiteralPath $claudeCred) { $exposedTargets += "Claude Code ($claudeCred)" }
if (Test-Path -LiteralPath $cursorDb)   { $exposedTargets += "Cursor IDE ($cursorDb)" }
if ($exposedTargets.Count -gt 0) {
    Write-Host "  [信息] 本机存在以下重点目标文件（本身完全正常，仅在上面命中异常时需立即吊销对应 Token）：" -ForegroundColor Cyan
    $exposedTargets | ForEach-Object {
        Write-Host "    - $_" -ForegroundColor Cyan
        Add-Info -Category 'TargetPresent' -Detail $_
    }
} else {
    Write-Host "  [信息] 未发现默认路径下的 Claude Code / Cursor 凭据文件。" -ForegroundColor DarkGray
}

# ------------------------------------------------------------------------------
# 汇总输出
# ------------------------------------------------------------------------------
Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
if ($script:hitCount -gt 0) {
    Write-Host "  自查结果：命中 $($script:hitCount) 项高危异常信号！" -ForegroundColor Red
    Write-Host "  建议应急顺序：" -ForegroundColor Red
    Write-Host "    1) 立即断开网络，阻止数据继续外传；" -ForegroundColor Red
    Write-Host "    2) 换【另一台干净设备】远端吊销/重置 Claude、Cursor、API Key 与重要密码；" -ForegroundColor Red
    Write-Host "    3) 核查官方附件 1 完整特征后清理，重要开发机建议备份纯代码并重装系统。" -ForegroundColor Red
} else {
    Write-Host "  自查结果：未命中公开已知强特征（初筛通过）。" -ForegroundColor Green
    Write-Host "  温馨提醒：木马会避让任务管理器，平时可留意待机风扇异常狂转与 GPU 空载高温；" -ForegroundColor Green
    Write-Host "  完整样本哈希与最新特征请查阅官方平台：https://virus.cverc.org.cn" -ForegroundColor Green
}
Write-Host "==================================================================" -ForegroundColor Cyan

if ($JsonOut) {
    $report = [pscustomobject]@{
        Timestamp     = (Get-Date).ToString('o')
        Version       = '2.0'
        IsAdmin       = $isAdmin
        HighRiskHits  = $script:hitCount
        Findings      = $script:findings
        Infos         = $script:infos
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $JsonOut -Encoding UTF8
    Write-Host "已导出只读报告至: $JsonOut" -ForegroundColor Cyan
}

if ($Pause) {
    [void](Read-Host "按回车键退出")
}
