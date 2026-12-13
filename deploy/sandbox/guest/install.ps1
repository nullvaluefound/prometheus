# Prometheus sandbox guest setup. install.cmd starts this once, elevated, from the seed CD.
# It installs the QEMU guest agent (the controller's only way in), loads the Sysmon config, places the collector,
# creates the account that samples run as, and lists what the scrub has to remove. It never prints file contents.
# Only the seed check and the guest agent are fatal: every later step warns and moves on, and the controller can
# run this script again through the agent with -SkipAgent.
param([switch]$SkipAgent)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Seed = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = 'C:\ProgramData\Prometheus'
$Work = 'C:\Sandbox'
$User = 'morgan'
$script:warnings = 0

function Step([string]$text, [scriptblock]$body) {
    Write-Host "==> $text" -ForegroundColor Cyan
    try { & $body } catch {
        $script:warnings += 1
        Write-Host "    WARNING: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
function Check-Exit($what, $code, $ok) { if ($ok -notcontains $code) { throw "$what failed with exit code $code" } }

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install.cmd as administrator (right-click it, then Run as administrator).'
}

Write-Host '==> Checking the seed files against SHA256SUMS' -ForegroundColor Cyan
foreach ($line in Get-Content -LiteralPath (Join-Path $Seed 'SHA256SUMS')) {
    if ($line -notmatch '^([0-9a-f]{64}) [ *](?:\./)?(.+)$') { continue }
    $path = Join-Path $Seed ($Matches[2] -replace '/', '\')
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() -ne $Matches[1]) { throw "Seed file changed: $($Matches[2])" }
}

New-Item -ItemType Directory -Force -Path $Root, "$Work\out" | Out-Null
foreach ($folder in $Root, $Work) {
    & icacls.exe $folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}
Start-Transcript -LiteralPath "$Root\install.log" -Append | Out-Null

if (-not $SkipAgent) {
    Write-Host '==> Checking the virtio-win signatures' -ForegroundColor Cyan
    foreach ($name in 'qemu-ga-x86_64.msi', 'vioserial\vioser.cat') {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Seed $name)
        $color = if ($signature.Status -eq 'Valid') { 'Gray' } else { 'Yellow' }
        Write-Host "    $name : $($signature.Status), $($signature.SignerCertificate.Subject)" -ForegroundColor $color
    }

    Write-Host '==> Installing the VirtIO serial driver and the QEMU guest agent' -ForegroundColor Cyan
    & pnputil.exe /add-driver (Join-Path $Seed 'vioserial\vioser.inf') /install
    Check-Exit 'pnputil' $LASTEXITCODE @(0, 259, 3010)
    $msi = Start-Process -FilePath msiexec.exe -Wait -PassThru -ArgumentList @(
        '/i', ('"{0}"' -f (Join-Path $Seed 'qemu-ga-x86_64.msi')), '/qn', '/norestart', '/l*v', ('"{0}"' -f "$Root\qemu-ga-install.log"))
    Check-Exit 'msiexec' $msi.ExitCode @(0, 3010)
    $agent = Get-Service | Where-Object { $_.Name -eq 'QEMU-GA' -or $_.DisplayName -like '*QEMU Guest Agent*' } | Select-Object -First 1
    if (-not $agent) { throw 'The QEMU guest agent service is missing after the install; see C:\ProgramData\Prometheus\qemu-ga-install.log' }
    Set-Service -Name $agent.Name -StartupType Automatic
    Start-Service -Name $agent.Name
    Write-Host "    $($agent.Name) is $((Get-Service -Name $agent.Name).Status)"
}

Step 'Placing the collector and the Sysmon config' {
    Copy-Item -LiteralPath (Join-Path $Seed 'collector.ps1'), (Join-Path $Seed 'sysmon.xml') -Destination $Root -Force
    @{ user = $User } | ConvertTo-Json | Set-Content -LiteralPath "$Root\settings.json" -Encoding ASCII
}

Step 'Loading Sysmon' {
    $sysmon = @('C:\Tools\sysinternals\Sysmon64.exe', 'C:\Tools\SysinternalsSuite\Sysmon64.exe',
                'C:\ProgramData\chocolatey\lib\sysinternals\tools\Sysmon64.exe') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $sysmon) {
        $sysmon = Get-ChildItem -Path 'C:\Tools', 'C:\ProgramData\chocolatey\lib' -Recurse -Filter 'Sysmon64.exe' -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $sysmon) { throw 'Sysmon64.exe was not found under C:\Tools or Chocolatey' }
    Write-Host "    using $sysmon"
    if (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue) { & $sysmon -c "$Root\sysmon.xml" } else { & $sysmon -accepteula -i "$Root\sysmon.xml" }
    Check-Exit 'Sysmon' $LASTEXITCODE @(0)
    & wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' /ms:268435456
}

Step "Creating the account samples run as ($User, no password, signs in automatically)" {
    if (-not (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)) { New-LocalUser -Name $User -NoPassword -AccountNeverExpires | Out-Null }
    Set-LocalUser -Name $User -PasswordNeverExpires $true
    try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $User -ErrorAction Stop }
    catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ([string](Get-ItemProperty -LiteralPath $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue).DefaultPassword) {
        Write-Host '    a saved sign-in password was in Winlogon; it is blanked now' -ForegroundColor Yellow
    }
    Set-ItemProperty -LiteralPath $winlogon -Name AutoAdminLogon -Value '1'
    Set-ItemProperty -LiteralPath $winlogon -Name DefaultUserName -Value $User
    Set-ItemProperty -LiteralPath $winlogon -Name DefaultDomainName -Value $env:COMPUTERNAME
    Set-ItemProperty -LiteralPath $winlogon -Name DefaultPassword -Value ''
    Remove-ItemProperty -LiteralPath $winlogon -Name AutoLogonCount -ErrorAction SilentlyContinue
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableFirstLogonAnimation `
        -Value 0 -PropertyType DWord -Force | Out-Null
}

Step 'Power, updates and logging' {
    & powercfg.exe /h off
    foreach ($setting in 'standby-timeout-ac', 'monitor-timeout-ac', 'hibernate-timeout-ac', 'disk-timeout-ac') { & powercfg.exe /change $setting 0 }
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    New-Item -Path $au -Force | Out-Null
    New-ItemProperty -Path $au -Name NoAutoUpdate -Value 1 -PropertyType DWord -Force | Out-Null
    $sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    New-Item -Path $sbl -Force | Out-Null
    New-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null
    & wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:67108864
    Set-Service -Name 'wuauserv' -StartupType Disabled
    Stop-Service -Name 'wuauserv' -Force -ErrorAction SilentlyContinue
}

Step 'Checking Defender' {
    try { $realtime = (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { $realtime = $null }
    if ($realtime) { Write-Host '    Defender real-time protection is ON; samples may be removed before they run' -ForegroundColor Yellow }
    elseif ($null -eq $realtime) { Write-Host '    Defender status unavailable (usually removed or disabled by FLARE-VM)' }
    else { Write-Host '    Defender real-time protection is off' }
}

Step 'Listing what the scrub should remove (names only)' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\collector.ps1" scrub-report | Out-Null
    $report = Get-Content -LiteralPath "$Root\scrub-report.json" -Raw | ConvertFrom-Json
    Write-Host ("    {0} item(s) found; the scrub step removes them through the guest agent" -f @($report.findings).Count)
}

Stop-Transcript | Out-Null
if ($script:warnings) { Write-Host "Done with $($script:warnings) warning(s); the controller can finish those steps through the guest agent." -ForegroundColor Yellow }
else { Write-Host 'Done. You can close this window; the controller takes it from here.' -ForegroundColor Green }
