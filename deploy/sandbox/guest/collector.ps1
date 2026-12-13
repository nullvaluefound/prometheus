# Prometheus sandbox collector. The controller runs it as SYSTEM through the QEMU guest agent with one fixed verb
# and, for read, integers only; the sample's name, type and hash arrive on the per-run CD the host built. Each reply
# is one JSON object on stdout (read: base64). Paths and names in replies come from a guest the sample may control,
# so the host treats them as untrusted text and labels everything here guest_reported.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('ready', 'launch', 'harvest', 'read', 'scrub-report', 'scrub', 'prepare-snapshot')]
    [string]$Verb,
    [Parameter(Position = 1)][long]$Item = -1,
    [Parameter(Position = 2)][long]$Offset = -1,
    [Parameter(Position = 3)][long]$Count = -1
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = 'C:\ProgramData\Prometheus'
$Out = 'C:\Sandbox\out'
$Files = Join-Path $Out 'files'
$Archive = 'C:\SysmonArchive'
$Task = 'PrometheusDetonation'
$SysmonLog = 'Microsoft-Windows-Sysmon/Operational'
$User = [string](Get-Content -LiteralPath "$Root\settings.json" -Raw | ConvertFrom-Json).user
$MaxFile = 64MB
$MaxTotal = 256MB
$MaxItems = 200
$MaxEvents = 60000
$MaxRead = 4MB

function Emit($value) { [Console]::Out.Write(($value | ConvertTo-Json -Depth 6 -Compress)) }
function Fail([string]$code, [string]$detail) { Emit ([ordered]@{ ok = $false; error = $code; detail = $detail }); exit 3 }
function Clip([string]$text, [int]$limit = 512) { if ($text.Length -gt $limit) { $text.Substring(0, $limit) } else { $text } }
function Utc([datetime]$when) { $when.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }

function User-Profile {
    Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.LocalPath -and (Split-Path -Leaf $_.LocalPath) -eq $User } |
        Select-Object -First 1 -ExpandProperty LocalPath
}

function Session-Up {
    @(Get-Process -Name explorer -IncludeUserName -ErrorAction SilentlyContinue |
        Where-Object { $_.UserName -and ($_.UserName -split '\\')[-1] -eq $User }).Count -gt 0
}

function Event-Data($event) {
    $xml = [xml]$event.ToXml()
    $data = @{ _id = [int]$event.Id }
    foreach ($node in $xml.Event.EventData.Data) { $data[[string]$node.Name] = [string]$node.'#text' }
    $data
}

$script:mounted = New-Object System.Collections.ArrayList
function Mount-Hives {
    # HKEY_USERS root for each profile: the live hive when the user is signed in, otherwise NTUSER.DAT loaded here.
    $roots = @{}
    $n = 0
    foreach ($entry in @(Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath })) {
        if (Test-Path -LiteralPath "Registry::HKEY_USERS\$($entry.SID)") { $roots[$entry.LocalPath] = "HKEY_USERS\$($entry.SID)"; continue }
        $hive = Join-Path $entry.LocalPath 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $hive)) { continue }
        $name = "PrometheusScrub$n"
        $n += 1
        & reg.exe load "HKU\$name" $hive 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { [void]$script:mounted.Add($name); $roots[$entry.LocalPath] = "HKEY_USERS\$name" }
    }
    $roots
}

function Dismount-Hives {
    [gc]::Collect()
    [gc]::WaitForPendingFinalizers()
    foreach ($name in $script:mounted) { & reg.exe unload "HKU\$name" 2>&1 | Out-Null }
    $script:mounted.Clear()
}

function Find-Leftovers([hashtable]$hives = @{}) {
    # Places a cloned analyst image can carry credentials or personal data into a box that runs malware. Names only.
    $found = New-Object System.Collections.ArrayList
    $profiles = @(Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath } | ForEach-Object { $_.LocalPath })
    foreach ($profileDir in $profiles) {
        foreach ($rel in '.ssh', '.aws', '.azure', '.kube', '.docker', '.gnupg', '.config\gcloud') {
            $path = Join-Path $profileDir $rel
            if (Test-Path -LiteralPath $path) { [void]$found.Add([ordered]@{ kind = 'credential_folder'; path = $path }) }
        }
        foreach ($rel in '.git-credentials', '.netrc', '_netrc', '.pgpass') {
            $path = Join-Path $profileDir $rel
            if (Test-Path -LiteralPath $path) { [void]$found.Add([ordered]@{ kind = 'credential_file'; path = $path }) }
        }
        foreach ($rel in 'AppData\Local\Google\Chrome\User Data', 'AppData\Local\Microsoft\Edge\User Data',
                         'AppData\Roaming\Mozilla\Firefox\Profiles', 'AppData\Local\BraveSoftware\Brave-Browser\User Data') {
            $path = Join-Path $profileDir $rel
            if (Test-Path -LiteralPath $path) { [void]$found.Add([ordered]@{ kind = 'browser_profile'; path = $path }) }
        }
        foreach ($rel in 'AppData\Roaming\Microsoft\Credentials', 'AppData\Local\Microsoft\Credentials',
                         'AppData\Roaming\Microsoft\Vault', 'AppData\Local\Microsoft\Vault', 'AppData\Roaming\Microsoft\Windows\Recent') {
            $path = Join-Path $profileDir $rel
            if (@(Get-ChildItem -LiteralPath $path -Force -File -Recurse -ErrorAction SilentlyContinue).Count) {
                [void]$found.Add([ordered]@{ kind = 'folder_contents'; path = $path })
            }
        }
        $history = Join-Path $profileDir 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $history) { [void]$found.Add([ordered]@{ kind = 'shell_history'; path = $history }) }
        $places = @(Get-ChildItem -LiteralPath $profileDir -Force -File -ErrorAction SilentlyContinue)
        foreach ($rel in 'Desktop', 'Documents', 'Downloads') {
            $places += @(Get-ChildItem -LiteralPath (Join-Path $profileDir $rel) -Force -File -Recurse -ErrorAction SilentlyContinue)
        }
        foreach ($file in $places) {
            if ($file.Name -match '^(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.+\.(pem|ppk|pfx|p12|kdbx|key|ovpn|rdp))$') {
                [void]$found.Add([ordered]@{ kind = 'key_file'; path = $file.FullName })
            }
        }
    }
    foreach ($root in $hives.Values) {
        foreach ($rel in 'Software\SimonTatham\PuTTY\Sessions', 'Software\SimonTatham\PuTTY\SshHostKeys',
                         'Software\Martin Prikryl\WinSCP 2\Sessions', 'Software\Martin Prikryl\WinSCP 2\Configuration\History',
                         'Software\Microsoft\Terminal Server Client\Servers', 'Software\Microsoft\Terminal Server Client\Default',
                         'Software\OpenSSH\Agent\Keys', 'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU',
                         'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths') {
            $path = "Registry::$root\$rel"
            if (Test-Path -LiteralPath $path) { [void]$found.Add([ordered]@{ kind = 'registry_key'; path = $path }) }
        }
    }
    if (@(Get-ChildItem -LiteralPath $Archive -Force -ErrorAction SilentlyContinue).Count) {
        [void]$found.Add([ordered]@{ kind = 'folder_contents'; path = $Archive })
    }
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ([string](Get-ItemProperty -LiteralPath $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue).DefaultPassword) {
        [void]$found.Add([ordered]@{ kind = 'saved_logon_password'; path = "$winlogon\DefaultPassword" })
    }
    if (Test-Path -LiteralPath 'HKLM:\SECURITY\Policy\Secrets\DefaultPassword' -ErrorAction SilentlyContinue) {
        [void]$found.Add([ordered]@{ kind = 'lsa_logon_secret'; path = 'LSA secret DefaultPassword' })
    }
    , $found
}

function Profile-Counts {
    @(Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath } | ForEach-Object {
        $counts = [ordered]@{ path = $_.LocalPath }
        foreach ($rel in 'Desktop', 'Documents', 'Downloads') {
            $counts[$rel.ToLower()] = @(Get-ChildItem -LiteralPath (Join-Path $_.LocalPath $rel) -Force -File -Recurse -ErrorAction SilentlyContinue).Count
        }
        $counts
    })
}

function Forget-LsaSecret([string]$name) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PrometheusLsa {
    [StructLayout(LayoutKind.Sequential)] struct LsaString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct LsaAttributes { public int Length; public IntPtr Root; public IntPtr Name; public uint Attributes; public IntPtr Descriptor; public IntPtr Qos; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LsaAttributes attributes, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaStorePrivateData(IntPtr handle, ref LsaString key, IntPtr data);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    public static uint Forget(string name) {
        var attributes = new LsaAttributes();
        attributes.Length = Marshal.SizeOf(attributes);
        IntPtr handle;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x000F0FFF, out handle);
        if (status != 0) return status;
        var key = new LsaString();
        key.Buffer = Marshal.StringToHGlobalUni(name);
        key.Length = (ushort)(name.Length * 2);
        key.MaximumLength = (ushort)(key.Length + 2);
        try { return LsaStorePrivateData(handle, ref key, IntPtr.Zero); }
        finally { Marshal.FreeHGlobal(key.Buffer); LsaClose(handle); }
    }
}
'@
    [PrometheusLsa]::Forget($name)
}

if ($Verb -eq 'ready') {
    $sysmon = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    $lua = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
    Emit ([ordered]@{ ok = $true; user = $User; session = [bool](Session-Up); utc = (Utc ([datetime]::UtcNow))
                      sysmon = $(if ($sysmon) { [string]$sysmon.Status } else { 'missing' }); uac = ($lua -ne 0) })
    exit 0
}

if ($Verb -eq 'launch') {
    $drive = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=5' | Where-Object { $_.VolumeName -eq 'PROMSAMPLE' } |
        Select-Object -First 1 -ExpandProperty DeviceID
    if (-not $drive) { Fail 'no_sample_media' 'the sample CD is not attached' }
    $job = Get-Content -LiteralPath "$drive\job.json" -Raw | ConvertFrom-Json
    $name = [string]$job.name
    $runAs = [string]$job.run_as
    $export = [string]$job.export
    $elevated = [bool]$job.elevated
    if ($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,47}\.[A-Za-z0-9]{1,8}$') { Fail 'bad_job' 'name' }
    if (@('exe', 'dll', 'script', 'document') -cnotcontains $runAs) { Fail 'bad_job' 'run_as' }
    if ($export -and $export -cnotmatch '^(?:[A-Za-z_?@$][A-Za-z0-9_?@$]{0,127}|#[0-9]{1,5})$') { Fail 'bad_job' 'export' }
    $profileDir = User-Profile
    if (-not $profileDir) { Fail 'no_profile' $User }
    $folder = Join-Path $profileDir 'Downloads'
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $staged = Join-Path $folder $name
    Copy-Item -LiteralPath "$drive\sample.bin" -Destination $staged -Force
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $staged).Hash.ToLower()
    if ($hash -ne ([string]$job.sha256).ToLower()) { Fail 'stage_mismatch' $hash }
    $system = Join-Path $env:SystemRoot 'System32'
    $extension = [IO.Path]::GetExtension($name).TrimStart('.').ToLower()
    $arguments = ''
    if ($runAs -eq 'exe') { $exe = $staged }
    elseif ($runAs -eq 'dll') {
        $exe = Join-Path $system 'rundll32.exe'
        $arguments = '"{0}",{1}' -f $staged, $(if ($export) { $export } else { '#1' })
    }
    elseif ($runAs -eq 'document') { $exe = Join-Path $env:SystemRoot 'explorer.exe'; $arguments = '"{0}"' -f $staged }
    elseif ($extension -eq 'ps1') {
        $exe = Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $staged
    }
    elseif (@('bat', 'cmd') -contains $extension) { $exe = Join-Path $system 'cmd.exe'; $arguments = '/c "{0}"' -f $staged }
    elseif ($extension -eq 'hta') { $exe = Join-Path $system 'mshta.exe'; $arguments = '"{0}"' -f $staged }
    else { $exe = Join-Path $system 'wscript.exe'; $arguments = '"{0}"' -f $staged }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    if ($arguments) { $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $folder }
    else { $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $folder }
    $level = if ($elevated) { 'Highest' } else { 'Limited' }
    $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$User" -LogonType Interactive -RunLevel $level
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $Task -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    $launched = [datetime]::UtcNow
    [ordered]@{ utc = (Utc $launched); staged = $staged; run_as = $runAs } | ConvertTo-Json | Set-Content -LiteralPath "$Root\launch.json" -Encoding ASCII
    Start-ScheduledTask -TaskName $Task
    Start-Sleep -Seconds 3
    $result = [int64](Get-ScheduledTaskInfo -TaskName $Task).LastTaskResult
    Emit ([ordered]@{ ok = $true; staged = $staged; sha256 = $hash; launched_utc = (Utc $launched); elevated = $elevated; task_result = $result })
    exit 0
}

if ($Verb -eq 'harvest') {
    $staged = ''
    if (Test-Path -LiteralPath "$Root\launch.json") {
        $launch = Get-Content -LiteralPath "$Root\launch.json" -Raw | ConvertFrom-Json
        $since = [datetime]::Parse([string]$launch.utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
        $staged = [string]$launch.staged
    } else {
        $since = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    }
    $from = $since.AddSeconds(-30)
    Remove-Item -LiteralPath $Files -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Files | Out-Null
    $script:items = New-Object System.Collections.ArrayList
    $script:total = [long]0
    $script:truncated = $false

    function Add-Item([string]$source, [string]$kind, [string]$guestPath, [string]$creator, [bool]$inTree) {
        if ($script:items.Count -ge $MaxItems) { $script:truncated = $true; return }
        try { $length = (Get-Item -LiteralPath $source -Force).Length } catch { return }
        if ($length -gt $MaxFile -or ($script:total + $length) -gt $MaxTotal) { $script:truncated = $true; return }
        $n = $script:items.Count
        $target = Join-Path $Files ('{0:D4}.bin' -f $n)
        try {
            $in = [IO.File]::Open($source, 'Open', 'Read', 'ReadWrite, Delete')
            try {
                $copy = [IO.File]::Create($target)
                try { $in.CopyTo($copy) } finally { $copy.Dispose() }
            } finally { $in.Dispose() }
        } catch { Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue; return }
        $size = (Get-Item -LiteralPath $target).Length
        $script:total += $size
        [void]$script:items.Add([ordered]@{ n = $n; kind = $kind; size = $size; sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLower()
                                            guest_path = (Clip $guestPath); creator = (Clip $creator); in_tree = $inTree })
    }

    $query = "*[System[TimeCreated[@SystemTime>='{0}']]]" -f (Utc $from)
    foreach ($pair in @(@($SysmonLog, 'sysmon_evtx'), @('Microsoft-Windows-PowerShell/Operational', 'powershell_evtx'), @('System', 'system_evtx'))) {
        $path = Join-Path $Out ('{0}.evtx' -f $pair[1])
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        & wevtutil.exe epl $pair[0] $path "/q:$query" /ow:true
        if ($LASTEXITCODE -eq 0) { Add-Item $path $pair[1] $pair[0] '' $false }
    }

    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $SysmonLog; StartTime = $from.ToLocalTime() } -Oldest -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
    $parsed = @(foreach ($event in $events) { Event-Data $event })
    $tree = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $parsed) {
        if ($d._id -eq 1) {
            $root = $staged -and (($d['Image'] -ieq $staged) -or ([string]$d['CommandLine']).IndexOf($staged, [StringComparison]::OrdinalIgnoreCase) -ge 0)
            if ($root -or $tree.Contains([string]$d['ParentProcessGuid'])) { [void]$tree.Add([string]$d['ProcessGuid']) }
        } elseif ($d._id -eq 8 -and $tree.Contains([string]$d['SourceProcessGuid'])) {
            [void]$tree.Add([string]$d['TargetProcessGuid'])
        }
    }
    $kinds = @{ 1 = 'processes'; 3 = 'network'; 8 = 'injections'; 11 = 'file_creates'; 12 = 'registry'; 13 = 'registry'; 14 = 'registry'
                22 = 'dns'; 23 = 'deletes'; 26 = 'deletes' }
    $counts = @{}
    $treeCounts = @{}
    foreach ($key in $kinds.Values) { $counts[$key] = 0; $treeCounts[$key] = 0 }
    foreach ($d in $parsed) {
        $key = $kinds[$d._id]
        if (-not $key) { continue }
        $counts[$key] += 1
        $guid = if ($d._id -eq 8) { $d['SourceProcessGuid'] } else { $d['ProcessGuid'] }
        if ($tree.Contains([string]$guid)) { $treeCounts[$key] += 1 }
    }

    $noise = '^(C:\\Sandbox\\|C:\\ProgramData\\Prometheus\\|C:\\SysmonArchive\\|C:\\Windows\\(Prefetch|SoftwareDistribution|ServiceProfiles|Logs)\\|C:\\Windows\\System32\\(sru|wbem|LogFiles)\\)|\\AppData\\Local\\(Microsoft\\Windows\\(Explorer|INetCache|WebCache)|Packages)\\|\.(etl|evtx|pf)$'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $fromTree = New-Object System.Collections.ArrayList
    $others = New-Object System.Collections.ArrayList
    foreach ($d in $parsed) {
        if ($d._id -ne 11 -and $d._id -ne 15) { continue }
        $path = [string]$d['TargetFilename']
        if (-not $path -or -not $seen.Add($path)) { continue }
        $entry = @{ path = $path; creator = [string]$d['Image'] }
        if ($tree.Contains([string]$d['ProcessGuid'])) { [void]$fromTree.Add($entry) }
        elseif ($path -notmatch $noise) { [void]$others.Add($entry) }
    }
    foreach ($entry in $fromTree) { if (Test-Path -LiteralPath $entry.path -PathType Leaf) { Add-Item $entry.path 'dropped_file' $entry.path $entry.creator $true } }
    if (Test-Path -LiteralPath $Archive) {
        foreach ($file in @(Get-ChildItem -LiteralPath $Archive -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.CreationTimeUtc -ge $from })) {
            Add-Item $file.FullName 'deleted_file' $file.Name '' $false
        }
    }
    foreach ($entry in $others) { if (Test-Path -LiteralPath $entry.path -PathType Leaf) { Add-Item $entry.path 'dropped_file' $entry.path $entry.creator $false } }

    $manifest = [ordered]@{ ok = $true; since_utc = (Utc $since); harvested_utc = (Utc ([datetime]::UtcNow)); staged = (Clip $staged)
                            counts = $counts; tree_counts = $treeCounts; events = $parsed.Count; events_truncated = ($events.Count -ge $MaxEvents)
                            truncated = $script:truncated; items = $script:items }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$Out\manifest.json" -Encoding UTF8
    Emit $manifest
    exit 0
}

if ($Verb -eq 'read') {
    if ($Item -lt 0 -or $Item -ge $MaxItems -or $Offset -lt 0 -or $Count -le 0 -or $Count -gt $MaxRead) { Fail 'bad_range' 'item, offset or count' }
    $path = Join-Path $Files ('{0:D4}.bin' -f $Item)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail 'no_item' ([string]$Item) }
    $buffer = New-Object byte[] ([int]$Count)
    $read = 0
    $stream = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try {
        [void]$stream.Seek($Offset, 'Begin')
        while ($read -lt $Count) {
            $n = $stream.Read($buffer, $read, [int]$Count - $read)
            if ($n -le 0) { break }
            $read += $n
        }
    } finally { $stream.Dispose() }
    [Console]::Out.Write([Convert]::ToBase64String($buffer, 0, $read))
    exit 0
}

if ($Verb -eq 'scrub-report') {
    $findings = Find-Leftovers (Mount-Hives)
    Dismount-Hives
    $report = [ordered]@{ ok = $true; utc = (Utc ([datetime]::UtcNow)); findings = $findings; profiles = (Profile-Counts) }
    $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$Root\scrub-report.json" -Encoding UTF8
    Emit $report
    exit 0
}

if ($Verb -eq 'scrub') {
    $removed = New-Object System.Collections.ArrayList
    $hives = Mount-Hives
    foreach ($finding in (Find-Leftovers $hives)) {
        $status = 'removed'
        try {
            switch ($finding.kind) {
                'saved_logon_password' { Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultPassword -Value '' }
                'lsa_logon_secret' { $code = Forget-LsaSecret 'DefaultPassword'; if ($code -ne 0) { $status = "lsa status $code" } }
                'folder_contents' { Get-ChildItem -LiteralPath $finding.path -Force | Remove-Item -Recurse -Force }
                default { Remove-Item -LiteralPath $finding.path -Recurse -Force }
            }
        } catch { $status = 'failed: ' + (Clip $_.Exception.Message 200) }
        [void]$removed.Add([ordered]@{ kind = $finding.kind; path = $finding.path; status = $status })
    }
    $left = Find-Leftovers $hives
    Dismount-Hives
    Emit ([ordered]@{ ok = ($left.Count -eq 0); removed = $removed; left = $left })
    exit 0
}

if ($Verb -eq 'prepare-snapshot') {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath "$Root\launch.json" -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $Out -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
    $profileDir = User-Profile
    $folders = @('C:\Windows\Temp')
    if ($profileDir) { $folders += (Join-Path $profileDir 'Downloads'), (Join-Path $profileDir 'AppData\Local\Temp') }
    foreach ($folder in $folders) { Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($log in $SysmonLog, 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'System', 'Application') { & wevtutil.exe cl $log }
    # Last: Sysmon archives files deleted above (and by the scrub), so the archive is emptied after them.
    if (Test-Path -LiteralPath $Archive) { Get-ChildItem -LiteralPath $Archive -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    $archived = @(Get-ChildItem -LiteralPath $Archive -Force -ErrorAction SilentlyContinue).Count
    Emit ([ordered]@{ ok = ($archived -eq 0); session = [bool](Session-Up); archived = $archived; cleared_utc = (Utc ([datetime]::UtcNow)) })
    exit 0
}
