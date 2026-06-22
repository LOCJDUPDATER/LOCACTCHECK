<#
.SYNOPSIS
    15-step audit: files, execution, shell traces, logs, downloads, WinObj, and explorers.

.PARAMETER Days
    How many days back to collect activity (default 7).

.PARAMETER SkipExplorers
    Console collection only; skip GUI tools and external downloads.

.PARAMETER NoPause
    Do not wait for Enter between steps.

.EXAMPLE
    powershell -STA -ExecutionPolicy Bypass -File .\Activity-Check.ps1
#>
[CmdletBinding()]
param(
    [int]$Days = 7,
    [switch]$SkipExplorers,
    [switch]$NoPause
)

Clear-Host

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    if ($PSCommandPath) {
        $hostExe = (Get-Process -Id $PID).Path
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"")
        if ($Days -ne 7) { $argList += '-Days'; $argList += $Days }
        foreach ($sw in @('SkipExplorers', 'NoPause')) {
            if ($PSBoundParameters.ContainsKey($sw)) { $argList += "-$sw" }
        }
        Start-Process -FilePath $hostExe -ArgumentList $argList -Wait | Out-Null
        exit
    } else {
        Write-Warning 'GUI explorers need STA. Use: powershell -STA -File Activity-Check.ps1'
    }
}

$script:WinFormsLoaded = $false
$script:StepTotal = 15
$script:Since = (Get-Date).AddDays(-$Days)
$script:Timeline = [System.Collections.Generic.List[object]]::new()
$script:AllLines = [System.Collections.Generic.List[string]]::new()
$script:CollectedEvents = @()

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Initialize-WinForms {
    if (-not $script:WinFormsLoaded) {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        [System.Windows.Forms.Application]::EnableVisualStyles()
        $script:WinFormsLoaded = $true
    }
}

function Write-Step {
    param([int]$N, [string]$Name)
    Write-Host ''
    Write-Host "[$N/$($script:StepTotal)] $Name" -ForegroundColor Cyan
}

function Write-Scan {
    param([string]$Message)
    Write-Host "  > $Message" -ForegroundColor DarkGray
}

function Add-Line {
    param([string]$Line)
    $script:AllLines.Add($Line) | Out-Null
    if ($Line -like 'NOTE:*') { Write-Host "  $($Line.Substring(5))" -ForegroundColor Gray }
    elseif ($Line -like 'WARN:*') { Write-Host "  WARN $($Line.Substring(5))" -ForegroundColor Yellow }
    else { Write-Host "  $($Line.Substring(5))" -ForegroundColor DarkGray }
}

function Add-Activity {
    param(
        [Nullable[datetime]]$Time,
        [string]$Category,
        [string]$Source,
        [string]$Detail,
        [string]$Path = ''
    )
    $script:Timeline.Add([PSCustomObject]@{
        Time     = $Time
        Category = $Category
        Source   = $Source
        Detail   = $Detail
        Path     = $Path
    }) | Out-Null
}

function Wait-NextStep {
    if ($NoPause) { return }
    Read-Host 'Enter' | Out-Null
    Clear-Host
}

function Invoke-ToolDownload {
    param([string]$Url, [string]$ZipPath, [string]$DestDir)
    try {
        Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing -TimeoutSec 120
        if (-not (Test-Path $ZipPath)) { return $false }
        if (-not (Test-Path $DestDir)) { New-Item -ItemType Directory -Path $DestDir -Force | Out-Null }
        Expand-Archive -Path $ZipPath -DestinationPath $DestDir -Force
        return $true
    } catch { return $false }
}

function Start-ExternalTool {
    param(
        [string]$Name,
        [string]$Url,
        [string]$ExeName,
        [string]$SubDir,
        [switch]$Wait
    )
    $dir = Join-Path $env:TEMP $SubDir
    $exe = Join-Path $dir $ExeName
    if (-not (Test-Path $exe)) {
        $zip = Join-Path $env:TEMP ($SubDir + '.zip')
        if (-not (Invoke-ToolDownload -Url $Url -ZipPath $zip -DestDir $dir)) {
            Add-Line ('WARN: {0} download failed' -f $Name)
            return $false
        }
        $found = Get-ChildItem -Path $dir -Filter $ExeName -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $exe = $found.FullName }
    }
    if (-not (Test-Path $exe)) {
        Add-Line ('WARN: {0} not found' -f $Name)
        return $false
    }
    $p = Start-Process -FilePath $exe -PassThru
    if ($Wait) { $p.WaitForExit() }
    return $true
}

function Start-NirsoftTool {
    param([string]$Name, [string]$Url, [string]$ExeName, [string]$SubDir, [switch]$Wait)
    Start-ExternalTool -Name $Name -Url $Url -ExeName $ExeName -SubDir $SubDir -Wait:$Wait | Out-Null
}

function Start-SysinternalsTool {
    param([string]$Name, [string]$ZipName, [string]$ExeName, [switch]$Wait)
    $url = 'https://download.sysinternals.com/files/{0}.zip' -f $ZipName
    Start-ExternalTool -Name $Name -Url $url -ExeName $ExeName -SubDir $ZipName -Wait:$Wait | Out-Null
}

function Convert-UserAssistName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return $Name }
    $chars = $Name.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int][char]$chars[$i]
        if ($c -ge 65 -and $c -le 90) { $chars[$i] = [char](((($c - 65 + 13) % 26) + 65)) }
        elseif ($c -ge 97 -and $c -le 122) { $chars[$i] = [char](((($c - 97 + 13) % 26) + 97)) }
    }
    return -join $chars
}

function Get-BamDevicePath {
    param([string]$Remainder)
    foreach ($drive in Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue) {
        if ($drive.Name -notmatch '^[A-Z]$') { continue }
        $candidate = '{0}:\{1}' -f $drive.Name, $Remainder
        if (Test-Path -LiteralPath $candidate -ErrorAction SilentlyContinue) { return $candidate }
    }
    return '{0}\{1}' -f $env:SystemDrive, $Remainder
}

function Get-BamEntries {
    $entries = @()
    $seen = @{}
    foreach ($root in @(
        'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
        'SYSTEM\CurrentControlSet\Services\dam\State\UserSettings'
    )) {
        $rootKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($root)
        if (-not $rootKey) { continue }
        foreach ($sidName in $rootKey.GetSubKeyNames()) {
            if ($sidName -eq 'S-1-5-18') { continue }
            $sidKey = $rootKey.OpenSubKey($sidName)
            if (-not $sidKey) { continue }
            foreach ($valueName in $sidKey.GetValueNames()) {
                try {
                    $raw = $sidKey.GetValue($valueName)
                    if ($raw -isnot [byte[]] -or $raw.Length -lt 8) { continue }
                    $fileTime = [BitConverter]::ToInt64($raw, 0)
                    if ($fileTime -le 0) { continue }
                    $execTime = [DateTime]::FromFileTimeUtc($fileTime).ToLocalTime()
                    if ($execTime -lt $script:Since) { continue }
                    $exe = Split-Path $valueName -Leaf
                    $path = ''
                    if ($valueName -match '^\\Device\\HarddiskVolume\d+\\(.+)$') { $path = Get-BamDevicePath -Remainder $matches[1] }
                    elseif ($valueName -match '^\\??\\(.+)$') { $path = Get-BamDevicePath -Remainder $matches[1] }
                    $key = '{0}|{1}|{2}' -f $exe, $path, $execTime.ToString('o')
                    if ($seen.ContainsKey($key)) { continue }
                    $seen[$key] = $true
                    $entries += [PSCustomObject]@{
                        Time        = $execTime
                        Application = $exe
                        Path        = $path
                    }
                } catch {}
            }
            $sidKey.Close()
        }
        $rootKey.Close()
    }
    return @($entries | Sort-Object Time -Descending)
}

function Get-PrefetchLastRunTime {
    param([string]$FilePath)
    try {
        $fs = [System.IO.File]::OpenRead($FilePath)
        try {
            $buffer = New-Object byte[] 144
            $read = $fs.Read($buffer, 0, $buffer.Length)
            if ($read -lt 24) { return $null }
            $version = [BitConverter]::ToInt32($buffer, 0)
            $candidates = @()
            if ($read -ge 24) { $candidates += [BitConverter]::ToInt64($buffer, 16) }
            if ($read -ge 136 -and $version -ge 26) { $candidates += [BitConverter]::ToInt64($buffer, 128) }
            foreach ($ft in $candidates) {
                if ($ft -le 0) { continue }
                try {
                    $dt = [DateTime]::FromFileTimeUtc($ft).ToLocalTime()
                    if ($dt.Year -ge 2000 -and $dt.Year -le 2100) { return $dt }
                } catch {}
            }
        } finally { $fs.Close() }
    } catch {}
    return $null
}

function Get-PrefetchEntries {
    $prefetchPath = '{0}\Prefetch' -f $env:WINDIR
    if (-not (Test-Path $prefetchPath)) { return @() }
    $rows = @()
    Get-ChildItem -Path $prefetchPath -Filter '*.pf' -ErrorAction SilentlyContinue | ForEach-Object {
        $runTime = Get-PrefetchLastRunTime -FilePath $_.FullName
        if ($runTime -and $runTime -lt $script:Since) { return }
        $rows += [PSCustomObject]@{
            Time     = if ($runTime) { $runTime } else { $_.LastWriteTime }
            FileName = $_.Name
            SizeKb   = [math]::Round($_.Length / 1KB, 1)
            Access   = $_.LastAccessTime
        }
    }
    return @($rows | Sort-Object Time -Descending)
}

function Get-RecentFileEntries {
    param([string[]]$Roots, [int]$Depth = 2)
    $rows = @()
    foreach ($root in $Roots) {
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem -Path $root -File -Recurse -Depth $Depth -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $script:Since -and $_.FullName -notmatch '\\_MEI\d+\\' } |
            ForEach-Object {
                $rows += [PSCustomObject]@{
                    Time   = $_.LastWriteTime
                    Name   = $_.Name
                    Folder = $_.DirectoryName
                    SizeKb = [math]::Round($_.Length / 1KB, 1)
                }
            }
    }
    return @($rows | Sort-Object Time -Descending)
}

function Get-UserAssistEntries {
    $rows = @()
    $uaRoot = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
    if (-not (Test-Path $uaRoot)) { return $rows }
    Get-ChildItem $uaRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $countKey = Join-Path $_.PSPath 'Count'
        if (-not (Test-Path $countKey)) { return }
        $props = Get-ItemProperty -Path $countKey -ErrorAction SilentlyContinue
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') { continue }
            $decoded = Convert-UserAssistName -Name $prop.Name
            $runs = 0
            if ($prop.Value -is [byte[]] -and $prop.Value.Length -ge 8) {
                $runs = [BitConverter]::ToInt32($prop.Value, 4)
            }
            $rows += [PSCustomObject]@{
                Program = $decoded
                Runs    = $runs
                Guid    = $_.PSChildName
            }
        }
    }
    return @($rows | Sort-Object Runs -Descending)
}

function Get-RecentDocEntries {
    $rows = @()
    $rdRoot = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs'
    if (-not (Test-Path $rdRoot)) { return $rows }
    Get-ChildItem $rdRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') { continue }
            if ($prop.Value -is [byte[]] -and $prop.Value.Length -gt 2) {
                $name = [System.Text.Encoding]::Unicode.GetString($prop.Value).Trim([char]0)
                if ($name) {
                    $rows += [PSCustomObject]@{ Extension = $_.PSChildName; Name = $name }
                }
            }
        }
    }
    return $rows
}

function Get-EventLogEntries {
    param([int]$MaxPerLog = 80)
    $rows = @()
    foreach ($logName in @('System', 'Application', 'Security')) {
        try {
            Get-WinEvent -FilterHashtable @{
                LogName   = $logName
                StartTime = $script:Since
            } -MaxEvents $MaxPerLog -ErrorAction Stop | ForEach-Object {
                $rows += [PSCustomObject]@{
                    Time    = $_.TimeCreated
                    Log     = $logName
                    Level   = $_.LevelDisplayName
                    Id      = $_.Id
                    Source  = $_.ProviderName
                    Message = if ($_.Message.Length -gt 180) { $_.Message.Substring(0, 180) + '...' } else { $_.Message }
                }
            }
        } catch {}
    }
    return @($rows | Sort-Object Time -Descending)
}

function Get-LogClearEvents {
    $rows = @()
    foreach ($filter in @(
        @{ LogName = 'Security'; Id = 1102 },
        @{ LogName = 'System'; Id = 104 }
    )) {
        try {
            $filter.StartTime = $script:Since
            Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | ForEach-Object {
                $rows += [PSCustomObject]@{
                    Time   = $_.TimeCreated
                    Log    = $_.LogName
                    Id     = $_.Id
                    Detail = 'Event log cleared'
                }
            }
        } catch {}
    }
    return $rows
}

function Get-BrowserProfiles {
    $profiles = @()
    $candidates = @(
        @{ Browser = 'Chrome'; Path = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data' }
        @{ Browser = 'Edge'; Path = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data' }
        @{ Browser = 'Brave'; Path = Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data' }
        @{ Browser = 'Opera'; Path = Join-Path $env:APPDATA 'Opera Software\Opera Stable' }
    )
    foreach ($c in $candidates) {
        if (Test-Path $c.Path) {
            $history = Join-Path $c.Path 'Default\History'
            if (-not (Test-Path $history)) { $history = Join-Path $c.Path 'History' }
            $profiles += [PSCustomObject]@{
                Browser = $c.Browser
                Path    = $c.Path
                History = if (Test-Path $history) { $history } else { '' }
            }
        }
    }
    $ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path $ffRoot) {
        Get-ChildItem $ffRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $places = Join-Path $_.FullName 'places.sqlite'
            if (Test-Path $places) {
                $profiles += [PSCustomObject]@{
                    Browser = 'Firefox'
                    Path    = $_.FullName
                    History = $places
                }
            }
        }
    }
    return $profiles
}

function Get-RecycleBinEntries {
    $rows = @()
    try {
        $shell = New-Object -ComObject Shell.Application
        $rb = $shell.NameSpace(10)
        if (-not $rb) { return $rows }
        foreach ($item in $rb.Items()) {
            $rows += [PSCustomObject]@{
                Name   = $item.Name
                Path   = $item.Path
                Date   = $item.ModifyDate
                SizeKb = [math]::Round($item.Size / 1KB, 1)
            }
        }
    } catch {}
    return @($rows | Sort-Object Date -Descending)
}

function Get-MuiCacheEntries {
    $rows = @()
    $mui = 'HKCU:\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    if (-not (Test-Path $mui)) { return $rows }
    $props = Get-ItemProperty -Path $mui -ErrorAction SilentlyContinue
    foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') { continue }
        $rows += [PSCustomObject]@{
            Path  = $prop.Name
            Label = [string]$prop.Value
        }
    }
    return @($rows | Sort-Object Path)
}

function Get-ShellMruEntries {
    $rows = @()
    $paths = @(
        @{ Source = 'RunMRU'; Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' }
        @{ Source = 'TypedPaths'; Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths' }
    )
    foreach ($entry in $paths) {
        if (-not (Test-Path $entry.Key)) { continue }
        $props = Get-ItemProperty -Path $entry.Key -ErrorAction SilentlyContinue
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider|MRUList)$') { continue }
            $rows += [PSCustomObject]@{
                Source = $entry.Source
                Name   = $prop.Name
                Value  = [string]$prop.Value
            }
        }
    }
    return $rows
}

function Get-JumpListEntries {
    $rows = @()
    $base = Join-Path $env:APPDATA 'Microsoft\Windows\Recent\AutomaticDestinations'
    if (-not (Test-Path $base)) { return $rows }
    Get-ChildItem -Path $base -Filter '*.automaticDestinations-ms' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $script:Since } |
        ForEach-Object {
            $rows += [PSCustomObject]@{
                AppId   = $_.BaseName
                Updated = $_.LastWriteTime
                File    = $_.Name
            }
        }
    $custom = Join-Path $env:APPDATA 'Microsoft\Windows\Recent\CustomDestinations'
    if (Test-Path $custom) {
        Get-ChildItem -Path $custom -Filter '*.customDestinations-ms' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $script:Since } |
            ForEach-Object {
                $rows += [PSCustomObject]@{
                    AppId   = $_.BaseName
                    Updated = $_.LastWriteTime
                    File    = $_.Name
                }
            }
    }
    return @($rows | Sort-Object Updated -Descending)
}

function Get-PowerShellHistoryEntries {
    $rows = @()
    $histPaths = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt')
        (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
    )
    foreach ($histPath in ($histPaths | Select-Object -Unique)) {
        if (-not (Test-Path $histPath)) { continue }
        $idx = 0
        Get-Content -Path $histPath -ErrorAction SilentlyContinue | ForEach-Object {
            $idx++
            $line = $_.Trim()
            if ($line) {
                $rows += [PSCustomObject]@{ Line = $idx; Command = $line; Source = $histPath }
            }
        }
    }
    return @($rows | Select-Object -Last 50)
}

function Get-ShutdownEvents {
    $rows = @()
    foreach ($id in @(1074, 6006, 6008, 41, 109)) {
        try {
            Get-WinEvent -FilterHashtable @{
                LogName   = 'System'
                Id        = $id
                StartTime = $script:Since
            } -MaxEvents 10 -ErrorAction Stop | ForEach-Object {
                $rows += [PSCustomObject]@{
                    Time = $_.TimeCreated
                    Id   = $_.Id
                    Detail = switch ($_.Id) {
                        1074 { 'Shutdown initiated' }
                        6006 { 'Event log service stopped' }
                        6008 { 'Unexpected shutdown' }
                        41   { 'Kernel power crash' }
                        109  { 'Kernel boot' }
                        default { 'System event' }
                    }
                }
            }
        } catch {}
    }
    return @($rows | Sort-Object Time -Descending)
}

function Get-NetworkActivitySummary {
    $rows = @()
    try {
        Get-NetTCPConnection -State Established -ErrorAction Stop |
            Select-Object -First 20 |
            ForEach-Object {
                $rows += [PSCustomObject]@{
                    Local   = '{0}:{1}' -f $_.LocalAddress, $_.LocalPort
                    Remote  = '{0}:{1}' -f $_.RemoteAddress, $_.RemotePort
                    Process = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name
                }
            }
    } catch {}
    return $rows
}

function Get-WinObjSummary {
    return @(
        [PSCustomObject]@{ Area = 'BaseNamedObjects'; Note = 'Named mutexes/events - cheat loaders often create these' }
        [PSCustomObject]@{ Area = 'Sessions'; Note = 'Per-session object directories' }
        [PSCustomObject]@{ Area = 'WindowStations'; Note = 'Desktop/window station objects' }
        [PSCustomObject]@{ Area = 'Sections'; Note = 'Shared memory sections used by injectors' }
    )
}

function Get-ScheduledTaskActivity {
    $rows = @()
    try {
        Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
            $info = Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue
            if ($info -and $info.LastRunTime -ge $script:Since) {
                $rows += [PSCustomObject]@{
                    Task     = $_.TaskName
                    LastRun  = $info.LastRunTime
                    LastResult = $info.LastTaskResult
                    NextRun  = $info.NextRunTime
                }
            }
        }
    } catch {}
    return @($rows | Sort-Object LastRun -Descending)
}

function Show-EventLogExplorer {
    param([array]$Items)
    Show-ListExplorer -Title 'Event Logs' -Items $Items -Columns @('Time', 'Log', 'Level', 'Id', 'Source', 'Message') -RowBuilder {
        param($lv, $item)
        $row = New-Object System.Windows.Forms.ListViewItem($item.Time.ToString('yyyy-MM-dd HH:mm:ss'))
        $row.SubItems.Add($item.Log) | Out-Null
        $row.SubItems.Add($item.Level) | Out-Null
        $row.SubItems.Add([string]$item.Id) | Out-Null
        $row.SubItems.Add($item.Source) | Out-Null
        $row.SubItems.Add($item.Message) | Out-Null
        if ($item.Level -match 'Error') { $row.BackColor = [System.Drawing.Color]::MistyRose }
        elseif ($item.Level -match 'Warning') { $row.BackColor = [System.Drawing.Color]::LightYellow }
        $lv.Items.Add($row) | Out-Null
    }
}

function Show-ListExplorer {
    param(
        [string]$Title,
        [array]$Items,
        [string[]]$Columns,
        [scriptblock]$RowBuilder
    )
    Initialize-WinForms
    $form = New-Object System.Windows.Forms.Form
    $form.Text = ('{0} ({1})' -f $Title, $Items.Count)
    $form.WindowState = 'Maximized'
    $form.StartPosition = 'CenterScreen'
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.GridLines = $true; $lv.Dock = 'Fill'
    $lv.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    foreach ($col in $Columns) { $lv.Columns.Add($col, 160) | Out-Null }
    $lv.BeginUpdate()
    try {
        foreach ($item in $Items) {
            & $RowBuilder $lv $item
        }
    } finally { $lv.EndUpdate() }
    $form.Controls.Add($lv)
    [void]$form.ShowDialog()
}

function Show-TimelineExplorer {
    param([array]$Items)
    Show-ListExplorer -Title 'Activity Timeline' -Items $Items -Columns @('Time', 'Category', 'Source', 'Detail', 'Path') -RowBuilder {
        param($ListView, $Item)
        $timeText = if ($Item.Time) { $Item.Time.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        $row = New-Object System.Windows.Forms.ListViewItem($timeText)
        $row.SubItems.Add($Item.Category) | Out-Null
        $row.SubItems.Add($Item.Source) | Out-Null
        $row.SubItems.Add($Item.Detail) | Out-Null
        $row.SubItems.Add($Item.Path) | Out-Null
        if ($Item.Category -eq 'Log Clear') { $row.BackColor = [System.Drawing.Color]::MistyRose }
        $ListView.Items.Add($row) | Out-Null
    }
}

# ===========================================================================
# START
# ===========================================================================
Clear-Host
$isAdmin = Test-Admin
Write-Host 'Activity Check' -ForegroundColor Cyan
Write-Host ('Window: last {0} days | Admin: {1}' -f $Days, $isAdmin) -ForegroundColor DarkGray
if (-not $isAdmin) { Write-Host 'Run as Admin for BAM/Prefetch and Security log.' -ForegroundColor Yellow }

# STEP 1 — Overview
Write-Step 1 'Session Overview'
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Select-Object -First 1
    $uptime = (Get-Date) - $os.LastBootUpTime
    Add-Line ('NOTE: Boot {0}' -f $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss'))
    Add-Line ('NOTE: Uptime {0}d {1}h' -f $uptime.Days, $uptime.Hours)
    Add-Line ('NOTE: User {0} on {1}' -f $env:USERNAME, $env:COMPUTERNAME)
} catch { Add-Line 'WARN: OS info unavailable' }

$shutdowns = @(Get-ShutdownEvents)
foreach ($sh in ($shutdowns | Select-Object -First 4)) {
    Add-Activity -Time $sh.Time -Category 'System' -Source 'System Log' -Detail ('{0} (ID {1})' -f $sh.Detail, $sh.Id)
    Add-Line ('NOTE: {0} {1}' -f $sh.Time.ToString('MM-dd HH:mm'), $sh.Detail)
}

try {
    $logons = @(Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        Id        = 4624
        StartTime = $script:Since
    } -MaxEvents 20 -ErrorAction SilentlyContinue | Where-Object {
        $_.Properties[5].Value -eq $env:USERNAME
    })
    Add-Line ('NOTE: {0} logon event(s) in window' -f $logons.Count)
    foreach ($ev in ($logons | Select-Object -First 3)) {
        Add-Activity -Time $ev.TimeCreated -Category 'Logon' -Source 'Security' -Detail ('User logon type {0}' -f $ev.Properties[8].Value)
        Add-Line ('NOTE: Logon {0}' -f $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))
    }
} catch { Add-Line 'WARN: Logon history needs Admin' }
Wait-NextStep

# STEP 2 — Recent files
Write-Step 2 'Recent Files'
Write-Scan 'downloads and desktop'
$recentRoots = @(
    (Join-Path $env:USERPROFILE 'Downloads'),
    (Join-Path $env:USERPROFILE 'Desktop'),
    (Join-Path $env:USERPROFILE 'Documents')
)
$recentFiles = @(Get-RecentFileEntries -Roots $recentRoots -Depth 2)
Add-Line ('NOTE: {0} recent file(s)' -f $recentFiles.Count)
foreach ($f in ($recentFiles | Select-Object -First 8)) {
    Add-Activity -Time $f.Time -Category 'File' -Source 'Filesystem' -Detail $f.Name -Path $f.Folder
    Add-Line ('NOTE: {0}  {1}' -f $f.Time.ToString('MM-dd HH:mm'), $f.Name)
}
Wait-NextStep

# STEP 3 — Shell & MuiCache
Write-Step 3 'Shell & MuiCache'
Write-Scan 'MuiCache'
$mui = @(Get-MuiCacheEntries)
Add-Line ('NOTE: {0} MuiCache entry(ies)' -f $mui.Count)
foreach ($m in ($mui | Select-Object -First 8)) {
    $leaf = Split-Path $m.Path -Leaf
    Add-Activity -Time $null -Category 'Shell' -Source 'MuiCache' -Detail $leaf -Path $m.Path
    Add-Line ('NOTE: {0}' -f $leaf)
}
Write-Scan 'RunMRU / TypedPaths'
$mru = @(Get-ShellMruEntries)
Add-Line ('NOTE: {0} shell MRU entry(ies)' -f $mru.Count)
foreach ($r in ($mru | Select-Object -First 6)) {
    Add-Activity -Time $null -Category 'Shell' -Source $r.Source -Detail $r.Value
    Add-Line ('NOTE: [{0}] {1}' -f $r.Source, $r.Value)
}
Wait-NextStep

# STEP 4 — Jump lists & PowerShell history
Write-Step 4 'Jump Lists & PS History'
$jump = @(Get-JumpListEntries)
Add-Line ('NOTE: {0} jump list file(s) updated in window' -f $jump.Count)
foreach ($j in ($jump | Select-Object -First 8)) {
    Add-Activity -Time $j.Updated -Category 'JumpList' -Source 'AutomaticDestinations' -Detail $j.AppId
    Add-Line ('NOTE: {0}  {1}' -f $j.Updated.ToString('MM-dd HH:mm'), $j.AppId)
}
Write-Scan 'PowerShell history'
$psHist = @(Get-PowerShellHistoryEntries)
Add-Line ('NOTE: {0} recent PS command(s)' -f $psHist.Count)
foreach ($h in ($psHist | Select-Object -Last 8)) {
    Add-Activity -Time $null -Category 'PowerShell' -Source 'PSReadline' -Detail $h.Command
    Add-Line ('NOTE: > {0}' -f $h.Command)
}
Wait-NextStep

# STEP 5 — Execution history
Write-Step 5 'Execution History'
$bam = @()
$prefetch = @()
if ($isAdmin) {
    Write-Scan 'BAM/DAM'
    $bam = @(Get-BamEntries)
    Add-Line ('NOTE: {0} BAM/DAM execution(s)' -f $bam.Count)
    foreach ($b in ($bam | Select-Object -First 8)) {
        Add-Activity -Time $b.Time -Category 'Execution' -Source 'BAM' -Detail $b.Application -Path $b.Path
        Add-Line ('NOTE: {0}  {1}' -f $b.Time.ToString('MM-dd HH:mm'), $b.Application)
    }
    Write-Scan 'Prefetch'
    $prefetch = @(Get-PrefetchEntries)
    Add-Line ('NOTE: {0} prefetch file(s) in window' -f $prefetch.Count)
    foreach ($p in ($prefetch | Select-Object -First 8)) {
        $t = if ($p.Time) { $p.Time } else { $p.Access }
        Add-Activity -Time $t -Category 'Execution' -Source 'Prefetch' -Detail $p.FileName
        Add-Line ('NOTE: {0}  {1}' -f $t.ToString('MM-dd HH:mm'), $p.FileName)
    }
} else {
    Add-Line 'WARN: Admin required for BAM/Prefetch'
}
Wait-NextStep

# STEP 6 — Event logs
Write-Step 6 'Event Logs'
Write-Scan 'collecting logs'
$events = @(Get-EventLogEntries)
$script:CollectedEvents = $events
$clears = @(Get-LogClearEvents)
Add-Line ('NOTE: {0} event(s) collected' -f $events.Count)
if ($clears.Count -gt 0) {
    foreach ($c in $clears) {
        Add-Activity -Time $c.Time -Category 'Log Clear' -Source $c.Log -Detail $c.Detail
        Add-Line ('WARN: Log cleared {0} at {1}' -f $c.Log, $c.Time.ToString('yyyy-MM-dd HH:mm:ss'))
    }
} else {
    Add-Line 'NOTE: No log-clear events in window'
}
foreach ($ev in ($events | Where-Object { $_.Level -match 'Error|Warning' } | Select-Object -First 6)) {
    Add-Activity -Time $ev.Time -Category 'Event' -Source $ev.Log -Detail ('[{0}] {1}' -f $ev.Id, $ev.Source)
    Add-Line ('NOTE: {0} [{1}] {2}' -f $ev.Time.ToString('MM-dd HH:mm'), $ev.Level, $ev.Source)
}
Wait-NextStep

# STEP 7 — Registry activity
Write-Step 7 'Registry Activity'
Write-Scan 'UserAssist'
$ua = @(Get-UserAssistEntries)
Add-Line ('NOTE: {0} UserAssist program(s)' -f $ua.Count)
foreach ($u in ($ua | Select-Object -First 8)) {
    Add-Activity -Time $null -Category 'Program' -Source 'UserAssist' -Detail ('{0} (runs {1})' -f $u.Program, $u.Runs)
    Add-Line ('NOTE: x{0}  {1}' -f $u.Runs, $u.Program)
}
Write-Scan 'RecentDocs'
$rd = @(Get-RecentDocEntries)
Add-Line ('NOTE: {0} recent document(s)' -f $rd.Count)
foreach ($d in ($rd | Select-Object -First 6)) {
    Add-Activity -Time $null -Category 'Document' -Source 'RecentDocs' -Detail $d.Name
    Add-Line ('NOTE: {0}' -f $d.Name)
}
Wait-NextStep

# STEP 8 — Browsers, tasks & network
Write-Step 8 'Browsers, Tasks & Network'
$profiles = @(Get-BrowserProfiles)
if ($profiles.Count -eq 0) {
    Add-Line 'NOTE: No common browser profiles found'
} else {
    foreach ($bp in $profiles) {
        $hist = if ($bp.History) { 'history DB present' } else { 'no history DB' }
        Add-Line ('NOTE: {0} - {1}' -f $bp.Browser, $hist)
        Add-Activity -Time $null -Category 'Browser' -Source $bp.Browser -Detail $hist -Path $bp.Path
    }
}
$dlFolder = Join-Path $env:USERPROFILE 'Downloads'
if (Test-Path $dlFolder) {
    $dlRecent = @(Get-ChildItem $dlFolder -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $script:Since } |
        Sort-Object LastWriteTime -Descending)
    Add-Line ('NOTE: {0} file(s) touched in Downloads' -f $dlRecent.Count)
}
Write-Scan 'scheduled tasks'
$tasks = @(Get-ScheduledTaskActivity)
Add-Line ('NOTE: {0} task(s) ran in window' -f $tasks.Count)
foreach ($t in ($tasks | Select-Object -First 5)) {
    Add-Activity -Time $t.LastRun -Category 'Task' -Source 'Task Scheduler' -Detail $t.Task
    Add-Line ('NOTE: {0}  {1}' -f $t.LastRun.ToString('MM-dd HH:mm'), $t.Task)
}
Write-Scan 'active connections'
$net = @(Get-NetworkActivitySummary)
Add-Line ('NOTE: {0} established TCP connection(s)' -f $net.Count)
foreach ($n in ($net | Select-Object -First 5)) {
    Add-Line ('NOTE: {0} -> {1} ({2})' -f $n.Local, $n.Remote, $n.Process)
}
Wait-NextStep

# STEP 10 — Recycle bin, USB & WinObj prep
Write-Step 10 'Recycle Bin, USB & Objects'
$rb = @(Get-RecycleBinEntries)
Add-Line ('NOTE: {0} item(s) in Recycle Bin' -f $rb.Count)
foreach ($item in ($rb | Select-Object -First 5)) {
    Add-Line ('NOTE: Deleted {0}' -f $item.Name)
}
try {
    $usb = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" -ErrorAction Stop)
    if ($usb.Count -eq 0) { Add-Line 'NOTE: No removable drives connected' }
    else {
        foreach ($d in $usb) {
            Add-Line ('NOTE: USB/removable {0} ({1})' -f $d.DeviceID, $d.VolumeName)
        }
    }
} catch { Add-Line 'WARN: USB query failed' }
Write-Scan 'WinObj targets'
foreach ($wo in (Get-WinObjSummary)) {
    Add-Line ('NOTE: [{0}] {1}' -f $wo.Area, $wo.Note)
}
Wait-NextStep

# Explorers
if (-not $SkipExplorers) {
    Write-Step 11 'Last Activity Viewer'
    Start-NirsoftTool -Name 'LastActivityView' -Url 'https://www.nirsoft.net/utils/lastactivityview.zip' -ExeName 'LastActivityView.exe' -SubDir 'LastActivity'
    Wait-NextStep

    Write-Step 12 'Browser History & Downloads'
    Start-NirsoftTool -Name 'BrowserDownloadsView' -Url 'https://www.nirsoft.net/utils/browserdownloadsview.zip' -ExeName 'BrowserDownloadsView.exe' -SubDir 'BrowserDownloads'
    Start-NirsoftTool -Name 'BrowserHistoryView' -Url 'https://www.nirsoft.net/utils/browserhistoryview.zip' -ExeName 'BrowserHistoryView.exe' -SubDir 'BrowserHistory'
    Wait-NextStep

    Write-Step 13 'BAM, Prefetch & Event Logs'
    if ($isAdmin) {
        if ($bam.Count -gt 0) {
            Show-ListExplorer -Title 'BAM/DAM Executions' -Items $bam -Columns @('Time', 'Application', 'Path') -RowBuilder {
                param($lv, $item)
                $row = New-Object System.Windows.Forms.ListViewItem($item.Time.ToString('yyyy-MM-dd HH:mm:ss'))
                $row.SubItems.Add($item.Application) | Out-Null
                $row.SubItems.Add($item.Path) | Out-Null
                $lv.Items.Add($row) | Out-Null
            }
        }
        if ($prefetch.Count -gt 0) {
            Show-ListExplorer -Title 'Prefetch' -Items $prefetch -Columns @('Time', 'File', 'Size KB', 'Last Access') -RowBuilder {
                param($lv, $item)
                $t = if ($item.Time) { $item.Time.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
                $row = New-Object System.Windows.Forms.ListViewItem($t)
                $row.SubItems.Add($item.FileName) | Out-Null
                $row.SubItems.Add([string]$item.SizeKb) | Out-Null
                $row.SubItems.Add($item.Access.ToString('yyyy-MM-dd HH:mm:ss')) | Out-Null
                $lv.Items.Add($row) | Out-Null
            }
        }
    } else {
        Add-Line 'WARN: Admin required for BAM/Prefetch explorers'
    }
    if ($script:CollectedEvents.Count -gt 0) {
        try { Show-EventLogExplorer -Items $script:CollectedEvents } catch { Add-Line 'WARN: Event log explorer failed' }
    }
    if ($jump.Count -gt 0) {
        Show-ListExplorer -Title 'Jump Lists' -Items $jump -Columns @('Updated', 'AppId', 'File') -RowBuilder {
            param($lv, $item)
            $row = New-Object System.Windows.Forms.ListViewItem($item.Updated.ToString('yyyy-MM-dd HH:mm:ss'))
            $row.SubItems.Add($item.AppId) | Out-Null
            $row.SubItems.Add($item.File) | Out-Null
            $lv.Items.Add($row) | Out-Null
        }
    }
    Wait-NextStep

    Write-Step 14 'WinObj'
    Add-Line 'NOTE: WinObj opens - browse BaseNamedObjects and Sessions'
    Start-SysinternalsTool -Name 'WinObj' -ZipName 'WinObj' -ExeName 'WinObj.exe' -Wait
    Wait-NextStep

    Write-Step 15 'Timeline & USB'
    $sorted = @($script:Timeline | Sort-Object { if ($_.Time) { $_.Time } else { [datetime]::MinValue } } -Descending)
    try { Show-TimelineExplorer -Items $sorted } catch { Add-Line 'WARN: Timeline explorer failed' }
    Start-NirsoftTool -Name 'USBDeview' -Url 'https://www.nirsoft.net/utils/usbdeview.zip' -ExeName 'USBDeview.exe' -SubDir 'USBDeview'
    Start-NirsoftTool -Name 'ExecutedProgramsList' -Url 'https://www.nirsoft.net/utils/executedprogramslist.zip' -ExeName 'ExecutedProgramsList.exe' -SubDir 'ExecutedProgramsList'
}

# Export
$reportDir = Join-Path ([Environment]::GetFolderPath('Desktop')) ('Activity-Check-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
try {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    $txtPath = Join-Path $reportDir 'activity.txt'
    $csvPath = Join-Path $reportDir 'timeline.csv'
    $eventsPath = Join-Path $reportDir 'events.csv'
    @($script:AllLines) | Set-Content -Path $txtPath -Encoding UTF8
    $script:Timeline | ForEach-Object {
        [PSCustomObject]@{
            Time     = if ($_.Time) { $_.Time.ToString('o') } else { '' }
            Category = $_.Category
            Source   = $_.Source
            Detail   = $_.Detail
            Path     = $_.Path
        }
    } | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    if ($script:CollectedEvents.Count -gt 0) {
        $script:CollectedEvents | Export-Csv -Path $eventsPath -NoTypeInformation -Encoding UTF8
    }
    Write-Host ''
    Write-Host ('Report: {0}' -f $txtPath) -ForegroundColor DarkGray
    Write-Host ('Timeline: {0}' -f $csvPath) -ForegroundColor DarkGray
    if ($script:CollectedEvents.Count -gt 0) {
        Write-Host ('Events: {0}' -f $eventsPath) -ForegroundColor DarkGray
    }
} catch {}

Write-Host ''
Write-Host ('Done - {0} timeline entries' -f $script:Timeline.Count) -ForegroundColor Cyan
if (-not $NoPause) { Read-Host 'Enter' | Out-Null }
