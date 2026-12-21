<# : batch launcher - this file is both a .bat and a PowerShell script
@echo off
set "EFNT_FILE=%~f0"
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -Command ". ([scriptblock]::Create([IO.File]::ReadAllText($env:EFNT_FILE)))"
exit /b
#>
<#
  eFootball Connection Tool - version 1.3, created by xPR1MA
  - Live view of your current eFootball match connection (server/peer, ping, loss, jitter,
    packet rate, bandwidth, lag spikes) plus your local network health.
  - One-click, reversible optimizations.
  Runs as Administrator for packet analysis (uses Windows' built-in pktmon) and tweaks.
#>
param([switch]$NoElevate, [switch]$SelfTest)

$ErrorActionPreference = 'Continue'
$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if ($env:EFNT_NOELEVATE) { $NoElevate = $true }
$script:SelfFile =if ($env:EFNT_FILE) { $env:EFNT_FILE } else { $PSCommandPath }
if (-not $script:IsAdmin -and -not $NoElevate -and -not $SelfTest) {
    try {
        if ($env:EFNT_FILE) {
            # Running from the single-file .bat: re-run its embedded script elevated.
            $q = $env:EFNT_FILE -replace "'", "''"
            $cmd = "`$env:EFNT_FILE='$q'; . ([scriptblock]::Create([IO.File]::ReadAllText(`$env:EFNT_FILE)))"
            # (Don't launch through "conhost --headless": Windows Defender blocks that as malware-like.)
            Start-Process powershell.exe -Verb RunAs -ErrorAction Stop -ArgumentList @(
                '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-Command', $cmd)
        } else {
            Start-Process powershell.exe -Verb RunAs -ErrorAction Stop -ArgumentList @(
                '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"")
        }
        exit
    } catch {
        # Elevation declined: carry on in limited mode.
    }
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# Only one copy may run: two copies would stop each other's packet and frame captures.
if (-not $SelfTest) {
    $script:Mutex = New-Object System.Threading.Mutex($false, $(if ($env:EFNT_DEMO) { 'Global\eFootballConnectionToolDemo' } else { 'Global\eFootballConnectionTool' }))
    $owned = $false
    try { $owned = $script:Mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) {
        [System.Windows.MessageBox]::Show('eFootball Connection Tool is already running. Check your taskbar for the open window.', 'Already running', 'OK', 'Information') | Out-Null
        exit
    }
}

$script:Root       = if ($script:SelfFile) { Split-Path -Parent $script:SelfFile } else { (Get-Location).Path }
$script:BackupFile = Join-Path $script:Root 'efnt-backup.json'
$script:TempDir    = Join-Path $env:TEMP 'efnt'
New-Item -ItemType Directory -Force -Path $script:TempDir | Out-Null

# ----------------------------------------------------------------------------------------
# Packet analysis (runs in a background job). Captures the game's UDP traffic for a few
# seconds with pktmon and works out who the match traffic is going to and how smooth it is.
# ----------------------------------------------------------------------------------------
$script:AnalyzeBlock = {
    param([int[]]$Ports, [string[]]$LocalIPs, [int]$Seconds, [string]$Dir, [string]$ParseOnlyFile)

    function Parse-PktmonText([string]$Path, [string[]]$LocalIPs, [int]$Seconds) {
        $local = @{}; foreach ($ip in $LocalIPs) { $local[$ip] = $true }
        $reTime  = [regex]'(?<![\d.])(\d{1,2}):(\d{2}):(\d{2})\.(\d{1,9})'
        $reGroup = [regex]'PktGroupId (\d+)'
        $reSize  = [regex]'OriginalSize (\d+)'
        $reUdp   = [regex]'(\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}) > (\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}):\s*UDP(?:, length (\d+))?'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        $eps = @{}
        $curT = $null; $curG = $null; $curSize = 0
        $tMin = [double]::MaxValue; $tMax = 0.0
        foreach ($line in [System.IO.File]::ReadLines($Path)) {
            $m = $reTime.Match($line)
            if ($m.Success) {
                $frac = $m.Groups[4].Value.PadRight(9, '0').Substring(0, 9)
                $curT = [int]$m.Groups[1].Value * 3600 + [int]$m.Groups[2].Value * 60 + [int]$m.Groups[3].Value + [double]("0." + $frac)
                $g = $reGroup.Match($line); $curG = if ($g.Success) { $g.Groups[1].Value } else { $null }
                $s = $reSize.Match($line);  $curSize = if ($s.Success) { [int]$s.Groups[1].Value } else { 0 }
            }
            $u = $reUdp.Match($line)
            if (-not $u.Success -or $null -eq $curT) { continue }
            $src = $u.Groups[1].Value; $sp = $u.Groups[2].Value; $dst = $u.Groups[3].Value; $dp = $u.Groups[4].Value
            $len = if ($curSize -gt 0) { $curSize } elseif ($u.Groups[5].Success) { [int]$u.Groups[5].Value + 28 } else { 0 }
            $key = if ($curG) { "g$curG" } else { "$src.$sp>$dst.$dp|$len|$([math]::Round($curT * 1000))" }
            if (-not $seen.Add($key)) { continue }
            if ($local.ContainsKey($src) -and -not $local.ContainsKey($dst)) { $dir = 'out'; $remote = "${dst}:$dp" }
            elseif ($local.ContainsKey($dst) -and -not $local.ContainsKey($src)) { $dir = 'in'; $remote = "${src}:$sp" }
            else { continue }
            if (-not $eps.ContainsKey($remote)) {
                $eps[$remote] = @{ InP = 0; OutP = 0; InB = 0; OutB = 0; InT = New-Object System.Collections.Generic.List[double] }
            }
            $e = $eps[$remote]
            if ($dir -eq 'in') { $e.InP++; $e.InB += $len; $e.InT.Add($curT) } else { $e.OutP++; $e.OutB += $len }
            if ($curT -lt $tMin) { $tMin = $curT }; if ($curT -gt $tMax) { $tMax = $curT }
        }
        if ($eps.Count -eq 0) { return @{ Error = 'No match traffic seen. Are you in a match (not a menu)?' } }

        $dur = [math]::Max(1.0, [double]$Seconds)
        $list = foreach ($k in $eps.Keys) {
            $e = $eps[$k]
            $t = $e.InT.ToArray(); [array]::Sort($t)
            $jit = 0.0; $spikes = 0; $maxGap = 0.0; $meanD = 0.0
            if ($t.Count -ge 3) {
                $d = New-Object System.Collections.Generic.List[double]
                for ($i = 1; $i -lt $t.Count; $i++) { $d.Add(($t[$i] - $t[$i - 1]) * 1000) }
                $sorted = $d.ToArray(); [array]::Sort($sorted)
                $median = $sorted[[int]($sorted.Count / 2)]
                $meanD = ($d | Measure-Object -Average).Average
                $sum = 0.0; for ($i = 1; $i -lt $d.Count; $i++) { $sum += [math]::Abs($d[$i] - $d[$i - 1]) }
                if ($d.Count -gt 1) { $jit = $sum / ($d.Count - 1) }
                $thr = [math]::Max(100, 4 * $median)
                foreach ($x in $d) { if ($x -gt $thr) { $spikes++ }; if ($x -gt $maxGap) { $maxGap = $x } }
            }
            [pscustomobject]@{
                Remote = $k; Packets = $e.InP + $e.OutP
                InPps = [math]::Round($e.InP / $dur, 1); OutPps = [math]::Round($e.OutP / $dur, 1)
                DownKbps = [math]::Round($e.InB * 8 / 1000 / $dur, 1); UpKbps = [math]::Round($e.OutB * 8 / 1000 / $dur, 1)
                JitterMs = [math]::Round($jit, 1); Spikes = $spikes; MaxGapMs = [math]::Round($maxGap, 0)
                MeanGapMs = [math]::Round($meanD, 1)
            }
        }
        $list = @($list | Sort-Object Packets -Descending)
        return @{ Error = $null; Main = $list[0]; All = @($list | Select-Object -First 6); Seconds = $dur }
    }

    if ($ParseOnlyFile) { return Parse-PktmonText $ParseOnlyFile $LocalIPs $Seconds }

    $etl = Join-Path $Dir 'efnt.etl'; $txt = Join-Path $Dir 'efnt.txt'; $dbg = Join-Path $Dir 'pktmon_debug.txt'
    Remove-Item $etl, $txt -ErrorAction SilentlyContinue
    $log = New-Object System.Text.StringBuilder
    [void]$log.AppendLine("$(Get-Date -Format HH:mm:ss) ports: $($Ports -join ',')  local IPs: $($LocalIPs -join ',')")
    try {
        [void]$log.AppendLine('stop: ' + (pktmon stop 2>&1 | Out-String -Width 4096).Trim())
        [void]$log.AppendLine('filter remove: ' + (pktmon filter remove 2>&1 | Out-String -Width 4096).Trim())
        foreach ($p in ($Ports | Select-Object -First 32)) { [void]$log.AppendLine("filter $p" + ': ' + (pktmon filter add "EF$p" -t UDP -p $p 2>&1 | Out-String -Width 4096).Trim()) }
        $o = pktmon start --capture --comp nics --pkt-size 64 -f $etl -s 64 2>&1 | Out-String -Width 4096
        [void]$log.AppendLine("start (exit $LASTEXITCODE): $($o.Trim())")
        if ($LASTEXITCODE -ne 0) { return @{ Error = "pktmon could not start: $($o.Trim())" } }
        Start-Sleep -Seconds $Seconds
        [void]$log.AppendLine('stop: ' + (pktmon stop 2>&1 | Out-String -Width 4096).Trim())
        $etlSize = if (Test-Path $etl) { (Get-Item $etl).Length } else { -1 }
        [void]$log.AppendLine("etl size: $etlSize")
        [void]$log.AppendLine('etl2txt: ' + (pktmon etl2txt $etl -o $txt 2>&1 | Out-String -Width 4096).Trim())
        if (-not (Test-Path $txt)) { return @{ Error = 'pktmon produced no output.' } }
        $lines = @(Get-Content $txt -TotalCount 6)
        [void]$log.AppendLine("txt size: $((Get-Item $txt).Length); first lines:`r`n$($lines -join "`r`n")")
        $res = Parse-PktmonText $txt $LocalIPs $Seconds
        [void]$log.AppendLine("result: $(if ($res.Error) { $res.Error } else { $res.Main.Remote + ' ' + $res.Main.InPps + ' in/s' })")
        return $res
    } finally {
        pktmon stop 2>$null | Out-Null
        pktmon filter remove 2>$null | Out-Null
        try { [System.IO.File]::WriteAllText($dbg, $log.ToString()) } catch {}
    }
}

# ----------------------------------------------------------------------------------------
# Frame timing (background job). Records the game's frame "present" events from Windows'
# graphics tracing (Microsoft-Windows-DXGI, the same source PresentMon uses) for a few seconds.
# Reads nothing from the game itself.
# ----------------------------------------------------------------------------------------
$script:FrameBlock = {
    param([int]$ProcId, [int]$Seconds, [string]$Dir, [string]$ParseOnlyFile, [double]$HitchX = 3)

    function Parse-Frames([string]$Path, [int]$ProcId, [double]$HitchX = 3) {
        $text = [System.IO.File]::ReadAllText($Path)
        $reId = [regex]'<EventID[^>]*>(\d+)</EventID>'; $reT = [regex]'SystemTime="([^"]+)"'; $reP = [regex]'ProcessID="(\d+)"'
        $reProv = [regex]'<Provider Name="([^"]+)"'
        # Collect the game's events per (provider, event id).
        $byKey = @{}
        foreach ($chunk in ($text -split '<Event[ >]')) {
            $p = $reP.Match($chunk); if (-not $p.Success -or [int]$p.Groups[1].Value -ne $ProcId) { continue }
            $id = $reId.Match($chunk); if (-not $id.Success) { continue }
            $pv = $reProv.Match($chunk); $prov = if ($pv.Success) { $pv.Groups[1].Value } else { '?' }
            $t = $reT.Match($chunk); if (-not $t.Success) { continue }
            $key = "$prov#$($id.Groups[1].Value)"
            if (-not $byKey.ContainsKey($key)) { $byKey[$key] = New-Object System.Collections.Generic.List[double] }
            $byKey[$key].Add([datetime]::Parse($t.Groups[1].Value, $null, 'RoundtripKind').Ticks / 10000.0)
        }
        $summary = ($byKey.GetEnumerator() | Sort-Object { $_.Value.Count } -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Key)=$($_.Value.Count)" }) -join ', '
        # One event per frame: DXGI Present_Start (42) if the game uses it, otherwise the kernel's
        # present/flip events (DxgKrnl 184 Present, 168 Flip, 252 FlipMPO), as PresentMon does.
        $times = $null; $source = $null
        foreach ($k in 'Microsoft-Windows-DXGI#42', 'Microsoft-Windows-DxgKrnl#184', 'Microsoft-Windows-DxgKrnl#168', 'Microsoft-Windows-DxgKrnl#252') {
            if ($byKey.ContainsKey($k) -and $byKey[$k].Count -ge 10) { $times = $byKey[$k]; $source = $k; break }
        }
        if (-not $times) { return @{ Error = 'No frames captured from eFootball (is the game window open and not minimised?).'; Debug = $summary } }
        $arr = $times.ToArray(); [array]::Sort($arr)
        $d = New-Object System.Collections.Generic.List[double]
        for ($i = 1; $i -lt $arr.Count; $i++) { $g = $arr[$i] - $arr[$i - 1]; if ($g -gt 0.05 -and $g -lt 1000) { $d.Add($g) } }
        if ($d.Count -lt 10) { return @{ Error = 'Not enough frames to measure.' } }
        $s = $d.ToArray(); [array]::Sort($s)
        $avg = ($s | Measure-Object -Average).Average
        $median = $s[[int]($s.Count / 2)]
        $p99 = $s[[math]::Min($s.Count - 1, [int]([math]::Ceiling($s.Count * 0.99)) - 1)]
        $stutters = @($s | Where-Object { $_ -gt [math]::Max(2.5 * $median, $median + 10) }).Count
        $hitches = @($s | Where-Object { $_ -gt [math]::Max($HitchX * $median, $median + 10) }).Count   # MY THRESHOLDS frame limit
        @{ Error = $null; Fps = [math]::Round(1000 / $avg, 1); AvgMs = [math]::Round($avg, 2); Low1Fps = [math]::Round(1000 / $p99, 1)
           P99Ms = [math]::Round($p99, 1); Stutters = $stutters; Hitches = $hitches; Frames = $s.Count + 1; Debug = "using $source; $summary" }
    }

    if ($ParseOnlyFile) { return Parse-Frames $ParseOnlyFile $ProcId }

    $etl = Join-Path $Dir 'efnt_frames.etl'; $xml = Join-Path $Dir 'efnt_frames.xml'
    Remove-Item $etl, $xml -ErrorAction SilentlyContinue
    try {
        logman stop EFNT_Frames -ets 2>$null | Out-Null
        # DXGI (all keywords) + DxgKrnl "Present" keyword (0x8000000) - the kernel source works
        # for games that don't emit DXGI events, like the Xbox app version of eFootball.
        $pf = Join-Path $Dir 'efnt_providers.txt'
        [System.IO.File]::WriteAllLines($pf, [string[]]@(
            '"Microsoft-Windows-DXGI" 0xFFFFFFFFFFFFFFFF 5',
            '"Microsoft-Windows-DxgKrnl" 0x8000000 5'))
        $o = logman start EFNT_Frames -pf $pf -o $etl -ets 2>&1 | Out-String -Width 4096
        if ($LASTEXITCODE -ne 0) { return @{ Error = "Frame capture could not start: $($o.Trim())" } }
        Start-Sleep -Seconds $Seconds
        logman stop EFNT_Frames -ets | Out-Null
        tracerpt $etl -o $xml -of XML -y 2>$null | Out-Null
        if (-not (Test-Path $xml)) { return @{ Error = 'Frame capture produced no output.' } }
        $res = Parse-Frames $xml $ProcId $HitchX
        try { [System.IO.File]::WriteAllText((Join-Path $Dir 'frames_debug.txt'), "$(Get-Date -Format HH:mm:ss) pid $ProcId : $($res.Error) $($res.Debug)") } catch {}
        return $res
    } finally {
        logman stop EFNT_Frames -ets 2>$null | Out-Null
    }
}

if ($SelfTest) {
    $fx = Join-Path $script:TempDir 'selftest_frames.xml'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0"?><Events>')
    $t0 = [datetime]::new(2026, 12, 20, 19, 0, 0, [DateTimeKind]::Utc)
    for ($i = 0; $i -lt 300; $i++) {
        $ms = $i * 16.667; if ($i -gt 150) { $ms += 40 }
        $ts = $t0.AddTicks([long]($ms * 10000)).ToString('yyyy-MM-ddTHH:mm:ss.fffffff') + 'Z'
        [void]$sb.Append("<Event xmlns=`"http://schemas.microsoft.com/win/2004/08/events/event`"><System><Provider Name=`"Microsoft-Windows-DXGI`"/><EventID>42</EventID><TimeCreated SystemTime=`"$ts`"/><Execution ProcessID=`"1234`" ThreadID=`"1`"/></System></Event>")
        [void]$sb.Append("<Event><System><EventID>42</EventID><TimeCreated SystemTime=`"$ts`"/><Execution ProcessID=`"999`"/></System></Event>")
    }
    [void]$sb.Append('</Events>')
    [System.IO.File]::WriteAllText($fx, $sb.ToString())
    $fr = & $script:FrameBlock 1234 5 $script:TempDir $fx
    'FRAMES:'; $fr | Format-Table | Out-String -Width 4096 | Write-Output

    # Parser test against a synthetic pktmon text file.
    $f = Join-Path $script:TempDir 'selftest.txt'
    $lines = New-Object System.Collections.Generic.List[string]
    $t = 0.0
    for ($i = 0; $i -lt 300; $i++) {
        $t += 0.0333 + ((Get-Random -Minimum -3 -Maximum 4) / 1000.0); if ($i -eq 150) { $t += 0.25 }
        $ts = [timespan]::FromSeconds(43200 + $t)
        $stamp = '{0:00}:{1:00}:{2:00}.{3:000000000}' -f $ts.Hours, $ts.Minutes, $ts.Seconds, [int](($ts.TotalSeconds % 1) * 1e9)
        $lines.Add("$stamp PktGroupId $(1000+$i), PktNumber 1, Appearance 1, Direction Rx , Type Ethernet , Component 10, Edge 1, Filter 1 , OriginalSize 120, LoggedSize 64")
        $lines.Add("        AA-BB > CC-DD, ethertype IPv4 (0x0800), length 120: 203.0.113.7.5100 > 192.168.1.20.61000: UDP, length 78")
        $lines.Add("$stamp PktGroupId $(1000+$i), PktNumber 1, Appearance 2, Direction Rx , Type Ethernet , Component 11, Edge 1, Filter 1 , OriginalSize 120, LoggedSize 64")
        $lines.Add("        AA-BB > CC-DD, ethertype IPv4 (0x0800), length 120: 203.0.113.7.5100 > 192.168.1.20.61000: UDP, length 78")
        $lines.Add("$stamp PktGroupId $(5000+$i), PktNumber 1, Appearance 1, Direction Tx , Type Ethernet , Component 10, Edge 1, Filter 1 , OriginalSize 90, LoggedSize 64")
        $lines.Add("        CC-DD > AA-BB, ethertype IPv4 (0x0800), length 90: 192.168.1.20.61000 > 203.0.113.7.5100: UDP, length 48")
    }
    [System.IO.File]::WriteAllLines($f, $lines)
    $r = & $script:AnalyzeBlock @() @('192.168.1.20') 10 $script:TempDir $f
    $r.Main | Format-List | Out-String -Width 4096 | Write-Output
    return
}

# Hide the console window behind the GUI.
try {
    Add-Type -Name Win -Namespace EFNT -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int n);
'@
    [EFNT.Win]::ShowWindow([EFNT.Win]::GetConsoleWindow(), 0) | Out-Null
} catch {}

# Controller + display helpers (compiled once at start).
$script:LatencyCs = @'
using System;
using System.Threading;
using System.Diagnostics;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Net;
using System.Net.NetworkInformation;

namespace EFNT {
    // Reads the controller through XInput (Windows' standard controller API) on a background
    // thread, timing how often it sends new reports. Never touches the game.
    public static class Pad {
        [StructLayout(LayoutKind.Sequential)] struct GP { public ushort b; public byte lt, rt; public short lx, ly, rx, ry; }
        [StructLayout(LayoutKind.Sequential)] struct ST { public uint pkt; public GP g; }
        [StructLayout(LayoutKind.Sequential)] struct BI { public byte type; public byte level; }
        [DllImport("xinput1_4.dll")] static extern uint XInputGetState(uint i, out ST s);
        [DllImport("xinput1_4.dll")] static extern uint XInputGetBatteryInformation(uint i, byte devType, out BI b);
        [DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint p);
        [DllImport("winmm.dll")] static extern uint timeEndPeriod(uint p);

        static Thread worker; static volatile bool run;
        static readonly object L = new object();
        static readonly List<double> changes = new List<double>();
        static Stopwatch sw = Stopwatch.StartNew();
        public static volatile int Index = -1;
        public static volatile int BatteryType = -1;   // 1 = wired, 2/3 = wireless (batteries), 0xFF = unknown
        public static volatile int BatteryLevel = -1;  // 0 empty .. 3 full

        public static void Start() {
            if (worker != null) return;
            run = true;
            worker = new Thread(Loop); worker.IsBackground = true; worker.Priority = ThreadPriority.AboveNormal;
            worker.Start();
        }
        public static void Stop() { run = false; }

        static void Loop() {
            timeBeginPeriod(1);
            try {
                uint last = 0; int idx = -1; double lastScan = -10000, lastBatt = -10000;
                while (run) {
                    double now = sw.Elapsed.TotalMilliseconds;
                    if (idx < 0) {
                        if (now - lastScan > 1000) {
                            lastScan = now;
                            for (uint i = 0; i < 4; i++) { ST s; if (XInputGetState(i, out s) == 0) { idx = (int)i; last = s.pkt; break; } }
                            Index = idx;
                        }
                        if (idx < 0) { Thread.Sleep(250); continue; }
                    }
                    if (now - lastBatt > 5000) {
                        lastBatt = now; BI bi;
                        if (XInputGetBatteryInformation((uint)idx, 0, out bi) == 0) { BatteryType = bi.type; BatteryLevel = bi.level; }
                    }
                    ST st;
                    if (XInputGetState((uint)idx, out st) != 0) { idx = -1; Index = -1; BatteryType = -1; continue; }
                    if (st.pkt != last) {
                        last = st.pkt;
                        lock (L) { changes.Add(now); if (changes.Count > 4000) changes.RemoveRange(0, 2000); }
                    }
                    Thread.Sleep(1);
                }
            } finally { timeEndPeriod(1); }
        }

        // Returns { rateHz, intervalMs, reportsInWindow } over the last 2 s, or rate 0 if the
        // controller wasn't being moved enough to measure.
        public static double[] Stats() {
            double now = sw.Elapsed.TotalMilliseconds;
            List<double> d = new List<double>();
            int n = 0;
            lock (L) {
                double prev = -1;
                foreach (double t in changes) {
                    if (t < now - 2000) continue;
                    n++;
                    if (prev >= 0) { double gap = t - prev; if (gap < 50) d.Add(gap); }
                    prev = t;
                }
            }
            if (d.Count < 40) return new double[] { 0, 0, n };
            d.Sort();
            double median = d[d.Count / 2];
            if (median < 0.5) median = 0.5;
            return new double[] { 1000.0 / median, median, n };
        }
    }

    public class PeerStat {
        public string Remote; public string Ip; public int Port;
        public double InPps, OutPps, DownKbps, UpKbps, JitterMs, MaxGapMs, MeanGapMs, AgeSec, IdleSec, StreamSec;
        public int Spikes, Packets, InPackets;
    }

    // Continuous packet capture: runs "pktmon ... -m real-time" and reads its output live,
    // keeping per-remote-endpoint stats for the game's UDP ports only.
    public static class Live {
        class Pkt { public double Ts; public double At; public bool In; public int Len; }
        class Peer { public double FirstAt; public double LastAt; public double FirstTs = -1; public double LastTs; public List<Pkt> P = new List<Pkt>(); }
        static Process proc;
        static readonly object L = new object();
        static readonly Dictionary<string, Peer> peers = new Dictionary<string, Peer>();
        static volatile HashSet<int> ports = new HashSet<int>();
        static volatile HashSet<string> local = new HashSet<string>();
        static readonly Stopwatch sw = Stopwatch.StartNew();
        static readonly StringBuilder sample = new StringBuilder();
        public static volatile int Lines, Packets; static double lastTs;
        public static volatile string LastError = "";
        static readonly Regex reTime = new Regex(@"(?<![\d.])(\d{1,2}):(\d{2}):(\d{2})\.(\d{1,9})", RegexOptions.Compiled);
        static readonly Regex reGroup = new Regex(@"PktGroupId (\d+)", RegexOptions.Compiled);
        static readonly Regex reSize = new Regex(@"OriginalSize (\d+)", RegexOptions.Compiled);
        static readonly Regex reUdp = new Regex(@"(\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}) > (\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}):\s*UDP(?:, length (\d+))?", RegexOptions.Compiled);

        public static bool Running { get { try { return proc != null && !proc.HasExited; } catch { return false; } } }
        public static double Now { get { return sw.Elapsed.TotalMilliseconds; } }
        public static void SetPorts(int[] p) { ports = new HashSet<int>(p); }
        public static void SetLocal(string[] ips) { local = new HashSet<string>(ips); }
        public static string Sample() { lock (sample) return sample.ToString(); }

        public static bool Start() { return StartWith("pktmon.exe", "start --capture --comp nics --pkt-size 64 -m real-time"); }
        public static bool StartWith(string exe, string args) {
            Lines = 0; Packets = 0; LastError = "";
            lock (sample) sample.Clear();
            lock (L) peers.Clear();
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.UseShellExecute = false; psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; psi.RedirectStandardInput = true;
            try { proc = Process.Start(psi); } catch (Exception e) { LastError = e.Message; return false; }
            Thread r = new Thread(Read); r.IsBackground = true; r.Start();
            Thread er = new Thread(delegate () { try { string s; while ((s = proc.StandardError.ReadLine()) != null) { if (s.Trim().Length > 0) LastError = s; } } catch { } });
            er.IsBackground = true; er.Start();
            return true;
        }
        public static void Stop() { try { if (proc != null && !proc.HasExited) proc.Kill(); } catch { } }

        static void Read() {
            double curT = -1; string curG = null; int curSize = 0;
            HashSet<string> seen = new HashSet<string>(); Queue<string> seenQ = new Queue<string>();
            try {
                string line;
                while ((line = proc.StandardOutput.ReadLine()) != null) {
                    Lines++;
                    if (Lines <= 30) lock (sample) sample.AppendLine(line);
                    Match m = reTime.Match(line);
                    if (m.Success) {
                        string frac = m.Groups[4].Value.PadRight(9, '0').Substring(0, 9);
                        curT = int.Parse(m.Groups[1].Value) * 3600 + int.Parse(m.Groups[2].Value) * 60 + int.Parse(m.Groups[3].Value) + double.Parse("0." + frac, System.Globalization.CultureInfo.InvariantCulture);
                        Match g = reGroup.Match(line); curG = g.Success ? g.Groups[1].Value : null;
                        Match sz = reSize.Match(line); curSize = sz.Success ? int.Parse(sz.Groups[1].Value) : 0;
                    }
                    Match u = reUdp.Match(line);
                    if (!u.Success || curT < 0) continue;
                    string src = u.Groups[1].Value, sp = u.Groups[2].Value, dst = u.Groups[3].Value, dp = u.Groups[4].Value;
                    int len = curSize > 0 ? curSize : (u.Groups[5].Success ? int.Parse(u.Groups[5].Value) + 28 : 0);
                    string key = curG != null ? "g" + curG : src + sp + ">" + dst + dp + "|" + len + "|" + Math.Round(curT * 1000);
                    if (!seen.Add(key)) continue;
                    seenQ.Enqueue(key); if (seenQ.Count > 5000) seen.Remove(seenQ.Dequeue());
                    HashSet<string> lc = local; HashSet<int> pt = ports;
                    bool inb; string remote; int lport;
                    if (lc.Contains(dst) && !lc.Contains(src)) { inb = true; remote = src + ":" + sp; lport = int.Parse(dp); }
                    else if (lc.Contains(src) && !lc.Contains(dst)) { inb = false; remote = dst + ":" + dp; lport = int.Parse(sp); }
                    else continue;
                    if (!pt.Contains(lport)) continue;
                    Packets++;
                    double at = Now;
                    lock (L) {
                        Peer pe;
                        if (!peers.TryGetValue(remote, out pe)) { pe = new Peer(); pe.FirstAt = at; peers[remote] = pe; }
                        pe.LastAt = at; if (pe.FirstTs < 0) pe.FirstTs = curT * 1000; pe.LastTs = curT * 1000; if (curT * 1000 > lastTs) lastTs = curT * 1000;
                        Pkt p = new Pkt(); p.Ts = curT * 1000; p.At = at; p.In = inb; p.Len = len; pe.P.Add(p);
                        if (pe.P.Count > 20000) pe.P.RemoveRange(0, 10000);
                    }
                }
            } catch (Exception e) { LastError = e.Message; }
        }

        // Heartbeat: for each of the last N seconds (capture time), the longest wait between packets
        // arriving from this endpoint. -1 = nothing arrived that second, -2 = before the connection began.
        public static double[] GapSeries(string remote, int n) {
            double[] r = new double[n];
            for (int i = 0; i < n; i++) r[i] = -2;
            lock (L) {
                Peer pe;
                if (!peers.TryGetValue(remote, out pe)) return r;
                double start = lastTs - n * 1000.0;
                double prev = -1;
                for (int i = 0; i < n; i++) { double b0 = start + i * 1000.0; if (b0 + 1000 > pe.FirstTs) r[i] = -1; }
                List<double> ts = new List<double>();
                foreach (Pkt p in pe.P) if (p.In) ts.Add(p.Ts);
                ts.Sort();
                foreach (double t in ts) {
                    if (prev >= 0 && t >= start) {
                        int b = (int)Math.Floor((t - start) / 1000.0);
                        if (b >= 0 && b < n) { double g = t - prev; if (g > r[b]) r[b] = g; }
                    }
                    prev = t;
                }
            }
            return r;
        }
        // Stutter counting: every gap over thrMs between packets arriving from this endpoint that ended
        // after capture time sinceTs. Returns [endTs, gapMs, endTs, gapMs, ..., newestTs].
        public static double[] GapEvents(string remote, double thrMs, double sinceTs) {
            List<double> r = new List<double>();
            double newest = sinceTs;
            lock (L) {
                Peer pe;
                if (peers.TryGetValue(remote, out pe)) {
                    List<double> ts = new List<double>();
                    foreach (Pkt p in pe.P) if (p.In) ts.Add(p.Ts);
                    ts.Sort();
                    double prev = -1;
                    foreach (double t in ts) {
                        if (prev >= 0 && t > sinceTs && t - prev > thrMs) { r.Add(t); r.Add(t - prev); }
                        prev = t; if (t > newest) newest = t;
                    }
                }
            }
            r.Add(newest);
            return r.ToArray();
        }
        // Packets received from this endpoint in each whole second after sinceSec (capture time),
        // up to the last second that was followed by more packets (so the end of a match isn't a "dip").
        // Returns [second, count, second, count, ..., lastSecond].
        public static double[] RateBuckets(string remote, double sinceSec) {
            List<double> r = new List<double>();
            double lastOut = sinceSec;
            lock (L) {
                Peer pe;
                if (peers.TryGetValue(remote, out pe) && pe.FirstTs >= 0) {
                    double lastIn = -1;
                    foreach (Pkt p in pe.P) if (p.In && p.Ts > lastIn) lastIn = p.Ts;
                    double last = Math.Floor(lastIn / 1000) - 1;
                    double from = Math.Max(Math.Floor(pe.FirstTs / 1000) + 1, sinceSec + 1);
                    if (last - from > 120) from = last - 120;
                    if (lastIn >= 0 && last >= from) {
                        Dictionary<long, int> c = new Dictionary<long, int>();
                        foreach (Pkt p in pe.P) {
                            if (!p.In) continue;
                            long b = (long)Math.Floor(p.Ts / 1000);
                            if (b >= from && b <= last) { int x; c.TryGetValue(b, out x); c[b] = x + 1; }
                        }
                        for (double b = from; b <= last; b++) { int x; c.TryGetValue((long)b, out x); r.Add(b); r.Add(x); }
                        lastOut = last;
                    }
                }
            }
            r.Add(lastOut);
            return r.ToArray();
        }
        // Packets received from this endpoint in each of the last N seconds (-2 = before it began).
        public static double[] RateSeries(string remote, int n) {
            double[] r = new double[n];
            for (int i = 0; i < n; i++) r[i] = -2;
            lock (L) {
                Peer pe;
                if (!peers.TryGetValue(remote, out pe)) return r;
                double start = lastTs - n * 1000.0;
                for (int i = 0; i < n; i++) { double b0 = start + i * 1000.0; if (b0 + 1000 > pe.FirstTs) r[i] = 0; }
                foreach (Pkt p in pe.P) {
                    if (!p.In || p.Ts < start) continue;
                    int b = (int)Math.Floor((p.Ts - start) / 1000.0);
                    if (b >= 0 && b < n && r[b] >= 0) r[b]++;
                }
            }
            return r;
        }
        public static PeerStat[] Snapshot(double windowSec) {
            double now = Now, from = now - windowSec * 1000;
            List<PeerStat> res = new List<PeerStat>();
            lock (L) {
                List<string> dead = new List<string>();
                foreach (KeyValuePair<string, Peer> kv in peers) {
                    Peer pe = kv.Value;
                    if (pe.LastAt < now - 300000) { dead.Add(kv.Key); continue; }
                    int inP = 0, outP = 0; long inB = 0, outB = 0; List<double> ts = new List<double>();
                    foreach (Pkt p in pe.P) {
                        if (p.At < from) continue;
                        if (p.In) { inP++; inB += p.Len; ts.Add(p.Ts); } else { outP++; outB += p.Len; }
                    }
                    if (inP + outP == 0) continue;
                    PeerStat s = new PeerStat();
                    s.Remote = kv.Key; int c = kv.Key.LastIndexOf(':');
                    s.Ip = kv.Key.Substring(0, c); s.Port = int.Parse(kv.Key.Substring(c + 1));
                    double streamSec = Math.Max(0, (pe.LastTs - pe.FirstTs) / 1000.0); double span = Math.Min(windowSec, Math.Max(1.0, streamSec));
                    s.InPps = Math.Round(inP / span, 1); s.OutPps = Math.Round(outP / span, 1);
                    s.DownKbps = Math.Round(inB * 8 / 1000.0 / span, 1); s.UpKbps = Math.Round(outB * 8 / 1000.0 / span, 1);
                    s.AgeSec = (now - pe.FirstAt) / 1000.0; s.IdleSec = Math.Max(0, (lastTs - pe.LastTs) / 1000.0); s.StreamSec = streamSec; s.Packets = inP + outP; s.InPackets = inP;
                    ts.Sort();
                    if (ts.Count >= 3) {
                        List<double> d = new List<double>();
                        for (int i = 1; i < ts.Count; i++) { double g = ts[i] - ts[i - 1]; if (g >= 0 && g < 5000) d.Add(g); }
                        if (d.Count >= 2) {
                            List<double> sorted = new List<double>(d); sorted.Sort();
                            double median = sorted[sorted.Count / 2], sum = 0, j = 0, mx = 0; int spikes = 0;
                            foreach (double x in d) sum += x;
                            for (int i = 1; i < d.Count; i++) j += Math.Abs(d[i] - d[i - 1]);
                            double thr = Math.Max(100, 4 * median);
                            foreach (double x in d) { if (x > thr) spikes++; if (x > mx) mx = x; }
                            s.MeanGapMs = Math.Round(sum / d.Count, 1); s.JitterMs = Math.Round(j / (d.Count - 1), 1);
                            s.Spikes = spikes; s.MaxGapMs = Math.Round(mx, 0);
                        }
                    }
                    res.Add(s);
                }
                foreach (string k in dead) peers.Remove(k);
            }
            res.Sort(delegate (PeerStat a, PeerStat b) { return b.Packets.CompareTo(a.Packets); });
            return res.ToArray();
        }
    }

    // Pre-match connection test: pings several targets in rounds on a background thread.
    // Phase 1 = idle; optional phase 2 = while downloading test data (shows bufferbloat).
    public static class NetTest {
        public static volatile bool Running, Done;
        public static double[][] Results;     // [target][round] ms, -1 = lost
        public static int IdleRounds, LoadRounds;
        public static double LoadMbps;
        public static string LoadError = "";
        static volatile bool loading;
        public static void Start(string[] targets, int idle, int load, int intervalMs, string loadUrl) {
            if (Running) return;
            Running = true; Done = false; IdleRounds = idle; LoadRounds = load; LoadMbps = 0; LoadError = "";
            Results = new double[targets.Length][];
            for (int t = 0; t < targets.Length; t++) Results[t] = new double[idle + load];
            Thread th = new Thread(delegate () {
                try {
                    Ping[] pings = new Ping[targets.Length];
                    for (int t = 0; t < targets.Length; t++) pings[t] = new Ping();
                    Thread dl = null;
                    for (int r = 0; r < idle + load; r++) {
                        if (r == idle && load > 0) {
                            loading = true;
                            dl = new Thread(delegate () { Download(loadUrl); }); dl.IsBackground = true; dl.Start();
                            Thread.Sleep(1000);   // let the download ramp up
                        }
                        Stopwatch sw = Stopwatch.StartNew();
                        System.Threading.Tasks.Task<PingReply>[] tasks = new System.Threading.Tasks.Task<PingReply>[targets.Length];
                        for (int t = 0; t < targets.Length; t++) tasks[t] = pings[t].SendPingAsync(targets[t], 1000);
                        for (int t = 0; t < targets.Length; t++) {
                            try { tasks[t].Wait(); Results[t][r] = tasks[t].Result.Status == IPStatus.Success ? tasks[t].Result.RoundtripTime : -1; }
                            catch { Results[t][r] = -1; }
                        }
                        int rest = intervalMs - (int)sw.ElapsedMilliseconds;
                        if (rest > 0) Thread.Sleep(rest);
                    }
                    loading = false;
                    if (dl != null) dl.Join(3000);
                } catch (Exception e) { LoadError = e.Message; }
                finally { loading = false; Running = false; Done = true; }
            });
            th.IsBackground = true; th.Start();
        }
        static void Download(string url) {
            long bytes = 0; Stopwatch sw = Stopwatch.StartNew();
            try {
                while (loading) {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Timeout = 10000; req.ReadWriteTimeout = 10000;
                    using (WebResponse resp = req.GetResponse())
                    using (System.IO.Stream s = resp.GetResponseStream()) {
                        byte[] buf = new byte[65536]; int n;
                        while (loading && (n = s.Read(buf, 0, buf.Length)) > 0) bytes += n;
                    }
                }
            } catch (Exception e) { LoadError = e.Message; }
            double sec = Math.Max(0.5, sw.Elapsed.TotalSeconds);
            LoadMbps = Math.Round(bytes * 8 / 1e6 / sec, 1);
        }
    }

    // Makes a window that never takes keyboard focus from the game when clicked, and stays out of Alt+Tab.
    public static class NoAct {
        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
        [DllImport("user32.dll")] static extern int SetWindowLong(IntPtr h, int i, int v);
        public static void Apply(IntPtr h) { SetWindowLong(h, -20, GetWindowLong(h, -20) | 0x08000000 | 0x80); }
    }

    public static class Display {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DEVMODE {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
            public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; public int dmFields;
            public int dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
            public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
            public short dmLogPixels; public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
            public int dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct MONITORINFOEX { public int cbSize; public int l, t, r, b; public int wl, wt, wr, wb; public uint flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string szDevice; }
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettings(string dev, int mode, ref DEVMODE dm);
        [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr h, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool GetMonitorInfo(IntPtr m, ref MONITORINFOEX mi);

        // Refresh rate (Hz) of the monitor showing the given window (primary monitor if none).
        public static int RefreshFor(IntPtr hwnd) {
            IntPtr mon = MonitorFromWindow(hwnd, 1);
            MONITORINFOEX mi = new MONITORINFOEX(); mi.cbSize = Marshal.SizeOf(typeof(MONITORINFOEX));
            string dev = null;
            if (mon != IntPtr.Zero && GetMonitorInfo(mon, ref mi)) dev = mi.szDevice;
            DEVMODE dm = new DEVMODE(); dm.dmSize = (short)Marshal.SizeOf(typeof(DEVMODE));
            if (EnumDisplaySettings(dev, -1, ref dm)) return dm.dmDisplayFrequency;
            return 0;
        }
    }
}
'@
try { Add-Type -TypeDefinition $script:LatencyCs -ErrorAction Stop; [EFNT.Pad]::Start(); $script:PadOk = $true } catch { $script:PadOk = $false; $script:PadErr = $_.Exception.Message }

# ----------------------------------------------------------------------------------------
# UI
# ----------------------------------------------------------------------------------------
function Tile([string]$name, [string]$label) {
    "<Grid Margin='4'><Border Style='{StaticResource Tile}' Margin='0'><StackPanel><TextBlock Style='{StaticResource Lbl}' Text='$label'/><TextBlock x:Name='$name' Style='{StaticResource Val}' Text='--'/></StackPanel></Border><Path Style='{StaticResource CornerTL}'/><Path Style='{StaticResource CornerBR}'/></Grid>"
}

$xamlText = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="eFootball Connection Tool" Width="1060" Height="800" MinWidth="900" MinHeight="640"
        Foreground="#D8ECFF" FontFamily="Bahnschrift" FontSize="13">
  <Window.Background>
    <DrawingBrush TileMode="Tile" Viewport="0,0,44,44" ViewportUnits="Absolute">
      <DrawingBrush.Drawing>
        <DrawingGroup>
          <GeometryDrawing Brush="#04061A"><GeometryDrawing.Geometry><RectangleGeometry Rect="0,0,44,44"/></GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing>
            <GeometryDrawing.Pen><Pen Brush="#0D1640" Thickness="1"/></GeometryDrawing.Pen>
            <GeometryDrawing.Geometry><GeometryGroup><LineGeometry StartPoint="0,0" EndPoint="44,0"/><LineGeometry StartPoint="0,0" EndPoint="0,44"/></GeometryGroup></GeometryDrawing.Geometry>
          </GeometryDrawing>
        </DrawingGroup>
      </DrawingBrush.Drawing>
    </DrawingBrush>
  </Window.Background>
  <Window.Resources>
    <LinearGradientBrush x:Key="Neon" StartPoint="0,0" EndPoint="1,1">
      <GradientStop Color="#2FD8FF" Offset="0"/><GradientStop Color="#B44CFF" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="NeonBar" StartPoint="0,0" EndPoint="1,0">
      <GradientStop Color="#3D7BFF" Offset="0"/><GradientStop Color="#B44CFF" Offset="1"/>
    </LinearGradientBrush>
    <Style x:Key="Tile" TargetType="Border">
      <Setter Property="Background" Value="#0A0F2A"/><Setter Property="CornerRadius" Value="2"/>
      <Setter Property="BorderBrush" Value="{StaticResource Neon}"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="12,8"/><Setter Property="Margin" Value="4"/>
      <Setter Property="Effect"><Setter.Value><DropShadowEffect Color="#2F8BFF" BlurRadius="12" ShadowDepth="0" Opacity="0.35"/></Setter.Value></Setter>
    </Style>
    <Style x:Key="CornerTL" TargetType="Path">
      <Setter Property="Data" Value="M0,10 L0,0 L10,0"/><Setter Property="Stroke" Value="#B44CFF"/><Setter Property="StrokeThickness" Value="2"/>
      <Setter Property="HorizontalAlignment" Value="Left"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="IsHitTestVisible" Value="False"/>
    </Style>
    <Style x:Key="CornerBR" TargetType="Path">
      <Setter Property="Data" Value="M10,0 L10,10 L0,10"/><Setter Property="Stroke" Value="#2FD8FF"/><Setter Property="StrokeThickness" Value="2"/>
      <Setter Property="HorizontalAlignment" Value="Right"/><Setter Property="VerticalAlignment" Value="Bottom"/><Setter Property="IsHitTestVisible" Value="False"/>
    </Style>
    <Style x:Key="Lbl" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#5FA8FF"/><Setter Property="FontSize" Value="11"/><Setter Property="FontFamily" Value="Bahnschrift"/>
    </Style>
    <Style x:Key="Val" TargetType="TextBlock">
      <Setter Property="FontSize" Value="18"/><Setter Property="FontWeight" Value="Bold"/><Setter Property="FontFamily" Value="Bahnschrift"/>
      <Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="Foreground" Value="#D8ECFF"/>
    </Style>
    <Style x:Key="H" TargetType="TextBlock">
      <Setter Property="FontSize" Value="13"/><Setter Property="FontWeight" Value="Bold"/><Setter Property="FontFamily" Value="Bahnschrift"/>
      <Setter Property="Margin" Value="4,16,4,6"/><Setter Property="Padding" Value="12,4"/><Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="Foreground" Value="#04061A"/><Setter Property="Background" Value="{StaticResource NeonBar}"/>
      <Setter Property="Effect"><Setter.Value><DropShadowEffect Color="#B44CFF" BlurRadius="14" ShadowDepth="0" Opacity="0.7"/></Setter.Value></Setter>
    </Style>
    <Style x:Key="Note" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#6F86C0"/><Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Margin" Value="4,2,4,6"/>
    </Style>
    <Style TargetType="Button">
      <Setter Property="Foreground" Value="#2FD8FF"/><Setter Property="Background" Value="#0A0F2A"/>
      <Setter Property="BorderBrush" Value="#2FD8FF"/><Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="4"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontFamily" Value="Bahnschrift"/><Setter Property="FontWeight" Value="Bold"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" Padding="{TemplateBinding Padding}">
              <Border.Effect><DropShadowEffect Color="#2F8BFF" BlurRadius="10" ShadowDepth="0" Opacity="0.55"/></Border.Effect>
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="bd" Property="Background" Value="#24104A"/><Setter TargetName="bd" Property="BorderBrush" Value="#B44CFF"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="#5FA8FF"/><Setter Property="FontFamily" Value="Bahnschrift"/><Setter Property="FontWeight" Value="Bold"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="bd" BorderBrush="#1C2A5A" BorderThickness="1" Background="#0A0F2A" Padding="18,6" Margin="0,0,6,4">
              <ContentPresenter ContentSource="Header"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bd" Property="Background" Value="{StaticResource NeonBar}"/>
                <Setter TargetName="bd" Property="BorderBrush" Value="#2FD8FF"/>
                <Setter Property="Foreground" Value="#04061A"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="#B44CFF"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="CheckBox"><Setter Property="Foreground" Value="#6F86C0"/></Style>
    <Style TargetType="GridViewColumnHeader">
      <Setter Property="Background" Value="#0E1640"/><Setter Property="Foreground" Value="#5FA8FF"/><Setter Property="FontFamily" Value="Bahnschrift"/>
      <Setter Property="BorderBrush" Value="#1C2A5A"/><Setter Property="Padding" Value="6,4"/>
    </Style>
    <Style TargetType="ListView">
      <Setter Property="Background" Value="#070A1A"/><Setter Property="Foreground" Value="#9FD8FF"/><Setter Property="FontFamily" Value="Bahnschrift"/>
      <Setter Property="BorderBrush" Value="#1C2A5A"/>
    </Style>
  </Window.Resources>
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="#CC04061A" Padding="16,10" BorderBrush="{StaticResource NeonBar}" BorderThickness="0,0,0,2">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <StackPanel VerticalAlignment="Center">
            <TextBlock Text="VERSION 1.3  //  NET.LINK" FontFamily="Bahnschrift" FontSize="10" Foreground="#5FA8FF"/>
            <!-- Written as content (not Text=) so the capitals rule keeps the creator's exact spelling. -->
            <TextBlock FontFamily="Bahnschrift" FontSize="11" Foreground="#8FA6D8" Margin="0,3,0,0">CREATED BY <Run FontWeight="Bold" Foreground="#C58BFF">xPR1MA</Run></TextBlock>
          </StackPanel>
          <!-- Logo banner: icon + wordmark (both drawn at start-up from the logo's vectors) -->
          <StackPanel Grid.Column="1" Orientation="Horizontal" Margin="16,0" VerticalAlignment="Center">
            <Image x:Name="imgLogo" Width="70" Height="70" Margin="0,0,10,0" VerticalAlignment="Center"/>
            <Canvas x:Name="cvWord" Width="330" Height="72" VerticalAlignment="Center"/>
          </StackPanel>
          <TextBlock x:Name="tbAdmin" Grid.Column="2" VerticalAlignment="Center" HorizontalAlignment="Right" TextAlignment="Right" TextWrapping="Wrap"
                     FontFamily="Bahnschrift" FontSize="10" Foreground="#5FA8FF"/>
        </Grid>
        <TextBlock x:Name="tbGame" Grid.Row="1" Text="Looking for eFootball..." FontFamily="Bahnschrift" Foreground="#B44CFF"
                   HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" Margin="0,4,0,0"/>
        <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,8,0,0">
          <Button x:Name="btnTop" Padding="10,3" FontSize="11"
                  Content="PIN: ALWAYS ON TOP" ToolTip="Keep this window above every other window, including the game in borderless/windowed mode"/>
          <Button x:Name="btnMini" Padding="10,3" FontSize="11" Margin="8,0,0,0"
                  Content="POP OUT: IN-GAME MONITOR" ToolTip="Small always-on-top monitor with the live graph and key stats, for playing"/>
        </StackPanel>
      </Grid>
    </Border>
    <TabControl Background="Transparent" BorderThickness="0" Margin="8">
      <TabItem Header="LIVE MATCH">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="6">
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <DockPanel>
                <StackPanel DockPanel.Dock="Right" VerticalAlignment="Center">
                  <Button x:Name="btnAnalyze" Content="Analyze match now"/>
                  <Button x:Name="btnTest" Content="Test my connection" Margin="0,6,0,0" ToolTip="10-second pre-match test against the eFootball servers (results on the Servers page)"/>
                  <CheckBox x:Name="cbAuto" Content="Auto-analyze every 15 s" Foreground="#D8ECFF" Margin="6,4" IsChecked="True"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Style="{StaticResource Lbl}" Text="CONNECTION QUALITY"/>
                  <TextBlock x:Name="tbGrade" Text="DISCONNECTED" Foreground="#5F78A8" FontSize="38" FontWeight="Bold" FontFamily="Bahnschrift"><TextBlock.Effect><DropShadowEffect Color="#2FD8FF" BlurRadius="20" ShadowDepth="0" Opacity="0.8"/></TextBlock.Effect></TextBlock>
                  <TextBlock x:Name="tbGradeWhy" Style="{StaticResource Note}" TextWrapping="Wrap" Text="Not connected to a match. Checking your network..."/>
                </StackPanel>
              </DockPanel>
            </Border>

            <Border Style="{StaticResource Tile}" Padding="16,10">
              <DockPanel>
                <CheckBox x:Name="cbQuick" DockPanel.Dock="Right" VerticalAlignment="Center" IsChecked="True" Margin="12,0,0,0"
                          Content="Pop-up + sound when an opponent is found"/>
                <StackPanel>
                  <TextBlock Style="{StaticResource Lbl}" Text="OPPONENT QUICK CHECK"/>
                  <TextBlock x:Name="tbQcVerdict" Style="{StaticResource Val}" Text="waiting for matchmaking..."/>
                  <TextBlock x:Name="tbQcDetail" Style="{StaticResource Note}" Text="When the game connects to a new opponent, this checks the connection in about 2-3 seconds."/>
                </StackPanel>
              </DockPanel>
            </Border>

            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Border Style="{StaticResource Tile}" Grid.Column="0">
                <StackPanel>
                  <DockPanel>
                    <Button x:Name="btnGraph" DockPanel.Dock="Right" Padding="8,2" FontSize="10" Content="GRAPH: AUTO"
                            ToolTip="Click to switch the graph between every data source available right now (also: click the graph on the in-game monitor)"/>
                    <Ellipse x:Name="elLive" Width="8" Height="8" Fill="#FF3D7F" Margin="0,0,6,0" VerticalAlignment="Center"/>
                    <TextBlock x:Name="tbBeatTitle" Style="{StaticResource Lbl}" Text="CONNECTION HEARTBEAT (LAST 60 s)" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
                  </DockPanel>
                  <Canvas x:Name="cvBeat" Height="150" ClipToBounds="True" Margin="0,6,0,4" Background="#070A1A"/>
                  <TextBlock x:Name="tbBeatInfo" Style="{StaticResource Lbl}" Text="Waiting for ping data..." TextWrapping="Wrap"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Tile}" Grid.Column="1">
                <StackPanel>
                  <TextBlock Style="{StaticResource Lbl}" Text="WHERE YOU'RE CONNECTED"/>
                  <Viewbox Height="150" Margin="0,6,0,4" Stretch="Uniform">
                    <Canvas x:Name="cvMap" Width="576" Height="216" ClipToBounds="True"/>
                  </Viewbox>
                  <TextBlock x:Name="tbMapInfo" Style="{StaticResource Lbl}" Text="--" TextWrapping="Wrap"/>
                </StackPanel>
              </Border>
            </Grid>

            <TextBlock Style="{StaticResource H}" Text="CURRENT MATCH CONNECTION"/>
            <UniformGrid Columns="4">
              $(Tile 'tbServer' 'MATCH SERVER / PEER')
              $(Tile 'tbSrvPing' 'PING TO MATCH SERVER')
              $(Tile 'tbSrvLoss' 'PING LOSS')
              $(Tile 'tbJitter' 'PACKET JITTER')
              $(Tile 'tbInPps' 'PACKETS IN / s')
              $(Tile 'tbOutPps' 'PACKETS OUT / s')
              $(Tile 'tbBw' 'DOWN / UP (kbps)')
              $(Tile 'tbSpikes' 'STUTTERS (THIS MATCH)')
            </UniformGrid>
            <TextBlock x:Name="tbScanInfo" Style="{StaticResource Note}" Text="Packet analysis has not run yet."/>

            <TextBlock Style="{StaticResource H}" Text="MATCH SERVER INFO"/>
            <UniformGrid Columns="4">
              $(Tile 'tbMode' 'P2P OR SERVER')
              $(Tile 'tbCountry' 'COUNTRY')
              $(Tile 'tbRegion' 'SERVER REGION')
              $(Tile 'tbHost' 'HOSTED BY')
            </UniformGrid>
            <TextBlock x:Name="tbModeNote" Style="{StaticResource Note}" Text="Shows up once eFootball is connected."/>
            <CheckBox x:Name="cbGeo" IsChecked="True" Foreground="#6F86C0" Margin="6,0,6,4"
                      Content="Look up the server's location online (sends only the server's address to ipinfo.io)"/>

            <TextBlock Style="{StaticResource H}" Text="INPUT &amp; GAME LATENCY"/>
            <UniformGrid Columns="4">
              $(Tile 'tbPadConn' 'CONTROLLER')
              $(Tile 'tbPadRate' 'CONTROLLER UPDATE RATE')
              $(Tile 'tbPadLag' 'CONTROLLER DELAY (AVG)')
              $(Tile 'tbRefresh' 'DISPLAY REFRESH')
              $(Tile 'tbFps' 'GAME FPS')
              $(Tile 'tbFrame' 'FRAME TIME / 1% LOW')
              $(Tile 'tbGameLag' 'GAME RENDER LAG (EST.)')
              $(Tile 'tbTotalLag' 'TOTAL INPUT LAG (EST.)')
            </UniformGrid>
            <TextBlock x:Name="tbLatNote" Style="{StaticResource Note}" Text="Move a thumbstick for a couple of seconds to measure your controller. Game frame timing needs Administrator and the game running."/>

            <TextBlock Style="{StaticResource H}" Text="YOUR NETWORK"/>
            <UniformGrid Columns="4">
              $(Tile 'tbAdapter' 'CONNECTION TYPE')
              $(Tile 'tbSignal' 'WI-FI SIGNAL / LINK')
              $(Tile 'tbRouter' 'PING TO ROUTER')
              $(Tile 'tbNet' 'PING TO INTERNET (1.1.1.1)')
              $(Tile 'tbPrio' 'GAME PRIORITY')
              $(Tile 'tbCpu' 'GAME CPU')
              $(Tile 'tbRam' 'GAME MEMORY')
              $(Tile 'tbPid' 'GAME PROCESS ID')
            </UniformGrid>

            <TextBlock Style="{StaticResource H}" Text="WHAT TO FIX"/>
            <Border Style="{StaticResource Tile}">
              <TextBlock x:Name="tbAdvice" TextWrapping="Wrap" Text="--" Foreground="#D8ECFF" LineHeight="22"/>
            </Border>

            <TextBlock Style="{StaticResource H}" Text="MATCH CONNECTIONS"/>
            <ListView x:Name="lvConns" Height="170" Margin="4">
              <ListView.View>
                <GridView>
                  <GridViewColumn Header="Proto" Width="60" DisplayMemberBinding="{Binding Proto}"/>
                  <GridViewColumn Header="Local" Width="190" DisplayMemberBinding="{Binding Local}"/>
                  <GridViewColumn Header="Remote" Width="220" DisplayMemberBinding="{Binding Remote}"/>
                  <GridViewColumn Header="State / traffic" Width="380" DisplayMemberBinding="{Binding State}"/>
                </GridView>
              </ListView.View>
            </ListView>
          </StackPanel>
        </ScrollViewer>
      </TabItem>

      <TabItem x:Name="tabServers" Header="SERVERS">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="6">
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <DockPanel>
                <StackPanel DockPanel.Dock="Right" VerticalAlignment="Center">
                  <Button x:Name="btnTest2" Content="TEST MY CONNECTION"/>
                  <CheckBox x:Name="cbLoad" Content="Include download load test (~10 s, not during a match)" Margin="6,6,6,0" IsChecked="False"
                            ToolTip="Downloads test data from speed.cloudflare.com while pinging, to show lag that only appears when your line is busy (bufferbloat)"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Style="{StaticResource Lbl}" Text="CONNECTION TEST (PRE-MATCH)"/>
                  <TextBlock x:Name="tbTestVerdict" Style="{StaticResource Val}" FontSize="26" Text="not run yet"/>
                  <TextBlock x:Name="tbTestDetail" Style="{StaticResource Note}" TextWrapping="Wrap" LineHeight="20"
                             Text="Pings your router, the internet and the eFootball match servers you've used for about 10 seconds, then says whether your side is ready and where any problem is."/>
                </StackPanel>
              </DockPanel>
            </Border>

            <TextBlock Style="{StaticResource H}" Text="EFOOTBALL SERVERS SEEN ON THIS PC"/>
            <TextBlock x:Name="tbSrvSummary" Style="{StaticResource Note}" TextWrapping="Wrap" Margin="4,0,4,6" Text="--"/>
            <ListView x:Name="lvServers" Height="360" Margin="4">
              <ListView.View>
                <GridView>
                  <GridViewColumn Header="" Width="30">
                    <GridViewColumn.CellTemplate><DataTemplate><Ellipse Width="10" Height="10" Fill="{Binding Dot}" Margin="2,0,0,0"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Type" Width="120" DisplayMemberBinding="{Binding Type}"/>
                  <GridViewColumn Header="Address" Width="138" DisplayMemberBinding="{Binding Address}"/>
                  <GridViewColumn Header="Location" Width="165">
                    <GridViewColumn.CellTemplate><DataTemplate>
                      <StackPanel Orientation="Horizontal" ToolTip="{Binding Tip}">
                        <Grid Width="24" Height="16" Margin="0,0,8,0">
                          <Border BorderBrush="#4E6AA0" BorderThickness="1" CornerRadius="2"><TextBlock Text="{Binding CC}" FontSize="9" HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="#8FA6D8"/></Border>
                          <Image Source="{Binding Flag}" Stretch="Fill"/>
                        </Grid>
                        <TextBlock Text="{Binding Location}" VerticalAlignment="Center"/>
                      </StackPanel>
                    </DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Ping" Width="92">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Ping}" Foreground="{Binding PingColor}" FontWeight="Bold"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Jitter" Width="70">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Jitter}" Foreground="{Binding JitColor}" FontWeight="Bold"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Loss" Width="50" DisplayMemberBinding="{Binding Loss}"/>
                  <GridViewColumn Header="Today" Width="50" DisplayMemberBinding="{Binding GToday}"/>
                  <GridViewColumn Header="Week" Width="50" DisplayMemberBinding="{Binding GWeek}"/>
                  <GridViewColumn Header="Month" Width="60" DisplayMemberBinding="{Binding GMonth}"/>
                  <GridViewColumn Header="Year" Width="50" DisplayMemberBinding="{Binding GYear}"/>
                  <GridViewColumn Header="Last used" Width="100" DisplayMemberBinding="{Binding Last}"/>
                </GridView>
              </ListView.View>
            </ListView>
            <TextBlock Style="{StaticResource Note}" TextWrapping="Wrap" Margin="4,6,4,0"
                       Text="The list fills itself in: every time eFootball connects to a server hosted in a data centre, it's added here. Servers are pinged every few seconds (every second while this page is open). Today / Week / Month / Year count the matches you played on each server (the week starts on Monday). Hover over a location to see the country and who hosts it. Opponents' home addresses from P2P matches are never stored or shown. Servers that stop answering for 7 days are removed."/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>

      <TabItem x:Name="tabHistory" Header="HISTORY">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="6">
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <StackPanel>
                <TextBlock Style="{StaticResource Lbl}" Text="YOUR MATCH HISTORY"/>
                <TextBlock x:Name="tbHistSummary" Style="{StaticResource Val}" FontSize="22" Text="no matches yet"/>
                <WrapPanel x:Name="spHistTotals" Margin="0,8,0,0"/>
                <TextBlock Style="{StaticResource Note}" TextWrapping="Wrap" Margin="0,8,0,0"
                           Text="Every match is saved here when it ends. Rate it in the end-of-match pop-up, or select a match below and rate it. Your ratings are shown as history in the opponent check and the match summary. P2P matches keep only the opponent's country."/>
              </StackPanel>
            </Border>
            <ListView x:Name="lvHistory" Height="380" Margin="4" SelectionMode="Single">
              <ListView.View>
                <GridView>
                  <GridViewColumn Header="Rating" Width="64">
                    <GridViewColumn.CellTemplate><DataTemplate>
                      <Grid Width="30" Height="30">
                        <TextBlock Text="{Binding RateText}" FontSize="10" Foreground="#4E6AA0" VerticalAlignment="Center" HorizontalAlignment="Center"/>
                        <Image Source="{Binding RateImg}" Width="28" Height="28"/>
                      </Grid>
                    </DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Date" Width="118" DisplayMemberBinding="{Binding Date}"/>
                  <GridViewColumn Header="Type" Width="70" DisplayMemberBinding="{Binding Type}"/>
                  <GridViewColumn Header="Location" Width="200">
                    <GridViewColumn.CellTemplate><DataTemplate>
                      <StackPanel Orientation="Horizontal" ToolTip="{Binding Tip}">
                        <Grid Width="24" Height="16" Margin="0,0,8,0">
                          <Border BorderBrush="#4E6AA0" BorderThickness="1" CornerRadius="2"><TextBlock Text="{Binding CC}" FontSize="9" HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="#8FA6D8"/></Border>
                          <Image Source="{Binding Flag}" Stretch="Fill"/>
                        </Grid>
                        <TextBlock Text="{Binding Location}" VerticalAlignment="Center"/>
                      </StackPanel>
                    </DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Km" Width="55" DisplayMemberBinding="{Binding Km}"/>
                  <GridViewColumn Header="Ping" Width="62">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Ping}" Foreground="{Binding PingColor}"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Jitter" Width="68">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Jitter}" Foreground="{Binding JitColor}"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Stutters" Width="66">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Stutters}" Foreground="{Binding StutColor}"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                  <GridViewColumn Header="Length" Width="62" DisplayMemberBinding="{Binding Length}"/>
                  <GridViewColumn Header="Connection" Width="96">
                    <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Verdict}" Foreground="{Binding VerdictColor}" FontWeight="Bold"/></DataTemplate></GridViewColumn.CellTemplate>
                  </GridViewColumn>
                </GridView>
              </ListView.View>
            </ListView>
            <TextBlock x:Name="tbHistSel" Style="{StaticResource Note}" TextWrapping="Wrap" Margin="8,6,8,0" Text="Select a match to see why it got its verdict."/>
            <StackPanel x:Name="spHistRate" Orientation="Horizontal" Margin="4,8,4,0"/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>

      <TabItem x:Name="tabThresh" Header="MY THRESHOLDS">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="6">
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <StackPanel>
                <DockPanel>
                  <Button x:Name="btnThReset" DockPanel.Dock="Right" Content="RESET TO DEFAULTS" Padding="14,6" VerticalAlignment="Center"/>
                  <TextBlock Style="{StaticResource Val}" FontSize="22" Text="MY THRESHOLDS" VerticalAlignment="Center"/>
                </DockPanel>
                <TextBlock Style="{StaticResource Note}" TextWrapping="Wrap" Margin="0,8,0,0"
                           Text="Decide what counts as good for you. At or below GOOD UP TO is green, above LAGGY ABOVE is red, and in between is amber. Changes apply straight away to the pop-ups, the main grade, the in-game monitor and your match history. The right-hand column shows the averages of the matches you rated GOOD and LAGGY, to help you find your own limits."/>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <StackPanel x:Name="spThConn"/>
            </Border>
            <Border Style="{StaticResource Tile}" Padding="16,12">
              <StackPanel x:Name="spThStut"/>
            </Border>
            <TextBlock x:Name="tbThStatus" Style="{StaticResource Note}" Margin="10,2,10,8" TextWrapping="Wrap" Text="Saved on this PC."/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>

      <TabItem Header="OPTIMIZE">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="6">
            <TextBlock Style="{StaticResource Note}" Text="Every change here is only made when you click it, and the system tweaks can be undone with their Revert/Restore buttons. The biggest wins are usually physical: a wired Ethernet cable and nothing else downloading."/>

            <TextBlock Style="{StaticResource H}" Text="1. BOOST EFOOTBALL'S PRIORITY"/>
            <TextBlock Style="{StaticResource Note}" Text="Gives the game first claim on CPU time so other apps can't delay its network processing. Resets automatically when the game closes."/>
            <StackPanel Orientation="Horizontal"><Button x:Name="btnPrio" Content="Set priority to High"/></StackPanel>

            <TextBlock Style="{StaticResource H}" Text="2. CLOSE BANDWIDTH-HUNGRY APPS"/>
            <TextBlock Style="{StaticResource Note}" Text="Cloud sync, launchers, torrents, browsers and streaming apps can saturate your upload and cause lag spikes. Select the ones to close (Ctrl+click for several). Also pause any Steam downloads and console/phone updates on the same network."/>
            <ListView x:Name="lvHogs" Height="150" Margin="4" SelectionMode="Extended">
              <ListView.View>
                <GridView>
                  <GridViewColumn Header="App" Width="220" DisplayMemberBinding="{Binding Name}"/>
                  <GridViewColumn Header="Why" Width="420" DisplayMemberBinding="{Binding Why}"/>
                  <GridViewColumn Header="Processes" Width="90" DisplayMemberBinding="{Binding Count}"/>
                </GridView>
              </ListView.View>
            </ListView>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="btnHogRefresh" Content="Refresh list"/>
              <Button x:Name="btnHogClose" Content="Close selected" BorderBrush="#FF3D7F" Foreground="#FF3D7F"/>
            </StackPanel>

            <TextBlock Style="{StaticResource H}" Text="3. POWER PLAN"/>
            <TextBlock Style="{StaticResource Note}" Text="Switches Windows to High performance so the CPU and network adapter don't drop into power-saving states mid-match. Best for desktops or laptops on the charger."/>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="btnPower" Content="Use High performance"/>
              <Button x:Name="btnPowerRestore" Content="Restore previous plan" BorderBrush="#B44CFF" Foreground="#B44CFF"/>
              <TextBlock x:Name="tbPower" VerticalAlignment="Center" Margin="8,0" Foreground="#6F86C0"/>
            </StackPanel>

            <TextBlock Style="{StaticResource H}" Text="4. NETWORK TWEAKS"/>
            <TextBlock Style="{StaticResource Note}" Text="Turns off Nagle's algorithm / delayed ACKs on your active adapter (lowers latency for the game's TCP traffic) and disables Windows' multimedia network throttling. Effects are modest because match traffic is mostly UDP. The throttling change takes effect after a restart. Your current values are saved so Revert puts them back."/>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="btnTweak" Content="Apply network tweaks"/>
              <Button x:Name="btnTweakRevert" Content="Revert network tweaks" BorderBrush="#B44CFF" Foreground="#B44CFF"/>
              <TextBlock x:Name="tbTweak" VerticalAlignment="Center" Margin="8,0" Foreground="#6F86C0"/>
            </StackPanel>

            <TextBlock Style="{StaticResource H}" Text="5. QUICK FIXES"/>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="btnDns" Content="Flush DNS cache"/>
              <Button x:Name="btnGameMode" Content="Open Game Mode settings" BorderBrush="#B44CFF" Foreground="#B44CFF"/>
              <Button x:Name="btnWifi" Content="Open Wi-Fi / network settings" BorderBrush="#B44CFF" Foreground="#B44CFF"/>
            </StackPanel>

            <TextBlock Style="{StaticResource H}" Text="ACTIVITY LOG"/>
            <TextBox x:Name="tbLog" Height="150" Margin="4" IsReadOnly="True" TextWrapping="Wrap"
                     VerticalScrollBarVisibility="Auto" Background="#070A1A" Foreground="#2FD8FF" BorderBrush="#1C2A5A"
                     FontFamily="Consolas" FontSize="12"/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
"@

# Everything in capitals: upper-case all fixed text in the layout (not bindings or resources).
$xamlText = [regex]::Replace($xamlText, '(\s(?:Text|Content|Header|Title)=")([^"{][^"]*)(")', {
    param($m) $m.Groups[1].Value + $m.Groups[2].Value.ToUpperInvariant() + $m.Groups[3].Value })
$xamlText = $xamlText.Replace('&AMP;', '&amp;').Replace('&LT;', '&lt;').Replace('&GT;', '&gt;').Replace('&QUOT;', '&quot;').Replace('&APOS;', '&apos;')
[xml]$xaml = $xamlText

$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
# Safety net: an error inside a click / focus handler would otherwise end the whole app silently.
# Log it (with details in errors.txt) and keep running instead.
$window.Dispatcher.Add_UnhandledException({ param($s, $e)
    $e.Handled = $true
    try {
        $ex = $e.Exception; while ($ex.InnerException -and $ex -is [System.Management.Automation.MethodInvocationException]) { $ex = $ex.InnerException }
        # With no console, PowerShell reports a handler's error as "pipeline stopped"; the real one is in $Error.
        $er = if ($ex -is [System.Management.Automation.PipelineStoppedException] -and $global:Error.Count) { $global:Error[0] } else { $ex.ErrorRecord }
        $msg = if ($er -and $er.Exception) { $er.Exception.Message } else { $ex.Message }
        $ln = ''; if ($er -and $er.InvocationInfo) { $ln = " (line $($er.InvocationInfo.ScriptLineNumber))" }
        [IO.File]::AppendAllText((Join-Path $script:TempDir 'errors.txt'), "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')]$ln $msg`r`n$($e.Exception.ToString())`r`n`r`n")
        Log "Error: $msg$ln"
    } catch {}
})

# ---------------- App icon (the logo, drawn as vectors and rendered at each icon size) ----------------
function New-LogoVisual([bool]$simple) {
    $detail = if ($simple) { '' } else { @'
  <Polygon Points="128,34 209.4,81 209.4,175 128,222 46.6,175 46.6,81" Stroke="{StaticResource neon}" StrokeThickness="2" StrokeLineJoin="Round" Opacity="0.4"/>
  <Line X1="128" Y1="105" X2="128" Y2="66" Stroke="#6D7CFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
  <Line X1="149.9" Y1="120.9" X2="187" Y2="108.8" Stroke="#6D7CFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
  <Line X1="141.5" Y1="146.6" X2="164.4" Y2="178.2" Stroke="#6D7CFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
  <Line X1="114.5" Y1="146.6" X2="91.6" Y2="178.2" Stroke="#6D7CFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
  <Line X1="106.1" Y1="120.9" X2="69" Y2="108.8" Stroke="#6D7CFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
'@ }
    $k = if ($simple) { 1.6 } else { 1 }   # thicker lines so small icons stay readable
    $x = @"
<Canvas xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Width="256" Height="256">
  <Canvas.Resources>
    <LinearGradientBrush x:Key="neon" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" StartPoint="0,0" EndPoint="1,1">
      <GradientStop Offset="0" Color="#22D3FF"/><GradientStop Offset="0.55" Color="#6D7CFF"/><GradientStop Offset="1" Color="#B04DFF"/>
    </LinearGradientBrush>
  </Canvas.Resources>
  <Polygon Points="128,14 226.7,71 226.7,185 128,242 29.3,185 29.3,71" Fill="#070A1E" Stroke="{StaticResource neon}" StrokeThickness="$(9*$k)" StrokeLineJoin="Round">
    <Polygon.Effect><DropShadowEffect ShadowDepth="0" BlurRadius="14" Color="#6D7CFF" Opacity="0.9"/></Polygon.Effect>
  </Polygon>
$detail  <Ellipse Canvas.Left="66" Canvas.Top="66" Width="124" Height="124" Stroke="#22D3FF" StrokeThickness="$(5*$k)">
    <Ellipse.Fill><RadialGradientBrush><GradientStop Offset="0" Color="#1A2366"/><GradientStop Offset="1" Color="#070A22"/></RadialGradientBrush></Ellipse.Fill>
  </Ellipse>
  <Polygon Points="128,105 149.9,120.9 141.5,146.6 114.5,146.6 106.1,120.9" Fill="{StaticResource neon}"/>
  <Path Data="M14,128 H72 L86,128 L98,98 L114,166 L130,76 L144,146 L153,128 H242" Stroke="#070A1E" StrokeThickness="$(16*$k)" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
  <Path Data="M14,128 H72 L86,128 L98,98 L114,166 L130,76 L144,146 L153,128 H242" Stroke="#E8F7FF" StrokeThickness="$(6*$k)" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round">
    <Path.Effect><DropShadowEffect ShadowDepth="0" BlurRadius="12" Color="#7FD8FF" Opacity="1"/></Path.Effect>
  </Path>
  <Ellipse Canvas.Left="$(14-6*$k)" Canvas.Top="$(128-6*$k)" Width="$(12*$k)" Height="$(12*$k)" Fill="#22D3FF"/>
  <Ellipse Canvas.Left="$(242-6*$k)" Canvas.Top="$(128-6*$k)" Width="$(12*$k)" Height="$(12*$k)" Fill="#B04DFF"/>
</Canvas>
"@
    [Windows.Markup.XamlReader]::Parse($x)
}
function New-LogoBitmap([int]$px) {
    $c = New-LogoVisual ($px -le 32)
    $vb = New-Object Windows.Controls.Viewbox; $vb.Child = $c
    $vb.Measure((New-Object Windows.Size($px, $px))); $vb.Arrange((New-Object Windows.Rect(0, 0, $px, $px))); $vb.UpdateLayout()
    $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap($px, $px, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $bmp.Render($vb); $bmp.Freeze(); $bmp
}
# Writes a multi-size .ico (PNG entries) so Windows shortcuts can use the logo too.
function Save-LogoIco([string]$path) {
    $sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
    $pngs = foreach ($s in $sizes) {
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create((New-LogoBitmap $s)))
        $ms = New-Object IO.MemoryStream; $enc.Save($ms); , $ms.ToArray()
    }
    $out = New-Object IO.MemoryStream; $bw = New-Object IO.BinaryWriter($out)
    $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
    $off = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $s = $sizes[$i]; $b = if ($s -ge 256) { 0 } else { $s }
        $bw.Write([byte]$b); $bw.Write([byte]$b); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([uint16]1); $bw.Write([uint16]32); $bw.Write([uint32]$pngs[$i].Length); $bw.Write([uint32]$off)
        $off += $pngs[$i].Length
    }
    foreach ($p in $pngs) { $bw.Write($p) }
    $bw.Flush(); [IO.File]::WriteAllBytes($path, $out.ToArray())
}
$script:IconDir = Join-Path $env:LOCALAPPDATA 'eFootballConnectionTool'
$script:IconFile = Join-Path $script:IconDir 'app.ico'
try {
    # Own taskbar identity, so Windows shows this window's icon instead of grouping it under PowerShell.
    Add-Type -Namespace EFNT -Name AppId -MemberDefinition '[DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string id);'
    [void][EFNT.AppId]::SetCurrentProcessExplicitAppUserModelID('eFootballConnectionTool.App')
} catch {}
try {
    if (-not (Test-Path $script:IconDir)) { New-Item -ItemType Directory -Force $script:IconDir | Out-Null }
    Save-LogoIco $script:IconFile
    $script:AppIcon = [Windows.Media.Imaging.BitmapFrame]::Create((New-Object Uri($script:IconFile)), [Windows.Media.Imaging.BitmapCreateOptions]::None, [Windows.Media.Imaging.BitmapCacheOption]::OnLoad)
} catch { $script:AppIcon = New-LogoBitmap 64 }
$window.Icon = $script:AppIcon

# Tell the taskbar who this window is, so "Pin to taskbar" pins the app with its logo
# (not plain PowerShell) and the pin starts the app again.
try {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
namespace EFNT {
    public static class TaskbarId {
        [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IPropertyStore { void GetCount(out uint c); void GetAt(uint i, out PKey k); void GetValue(ref PKey k, IntPtr v); void SetValue(ref PKey k, ref PropVar v); void Commit(); }
        [StructLayout(LayoutKind.Sequential, Pack = 4)] struct PKey { public Guid Fmt; public uint Pid; }
        [StructLayout(LayoutKind.Sequential)] struct PropVar { public ushort Vt; public ushort R1, R2, R3; public IntPtr Ptr; public IntPtr Pad; }
        [DllImport("shell32.dll")] static extern int SHGetPropertyStoreForWindow(IntPtr h, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IPropertyStore ps);
        static void Set(IPropertyStore ps, uint pid, string val) {
            PKey k = new PKey(); k.Fmt = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"); k.Pid = pid;
            PropVar v = new PropVar(); v.Vt = 31; v.Ptr = Marshal.StringToCoTaskMemUni(val);   // VT_LPWSTR
            try { ps.SetValue(ref k, ref v); } finally { Marshal.FreeCoTaskMem(v.Ptr); }
        }
        public static void Apply(IntPtr hwnd, string appId, string command, string name, string icon) {
            Guid iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"); IPropertyStore ps;
            if (SHGetPropertyStoreForWindow(hwnd, ref iid, out ps) != 0) return;
            Set(ps, 2, command); Set(ps, 4, name); Set(ps, 3, icon); Set(ps, 5, appId);   // ID last, as Windows requires
            Marshal.ReleaseComObject(ps);
        }
    }
}
'@
    $window.Add_SourceInitialized({
        try {
            $h = (New-Object Windows.Interop.WindowInteropHelper($window)).Handle
            $relaunch = if ($env:EFNT_FILE) { "`"$env:EFNT_FILE`"" } else { "powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File `"$PSCommandPath`"" }
            [EFNT.TaskbarId]::Apply($h, 'eFootballConnectionTool.App', $relaunch, 'eFootball Connection Tool', "$($script:IconFile),0")
        } catch {}
    })
} catch {}
$ui = @{}
$xaml.SelectNodes("//*[@*[local-name()='Name']]") | ForEach-Object {
    $n = $_.Attributes | Where-Object { $_.LocalName -eq 'Name' } | Select-Object -First 1
    $ui[$n.Value] = $window.FindName($n.Value)
}

# ---- Header logo banner: icon + wordmark, matching logo-full.svg ----
function Get-WordGeometry([string]$text, [string]$weight, [double]$size, [double]$x, [double]$top, [double]$track) {
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $tf = New-Object Windows.Media.Typeface((New-Object Windows.Media.FontFamily('Bahnschrift')),
        [Windows.FontStyles]::Normal, [Windows.FontWeights]::$weight, [Windows.FontStretches]::Normal)
    $grp = New-Object Windows.Media.GeometryGroup; $cx = $x
    foreach ($ch in $text.ToCharArray()) {
        $ft = New-Object Windows.Media.FormattedText([string]$ch, $inv, [Windows.FlowDirection]::LeftToRight, $tf, $size, [Windows.Media.Brushes]::Black)
        if ($ch -ne ' ') { $grp.Children.Add($ft.BuildGeometry((New-Object Windows.Point($cx, $top)))) }
        $cx += $ft.WidthIncludingTrailingWhitespace + $track
    }
    $grp.Freeze(); @{ Geo = $grp; Right = $cx - $track }
}
try {
    $ui.imgLogo.Source = New-LogoBitmap 140
    $bc = New-Object Windows.Media.BrushConverter
    $w1 = Get-WordGeometry 'EFOOTBALL' 'SemiBold' 16.5 2 0 5.6
    $w2 = Get-WordGeometry 'CONNECTION TOOL' 'Bold' 33 0 16 1
    $w3 = Get-WordGeometry 'NET.LINK  //  LIVE MATCH MONITOR' 'Normal' 9.3 2 62 2.1
    $grad = New-Object Windows.Media.LinearGradientBrush
    $grad.StartPoint = '0,0'; $grad.EndPoint = '1,0'
    foreach ($st in @(@(0, '#E8F7FF'), @(0.45, '#7FD8FF'), @(1, '#C58BFF'))) {
        $grad.GradientStops.Add((New-Object Windows.Media.GradientStop(([Windows.Media.ColorConverter]::ConvertFromString($st[1])), $st[0])))
    }
    $p1 = New-Object Windows.Shapes.Path; $p1.Data = $w1.Geo; $p1.Fill = $bc.ConvertFromString('#22D3FF')
    $p2 = New-Object Windows.Shapes.Path; $p2.Data = $w2.Geo; $p2.Fill = $grad
    $fx = New-Object Windows.Media.Effects.DropShadowEffect; $fx.ShadowDepth = 0; $fx.BlurRadius = 14; $fx.Opacity = 0.75
    $fx.Color = [Windows.Media.ColorConverter]::ConvertFromString('#2FD8FF'); $p2.Effect = $fx
    $rule = New-Object Windows.Shapes.Rectangle; $rule.Width = [math]::Round($w2.Right - 2); $rule.Height = 1.5; $rule.Fill = $grad; $rule.Opacity = 0.8
    [Windows.Controls.Canvas]::SetLeft($rule, 2); [Windows.Controls.Canvas]::SetTop($rule, 57.5)
    $p3 = New-Object Windows.Shapes.Path; $p3.Data = $w3.Geo; $p3.Fill = $bc.ConvertFromString('#8FA6D8')
    foreach ($el in $p1, $p2, $rule, $p3) { [void]$ui.cvWord.Children.Add($el) }
    $ui.cvWord.Width = [math]::Ceiling([math]::Max($w2.Right, $w3.Right)) + 2
} catch {}

$Green = '#39FF88'; $Amber = '#FFC23D'; $Red = '#FF3D7F'; $Grey = '#5F78A8'; $White = '#D8ECFF'
function Set-Val($name, $text, $color = $White) {
    $ui[$name].Text = $text
    $ui[$name].Foreground = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($color)
}
# ...and keep every text that changes at runtime in capitals too.
$script:CapsDpd = [System.ComponentModel.DependencyPropertyDescriptor]::FromProperty(
    [System.Windows.Controls.TextBlock]::TextProperty, [System.Windows.Controls.TextBlock])
$script:CapsHandler = [System.EventHandler]{
    param($s, $e)
    $u = ([string]$s.Text).ToUpperInvariant()
    if ($s.Text -cne $u) { $s.Text = $u }
}
foreach ($el in @($ui.Values)) {
    if ($el -is [System.Windows.Controls.TextBlock]) { $script:CapsDpd.AddValueChanged($el, $script:CapsHandler) }
}

function Log([string]$msg) {
    $msg = $msg.ToUpperInvariant()
    $line = "[{0:HH:mm:ss}] {1}`r`n" -f (Get-Date), $msg
    $ui.tbLog.AppendText($line)
    try { [IO.File]::AppendAllText((Join-Path $script:TempDir 'log.txt'), $line) } catch {}
    $ui.tbLog.ScrollToEnd()
}
function Color-For([double]$v, [double]$good, [double]$ok) { if ($v -le $good) { $Green } elseif ($v -le $ok) { $Amber } else { $Red } }

$ui.tbAdmin.Text = if ($script:IsAdmin) { 'Running as Administrator' } else { 'Limited mode (not Administrator): packet analysis and tweaks disabled' }

# ----------------------------------------------------------------------------------------
# State
# ----------------------------------------------------------------------------------------
$script:Game = $null; $script:LastCpu = $null; $script:LastCpuAt = $null
$script:Net = @{}; $script:Tick = 0
$script:Job = $null; $script:JobStarted = $null; $script:LastScanAt = [datetime]::MinValue
$script:Scan = $null; $script:ServerIP = $null; $script:ServerSource = $null
$script:Pingers = @{}
$script:GeoNow = $null
$script:Conns = New-Object System.Collections.ObjectModel.ObservableCollection[object]
$ui.lvConns.ItemsSource = $script:Conns
$script:Hogs = New-Object System.Collections.ObjectModel.ObservableCollection[object]
$ui.lvHogs.ItemsSource = $script:Hogs

# ---------------- Pings (async, non-blocking) ----------------
function Update-Pinger([string]$key, [string]$target) {
    $p = $script:Pingers[$key]
    if (-not $target) { if ($p) { $script:Pingers.Remove($key) }; return }
    if (-not $p -or $p.Target -ne $target) {
        $p = @{ Ping = New-Object System.Net.NetworkInformation.Ping; Task = $null; Target = $target
                Samples = New-Object System.Collections.Generic.List[double]
                History = New-Object System.Collections.Generic.List[double]; Total = 0; LastVal = -1.0 }
        $script:Pingers[$key] = $p
    }
    if ($p.Task -and $p.Task.IsCompleted) {
        $v = -1.0
        if (-not $p.Task.IsFaulted -and $p.Task.Result.Status -eq 'Success') { $v = [double]$p.Task.Result.RoundtripTime }
        $p.Samples.Add($v); while ($p.Samples.Count -gt 30) { $p.Samples.RemoveAt(0) }
        $p.History.Add($v); while ($p.History.Count -gt 60) { $p.History.RemoveAt(0) }
        $p.Total++; $p.LastVal = $v
        $p.Task = $null
    }
    if (-not $p.Task) { try { $p.Task = $p.Ping.SendPingAsync($target, 1000) } catch { $p.Samples.Add(-1.0) } }
}
function Get-PingStats([string]$key) {
    $p = $script:Pingers[$key]
    if (-not $p -or $p.Samples.Count -lt 3) { return $null }
    $ok = @($p.Samples | Where-Object { $_ -ge 0 })
    $loss = 100.0 * ($p.Samples.Count - $ok.Count) / $p.Samples.Count
    if ($ok.Count -eq 0) { return @{ Avg = $null; Loss = $loss; Jitter = $null; Count = $p.Samples.Count } }
    $avg = ($ok | Measure-Object -Average).Average
    $j = 0.0; for ($i = 1; $i -lt $ok.Count; $i++) { $j += [math]::Abs($ok[$i] - $ok[$i - 1]) }
    if ($ok.Count -gt 1) { $j = $j / ($ok.Count - 1) }
    @{ Avg = [math]::Round($avg, 0); Loss = [math]::Round($loss, 1); Jitter = [math]::Round($j, 1); Count = $p.Samples.Count }
}

# ---------------- Server location + P2P vs dedicated server ----------------
# Looks up who owns the match address (ipinfo.io). Datacenter/cloud owner = dedicated server;
# a home internet provider = P2P (your traffic goes straight to your opponent).
Add-Type -AssemblyName System.Net.Http
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$script:Http = New-Object System.Net.Http.HttpClient
$script:Http.Timeout = [timespan]::FromSeconds(8)
$script:GeoCache = @{}
$script:DcPattern = 'amazon|aws|google|microsoft|azure|akamai|linode|cloudflare|oracle|alibaba|aliyun|tencent|ovh|hetzner|digitalocean|vultr|choopa|leaseweb|i3d|gcore|g-core|zenlayer|konami|equinix|fastly|softlayer|ibm|limelight|edgecast|stackpath|servers\.com|psychz|datacamp|m247|contabo|ionos|gameserver|hosting|data ?cent|cloud'
$script:HomeCC = try { [Globalization.RegionInfo]::CurrentRegion.TwoLetterISORegionName } catch { '' }

function Test-PrivateIP([string]$ip) {
    $ip -match '^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)'
}
function Get-CountryName([string]$cc) {
    if (-not $cc) { return 'unknown' }
    try { ([Globalization.RegionInfo]::new($cc)).EnglishName } catch { $cc }
}
function Get-Geo([string]$ip) {
    if (-not $ip) { return $null }
    if (Test-PrivateIP $ip) { return @{ Done = $true; Private = $true } }
    $e = $script:GeoCache[$ip]
    if ($e -and $e.Error -and ((Get-Date) - $e.Started).TotalSeconds -gt 60) { $script:GeoCache.Remove($ip); $e = $null }
    if (-not $e) {
        $e = @{ Done = $false; Started = Get-Date; Task = $script:Http.GetStringAsync("https://ipinfo.io/$ip/json") }
        $script:GeoCache[$ip] = $e
    }
    if (-not $e.Done -and $e.Task.IsCompleted) {
        $e.Done = $true
        if ($e.Task.IsFaulted -or $e.Task.IsCanceled) { $e.Error = 'lookup failed (offline or rate-limited)' }
        else {
            try {
                $j = $e.Task.Result | ConvertFrom-Json
                $e.CC = $j.country; $e.Region = $j.region; $e.City = $j.city
                $e.Org = ($j.org -replace '^AS\d+\s+', '')
                if ($j.loc -match '^(-?[\d.]+),(-?[\d.]+)$') { $e.Lat = [double]$matches[1]; $e.Lon = [double]$matches[2] }
                $e.IsServer = [bool]($e.Org -match $script:DcPattern)
            } catch { $e.Error = 'unreadable lookup result' }
        }
    }
    $e
}

function Update-ServerInfo {
    $ip = $script:ServerIP
    $script:GeoNow = $null
    if (-not $ip) {
        foreach ($n in 'tbMode', 'tbCountry', 'tbRegion', 'tbHost') { Set-Val $n '--' $Grey }
        $ui.tbModeNote.Text = 'Shows up when a match starts. Lobby and online-services servers are ignored.'
        return
    }
    $inMatch = $script:ServerSource -eq 'udp'
    if (-not $ui.cbGeo.IsChecked) {
        Set-Val 'tbMode' $(if ($inMatch) { 'in match' } else { 'lobby only' }) $Grey
        foreach ($n in 'tbCountry', 'tbRegion', 'tbHost') { Set-Val $n 'lookup off' $Grey }
        $ui.tbModeNote.Text = 'Online lookup is turned off, so the country and P2P/server type are unknown.'
        return
    }
    $g = Get-Geo $ip
    if ($g.Private) {
        Set-Val 'tbMode' 'Unknown' $Grey; foreach ($n in 'tbCountry', 'tbRegion', 'tbHost') { Set-Val $n '--' $Grey }
        $ui.tbModeNote.Text = "The match address $ip is a private/carrier address, so it can't be located."
        return
    }
    if (-not $g.Done) { Set-Val 'tbMode' 'looking up...' $Grey; return }
    if ($g.Error) { Set-Val 'tbMode' 'Unknown' $Grey; $ui.tbModeNote.Text = "Location $($g.Error). Retrying in a minute."; return }

    $country = Get-CountryName $g.CC
    $far = $script:HomeCC -and $g.CC -and ($g.CC -ne $script:HomeCC)
    if (-not $inMatch) {
        Set-Val 'tbMode' 'Not in a match' $Grey
        Set-Val 'tbCountry' $country; Set-Val 'tbRegion' $(if ($g.Region) { $g.Region } else { '--' }); Set-Val 'tbHost' $g.Org
        $ui.tbModeNote.Text = 'Showing the online-services (lobby) server. This switches to the match server once a match starts and the packet scan sees it.'
    } elseif ($g.IsServer) {
        Set-Val 'tbMode' 'Dedicated server' $Green
        Set-Val 'tbCountry' $country $(if ($far) { $Amber } else { $Green })
        Set-Val 'tbRegion' $(if ($g.City) { "$($g.City), $($g.Region)" } elseif ($g.Region) { $g.Region } else { '--' })
        Set-Val 'tbHost' $g.Org
        $ui.tbModeNote.Text = "You and your opponent both connect to a game server hosted by $($g.Org). Your lag depends on your connection and the distance to this server."
    } else {
        Set-Val 'tbMode' 'P2P (direct)' $Amber
        Set-Val 'tbCountry' $country $(if ($far) { $Amber } else { $Green })
        Set-Val 'tbRegion' '(hidden for P2P)' $Grey
        Set-Val 'tbHost' 'home internet provider' $Grey
        $ui.tbModeNote.Text = "Your match traffic goes straight to your opponent's connection (a home internet provider, not a data center). Their connection affects lag as much as yours. Only the country is shown, for their privacy."
    }
    $script:GeoNow = @{ InMatch = $inMatch; IsServer = $g.IsServer; Country = $country; Far = $far }
}

# ---------------- Live heartbeat graph ----------------
function New-Brush([string]$c) { (New-Object System.Windows.Media.BrushConverter).ConvertFromString($c) }

# Where the heartbeat comes from:
#  1. ping to the match server/opponent, if it answers ping;
#  2. otherwise the match packets themselves (live capture): the longest wait between packets each
#     second. Steady ~15-30 ms = smooth; tall spikes = lag; red bars = nothing arrived (freeze);
#  3. otherwise (no match) ping to the internet.
# The graph can also be switched by hand between every source that has data right now.
$script:HeartNames = [ordered]@{ auto = 'AUTO'; ping = 'MATCH PING'; gap = 'MATCH PACKET GAP'; pps = 'MATCH PACKETS IN/S'; inet = 'INTERNET PING'; router = 'ROUTER PING' }
$script:HeartFile = Join-Path $script:TempDir 'graph.txt'
$script:HeartMode = 'auto'
if (Test-Path $script:HeartFile) { $m = (Get-Content $script:HeartFile -Raw).Trim(); if ($script:HeartNames.Contains($m)) { $script:HeartMode = $m } }

function Get-HeartSource([string]$kind) {
    $live = $script:ServerIP -and $script:LiveMode -and $script:Scan -and -not $script:Scan.Error
    switch ($kind) {
        'ping' {
            $p = $script:Pingers['server']
            if ($script:ServerIP -and $p -and @($p.History | Where-Object { $_ -ge 0 }).Count) { return @{ Kind = 'ping'; Values = $p.History.ToArray(); Unit = 'MS' } }
        }
        'gap' {
            if ($live) { $v = @([EFNT.Live]::GapSeries($script:Scan.Main.Remote, 60) | Where-Object { $_ -gt -2 }); if ($v.Count -ge 2) { return @{ Kind = 'gap'; Values = [double[]]$v; Unit = 'MS' } } }
        }
        'pps' {
            if ($live) { $v = @([EFNT.Live]::RateSeries($script:Scan.Main.Remote, 60) | Where-Object { $_ -gt -2 }); if ($v.Count -ge 2) { return @{ Kind = 'pps'; Values = [double[]]$v; Unit = '/S' } } }
        }
        { $_ -in 'inet', 'router' } {
            $p = $script:Pingers[$kind]
            if ($p -and $p.History.Count) { return @{ Kind = $kind; Values = $p.History.ToArray(); Unit = 'MS' } }
        }
    }
    $null
}
function Get-HeartAvailable { @('ping', 'gap', 'pps', 'inet', 'router' | Where-Object { Get-HeartSource $_ }) }

function Get-Heart {
    $hb = $null
    if ($script:HeartMode -ne 'auto') { $hb = Get-HeartSource $script:HeartMode }
    if (-not $hb) { foreach ($k in 'ping', 'gap', 'inet') { $hb = Get-HeartSource $k; if ($hb) { break } } }
    if (-not $hb) { return $null }
    $hb.Label = $script:HeartNames[$hb.Kind]
    if ($script:HeartMode -eq 'auto') { $hb.Label = "AUTO: $($hb.Label)" }
    elseif ($hb.Kind -ne $script:HeartMode) { $hb.Label = "$($script:HeartNames[$script:HeartMode]) N/A - AUTO: $($hb.Label)" }
    $hb
}
function Switch-Heart {
    $order = @('auto') + @(Get-HeartAvailable)
    $i = [array]::IndexOf($order, $script:HeartMode)
    $script:HeartMode = $order[($i + 1) % $order.Count]
    try { [IO.File]::WriteAllText($script:HeartFile, $script:HeartMode) } catch {}
    $ui.btnGraph.Content = "GRAPH: $($script:HeartNames[$script:HeartMode])"
    Update-Beat; Update-Mini
}
function Get-HeartColor($hb, [double]$avg) {
    switch ($hb.Kind) {
        'inet'   { '#5FA8FF' }
        'router' { '#B44CFF' }
        'gap'    { if ($avg -le 50) { $Green } elseif ($avg -le 90) { $Amber } else { $Red } }
        'pps'    { if ($avg -ge 40) { $Green } elseif ($avg -ge 20) { $Amber } else { $Red } }
        default  { if ($avg -le 60) { $Green } elseif ($avg -le 110) { $Amber } else { $Red } }
    }
}

function Update-Beat {
    $cv = $ui.cvBeat; $W = $cv.ActualWidth; $cvH = $cv.ActualHeight
    $ui.elLive.Opacity = if ($script:Tick % 2) { 1.0 } else { 0.25 }
    if ($W -lt 20) { return }
    $cv.Children.Clear()
    if (-not $script:ServerIP -and $script:HeartMode -notin 'inet', 'router') {
        $ui.tbBeatInfo.Text = if ($script:IsAdmin) { 'Waiting for a match. The heartbeat starts when match traffic is detected (or switch the graph to internet/router ping).' } else { 'Run as Administrator to detect the match server.' }
        return
    }
    $hb = Get-Heart
    if (-not $hb -or $hb.Values.Count -lt 2) { $ui.tbBeatInfo.Text = 'Waiting for data...'; return }
    $src = $hb.Kind
    $ui.tbBeatTitle.Text = "CONNECTION HEARTBEAT (LAST 60 S)  //  $($hb.Label)"

    $h = $hb.Values; $n = 60
    $ok = @($h | Where-Object { $_ -ge 0 })
    $avg = if ($ok.Count) { ($ok | Measure-Object -Average).Average } else { 0 }
    $peak = if ($ok.Count) { ($ok | Measure-Object -Maximum).Maximum } else { 0 }
    $max = [math]::Max(100, $peak * 1.25)
    $pad = 4; $plotH = $cvH - 2 * $pad
    $yOf = { param($v) $pad + $plotH - ($v / $max) * $plotH }

    foreach ($g in 25, 50, 100, 150, 200, 300, 500, 1000) {
        if ($g -ge $max -or ($max / $g) -gt 8) { continue }
        $y = & $yOf $g
        $ln = New-Object System.Windows.Shapes.Line
        $ln.X1 = 0; $ln.X2 = $W; $ln.Y1 = $y; $ln.Y2 = $y; $ln.Stroke = New-Brush '#1C2A5A'; $ln.StrokeThickness = 1
        [void]$cv.Children.Add($ln)
        $t = New-Object System.Windows.Controls.TextBlock
        $t.Text = "$g $($hb.Unit)"; $t.FontSize = 9; $t.Foreground = New-Brush '#4E6AA0'
        [System.Windows.Controls.Canvas]::SetLeft($t, 3); [System.Windows.Controls.Canvas]::SetTop($t, $y - 12)
        [void]$cv.Children.Add($t)
    }

    $lineColor = Get-HeartColor $hb $avg
    $step = $W / ($n - 1); $offset = $n - $h.Count
    $spikes = 0; $lost = 0
    $poly = $null
    for ($i = 0; $i -lt $h.Count; $i++) {
        $x = ($offset + $i) * $step; $v = $h[$i]
        if ($v -lt 0) {
            $lost++; $poly = $null
            $r = New-Object System.Windows.Shapes.Rectangle
            $r.Width = [math]::Max(2, $step * 0.6); $r.Height = $cvH; $r.Fill = New-Brush '#55FF5C5C'
            [System.Windows.Controls.Canvas]::SetLeft($r, $x - $r.Width / 2); [void]$cv.Children.Add($r)
            continue
        }
        if (-not $poly) {
            $poly = New-Object System.Windows.Shapes.Polyline
            $poly.Stroke = New-Brush $lineColor; $poly.StrokeThickness = 2; $poly.StrokeLineJoin = 'Round'
            [void]$cv.Children.Add($poly)
        }
        $y = & $yOf $v
        $poly.Points.Add((New-Object System.Windows.Point $x, $y))
        if (($src -eq 'gap' -and $v -gt 100) -or ($src -eq 'pps' -and $ok.Count -ge 5 -and $v -lt $avg * 0.5) -or
            ($src -notin 'gap', 'pps' -and $ok.Count -ge 5 -and $v -gt $avg * 1.6 -and $v -gt $avg + 25)) {
            $spikes++
            $d = New-Object System.Windows.Shapes.Ellipse
            $d.Width = 7; $d.Height = 7; $d.Fill = New-Brush $Red
            [System.Windows.Controls.Canvas]::SetLeft($d, $x - 3.5); [System.Windows.Controls.Canvas]::SetTop($d, $y - 3.5)
            [void]$cv.Children.Add($d)
        }
    }
    $last = $h[$h.Count - 1]
    $now = if ($last -ge 0) { "$([math]::Round($last)) $($hb.Unit.ToLower())" } else { 'lost' }
    $ui.tbBeatInfo.Text = switch ($src) {
        'ping'   { "Ping to the match server/opponent.  Now $now  |  avg $([math]::Round($avg)) ms  |  $spikes spike(s)  |  $lost lost" }
        'gap'    { "Longest wait between match packets each second (smoothness).  Now $now  |  avg $([math]::Round($avg)) ms  |  $spikes lag spike(s) over 100 ms  |  $lost second(s) with nothing received" }
        'pps'    { "Match packets received each second (steady = good; dips = packets missing/late).  Now $now  |  avg $([math]::Round($avg))/s  |  $spikes dip(s) below half" }
        'router' { "Ping to your own router (home network health).  Now $now  |  avg $([math]::Round($avg)) ms  |  $spikes spike(s)  |  $lost lost" }
        default  { "Ping to the internet (1.1.1.1).  Now $now  |  avg $([math]::Round($avg)) ms  |  $spikes spike(s)  |  $lost lost" }
    }
}

# ---------------- Mini world map ----------------
# Land as 5-degree latitude bands (lower edge) -> longitude ranges. Drawn as a dot grid.
$script:LandBands = [ordered]@{
    75 = '-120:-70,-70:-20,10:30,95:105'
    70 = '-165:-150,-125:-75,-58:-20,52:60,70:140'
    65 = '-165:-85,-75:-62,-55:-25,-24:-14,12:180'
    60 = '-165:-95,-78:-65,-50:-40,5:178'
    55 = '-160:-95,-78:-60,-6:-2,5:140,155:163'
    50 = '-130:-57,-10:2,0:140,142:144,156:160'
    45 = '-125:-53,-5:146'
    40 = '-125:-70,-9:3,8:28,40:130,140:142'
    35 = '-123:-76,-9:0,-6:11,12:18,20:122,126:130,132:141'
    30 = '-120:-80,-10:32,33:122,130:135'
    25 = '-115:-97,-82:-80,-15:122'
    20 = '-106:-97,-84:-75,-17:37,39:59,68:90,92:110'
    15 = '-105:-88,-74:-66,-17:40,42:55,73:85,94:110,120:124'
    10 = '-92:-83,-75:-61,-17:51,74:80,98:109,119:126'
    5 = '-83:-55,-13:48,80:82,98:105,122:126'
    0 = '-80:-50,9:42,95:105,109:119,120:125'
    -5 = '-81:-35,9:40,100:106,110:117,119:123,131:150'
    -10 = '-79:-35,12:40,105:115,138:150'
    -15 = '-77:-38,13:41,49:50,130:137,141:144'
    -20 = '-75:-39,12:41,44:50,122:146'
    -25 = '-70:-40,14:35,43:48,114:150'
    -30 = '-71:-48,15:33,113:153'
    -35 = '-72:-52,18:28,115:124,135:152'
    -40 = '-73:-57,140:150,174:178'
    -45 = '-74:-63,145:148,168:176'
    -50 = '-75:-66,166:170'
    -55 = '-75:-65,-61:-58'
}
function MapX([double]$lon) { ($lon + 180) * 1.6 }
function MapY([double]$lat) { (80 - [math]::Min(80, [math]::Max(-60, $lat))) * 1.6 }

function Build-Map {
    $cv = $ui.cvMap
    $bg = New-Object System.Windows.Shapes.Rectangle
    $bg.Width = 576; $bg.Height = 216; $bg.Fill = New-Brush '#070A1A'; [void]$cv.Children.Add($bg)
    $geo = New-Object System.Windows.Media.GeometryGroup
    foreach ($kv in $script:LandBands.GetEnumerator()) {
        $low = [double]$kv.Key
        $ranges = $kv.Value -split ',' | ForEach-Object { $a = $_ -split ':'; ,@([double]$a[0], [double]$a[1]) }
        foreach ($lat in ($low + 3.75), ($low + 1.25)) {
            for ($lon = -178.75; $lon -lt 180; $lon += 2.5) {
                foreach ($r in $ranges) {
                    if ($lon -ge $r[0] -and $lon -le $r[1]) {
                        $geo.Children.Add((New-Object System.Windows.Media.EllipseGeometry (New-Object System.Windows.Point (MapX $lon), (MapY $lat)), 1.4, 1.4))
                        break
                    }
                }
            }
        }
    }
    $land = New-Object System.Windows.Shapes.Path
    $land.Data = $geo; $land.Fill = New-Brush '#2B4396'; [void]$cv.Children.Add($land)

    $script:MapLine = New-Object System.Windows.Shapes.Line
    $script:MapLine.Stroke = New-Brush '#CCB44CFF'; $script:MapLine.StrokeThickness = 1.5
    $script:MapLine.StrokeDashArray = New-Object System.Windows.Media.DoubleCollection (,[double[]](4, 3))
    $script:MapRing = New-Object System.Windows.Shapes.Ellipse; $script:MapRing.StrokeThickness = 2
    $script:MapHome = New-Object System.Windows.Shapes.Ellipse
    $script:MapHome.Width = 9; $script:MapHome.Height = 9; $script:MapHome.Fill = New-Brush '#2FD8FF'
    $script:MapDot = New-Object System.Windows.Shapes.Ellipse; $script:MapDot.Width = 10; $script:MapDot.Height = 10
    $script:MapLabel = New-Object System.Windows.Controls.TextBlock
    $script:MapLabel.FontSize = 13; $script:MapLabel.FontWeight = 'SemiBold'; $script:MapLabel.Foreground = New-Brush '#D8ECFF'
    foreach ($el in $script:MapLine, $script:MapRing, $script:MapHome, $script:MapDot, $script:MapLabel) {
        $el.Visibility = 'Collapsed'; [void]$cv.Children.Add($el)
    }
}

function Place-At($el, [double]$x, [double]$y) {
    [System.Windows.Controls.Canvas]::SetLeft($el, $x - $el.Width / 2); [System.Windows.Controls.Canvas]::SetTop($el, $y - $el.Height / 2)
    $el.Visibility = 'Visible'
}

$script:HomeGeo = $null
function Update-Map {
    if (-not $script:MapDot) { return }
    foreach ($el in $script:MapLine, $script:MapRing, $script:MapHome, $script:MapDot, $script:MapLabel) { $el.Visibility = 'Collapsed' }
    if (-not $ui.cbGeo.IsChecked) { $ui.tbMapInfo.Text = 'Location lookup is turned off.'; return }

    # Your own approximate location (from your public internet address), looked up once.
    if (-not $script:HomeGeo) {
        $script:HomeGeo = @{ Task = $script:Http.GetStringAsync('https://ipinfo.io/json'); Done = $false }
    }
    if (-not $script:HomeGeo.Done -and $script:HomeGeo.Task.IsCompleted) {
        $script:HomeGeo.Done = $true
        try {
            $j = $script:HomeGeo.Task.Result | ConvertFrom-Json
            if ($j.loc -match '^(-?[\d.]+),(-?[\d.]+)$') { $script:HomeGeo.Lat = [double]$matches[1]; $script:HomeGeo.Lon = [double]$matches[2] }
        } catch {}
    }
    $hx = $null
    if ($null -ne $script:HomeGeo.Lat) {
        $hx = MapX $script:HomeGeo.Lon; $hy = MapY $script:HomeGeo.Lat
        Place-At $script:MapHome $hx $hy
    }

    $ip = $script:ServerIP
    if (-not $ip) { $ui.tbMapInfo.Text = 'Blue = you. The match server appears here when a match starts.'; return }
    $g = $script:GeoCache[$ip]
    if (-not $g -or -not $g.Done -or $g.Error -or $null -eq $g.Lat) { $ui.tbMapInfo.Text = 'Locating the server...'; return }

    $inMatch = $script:ServerSource -eq 'udp'
    $lat = $g.Lat; $lon = $g.Lon
    if ($inMatch -and -not $g.IsServer) {
        # P2P: only show a rough area (rounded to a 10-degree grid), never the opponent's city.
        $lat = [math]::Floor($lat / 10) * 10 + 5; $lon = [math]::Floor($lon / 10) * 10 + 5
    }
    $sx = MapX $lon; $sy = MapY $lat
    $color = if (-not $inMatch) { '#6F86C0' } elseif ($g.IsServer) { $Green } else { $Amber }
    $script:MapDot.Fill = New-Brush $color
    Place-At $script:MapDot $sx $sy
    $pulse = 12 + ($script:Tick % 3) * 8
    $script:MapRing.Width = $pulse; $script:MapRing.Height = $pulse
    $script:MapRing.Stroke = New-Brush $color; $script:MapRing.Opacity = 1 - ($script:Tick % 3) * 0.3
    Place-At $script:MapRing $sx $sy
    if ($null -ne $hx) {
        $script:MapLine.X1 = $hx; $script:MapLine.Y1 = $hy; $script:MapLine.X2 = $sx; $script:MapLine.Y2 = $sy
        $script:MapLine.Visibility = 'Visible'
    }
    $country = Get-CountryName $g.CC
    $place = if ($inMatch -and -not $g.IsServer) { $country } elseif ($g.City) { "$($g.City), $country" } else { $country }
    $script:MapLabel.Text = ([string]$place).ToUpperInvariant()
    $script:MapLabel.Measure((New-Object System.Windows.Size ([double]::PositiveInfinity), ([double]::PositiveInfinity)))
    $lw = $script:MapLabel.DesiredSize.Width
    $lx = if ($sx + 10 + $lw -gt 570) { $sx - 10 - $lw } else { $sx + 10 }
    [System.Windows.Controls.Canvas]::SetLeft($script:MapLabel, $lx); [System.Windows.Controls.Canvas]::SetTop($script:MapLabel, [math]::Max(0, $sy - 22))
    $script:MapLabel.Visibility = 'Visible'
    $what = if (-not $inMatch) { 'lobby server (grey)' } elseif ($g.IsServer) { 'match server (green)' } else { "opponent's rough area, P2P (amber)" }
    $dist = ''
    if ($null -ne $hx) {
        $rad = [math]::PI / 180
        $a = [math]::Pow([math]::Sin(($g.Lat - $script:HomeGeo.Lat) * $rad / 2), 2) +
             [math]::Cos($script:HomeGeo.Lat * $rad) * [math]::Cos($g.Lat * $rad) * [math]::Pow([math]::Sin(($g.Lon - $script:HomeGeo.Lon) * $rad / 2), 2)
        $km = 6371 * 2 * [math]::Atan2([math]::Sqrt($a), [math]::Sqrt(1 - $a))
        if (-not ($inMatch -and -not $g.IsServer)) { $dist = "  |  about $('{0:N0}' -f $km) km away" }
    }
    $ui.tbMapInfo.Text = "Blue = you. Dot = ${what}: $place$dist"
}

# ---------------- Game process ----------------
function Find-Game {
    # Steam: eFootball.exe. Xbox app / Microsoft Store: PesConsole-Shipping_console_wgd_Master.exe
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -like '*efootball*' -or $_.ProcessName -like 'PesConsole*' } |
        Sort-Object WorkingSet64 -Descending | Select-Object -First 1
}

function Get-LocalIPv4 {
    @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
}

function Get-GameUdpPorts([int]$procId) {
    @(Get-NetUDPEndpoint -OwningProcess $procId -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -gt 0 -and $_.LocalAddress -notmatch '^(127\.|::1)' } |
        ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
}

function Update-Game {
    $g = Find-Game
    if (-not $g) {
        if ($script:Game) { Log 'eFootball closed.'; Clear-Match; Stop-Live }
        $script:Game = $null; $script:LastCpu = $null
        $ui.tbGame.Text = 'eFootball is not running. Start the game (Steam or Xbox app / Microsoft Store on PC) and this updates automatically.'
        foreach ($n in 'tbPid', 'tbPrio', 'tbCpu', 'tbRam') { Set-Val $n '--' $Grey }
        $script:Conns.Clear()
        return
    }
    if (-not $script:Game -or $script:Game.Id -ne $g.Id) { Log "Found eFootball ($($g.ProcessName).exe, PID $($g.Id))."; $script:LastCpu = $null }
    $script:Game = $g
    $ver = if ($g.ProcessName -like 'PesConsole*') { 'Xbox app / Microsoft Store version' } else { "$($g.ProcessName).exe" }
    $ui.tbGame.Text = "eFootball is running ($ver)"
    Set-Val 'tbPid' $g.Id
    try { $prio = $g.PriorityClass.ToString() } catch { $prio = 'n/a' }
    Set-Val 'tbPrio' $prio $(if ($prio -in 'High', 'AboveNormal', 'RealTime') { $Green } else { $White })
    try {
        $now = Get-Date; $cpu = $g.TotalProcessorTime
        if ($script:LastCpu) {
            $pct = ($cpu - $script:LastCpu).TotalMilliseconds / ($now - $script:LastCpuAt).TotalMilliseconds / [Environment]::ProcessorCount * 100
            Set-Val 'tbCpu' ('{0:N0} %' -f $pct) (Color-For $pct 60 85)
        }
        $script:LastCpu = $cpu; $script:LastCpuAt = $now
    } catch { Set-Val 'tbCpu' 'n/a' $Grey }
    Set-Val 'tbRam' ('{0:N0} MB' -f ($g.WorkingSet64 / 1MB))

    # Connections list
    # Only match traffic (UDP) is shown; lobby/online-services servers (TCP) are ignored.
    $rows = New-Object System.Collections.Generic.List[object]
    $scanByPort = @{}
    if ($script:Scan -and -not $script:Scan.Error) {
        foreach ($e in $script:Scan.All) { if (($e.InPps + $e.OutPps) -ge 5) { $scanByPort[$e.Remote] = $e } }
    }
    if ($scanByPort.Count -eq 0) {
        $msg = if ($script:IsAdmin) { 'No match in progress' } else { 'Run as Administrator to see match connections' }
        $rows.Add([pscustomobject]@{ Proto = '--'; Local = '--'; Remote = '--'; State = $msg.ToUpperInvariant() })
    }
    foreach ($e in $scanByPort.Values) {
        $tag = if ($script:Scan.Main.Remote -eq $e.Remote) { 'MATCH  ' } else { '' }
        $rows.Add([pscustomobject]@{ Proto = 'UDP'; Local = '(game)'; Remote = $e.Remote
            State = "$tag$($e.InPps) IN/S, $($e.OutPps) OUT/S, $($e.DownKbps)/$($e.UpKbps) KBPS" })
    }
    $script:Conns.Clear(); foreach ($r in $rows) { $script:Conns.Add($r) }
}

function Clear-Match {
    if ($script:ServerIP) { Log 'Match ended (no match traffic).' }
    End-MatchSession
    $script:ServerIP = $null; $script:ServerSource = $null; $script:GeoNow = $null
    foreach ($n in 'tbServer', 'tbSrvPing', 'tbSrvLoss', 'tbJitter', 'tbInPps', 'tbOutPps', 'tbBw', 'tbSpikes') { Set-Val $n '--' $Grey }
}

# ---------------- Network adapter ----------------
function Update-Adapter {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    if (-not $route) { $script:Net = @{}; Set-Val 'tbAdapter' 'No connection' $Red; return }
    $ad = Get-NetAdapter -InterfaceIndex $route.ifIndex -ErrorAction SilentlyContinue
    $isWifi = $ad -and ($ad.PhysicalMediaType -match '802\.11' -or $ad.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN')
    $script:Net = @{ Gateway = $route.NextHop; IfIndex = $route.ifIndex; IsWifi = $isWifi; Adapter = $ad
                     Guid = $(if ($ad) { $ad.InterfaceGuid } else { $null }); Signal = $null }
    if ($isWifi) {
        Set-Val 'tbAdapter' 'Wi-Fi' $Amber
        $w = netsh wlan show interfaces | Out-String -Width 4096
        $sig = [regex]::Match($w, 'Signal\s*:\s*(\d+)%'); $band = [regex]::Match($w, 'Band\s*:\s*([^\r\n]+)')
        if ($sig.Success) {
            $s = [int]$sig.Groups[1].Value; $script:Net.Signal = $s
            $txt = "$s%"; if ($band.Success) { $txt += " ($($band.Groups[1].Value.Trim()))" }
            Set-Val 'tbSignal' $txt $(if ($s -ge 80) { $Green } elseif ($s -ge 60) { $Amber } else { $Red })
        } else { Set-Val 'tbSignal' ($ad.LinkSpeed) }
    } else {
        Set-Val 'tbAdapter' $(if ($ad) { 'Ethernet (wired)' } else { 'Unknown' }) $Green
        Set-Val 'tbSignal' $(if ($ad) { "Link $($ad.LinkSpeed)" } else { '--' })
    }
}

# ---------------- Packet analysis job ----------------
function Start-Analysis([switch]$Manual) {
    if (-not $script:IsAdmin) { if ($Manual) { Log 'Packet analysis needs Administrator. Restart the tool and accept the admin prompt.' }; return }
    if ($script:Job) { if ($Manual) { Log 'A scan is already running.' }; return }
    if (-not $script:Game) { if ($Manual) { Log 'eFootball is not running.' }; return }
    $ports = Get-GameUdpPorts $script:Game.Id
    if ($ports.Count -eq 0) { if ($Manual) { Log 'eFootball has no UDP sockets open yet (join a match first).' }; return }
    $ips = Get-LocalIPv4
    $script:JobStarted = Get-Date
    $script:Job = Start-Job -ScriptBlock $script:AnalyzeBlock -ArgumentList @($ports, $ips, 6, $script:TempDir, '')
    $ui.tbScanInfo.Text = "Capturing match packets on UDP port(s) $($ports -join ', ') for 6 seconds..."
    $ui.btnAnalyze.IsEnabled = $false
}

function Check-Analysis {
    if (-not $script:Job) { return }
    if ($script:Job.State -eq 'Running' -and ((Get-Date) - $script:JobStarted).TotalSeconds -lt 40) { return }
    $job = $script:Job; $script:Job = $null; $ui.btnAnalyze.IsEnabled = $true
    $script:LastScanAt = Get-Date
    if ($job.State -eq 'Running') {
        Stop-Job $job; pktmon stop 2>$null | Out-Null; pktmon filter remove 2>$null | Out-Null
        $ui.tbScanInfo.Text = 'Scan timed out.'; Log 'Packet scan timed out.'
    } else {
        $r = Receive-Job $job -ErrorAction SilentlyContinue | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
        if (-not $r) { $r = @{ Error = 'Scan returned nothing.' } }
        # Menus/lobby only send a trickle of UDP; a real match is a steady stream.
        if (-not $r.Error -and ($r.Main.InPps + $r.Main.OutPps) -lt 5) { $r = @{ Error = 'No match in progress (only menu/lobby traffic seen).' } }
        $script:Scan = $r
        if ($r.Error) {
            $ui.tbScanInfo.Text = $r.Error
            Clear-Match
        } else {
            Apply-Scan $r
        }
    }
    Remove-Job $job -Force -ErrorAction SilentlyContinue
}

function Apply-Scan($r, [switch]$Live) {
    $script:Scan = $r
    $m = $r.Main
    $ip = $m.Remote -replace ':\d+$', ''
    if ($script:ServerIP -ne $ip) { Log "Match traffic is going to $($m.Remote)."; Start-MatchSession $m.Remote $ip; Queue-Server $ip ([int]($m.Remote -replace '^.*:', '')) 'Match server' }
    $script:ServerIP = $ip; $script:ServerSource = 'udp'
    Set-Val 'tbServer' $m.Remote
    Set-Val 'tbInPps' $m.InPps $(if ($m.InPps -ge 20) { $Green } elseif ($m.InPps -ge 10) { $Amber } else { $Red })
    Set-Val 'tbOutPps' $m.OutPps
    Set-Val 'tbBw' "$($m.DownKbps) / $($m.UpKbps)"
    Set-Val 'tbJitter' "$($m.JitterMs) ms" (Th-Color $m.JitterMs 'Jit')
    $what = 'Jitter = variation in packet arrival. Stutters = moments of lag this match (packet gaps, ping spikes, rate dips, router, frame hitches - set them on MY THRESHOLDS).'
    $ui.tbScanInfo.Text = if ($Live) { "LIVE (last 5 s, updates every second): match packets arrive every $($m.MeanGapMs) ms on average. $what" }
        else { "Last scan {0:HH:mm:ss}: {1} UDP endpoint(s) seen; packets from the match arrive every {2} ms on average. {3}" -f (Get-Date), $r.All.Count, $m.MeanGapMs, $what }
}

# ---------------- Live capture (continuous) ----------------
$script:LiveMode = $false; $script:LiveFailed = $false; $script:LiveStartedAt = $null
$script:LastMatchSeen = [datetime]::MinValue

function Start-Live {
    pktmon stop 2>$null | Out-Null
    pktmon filter remove 2>$null | Out-Null
    pktmon filter add EFUDP -t UDP 2>$null | Out-Null
    [EFNT.Live]::SetLocal([string[]](Get-LocalIPv4))
    if ($script:Game) { [EFNT.Live]::SetPorts([int[]](Get-GameUdpPorts $script:Game.Id)) }
    if ([EFNT.Live]::Start()) {
        $script:LiveMode = $true; $script:LiveStartedAt = Get-Date
        $ui.tbScanInfo.Text = 'Live capture is watching for a match...'
        Log 'Live packet capture started.'
    } else {
        $script:LiveFailed = $true
        Log "Live capture could not start ($([EFNT.Live]::LastError)). Using 6-second scans instead."
    }
}
function Stop-Live {
    if (-not $script:LiveMode) { return }
    [EFNT.Live]::Stop()
    pktmon stop 2>$null | Out-Null
    pktmon filter remove 2>$null | Out-Null
    $script:LiveMode = $false
}
function Save-LiveDebug([string]$why) {
    $snap = @([EFNT.Live]::Snapshot(5)) | Select-Object -First 5 | ForEach-Object { "$($_.Remote) in $($_.InPps)/s out $($_.OutPps)/s age $([math]::Round($_.AgeSec))s" }
    $txt = "$(Get-Date -Format HH:mm:ss) $why`r`nlines $([EFNT.Live]::Lines) packets $([EFNT.Live]::Packets) err '$([EFNT.Live]::LastError)'`r`npeers:`r`n$($snap -join "`r`n")`r`nfirst lines:`r`n$([EFNT.Live]::Sample())"
    try { [System.IO.File]::WriteAllText((Join-Path $script:TempDir 'live_debug.txt'), $txt) } catch {}
}

# A match (opponent or match server) is a steady two-way stream; menus, lobby, content
# and matchmaking servers only send trickles or short bursts.
$script:NonMatchPorts = 53, 80, 123, 443, 3074, 3478, 3479, 5349, 5521
function Test-MatchStream($s) {
    -not ($s.Port -in $script:NonMatchPorts) -and -not (Test-PrivateIP $s.Ip) -and
    $s.StreamSec -ge 2 -and $s.IdleSec -le 2 -and $s.InPps -ge 10 -and $s.OutPps -ge 10 -and $s.InPackets -ge 15
}
$script:MinMatchSec = if ($env:EFNT_DEMO) { 3 } else { 60 }
function Update-Live {
    if ($env:EFNT_DEMO) {
        # Test mode: replay a recorded capture file through the live pipeline.
        if (-not $script:DemoStarted -and $script:Tick -ge 3) {
            $script:DemoStarted = $true
            [EFNT.Live]::SetLocal([string[]]@('192.168.1.6')); [EFNT.Live]::SetPorts([int[]]@(61000))
            if ($env:EFNT_DEMO -like '*.ps1') { [EFNT.Live]::StartWith('powershell.exe', "-NoProfile -ExecutionPolicy Bypass -File `"$env:EFNT_DEMO`"") | Out-Null } else { [EFNT.Live]::StartWith('cmd.exe', "/c type `"$env:EFNT_DEMO`" & ping -n 40 127.0.0.1 >nul") | Out-Null }
            $script:LiveMode = $true; $script:LiveStartedAt = Get-Date
        }
        if (-not $script:LiveMode) { return }
        $snap = @([EFNT.Live]::Snapshot(5))
        Update-QuickCheck $snap
        $match = $snap | Where-Object { Test-MatchStream $_ } | Select-Object -First 1
        if ($match) { $script:LastMatchSeen = Get-Date; Apply-Scan @{ Error = $null; Main = $match; All = @($snap | Select-Object -First 6) } -Live }
        elseif ($script:ServerIP -and ((Get-Date) - $script:LastMatchSeen).TotalSeconds -gt 10) { $script:Scan = @{ Error = 'No match in progress.' }; Clear-Match }
        return
    }
    if (-not $script:IsAdmin -or -not $script:Game) { return }
    if (-not $script:LiveMode) { if (-not $script:LiveFailed -and -not $script:Job) { Start-Live }; return }
    $age = ((Get-Date) - $script:LiveStartedAt).TotalSeconds
    $fail = $null
    if (-not [EFNT.Live]::Running) { $fail = "pktmon stopped ($([EFNT.Live]::LastError))" }
    elseif ($age -gt 15 -and [EFNT.Live]::Lines -eq 0) { $fail = 'pktmon gave no live output' }
    elseif ($age -gt 60 -and [EFNT.Live]::Packets -eq 0 -and [EFNT.Live]::Lines -gt 20) { $fail = 'live output could not be read' }
    if ($fail) {
        Save-LiveDebug $fail; Stop-Live; $script:LiveFailed = $true
        Log "Live capture unavailable: $fail. Using 6-second scans instead."
        return
    }
    if ($script:Tick % 2 -eq 0) { [EFNT.Live]::SetPorts([int[]](Get-GameUdpPorts $script:Game.Id)) }
    if ($script:Tick % 10 -eq 0) { [EFNT.Live]::SetLocal([string[]](Get-LocalIPv4)); Save-LiveDebug 'ok' }
    $snap = @([EFNT.Live]::Snapshot(5))
    Update-QuickCheck $snap
    Learn-Servers $snap
    # A real match is a steady stream; menus, matchmaking beacons and STUN are a trickle.
    $match = $snap | Where-Object { Test-MatchStream $_ } | Select-Object -First 1
    if ($match) {
        $script:LastMatchSeen = Get-Date
        Apply-Scan @{ Error = $null; Main = $match; All = @($snap | Select-Object -First 6) } -Live
    } elseif ($script:ServerIP -and ((Get-Date) - $script:LastMatchSeen).TotalSeconds -gt 10) {
        $script:Scan = @{ Error = 'No match in progress.' }
        $ui.tbScanInfo.Text = 'No match in progress. Live capture is watching for the next one.'
        Clear-Match
    } elseif (-not $script:ServerIP) {
        $ui.tbScanInfo.Text = 'Live capture is watching for a match...'
    }
}

# ---------------- Pop-ups (on top of the game, without taking focus) ----------------
$script:Popup = $null
# ---------------- Ratings, flags and match history (v1.2) ----------------
# Kept in %LOCALAPPDATA%\eFootballConnectionTool so history survives temp-folder clean-ups.
$script:DataDir = if ($env:EFNT_DATADIR) { $env:EFNT_DATADIR } else { $script:IconDir }   # EFNT_DATADIR: test data folder
$script:MatchFile = Join-Path $script:DataDir 'matches.json'
$script:MatchLog = New-Object System.Collections.Generic.List[object]   # (not "$Matches": PowerShell overwrites that one on every -match)
$script:Rate = [ordered]@{
    up   = @{ Label = 'GOOD';  Color = '#39FF88'; Xf = '<TranslateTransform X="-12" Y="-12"/><ScaleTransform ScaleX="1.5" ScaleY="1.5"/><TranslateTransform X="32" Y="31"/>' }
    mid  = @{ Label = 'OKAY';  Color = '#FFC23D'; Xf = '<TranslateTransform X="-12" Y="-12"/><ScaleTransform ScaleX="1.5" ScaleY="-1.5"/><RotateTransform Angle="-90"/><TranslateTransform X="32" Y="33"/>' }
    down = @{ Label = 'LAGGY'; Color = '#FF3D7F'; Xf = '<TranslateTransform X="-12" Y="-12"/><ScaleTransform ScaleX="1.5" ScaleY="1.5"/><RotateTransform Angle="180"/><TranslateTransform X="32" Y="33"/>' }
}
# A rating badge: neon hexagon with a thumb (outline, or filled when selected), as a WPF element.
function New-RateIcon([string]$kind, [bool]$on, [double]$size) {
    $r = $script:Rate[$kind]; $c = $r.Color
    $hexFill = if ($on) { $c } else { '#070A1E' }
    $thumbFill = if ($on) { '#070A1E' } else { 'Transparent' }
    $thumbStroke = if ($on) { '#070A1E' } else { $c }
    $x = @"
<Viewbox xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Width="$size" Height="$size">
  <Canvas Width="64" Height="64">
    <Polygon Points="32,3 57.1,17.5 57.1,46.5 32,61 6.9,46.5 6.9,17.5" Fill="$hexFill" Stroke="$c" StrokeThickness="3" StrokeLineJoin="Round">
      <Polygon.Effect><DropShadowEffect Color="$c" BlurRadius="10" ShadowDepth="0" Opacity="0.9"/></Polygon.Effect>
    </Polygon>
    <Canvas>
      <Canvas.RenderTransform><TransformGroup>$($r.Xf)</TransformGroup></Canvas.RenderTransform>
      <Rectangle Canvas.Left="2" Canvas.Top="10" Width="4.2" Height="11" RadiusX="1.2" RadiusY="1.2" Fill="$thumbFill" Stroke="$thumbStroke" StrokeThickness="1.7"/>
      <Path Data="M8,10 L11.6,3.2 C12.3,2 14.6,2.3 14.6,4.1 L13.9,9 H19.4 C20.9,9 21.9,10.4 21.5,11.8 L19.5,19.3 C19.2,20.3 18.3,21 17.2,21 H8 Z"
            Fill="$thumbFill" Stroke="$thumbStroke" StrokeThickness="1.7" StrokeLineJoin="Round"/>
    </Canvas>
  </Canvas>
</Viewbox>
"@
    [Windows.Markup.XamlReader]::Parse($x)
}
# Same badge as a small bitmap, for list rows.
$script:RateBmp = @{}
function Get-RateBitmap([string]$kind) {
    if (-not $kind -or -not $script:Rate.Contains($kind)) { return $null }
    if (-not $script:RateBmp[$kind]) {
        $v = New-RateIcon $kind $true 40
        $v.Measure((New-Object Windows.Size(40, 40))); $v.Arrange((New-Object Windows.Rect(0, 0, 40, 40))); $v.UpdateLayout()
        $b = New-Object Windows.Media.Imaging.RenderTargetBitmap(40, 40, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
        $b.Render($v); $b.Freeze(); $script:RateBmp[$kind] = $b
    }
    $script:RateBmp[$kind]
}

# Country flags: downloaded once per country from flagcdn.com (only the 2-letter country code is sent)
# and kept on this PC. Until a flag is there, lists show the code as a badge instead.
$script:FlagDir = Join-Path $script:DataDir 'flags'
$script:FlagImg = @{}; $script:FlagTask = @{}
function Get-Flag([string]$cc) {
    if (-not $cc -or $cc -notmatch '^[A-Za-z]{2}$') { return $null }
    $cc = $cc.ToLowerInvariant()
    if ($script:FlagImg.ContainsKey($cc)) { return $script:FlagImg[$cc] }
    $file = Join-Path $script:FlagDir "$cc.png"
    if (-not (Test-Path $file)) {
        $t = $script:FlagTask[$cc]
        if (-not $t) {
            if (-not $ui.cbGeo.IsChecked) { return $null }   # online lookups turned off
            try { $script:FlagTask[$cc] = $script:Http.GetByteArrayAsync("https://flagcdn.com/w40/$cc.png") } catch {}
            return $null
        }
        if (-not $t.IsCompleted) { return $null }
        $script:FlagTask.Remove($cc)
        if ($t.IsFaulted -or $t.IsCanceled) { $script:FlagImg[$cc] = $null; return $null }
        try { New-Item -ItemType Directory -Force $script:FlagDir | Out-Null; [IO.File]::WriteAllBytes($file, $t.Result) } catch { return $null }
    }
    try {
        $b = New-Object Windows.Media.Imaging.BitmapImage
        $b.BeginInit(); $b.CacheOption = 'OnLoad'; $b.UriSource = New-Object Uri($file); $b.EndInit(); $b.Freeze()
        $script:FlagImg[$cc] = $b
    } catch { $script:FlagImg[$cc] = $null }
    $script:FlagImg[$cc]
}

# Match history: one record per match. P2P matches keep only the country, never the opponent's address.
function Load-Matches {
    if (-not (Test-Path $script:MatchFile)) { return }
    try { $arr = Get-Content $script:MatchFile -Raw | ConvertFrom-Json; foreach ($m in $arr) { if ($m.Id) { $script:MatchLog.Add($m) } } } catch {}   # (assign first: PS 5.1 pipes a JSON array as one item)
}
function Save-Matches {
    try {
        if (-not (Test-Path $script:DataDir)) { New-Item -ItemType Directory -Force $script:DataDir | Out-Null }
        [IO.File]::WriteAllText($script:MatchFile, (ConvertTo-Json -InputObject @($script:MatchLog.ToArray()) -Depth 4))
    } catch {}
}
function Set-MatchRating([string]$id, [string]$kind) {
    $m = $script:MatchLog | Where-Object { $_.Id -eq $id } | Select-Object -First 1
    if (-not $m) { return }
    $m.Rating = $kind; Save-Matches; $script:ThDirty = $true
    Log "Match rated $($script:Rate[$kind].Label) ($(([datetime]$m.Start).ToString('dd MMM HH:mm')))."
    $script:HistDirty = $true
}
# "Same place" = same server city for server matches, same country for P2P.
function Get-PlaceKey($kind, $cc, $city) { if ($kind -eq 'server') { "server|$cc|$city" } else { "p2p|$cc" } }
function Get-PlaceHistory([string]$key) {
    $list = @($script:MatchLog | Where-Object { (Get-PlaceKey $_.Kind $_.CC $_.City) -eq $key })
    if (-not $list.Count) { return $null }
    $pings = @($list | Where-Object { $null -ne $_.Ping } | ForEach-Object { [double]$_.Ping })
    @{ Games = $list.Count
       Up = @($list | Where-Object { $_.Rating -eq 'up' }).Count
       Mid = @($list | Where-Object { $_.Rating -eq 'mid' }).Count
       Down = @($list | Where-Object { $_.Rating -eq 'down' }).Count
       Ping = $(if ($pings.Count) { [math]::Round(($pings | Measure-Object -Average).Average) } else { $null }) }
}
function Format-PlaceHistory($h, [string]$where) {
    if (-not $h) { return "History: first game $where" }
    $rated = $h.Up + $h.Mid + $h.Down
    "History: $($h.Games) game(s) $where" +
        $(if ($rated) { " - $($h.Up) good, $($h.Mid) okay, $($h.Down) laggy" } else { ' - none rated yet' }) +
        $(if ($null -ne $h.Ping) { ", avg ping $($h.Ping) ms" } else { '' })
}
function Get-PlaceWhere($kind, $cc, $city) {
    if ($kind -eq 'server') { if ($city) { "on $city servers" } else { "on servers in $(Get-CountryName $cc)" } }
    else { "vs players in $(Get-CountryName $cc)" }
}
Load-Matches

# ---------------- MY THRESHOLDS (v1.3): the player decides what counts as good ----------------
# Each stat has "good up to" and "laggy above"; in between = some risk. Stutter causes each have a limit
# and an on/off switch. Saved with the history so they survive updates.
$script:ThFile = Join-Path $script:DataDir 'thresholds.json'
$script:ThDefault = [ordered]@{
    PingGood = 60; PingBad = 100; JitGood = 25; JitBad = 40; LossGood = 1; LossBad = 3; StutGood = 2; StutBad = 6
    GapOn = $true; GapMs = 100; PingSpkOn = $true; PingSpkMs = 30; DipOn = $true; DipPct = 50
    RouterOn = $true; RouterMs = 20; FrameOn = $true; FrameX = 3 }
$script:Th = @{}
function Reset-Thresholds { foreach ($k in $script:ThDefault.Keys) { $script:Th[$k] = $script:ThDefault[$k] } }
function Load-Thresholds {
    Reset-Thresholds
    if (-not (Test-Path $script:ThFile)) { return }
    try {
        $j = Get-Content $script:ThFile -Raw | ConvertFrom-Json
        foreach ($k in @($script:ThDefault.Keys)) {
            $v = $j.$k; if ($null -eq $v) { continue }
            $script:Th[$k] = if ($script:ThDefault[$k] -is [bool]) { [bool]$v } else { [double]$v }
        }
    } catch {}
}
function Save-Thresholds {
    try {
        if (-not (Test-Path $script:DataDir)) { New-Item -ItemType Directory -Force $script:DataDir | Out-Null }
        $o = [ordered]@{}; foreach ($k in $script:ThDefault.Keys) { $o[$k] = $script:Th[$k] }
        [IO.File]::WriteAllText($script:ThFile, (ConvertTo-Json -InputObject ([pscustomobject]$o)))
    } catch {}
}
Load-Thresholds

# Stutter causes: name shown to the player, its on/off setting, and how it's described in WHY.
$script:Causes = [ordered]@{
    gap    = @{ Name = 'packet gap';      On = 'GapOn';     Most = 'packet gaps' }
    ping   = @{ Name = 'ping spike';      On = 'PingSpkOn'; Most = 'ping spikes' }
    dip    = @{ Name = 'packet rate dip'; On = 'DipOn';     Most = 'packet rate dips' }
    router = @{ Name = 'router';          On = 'RouterOn';  Most = 'router spikes (your home network)' }
    frame  = @{ Name = 'frame hitch';     On = 'FrameOn';   Most = 'frame hitches (your PC)' }
}
function Format-Causes($causes) {
    $parts = foreach ($k in $script:Causes.Keys) { $n = [int]$causes.$k; if ($n -gt 0) { @{ N = $n; T = "$n $($script:Causes[$k].Name)" } } }
    (@($parts | Sort-Object { $_.N } -Descending | ForEach-Object { $_.T }) -join ', ')
}
function Get-MainCause($causes) {
    $best = $null; $bn = 0
    foreach ($k in $script:Causes.Keys) { if ($script:Th[$script:Causes[$k].On] -and [int]$causes.$k -gt $bn) { $bn = [int]$causes.$k; $best = $k } }
    $best
}

# 0 = good (at or below "good up to"), 1 = some risk, 2 = laggy (above "laggy above").
function Get-Lvl([double]$v, [string]$key) {
    $g = [double]$script:Th["${key}Good"]; $b = [math]::Max($g, [double]$script:Th["${key}Bad"])
    if ($v -le $g) { 0 } elseif ($v -le $b) { 1 } else { 2 }
}
function Lvl-Color([int]$l) { @($Green, $Amber, $Red)[[math]::Max(0, [math]::Min(2, $l))] }
function Th-Color([double]$v, [string]$key) { Lvl-Color (Get-Lvl $v $key) }
# A verdict collects graded stats: the worst level wins, and the reasons say which stat caused it.
function New-Verdict { @{ Lvl = 0; Items = New-Object System.Collections.Generic.List[object] } }
function Add-Grade($vd, [string]$what, [double]$v, [string]$key, [string]$shown, [string]$unit) {
    $l = Get-Lvl $v $key
    $limit = if ($l -eq 2) { "laggy above $($script:Th["${key}Bad"])$unit" } else { "good up to $($script:Th["${key}Good"])$unit" }
    $vd.Items.Add(@{ Lvl = $l; Key = $key; Text = "$what $shown ($limit)" })
    if ($l -gt $vd.Lvl) { $vd.Lvl = $l }
    $l
}
function Add-Note($vd, [int]$l, [string]$text) { $vd.Items.Add(@{ Lvl = $l; Key = ''; Text = $text }); if ($l -gt $vd.Lvl) { $vd.Lvl = $l } }
function Get-Why($vd) {
    $bad = @($vd.Items | Where-Object { $_.Lvl -gt 0 } | Sort-Object { $_.Lvl } -Descending | ForEach-Object { $_.Text })
    if ($bad.Count) { 'WHY: ' + ($bad -join '  +  ') } else { 'WHY: ALL CLEAR' }
}
function Get-TopReason($vd) {
    $t = $vd.Items | Where-Object { $_.Lvl -gt 0 } | Sort-Object { $_.Lvl } -Descending | Select-Object -First 1
    if (-not $t) { return '' }
    switch ($t.Key) { 'Ping' { 'PING' } 'Jit' { 'JITTER' } 'Loss' { 'LOSS' } 'Stut' { 'STUTTERS' } default { '' } }
}
# Verdict for a saved match, from its raw numbers and the current thresholds (History re-grades with yours).
function Get-MatchVerdict($m) {
    $vd = New-Verdict
    if ($null -ne $m.Ping) { [void](Add-Grade $vd 'ping' ([double]$m.Ping) 'Ping' "$([math]::Round([double]$m.Ping)) ms" ' ms') }
    if ($null -ne $m.Loss) { [void](Add-Grade $vd 'ping loss' ([double]$m.Loss) 'Loss' "$($m.Loss) %" ' %') }
    if ($null -ne $m.Jitter) { [void](Add-Grade $vd 'jitter' ([double]$m.Jitter) 'Jit' "$($m.Jitter) ms" ' ms') }
    $st = if ($null -ne $m.Stutters) { [int]$m.Stutters } elseif ($null -ne $m.Spikes) { [int]$m.Spikes } else { $null }
    if ($null -ne $st) {
        $mc = if ($m.Causes) { Get-MainCause $m.Causes } else { $null }
        $shown = "$st" + $(if ($mc -and $st -gt 0) { ", mostly $($script:Causes[$mc].Most)" } else { '' })
        [void](Add-Grade $vd 'stutters' $st 'Stut' $shown '')
    }
    $vd
}
# Pop-up / summary rows can be plain text or @{ Text; Color; Bold }.
function Get-LineText($l) { if ($l -is [hashtable]) { [string]$l.Text } else { [string]$l } }

function Show-Popup([string]$header, [string]$title, [string]$color, $lines, [int]$seconds, $hist = $null, [string]$rateId = '') {
    if ($script:Popup) { try { $script:Popup.Close() } catch {} }
    $header = $header.ToUpperInvariant(); $title = $title.ToUpperInvariant()
    $esc = { param($s) [System.Security.SecurityElement]::Escape([string]$s) }
    # Rows: plain text, or @{ Text; Color; Bold } so a stat can be coloured by its own level.
    # (a plain loop: PowerShell 5.1 fails on @() of a list holding hashtables)
    $rows = $(foreach ($ln in $lines) {
        $t = (Get-LineText $ln).ToUpperInvariant(); $c = '#D8ECFF'; $b = 'Normal'
        if ($ln -is [hashtable]) { if ($ln.Color) { $c = $ln.Color }; if ($ln.Bold) { $b = 'Bold' } }
        "<TextBlock Text='$(& $esc $t)' Foreground='$c' FontWeight='$b' FontSize='15' Margin='0,3,0,0' TextWrapping='Wrap'/>" }) -join ''
    $px = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent" Topmost="True" ShowInTaskbar="False"
        ShowActivated="False" SizeToContent="WidthAndHeight" ResizeMode="NoResize" FontFamily="Bahnschrift" Cursor="Hand">
  <Border Margin="16" Padding="22,14" Background="#F004061A" BorderThickness="2" MaxWidth="680">
    <Border.BorderBrush><LinearGradientBrush StartPoint="0,0" EndPoint="1,1"><GradientStop Color="#2FD8FF" Offset="0"/><GradientStop Color="#B44CFF" Offset="1"/></LinearGradientBrush></Border.BorderBrush>
    <Border.Effect><DropShadowEffect Color="$color" BlurRadius="24" ShadowDepth="0" Opacity="0.9"/></Border.Effect>
    <StackPanel>
      <TextBlock Text="$(& $esc $header)" Foreground="#5FA8FF" FontSize="13" FontWeight="Bold"/>
      <TextBlock Text="$(& $esc $title)" Foreground="$color" FontSize="28" FontWeight="Bold" Margin="0,2,0,6">
        <TextBlock.Effect><DropShadowEffect Color="$color" BlurRadius="16" ShadowDepth="0" Opacity="0.8"/></TextBlock.Effect>
      </TextBlock>
      $rows
      <WrapPanel x:Name="histRow" Orientation="Horizontal" Margin="0,8,0,0" Visibility="Collapsed"/>
      <Border x:Name="rateBox" BorderBrush="#1E2A66" BorderThickness="0,1,0,0" Margin="0,12,0,0" Padding="0,10,0,0" Visibility="Collapsed">
        <StackPanel x:Name="rateRow" Orientation="Horizontal"/>
      </Border>
      <TextBlock x:Name="closeTip" Text="CLICK TO CLOSE" Foreground="#4E6AA0" FontSize="11" Margin="0,8,0,0" HorizontalAlignment="Right" TextWrapping="Wrap"/>
    </StackPanel>
  </Border>
</Window>
"@
    $w = [Windows.Markup.XamlReader]::Parse($px)
    $w.Add_MouseLeftButtonDown({ $this.Close() })
    # History for this place: the three rating badges with counts.
    if ($hist) {
        $hr = $w.FindName('histRow'); $hr.Visibility = 'Visible'
        $mk = { param($txt, $col) $tb = New-Object Windows.Controls.TextBlock; $tb.Text = ([string]$txt).ToUpperInvariant(); $tb.FontSize = 13
                $tb.VerticalAlignment = 'Center'; $tb.Foreground = New-Brush $col; $tb.Margin = '0,0,10,0'; $tb }
        $h = $hist.H
        if (-not $h) { [void]$hr.Children.Add((& $mk "History: first game $($hist.Where)" '#8FA6D8')) }
        else {
            [void]$hr.Children.Add((& $mk "History $($hist.Where): $($h.Games) game(s)" '#8FA6D8'))
            foreach ($k in 'up', 'mid', 'down') {
                $ic = New-RateIcon $k $true 20; $ic.Margin = '0,0,4,0'; [void]$hr.Children.Add($ic)
                [void]$hr.Children.Add((& $mk "$($h[$k])" $script:Rate[$k].Color))
            }
            if ($null -ne $h.Ping) { [void]$hr.Children.Add((& $mk "avg ping $($h.Ping) ms" '#8FA6D8')) }
        }
    }
    # Rating buttons (match summary): click one to rate the match; it lights up, the others fade.
    if ($rateId) {
        $w.FindName('rateBox').Visibility = 'Visible'
        $w.FindName('closeTip').Text = 'RATE THE MATCH, OR CLICK ANYWHERE ELSE TO CLOSE. YOU CAN ALSO RATE IT LATER ON THE HISTORY PAGE.'
        $rr = $w.FindName('rateRow')
        $q = New-Object Windows.Controls.TextBlock; $q.Text = 'HOW DID IT PLAY?'; $q.FontSize = 13; $q.Foreground = New-Brush '#8FA6D8'
        $q.VerticalAlignment = 'Center'; $q.Margin = '0,0,14,0'; [void]$rr.Children.Add($q)
        $btns = @{}
        foreach ($k in 'up', 'mid', 'down') {
            $sp = New-Object Windows.Controls.StackPanel; $sp.Margin = '0,0,16,0'; $sp.Cursor = 'Hand'; $sp.Background = [Windows.Media.Brushes]::Transparent
            $holder = New-Object Windows.Controls.ContentControl; $holder.Content = New-RateIcon $k $false 46; [void]$sp.Children.Add($holder)
            $lb = New-Object Windows.Controls.TextBlock; $lb.Text = $script:Rate[$k].Label; $lb.FontSize = 11; $lb.HorizontalAlignment = 'Center'
            $lb.Foreground = New-Brush $script:Rate[$k].Color; $lb.Margin = '0,3,0,0'; [void]$sp.Children.Add($lb)
            $sp.Tag = @{ Kind = $k; Id = $rateId; Holder = $holder; Win = $w; All = $btns }
            $btns[$k] = $sp
            $sp.Add_PreviewMouseLeftButtonDown({ param($snd, $e)
                $e.Handled = $true; $t = $snd.Tag
                try {
                    Set-MatchRating $t.Id $t.Kind
                    foreach ($kk in @($t.All.Keys)) {
                        $b = $t.All[$kk]; $b.Tag.Holder.Content = New-RateIcon $kk ($kk -eq $t.Kind) 46
                        $b.Opacity = $(if ($kk -eq $t.Kind) { 1.0 } else { 0.3 })
                    }
                } catch { Log "Error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
                # Close shortly after, so the choice is seen first.
                $ct = New-Object System.Windows.Threading.DispatcherTimer; $ct.Interval = [timespan]::FromSeconds(1.5); $ct.Tag = $t.Win
                $ct.Add_Tick({ param($x) $x.Stop(); try { $x.Tag.Close() } catch {} }); $ct.Start()
            })
            [void]$rr.Children.Add($sp)
        }
    }
    $w.Add_ContentRendered({ $this.Left = ([System.Windows.SystemParameters]::PrimaryScreenWidth - $this.ActualWidth) / 2; $this.Top = 30 })
    $w.Left = -2000; $w.Top = 30
    $t = New-Object System.Windows.Threading.DispatcherTimer
    $t.Interval = [timespan]::FromSeconds($seconds)
    $t.Add_Tick({ param($sender) $sender.Stop(); try { $sender.Tag.Close() } catch {} })
    $t.Tag = $w; $t.Start()
    # Clicking the pop-up must not take focus away from the game.
    try { [EFNT.NoAct]::Apply((New-Object System.Windows.Interop.WindowInteropHelper $w).EnsureHandle()) } catch {}
    $w.Show()
    $script:Popup = $w
}
function Play-Cue([int]$level) {
    try { switch ($level) { 0 { [System.Media.SystemSounds]::Asterisk.Play() } 1 { [System.Media.SystemSounds]::Exclamation.Play() } default { [System.Media.SystemSounds]::Hand.Play() } } } catch {}
}
function Get-DistanceKm([double]$lat1, [double]$lon1, [double]$lat2, [double]$lon2) {
    $rad = [math]::PI / 180
    $a = [math]::Pow([math]::Sin(($lat2 - $lat1) * $rad / 2), 2) + [math]::Cos($lat1 * $rad) * [math]::Cos($lat2 * $rad) * [math]::Pow([math]::Sin(($lon2 - $lon1) * $rad / 2), 2)
    6371 * 2 * [math]::Atan2([math]::Sqrt($a), [math]::Sqrt(1 - $a))
}
function Get-PeerInfo([string]$ip) {
    $g = $script:GeoCache[$ip]; $gd = $g -and $g.Done -and -not $g.Error
    $km = $null
    if ($gd -and $null -ne $g.Lat -and $script:HomeGeo -and $null -ne $script:HomeGeo.Lat) {
        $km = Get-DistanceKm $script:HomeGeo.Lat $script:HomeGeo.Lon $g.Lat $g.Lon
    }
    @{ Km = $km
       Country = if ($gd -and $g.CC) { Get-CountryName $g.CC } else { 'unknown country' }
       Kind = if (-not $gd) { 'type unknown' } elseif ($g.IsServer) { 'dedicated server' } else { 'P2P (direct to opponent)' }
       KindKey = if (-not $gd) { 'unknown' } elseif ($g.IsServer) { 'server' } else { 'p2p' }
       CC = if ($gd) { [string]$g.CC } else { '' }
       City = if ($gd -and $g.IsServer) { [string]$g.City } else { '' } }   # city only for servers (P2P privacy)
}
function Get-PeerHistory($info) {
    if (-not $info.CC -or $info.KindKey -eq 'unknown') { return $null }
    @{ H = Get-PlaceHistory (Get-PlaceKey $info.KindKey $info.CC $info.City); Where = Get-PlaceWhere $info.KindKey $info.CC $info.City }
}

# ---------------- Opponent quick check ----------------
$script:QC = $null; $script:SeenPeers = @{}
function Update-QuickCheck($snap) {
    foreach ($s in $snap) {
        # Only a NEW steady two-way stream (opponent / match server), seen in its first 20 s.
        if (-not (Test-MatchStream $s) -or $s.StreamSec -gt 20) { continue }
        if ($script:SeenPeers.ContainsKey($s.Ip) -and ((Get-Date) - $script:SeenPeers[$s.Ip]).TotalMinutes -lt 10) { continue }
        $script:SeenPeers[$s.Ip] = Get-Date
        $script:QC = @{ Ip = $s.Ip; Remote = $s.Remote; Started = Get-Date; Done = $false
            Pings = @(1..4 | ForEach-Object { (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($s.Ip, 1000) }) }
        if ($ui.cbGeo.IsChecked) { Get-Geo $s.Ip | Out-Null }
        Set-Val 'tbQcVerdict' 'checking new opponent...' $Amber
        Log ("New opponent connection detected ({0}, {1} in/s, {2} out/s after {3:N1} s) - quick check started." -f $s.Remote, $s.InPps, $s.OutPps, $s.StreamSec)
        break
    }
    $q = $script:QC
    if (-not $q -or $q.Done) { return }
    $age = ((Get-Date) - $q.Started).TotalSeconds
    $pingsDone = @($q.Pings | Where-Object { $_.IsCompleted }).Count -eq 4
    $g = if ($ui.cbGeo.IsChecked) { Get-Geo $q.Ip } else { @{ Done = $true } }
    if (-not (($pingsDone -and $g.Done) -or $age -ge 3)) { return }

    $q.Done = $true
    $ok = @(foreach ($t in $q.Pings) { if ($t.IsCompleted -and -not $t.IsFaulted -and $t.Result.Status -eq 'Success') { [double]$t.Result.RoundtripTime } })
    $info = Get-PeerInfo $q.Ip
    $vd = New-Verdict; $lines = New-Object System.Collections.Generic.List[object]
    $lat = $null
    if ($ok.Count) {
        $lat = ($ok | Measure-Object -Average).Average
        $l = Add-Grade $vd 'ping' $lat 'Ping' ('{0:N0} ms' -f $lat) ' ms'
        $lines.Add(@{ Text = ('Ping: {0:N0} ms ({1}/4 replies)' -f $lat, $ok.Count); Color = (Lvl-Color $l) })
    } elseif ($null -ne $info.Km) {
        $lat = 15 + $info.Km / 100
        $l = Add-Grade $vd 'ping' $lat 'Ping' ('~{0:N0} ms, estimated from distance' -f $lat) ' ms'
        $lines.Add(@{ Text = ('Ping: ~{0:N0} ms (estimated from {1:N0} km away - their router ignores ping)' -f $lat, $info.Km); Color = (Lvl-Color $l) })
    } else { Add-Note $vd 1 'ping unknown (no reply and no location)'; $lines.Add(@{ Text = 'Ping: unknown (no reply and no location)'; Color = $Amber }) }
    $s = $snap | Where-Object { $_.Remote -eq $q.Remote } | Select-Object -First 1
    if ($s -and $s.InPackets -ge 15) {
        $l = Add-Grade $vd 'jitter' ([double]$s.JitterMs) 'Jit' "$($s.JitterMs) ms" ' ms'
        $lines.Add(@{ Text = "Packet jitter: $($s.JitterMs) ms"; Color = (Lvl-Color $l) })
    }
    if ($null -ne $info.Km) { $lines.Add(('Distance: {0:N0} km' -f $info.Km)) }
    $lines.Add("$($info.Kind)  |  $($info.Country)")
    $lvl = $vd.Lvl
    $lines.Insert(0, @{ Text = (Get-Why $vd); Color = (Lvl-Color $lvl); Bold = $true })
    $hist = Get-PeerHistory $info
    # Verdict only: the player decides whether to accept.
    $title = @('GOOD CONNECTION', 'OK - SOME RISK', 'LIKELY LAGGY')[$lvl]
    $color = @($Green, $Amber, $Red)[$lvl]
    Set-Val 'tbQcVerdict' $title $color
    $detail = @($lines | ForEach-Object { Get-LineText $_ }) + $(if ($hist) { Format-PlaceHistory $hist.H $hist.Where } else { @() })
    $ui.tbQcDetail.Text = ($detail -join '   |   ') + ('   |   checked in {0:N1} s at {1:HH:mm:ss}' -f $age, (Get-Date))
    Log "Quick check: $title ($($detail -join '; '))"
    if ($ui.cbQuick.IsChecked) { Show-Popup 'OPPONENT FOUND' $title $color $lines 15 $hist; Play-Cue $lvl }
}

# ---------------- Match session + end-of-match summary ----------------
$script:Session = $null
function Start-MatchSession([string]$remote, [string]$ip) {
    if ($script:Session) { End-MatchSession }
    $script:Session = @{ Remote = $remote; Ip = $ip; Start = Get-Date; Ping = New-Object System.Collections.Generic.List[double]
        Lost = 0; LastTotal = -1; Jit = New-Object System.Collections.Generic.List[double]; WorstGap = 0
        Pps = New-Object System.Collections.Generic.List[double]; Ticks = 0
        # Stutters: each second counts once, whatever caused it (see MY THRESHOLDS).
        Stut = 0; Secs = New-Object 'System.Collections.Generic.HashSet[long]'
        Causes = @{ gap = 0; ping = 0; dip = 0; router = 0; frame = 0 }
        GapTs = -1.0; RateSec = -1.0; Rates = New-Object System.Collections.Generic.List[double]
        RouterTotal = -1; RouterOk = 0; FramesSeen = $script:Frames; FrameKey = 0 }
}
# Seconds are counted in time-of-day seconds (the same clock pktmon uses), so causes that hit the
# same moment are one stutter. Frame hitches come from 5-second samples with no clock, so each counts.
function Add-Stutter($s, [long]$sec, [string]$cause) {
    $s.Causes[$cause]++
    if (-not $script:Th[$script:Causes[$cause].On]) { return }   # switched off: shown in the breakdown only
    if ($s.Secs.Add($sec)) { $s.Stut++ }
}
function Get-NowSec { [long][math]::Floor((Get-Date).TimeOfDay.TotalSeconds) }
function Track-MatchSession {
    $s = $script:Session; if (-not $s) { return }
    $s.Ticks++
    # Ping to the match: a reply far above this match's normal ping, or no reply, is a ping spike.
    $p = $script:Pingers['server']
    if ($p -and $p.Target -eq $s.Ip -and $p.Total -ne $s.LastTotal) {
        if ($s.LastTotal -ge 0) {
            $v = [double]$p.LastVal
            $n = $s.Ping.Count
            if ($n -ge 5) {
                $recent = @($s.Ping | Select-Object -Last 120 | Sort-Object); $med = $recent[[int]($recent.Count / 2)]
                $replyRate = $n / [double]($n + $s.Lost)
                if (($v -ge 0 -and $v -gt $med + $script:Th.PingSpkMs) -or ($v -lt 0 -and $replyRate -gt 0.5)) { Add-Stutter $s (Get-NowSec) 'ping' }
            }
            if ($v -ge 0) { $s.Ping.Add($v) } else { $s.Lost++ }
        }
        $s.LastTotal = $p.Total
    }
    # Router: your own home network. Over the limit, or no reply from a router that normally answers.
    $r = $script:Pingers['router']
    if ($r -and $r.Total -ne $s.RouterTotal) {
        if ($s.RouterTotal -ge 0) {
            $v = [double]$r.LastVal
            if ($v -ge 0) { $s.RouterOk++ }
            if (($v -ge 0 -and $v -gt $script:Th.RouterMs) -or ($v -lt 0 -and $s.RouterOk -ge 5)) { Add-Stutter $s (Get-NowSec) 'router' }
        }
        $s.RouterTotal = $r.Total
    }
    # Packet gaps and packet rate dips, from the live capture of this match's traffic.
    if ($script:LiveMode) {
        try {
            $ev = [EFNT.Live]::GapEvents($s.Remote, [double]$script:Th.GapMs, [double]$s.GapTs)
            for ($i = 0; $i + 1 -lt $ev.Count; $i += 2) {
                Add-Stutter $s ([long][math]::Floor($ev[$i] / 1000)) 'gap'
                if ($ev[$i + 1] -gt $s.WorstGap) { $s.WorstGap = [math]::Round($ev[$i + 1]) }
            }
            $s.GapTs = $ev[$ev.Count - 1]
            $rb = [EFNT.Live]::RateBuckets($s.Remote, [double]$s.RateSec)
            for ($i = 0; $i + 1 -lt $rb.Count; $i += 2) {
                $c = $rb[$i + 1]
                if ($s.Rates.Count -ge 10) {
                    $srt = @($s.Rates | Select-Object -Last 120 | Sort-Object); $med = $srt[[int]($srt.Count / 2)]
                    if ($med -ge 5 -and $c -lt $med * $script:Th.DipPct / 100.0) { Add-Stutter $s ([long]$rb[$i]) 'dip' }
                }
                $s.Rates.Add($c)
            }
            $s.RateSec = $rb[$rb.Count - 1]
        } catch {}
    }
    # Frame hitches from the latest frame sample (taken every 30 s).
    $fr = $script:Frames
    if ($fr -and -not [object]::ReferenceEquals($fr, $s.FramesSeen)) {
        $s.FramesSeen = $fr
        if (-not $fr.Error -and $fr.Hitches) { for ($i = 0; $i -lt [int]$fr.Hitches; $i++) { $s.FrameKey--; Add-Stutter $s $s.FrameKey 'frame' } }
    }
    # Jitter, packet rate and worst gap from the live stats (they cover the last 5 s, so every 5 s).
    if ($s.Ticks % 5 -eq 0 -and $script:Scan -and -not $script:Scan.Error -and $script:Scan.Main.Remote -eq $s.Remote) {
        $m = $script:Scan.Main
        $s.Jit.Add([double]$m.JitterMs); $s.Pps.Add([double]$m.InPps)
        if ($m.MaxGapMs -gt $s.WorstGap) { $s.WorstGap = $m.MaxGapMs }
    }
}function End-MatchSession {
    $s = $script:Session; $script:Session = $null
    if (-not $s) { return }
    $dur = (Get-Date) - $s.Start
    if ($dur.TotalSeconds -lt $script:MinMatchSec) { Log 'Connection ended after under a minute - no match summary.'; return }
    $info = Get-PeerInfo $s.Ip
    $vd = New-Verdict
    $lines = New-Object System.Collections.Generic.List[object]
    $lines.Add(('Duration: {0}m {1:00}s   |   {2}  |  {3}' -f [math]::Floor($dur.TotalMinutes), $dur.Seconds, $info.Kind, $info.Country))
    if ($null -ne $info.Km) { $lines.Add(('Distance: {0:N0} km' -f $info.Km)) }
    $avg = $null; $loss = $null; $j = $null
    if ($s.Ping.Count) {
        $avg = ($s.Ping | Measure-Object -Average).Average; $max = ($s.Ping | Measure-Object -Maximum).Maximum
        $loss = 100.0 * $s.Lost / ($s.Ping.Count + $s.Lost)
        $l1 = Add-Grade $vd 'ping' $avg 'Ping' ('{0:N0} ms' -f $avg) ' ms'
        $l2 = Add-Grade $vd 'ping loss' $loss 'Loss' ('{0:N1} %' -f $loss) ' %'
        $lines.Add(@{ Text = ('Ping: avg {0:N0} ms, worst {1:N0} ms   |   ping loss {2:N1} %' -f $avg, $max, $loss); Color = (Lvl-Color ([math]::Max($l1, $l2))) })
    } else { $lines.Add('Ping: not measurable (the other side ignores ping)') }
    if ($s.Jit.Count) {
        $j = ($s.Jit | Measure-Object -Average).Average
        $l = Add-Grade $vd 'jitter' $j 'Jit' ('{0:N1} ms' -f $j) ' ms'
        $lines.Add(@{ Text = ('Packet jitter: avg {0:N1} ms' -f $j); Color = (Lvl-Color $l) })
    }
    # Stutters: every cause, worst first; the total counts each second once.
    $mc = Get-MainCause $s.Causes
    $shown = "$($s.Stut)" + $(if ($mc -and $s.Stut -gt 0) { ", mostly $($script:Causes[$mc].Most)" } else { '' })
    $l = Add-Grade $vd 'stutters' $s.Stut 'Stut' $shown ''
    $br = Format-Causes $s.Causes
    $lines.Add(@{ Text = ("Stutters: {0}{1}   |   worst gap {2:N0} ms" -f $s.Stut, $(if ($br) { "  ($br)" } else { '' }), $s.WorstGap); Color = (Lvl-Color $l) })
    if ($s.Pps.Count) { $lines.Add(('Match data: {0:N0} packets/s from the other side' -f ($s.Pps | Measure-Object -Average).Average)) }
    $lvl = $vd.Lvl
    $why = Get-Why $vd
    $lines.Insert(0, @{ Text = $why; Color = (Lvl-Color $lvl); Bold = $true })
    $title = @('SMOOTH CONNECTION', 'SOME LAG', 'LAGGY MATCH')[$lvl]
    $color = @($Green, $Amber, $Red)[$lvl]
    $plain = @($lines | ForEach-Object { Get-LineText $_ })
    Log "Match summary: $title - $($plain -join '; ')"
    $ui.tbQcDetail.Text = "Last match: $title  |  $($plain -join '  |  ')"
    # History before this match, then save this match (P2P: country only, never the opponent's address).
    $hist = Get-PeerHistory $info
    $rec = [pscustomobject]@{
        Id = [guid]::NewGuid().ToString('N'); Start = $s.Start.ToString('o'); DurSec = [int]$dur.TotalSeconds
        Kind = $info.KindKey; Ip = $(if ($info.KindKey -eq 'server') { $s.Ip } else { $null })
        CC = $info.CC; Country = $(if ($info.CC) { $info.Country } else { '' }); City = $info.City
        Km = $(if ($null -ne $info.Km) { [int]$info.Km } else { $null })
        Ping = $(if ($null -ne $avg) { [math]::Round($avg, 1) } else { $null }); Loss = $(if ($null -ne $loss) { [math]::Round($loss, 1) } else { $null })
        Jitter = $(if ($null -ne $j) { [math]::Round($j, 1) } else { $null }); Spikes = $s.Stut; Stutters = $s.Stut
        Causes = [pscustomobject]@{ gap = $s.Causes.gap; ping = $s.Causes.ping; dip = $s.Causes.dip; router = $s.Causes.router; frame = $s.Causes.frame }
        WorstGap = $s.WorstGap; Verdict = $lvl; Rating = $null
    }
    $script:MatchLog.Add($rec); Save-Matches; $script:HistDirty = $true; $script:ThDirty = $true
    Show-Popup 'MATCH SUMMARY' $title $color $lines 180 $hist $rec.Id
    Play-Cue $lvl
}
# ---------------- Controller + game latency ----------------
$script:FrameJob = $null; $script:FrameJobStarted = $null; $script:LastFrameAt = [datetime]::MinValue
$script:Frames = $null; $script:PadLast = $null; $script:Refresh = 0; $script:PadWireless = $false

function Start-FrameCapture {
    if (-not $script:IsAdmin -or $script:FrameJob -or -not $script:Game) { return }
    $script:LastFrameAt = Get-Date; $script:FrameJobStarted = Get-Date
    $script:FrameJob = Start-Job -ScriptBlock $script:FrameBlock -ArgumentList @($script:Game.Id, 5, $script:TempDir, '', [double]$script:Th.FrameX)
}
function Check-FrameCapture {
    if (-not $script:FrameJob) { return }
    if ($script:FrameJob.State -eq 'Running' -and ((Get-Date) - $script:FrameJobStarted).TotalSeconds -lt 45) { return }
    $job = $script:FrameJob; $script:FrameJob = $null
    if ($job.State -eq 'Running') {
        Stop-Job $job; logman stop EFNT_Frames -ets 2>$null | Out-Null
        $r = @{ Error = 'Frame capture timed out.' }
    } else {
        $r = Receive-Job $job -ErrorAction SilentlyContinue | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
        if (-not $r) { $r = @{ Error = 'Frame capture returned nothing.' } }
    }
    if ($r.Error -and (-not $script:Frames -or $script:Frames.Error -ne $r.Error)) { Log $r.Error }
    $script:Frames = $r
    Remove-Job $job -Force -ErrorAction SilentlyContinue
}

function Update-Latency {
    # Controller
    $padMs = $null
    if (-not $script:PadOk) {
        Set-Val 'tbPadConn' 'unavailable' $Grey; Set-Val 'tbPadRate' '--' $Grey; Set-Val 'tbPadLag' '--' $Grey
    } elseif ([EFNT.Pad]::Index -lt 0) {
        Set-Val 'tbPadConn' 'Not detected' $Grey; Set-Val 'tbPadRate' '--' $Grey; Set-Val 'tbPadLag' '--' $Grey
        $script:PadLast = $null; $script:PadWireless = $false
    } else {
        # Windows' battery report can't reliably tell wired from wireless (battery-powered pads
        # report batteries even when plugged in by USB), so the connection type isn't guessed.
        $script:PadWireless = $false
        $slot = [EFNT.Pad]::Index + 1
        Set-Val 'tbPadConn' "Connected (slot $slot)" $Green
        $s = [EFNT.Pad]::Stats()
        if ($s[0] -gt 0) { $script:PadLast = @{ Hz = $s[0]; Ms = $s[1] } }
        if ($script:PadLast) {
            $hz = $script:PadLast.Hz; $padMs = $script:PadLast.Ms / 2
            Set-Val 'tbPadRate' ('{0:N0} Hz ({1:N1} ms)' -f $hz, $script:PadLast.Ms) $(if ($hz -ge 240) { $Green } elseif ($hz -ge 120) { $Amber } else { $Red })
            Set-Val 'tbPadLag' ('{0:N1} ms' -f $padMs) (Color-For $padMs 2.5 6)
        } else {
            Set-Val 'tbPadRate' 'move a stick' $Grey; Set-Val 'tbPadLag' '--' $Grey
        }
    }

    # Display refresh of the monitor the game is on
    if ($script:Tick % 10 -eq 1 -and $script:PadOk) {
        $hwnd = if ($script:Game -and $script:Game.MainWindowHandle -ne [IntPtr]::Zero) { $script:Game.MainWindowHandle } else { [IntPtr]::Zero }
        try { $script:Refresh = [EFNT.Display]::RefreshFor($hwnd) } catch {}
    }
    if ($script:Refresh -gt 1) { Set-Val 'tbRefresh' "$($script:Refresh) Hz" $(if ($script:Refresh -ge 120) { $Green } else { $White }) }

    # Game frames
    $f = $script:Frames
    if (-not $script:Game) {
        foreach ($n in 'tbFps', 'tbFrame', 'tbGameLag', 'tbTotalLag') { Set-Val $n '--' $Grey }
        return
    }
    if (-not $script:IsAdmin) {
        foreach ($n in 'tbFps', 'tbFrame', 'tbGameLag') { Set-Val $n 'needs admin' $Grey }
        Set-Val 'tbTotalLag' '--' $Grey; return
    }
    if (-not $f) { foreach ($n in 'tbFps', 'tbFrame', 'tbGameLag', 'tbTotalLag') { Set-Val $n 'measuring...' $Grey }; return }
    if ($f.Error) { foreach ($n in 'tbFps', 'tbFrame', 'tbGameLag', 'tbTotalLag') { Set-Val $n '--' $Grey }; $ui.tbLatNote.Text = $f.Error; return }
    Set-Val 'tbFps' ('{0:N0}' -f $f.Fps) $(if ($f.Fps -ge 58) { $Green } elseif ($f.Fps -ge 45) { $Amber } else { $Red })
    Set-Val 'tbFrame' ('{0:N1} / {1:N1} ms' -f $f.AvgMs, $f.P99Ms) (Color-For ($f.P99Ms - $f.AvgMs) 4 12)
    # Typical render pipeline: ~1 frame CPU + ~1 frame GPU, plus on average half a refresh to reach the screen.
    $scan = if ($script:Refresh -gt 1) { 500.0 / $script:Refresh } else { 8.3 }
    $gameMs = 2 * $f.AvgMs + $scan
    Set-Val 'tbGameLag' ('~{0:N0} ms' -f $gameMs) (Color-For $gameMs 40 60)
    if ($null -ne $padMs) {
        $total = $gameMs + $padMs
        Set-Val 'tbTotalLag' ('~{0:N0} ms' -f $total) (Color-For $total 45 70)
    } else { Set-Val 'tbTotalLag' ('~{0:N0} ms + pad' -f $gameMs) $Grey }
    $ui.tbLatNote.Text = "Last frame capture: $($f.Frames) frames, $($f.Stutters) stutter(s). Lag figures are estimates from frame timing (about 2 frames + display), not a hardware button-to-screen measurement. A wired controller is measured fully; a wireless one adds radio delay the PC can't see."
}

# ---------------- Grade + advice ----------------
function Update-Grade {
    $srv = Get-PingStats 'server'; $rt = Get-PingStats 'router'; $inet = Get-PingStats 'inet'
    $m = if ($script:Scan -and -not $script:Scan.Error) { $script:Scan.Main } else { $null }
    $advice = New-Object System.Collections.Generic.List[string]; $bad = 0; $warn = 0; $gvd = New-Verdict

    if ($rt) {
        if ($null -eq $rt.Avg) { Set-Val 'tbRouter' 'no reply' $Grey }
        else { Set-Val 'tbRouter' ("{0} ms  (+/-{1}, {2}% loss)" -f $rt.Avg, $rt.Jitter, $rt.Loss) (Color-For ([math]::Max($rt.Avg, $rt.Jitter * 2)) 5 20) }
        if ($rt.Avg -gt 20 -or $rt.Jitter -gt 10 -or $rt.Loss -gt 1) { $bad++; $advice.Add('Your connection to your own router is unstable - this is a home-network problem (Wi-Fi interference/distance or a busy network), not Konami''s servers.') }
        elseif ($rt.Avg -gt 5) { $warn++ }
    }
    if ($inet) {
        if ($null -eq $inet.Avg) { Set-Val 'tbNet' 'no reply' $Red }
        else { Set-Val 'tbNet' ("{0} ms  ({1}% loss)" -f $inet.Avg, $inet.Loss) (Color-For $inet.Avg 40 90) }
        if ($inet.Loss -gt 2) { $bad++; $advice.Add('You are losing packets on the way to the internet. Restart your router; if it persists, contact your ISP.') }
    }
    if ($srv) {
        $label = if ($script:ServerSource -eq 'udp') { '' } else { ' (game service)' }
        if ($null -eq $srv.Avg) { Set-Val 'tbSrvPing' 'blocks ping' $Grey; Set-Val 'tbSrvLoss' '--' $Grey }
        elseif ($script:ServerSource -ne 'udp') {
            # Lobby / online-services server: shown for info, but it isn't the match, so it doesn't affect the grade.
            Set-Val 'tbSrvPing' ("{0} ms (lobby)" -f $srv.Avg) $Grey
            Set-Val 'tbSrvLoss' ("{0} %" -f $srv.Loss) $Grey
        }
        else {
            $l = Add-Grade $gvd 'ping' ([double]$srv.Avg) 'Ping' "$($srv.Avg) ms" ' ms'
            Set-Val 'tbSrvPing' ("{0} ms{1}" -f $srv.Avg, $label) (Lvl-Color $l)
            $l2 = Add-Grade $gvd 'ping loss' ([double]$srv.Loss) 'Loss' "$($srv.Loss) %" ' %'
            Set-Val 'tbSrvLoss' ("{0} %" -f $srv.Loss) (Lvl-Color $l2)
            if ($l -eq 2) { $advice.Add("Ping to the match server is high ($($srv.Avg) ms). This is mostly distance/routing - wired connection and closing downloads help a little; matchmaking region matters most.") }
        }
    }
    if ($m -and $script:ServerSource -eq 'udp') {
        if ((Add-Grade $gvd 'jitter' ([double]$m.JitterMs) 'Jit' "$($m.JitterMs) ms" ' ms') -eq 2) { $advice.Add('Match packets are arriving unevenly (high jitter). Something is competing for bandwidth or Wi-Fi is struggling.') }
    }
    $ss = $script:Session
    if ($ss) {
        $mc = Get-MainCause $ss.Causes
        $shown = "$($ss.Stut)" + $(if ($mc -and $ss.Stut -gt 0) { ", mostly $($script:Causes[$mc].Most)" } else { '' })
        $l = Add-Grade $gvd 'stutters' $ss.Stut 'Stut' $shown ''
        Set-Val 'tbSpikes' ("{0}  (worst gap {1} ms)" -f $ss.Stut, $ss.WorstGap) (Lvl-Color $l)
        if ($l -eq 2) { $advice.Add("$($ss.Stut) stutters this match, mostly $($script:Causes[$mc].Most). Close the apps on the Optimize tab and pause downloads on other devices.") }
    } else { Set-Val 'tbSpikes' '--' $Grey }
    # Match stats graded with MY THRESHOLDS feed the overall grade (laggy = POOR, some risk = FAIR).
    if ($gvd.Lvl -eq 2) { $bad++ } elseif ($gvd.Lvl -eq 1) { $warn += 2 }
    $script:TopReason = Get-TopReason $gvd
    if ($script:Net.IsWifi) {
        $warn++
        $advice.Add('You are on Wi-Fi. A wired Ethernet cable is the single biggest improvement for eFootball (fewer spikes, lower jitter).')
        if ($script:Net.Signal -and $script:Net.Signal -lt 70) { $bad++; $advice.Add("Wi-Fi signal is weak ($($script:Net.Signal)%). Move closer to the router or use the 5 GHz band.") }
    }
    if ($script:Game) {
        try { if ($script:Game.PriorityClass.ToString() -eq 'Normal') { $advice.Add('Tip: set eFootball to High priority on the Optimize tab.') } } catch {}
    }
    $fr = $script:Frames
    if ($fr -and -not $fr.Error) {
        if ($fr.Fps -lt 55) { $advice.Add("The game is running at $($fr.Fps) fps (below 60). Lower the graphics settings so the game stays at 60 for smoother, more responsive play.") }
        if ($fr.Stutters -gt 3) { $advice.Add("$($fr.Stutters) frame stutters in the last capture. Close background apps and check that the game is on your dedicated graphics card.") }
    }
    $gn = $script:GeoNow
    if ($gn -and $gn.InMatch) {
        if ($gn.IsServer -eq $false) { $advice.Add('This match is P2P: your opponent''s connection is part of the lag. If it feels bad but your numbers are green, the problem is probably on their side.') }
        if ($gn.Far) { $advice.Add("You're matched to a server or opponent in $($gn.Country), outside your country. Distance adds ping that no setting can remove.") }
    }
    if ($script:Hogs.Count -gt 0) { $advice.Add("$($script:Hogs.Count) bandwidth-hungry app(s) are running - see the Optimize tab.") }

    $haveData = $srv -or $m -or $inet
    $grade = if (-not $haveData) { $null } elseif ($bad -gt 0) { 'POOR' } elseif ($warn -gt 1) { 'FAIR' } else { 'GOOD' }
    $inMatch = $script:ServerSource -eq 'udp' -and $script:ServerIP
    if ($inMatch) {
        # Connected to a match: the grade is about the match connection.
        Set-Val 'tbGrade' $grade $(switch ($grade) { 'POOR' { $Red } 'FAIR' { $Amber } default { $Green } })
        # Ping, jitter, distance and your history for this place.
        $pi = Get-PeerInfo $script:ServerIP; $bits = @(Get-Why $gvd)
        if ($srv -and $null -ne $srv.Avg) { $bits += "Ping $($srv.Avg) ms" }
        if ($m) { $bits += "jitter $($m.JitterMs) ms" }
        if ($null -ne $pi.Km) { $bits += ('{0:N0} km away' -f $pi.Km) }
        $ph = Get-PeerHistory $pi; if ($ph) { $bits += (Format-PlaceHistory $ph.H $ph.Where) }
        $ui.tbGradeWhy.Text = if ($bits) { $bits -join '  |  ' } else { "Connected to $($script:ServerIP)." }
    } else {
        # Not in a match: don't claim a GOOD connection. Show the state, and the home network separately.
        $noNet = $inet -and $null -eq $inet.Avg
        if ($noNet) { Set-Val 'tbGrade' 'NO INTERNET' $Red } else { Set-Val 'tbGrade' 'DISCONNECTED' $Grey }
        $netNote = if (-not $grade) { 'Checking your network...' } else {
            $bits = @()
            if ($rt -and $null -ne $rt.Avg) { $bits += "router $($rt.Avg) ms" }
            if ($inet -and $null -ne $inet.Avg) { $bits += "internet $($inet.Avg) ms" }
            "Your network: $grade" + $(if ($bits) { " ($($bits -join ', '))" } else { '' }) + '.' }
        $state = if (-not $script:Game) { 'eFootball is not running.' }
                 elseif (-not $script:IsAdmin) { 'Not connected to a match. Run as Administrator so the tool can detect matches.' }
                 else { 'Not connected to a match. This updates when a match connects.' }
        $ui.tbGradeWhy.Text = "$state $netNote"
    }
    $ui.tbAdvice.Text = if ($advice.Count) { ($advice | ForEach-Object { "- $_" }) -join "`n" } else { 'Nothing to fix right now. Your connection looks healthy.' }
}

# ---------------- Optimizations ----------------
function Load-Backup { if (Test-Path $script:BackupFile) { try { return Get-Content $script:BackupFile -Raw | ConvertFrom-Json } catch {} }; return $null }
function Save-Backup($obj) { $obj | ConvertTo-Json -Depth 5 | Set-Content -Path $script:BackupFile -Encoding UTF8 }
function Need-Admin { if (-not $script:IsAdmin) { Log 'This needs Administrator. Restart the tool and accept the admin prompt.'; return $true }; return $false }

$script:HogList = [ordered]@{
    'OneDrive' = 'Cloud sync uploads in the background'; 'Dropbox' = 'Cloud sync'; 'GoogleDriveFS' = 'Cloud sync'
    'EpicGamesLauncher' = 'Game downloads/updates'; 'Battle.net' = 'Game downloads/updates'; 'EADesktop' = 'Game downloads/updates'
    'Origin' = 'Game downloads/updates'; 'UbisoftConnect' = 'Game downloads/updates'; 'upc' = 'Ubisoft launcher'
    'qbittorrent' = 'Torrent client - very heavy upload'; 'uTorrent' = 'Torrent client - very heavy upload'
    'BitTorrent' = 'Torrent client - very heavy upload'; 'Deluge' = 'Torrent client'; 'transmission-qt' = 'Torrent client'
    'chrome' = 'Browser (videos, downloads, tabs)'; 'msedge' = 'Browser'; 'firefox' = 'Browser'; 'opera' = 'Browser'; 'brave' = 'Browser'
    'Spotify' = 'Music streaming'; 'Netflix' = 'Video streaming'; 'obs64' = 'Streaming/recording upload'
    'Teams' = 'Video calls / sync'; 'ms-teams' = 'Video calls / sync'; 'Zoom' = 'Video calls'
    'MicrosoftEdgeUpdate' = 'Updater'; 'iCloudDrive' = 'Cloud sync'
}
function Refresh-Hogs {
    $script:Hogs.Clear()
    $procs = Get-Process -ErrorAction SilentlyContinue
    foreach ($name in $script:HogList.Keys) {
        $p = @($procs | Where-Object { $_.ProcessName -eq $name })
        if ($p.Count) { $script:Hogs.Add([pscustomobject]@{ Name = $name.ToUpperInvariant(); ProcName = $name; Why = $script:HogList[$name].ToUpperInvariant(); Count = $p.Count }) }
    }
}

$ui.btnPrio.Add_Click({
    if (-not $script:Game) { Log 'eFootball is not running.'; return }
    try { $script:Game.PriorityClass = 'High'; Log 'eFootball priority set to High.' } catch { Log "Could not change priority: $($_.Exception.Message)" }
})

$ui.btnHogRefresh.Add_Click({ Refresh-Hogs; Log "Found $($script:Hogs.Count) bandwidth-hungry app(s)." })
$ui.btnHogClose.Add_Click({
    $sel = @($ui.lvHogs.SelectedItems)
    if (-not $sel.Count) { Log 'Select one or more apps first.'; return }
    $names = ($sel | ForEach-Object { $_.Name }) -join ', '
    $ans = [System.Windows.MessageBox]::Show("Close these apps? Unsaved work in them (e.g. browser tabs) may be lost.`n`n$names", 'Close apps', 'YesNo', 'Warning')
    if ($ans -ne 'Yes') { return }
    foreach ($s in $sel) {
        foreach ($p in @(Get-Process -Name $s.ProcName -ErrorAction SilentlyContinue)) {
            try { if ($p.MainWindowHandle -ne 0) { [void]$p.CloseMainWindow() } } catch {}
        }
        Start-Sleep -Milliseconds 800
        Get-Process -Name $s.ProcName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Log "Closed $($s.Name)."
    }
    Refresh-Hogs
})

function Update-PowerLabel {
    $cur = powercfg /getactivescheme | Out-String -Width 4096
    $m = [regex]::Match($cur, '\(([^)]+)\)')
    $ui.tbPower.Text = if ($m.Success) { "Current: $($m.Groups[1].Value)" } else { '' }
}
$ui.btnPower.Add_Click({
    $cur = powercfg /getactivescheme | Out-String -Width 4096
    $guid = [regex]::Match($cur, '[0-9a-fA-F-]{36}').Value
    $b = Load-Backup; if (-not $b) { $b = [pscustomobject]@{} }
    if (-not $b.PSObject.Properties['PowerScheme']) { $b | Add-Member -NotePropertyName PowerScheme -NotePropertyValue $guid; Save-Backup $b }
    $hp = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    powercfg /setactive $hp 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $dup = powercfg -duplicatescheme $hp | Out-String -Width 4096
        $new = [regex]::Match($dup, '[0-9a-fA-F-]{36}').Value
        if ($new) { powercfg /setactive $new | Out-Null }
    }
    Log 'Switched to High performance power plan.'; Update-PowerLabel
})
$ui.btnPowerRestore.Add_Click({
    $b = Load-Backup
    if (-not $b -or -not $b.PSObject.Properties['PowerScheme']) { Log 'No saved power plan to restore.'; return }
    powercfg /setactive $b.PowerScheme | Out-Null
    $b.PSObject.Properties.Remove('PowerScheme'); Save-Backup $b
    Log 'Restored your previous power plan.'; Update-PowerLabel
})

function Get-TweakTargets {
    $list = @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'; Name = 'NetworkThrottlingIndex'; Value = 0xffffffff })
    if ($script:Net.Guid) {
        $ip = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($script:Net.Guid)"
        $list += @{ Path = $ip; Name = 'TcpAckFrequency'; Value = 1 }
        $list += @{ Path = $ip; Name = 'TCPNoDelay'; Value = 1 }
    }
    $list
}
$ui.btnTweak.Add_Click({
    if (Need-Admin) { return }
    $b = Load-Backup; if (-not $b) { $b = [pscustomobject]@{} }
    if ($b.PSObject.Properties['Registry']) { Log 'Network tweaks are already applied (Revert first to re-apply).'; return }
    $ans = [System.Windows.MessageBox]::Show("Apply network tweaks to the registry? Current values are saved to:`n$($script:BackupFile)`nso they can be reverted.", 'Network tweaks', 'YesNo', 'Question')
    if ($ans -ne 'Yes') { return }
    $saved = @()
    foreach ($t in Get-TweakTargets) {
        $old = Get-ItemProperty -Path $t.Path -Name $t.Name -ErrorAction SilentlyContinue
        $saved += [pscustomobject]@{ Path = $t.Path; Name = $t.Name; Existed = [bool]$old; Old = $(if ($old) { [int64]$old.($t.Name) } else { $null }) }
    }
    $b | Add-Member -NotePropertyName Registry -NotePropertyValue $saved -Force; Save-Backup $b
    foreach ($t in Get-TweakTargets) {
        try {
            $v = if ($t.Value -eq 0xffffffff) { -1 } else { [int]$t.Value }   # REG_DWORD 0xFFFFFFFF
            New-ItemProperty -Path $t.Path -Name $t.Name -Value $v -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Log "Set $($t.Name)."
        } catch { Log "Failed to set $($t.Name): $($_.Exception.Message)" }
    }
    $ui.tbTweak.Text = 'Applied (restart Windows for full effect)'
})
$ui.btnTweakRevert.Add_Click({
    if (Need-Admin) { return }
    $b = Load-Backup
    if (-not $b -or -not $b.PSObject.Properties['Registry']) { Log 'No saved network tweaks to revert.'; return }
    foreach ($r in $b.Registry) {
        try {
            if ($r.Existed) {
                $v = [int64]$r.Old; if ($v -gt [int32]::MaxValue) { $v = $v - 4294967296 }
                New-ItemProperty -Path $r.Path -Name $r.Name -Value ([int32]$v) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            } else { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue }
            Log "Reverted $($r.Name)."
        } catch { Log "Failed to revert $($r.Name): $($_.Exception.Message)" }
    }
    $b.PSObject.Properties.Remove('Registry'); Save-Backup $b
    $ui.tbTweak.Text = 'Reverted (restart Windows for full effect)'
})

$ui.btnDns.Add_Click({ try { Clear-DnsClientCache; Log 'DNS cache flushed.' } catch { Log "DNS flush failed: $($_.Exception.Message)" } })
$ui.btnGameMode.Add_Click({ Start-Process 'ms-settings:gaming-gamemode' })
$ui.btnWifi.Add_Click({ Start-Process 'ms-settings:network-status' })

# Always-on-top toggle (remembered between launches)
$script:TopFile = Join-Path $script:TempDir 'ontop.txt'
function Set-OnTop([bool]$on) {
    $window.Topmost = $on
    $ui.btnTop.Content = if ($on) { 'PINNED ON TOP  (CLICK TO UNPIN)' } else { 'PIN: ALWAYS ON TOP' }
    $ui.btnTop.Foreground = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($(if ($on) { '#39FF88' } else { '#2FD8FF' }))
    try { [IO.File]::WriteAllText($script:TopFile, $(if ($on) { '1' } else { '0' })) } catch {}
}
$ui.btnTop.Add_Click({ Set-OnTop (-not $window.Topmost); Log $(if ($window.Topmost) { 'Window pinned on top.' } else { 'Window unpinned.' }) })
Set-OnTop ((Test-Path $script:TopFile) -and ((Get-Content $script:TopFile -Raw) -match '1'))

# ---------------- eFootball servers (learned on this PC) + connection test ----------------
# Only servers hosted in data centres are kept; opponents' home addresses (P2P) never are.
# Kept with the match history (v1.2+); a list saved by v1 in the temp folder is moved over once.
$script:SrvFile = Join-Path $script:DataDir 'servers.json'
$oldSrv = Join-Path $script:TempDir 'servers.json'
if (-not (Test-Path $script:SrvFile) -and (Test-Path $oldSrv)) {
    try { New-Item -ItemType Directory -Force $script:DataDir | Out-Null; Copy-Item $oldSrv $script:SrvFile } catch {}
}
$script:Servers = @{}; $script:SrvPending = @{}; $script:SrvDirty = $false
function Add-Server([string]$ip, [int]$port, [string]$type) {
    if (-not $ip -or (Test-PrivateIP $ip)) { return }
    $r = $script:Servers[$ip]
    if (-not $r) {
        $r = @{ Ip = $ip; Port = $port; Type = $type; City = ''; Country = ''; CC = ''; Owner = ''; LastUsed = Get-Date; LastOk = Get-Date }
        $script:Servers[$ip] = $r
        Log "New eFootball server added to the Servers page: $ip ($type)."
    } else {
        $r.LastUsed = Get-Date; $r.Port = $port
        if ($type -eq 'Match server') { $r.Type = $type }
    }
    $script:SrvDirty = $true
}
function Queue-Server([string]$ip, [int]$port, [string]$type) {
    if (-not $ip -or (Test-PrivateIP $ip)) { return }
    if ($script:Servers.ContainsKey($ip)) { Add-Server $ip $port $type; return }
    if (-not $script:SrvPending.ContainsKey($ip)) { $script:SrvPending[$ip] = @{ Port = $port; Type = $type; At = Get-Date } }
}
function Learn-Servers($snap) {
    foreach ($p in $snap) {
        if ($p.Port -eq 5521 -and $p.InPackets -ge 1) { Queue-Server $p.Ip $p.Port 'Matchmaking' }
        elseif ($p.Port -in 3478, 3479 -and $p.InPackets -ge 1) { Queue-Server $p.Ip $p.Port 'Connection helper (STUN)' }
    }
}
function Save-Servers {
    $list = @($script:Servers.Values | ForEach-Object {
        [pscustomobject]@{ Ip = $_.Ip; Port = $_.Port; Type = $_.Type; City = $_.City; Country = $_.Country; CC = $_.CC; Owner = $_.Owner
                           LastUsed = $_.LastUsed.ToString('o'); LastOk = $_.LastOk.ToString('o') } })
    try { [IO.File]::WriteAllText($script:SrvFile, (ConvertTo-Json -InputObject $list -Depth 3)) } catch {}
    $script:SrvDirty = $false
}
function Load-Servers {
    if (Test-Path $script:SrvFile) {
        try {
            $arr = Get-Content $script:SrvFile -Raw | ConvertFrom-Json   # (assign first: PS 5.1 pipes a JSON array as one item)
            foreach ($r in $arr) {
                $script:Servers[$r.Ip] = @{ Ip = $r.Ip; Port = [int]$r.Port; Type = $r.Type; City = $r.City; Country = $r.Country; CC = [string]$r.CC; Owner = $r.Owner
                                            LastUsed = [datetime]::Parse($r.LastUsed); LastOk = [datetime]::Parse($r.LastOk) }
            }
        } catch {}
    }
    if (-not $script:Servers.Count) {
        # Seeds: servers seen on the developer's PC (London Division match servers, matchmaking, STUN).
        foreach ($ip in '34.105.224.247', '34.13.49.203', '34.39.17.13', '34.142.44.182') { Add-Server $ip 5735 'Match server' }
        Add-Server '34.82.40.13' 5521 'Matchmaking'
        Add-Server '52.68.178.34' 3478 'Connection helper (STUN)'
    }
}

$script:LastSrvList = [datetime]::MinValue
function Update-Servers {
    $onPage = $ui.tabServers.IsSelected
    # Confirm queued servers are in a data centre before keeping them.
    foreach ($ip in @($script:SrvPending.Keys)) {
        $q = $script:SrvPending[$ip]
        if (-not $ui.cbGeo.IsChecked) { if ($q.Port -in 5735, 5521, 3478) { Add-Server $ip $q.Port $q.Type }; $script:SrvPending.Remove($ip); continue }
        $g = Get-Geo $ip
        if ($g.Done) { if (-not $g.Error -and $g.IsServer) { Add-Server $ip $q.Port $q.Type }; $script:SrvPending.Remove($ip) }
        elseif (((Get-Date) - $q.At).TotalSeconds -gt 60) { $script:SrvPending.Remove($ip) }
    }
    foreach ($r in @($script:Servers.Values)) {
        if ((-not $r.Owner -or -not $r.CC) -and $ui.cbGeo.IsChecked) {
            $g = Get-Geo $r.Ip
            if ($g.Done -and -not $g.Error) { $r.City = [string]$g.City; $r.CC = [string]$g.CC; $r.Country = Get-CountryName $g.CC; $r.Owner = [string]$g.Org; $script:SrvDirty = $true }
        }
        # Ping every server: each second while the page is open, otherwise every 5 seconds.
        if ($onPage -or $script:Tick % 5 -eq 0) {
            Update-Pinger "srv:$($r.Ip)" $r.Ip
            $p = $script:Pingers["srv:$($r.Ip)"]
            if ($p -and $p.LastVal -ge 0) { $r.LastOk = Get-Date }
        }
        if (((Get-Date) - $r.LastOk).TotalDays -gt 7 -and ((Get-Date) - $r.LastUsed).TotalDays -gt 7) {
            $script:Servers.Remove($r.Ip); $script:Pingers.Remove("srv:$($r.Ip)"); $script:SrvDirty = $true
        }
    }
    if ($script:SrvDirty -and $script:Tick % 30 -eq 0) { Save-Servers }
    if ($onPage -and ((Get-Date) - $script:LastSrvList).TotalSeconds -ge 2) { $script:LastSrvList = Get-Date; Show-ServerList }
}
function Show-ServerList {
    $order = @{ 'Match server' = 0; 'Matchmaking' = 1; 'Connection helper (STUN)' = 2 }
    $short = @{ 'Match server' = 'MATCH SERVER'; 'Matchmaking' = 'MATCHMAKING'; 'Connection helper (STUN)' = 'STUN HELPER' }
    # Games played per server: today / this week (from Monday) / this month / this year.
    $now = Get-Date; $monday = $now.Date.AddDays(-(([int]$now.DayOfWeek + 6) % 7))
    $mon1 = (Get-Date -Year $now.Year -Month $now.Month -Day 1).Date; $jan1 = (Get-Date -Year $now.Year -Month 1 -Day 1).Date
    $games = @{}
    foreach ($m in $script:MatchLog) {
        if ($m.Kind -ne 'server' -or -not $m.Ip) { continue }
        $d = [datetime]$m.Start
        if (-not $games[$m.Ip]) { $games[$m.Ip] = @{ T = 0; W = 0; M = 0; Y = 0 } }
        $c = $games[$m.Ip]
        if ($d -ge $now.Date) { $c.T++ }; if ($d -ge $monday) { $c.W++ }; if ($d -ge $mon1) { $c.M++ }; if ($d -ge $jan1) { $c.Y++ }
    }
    $script:SrvFlagsPending = $false
    $rows = foreach ($r in $script:Servers.Values) {
        $gc = $games[$r.Ip]; $isM = $r.Type -eq 'Match server'
        $flag = Get-Flag $r.CC; if ($r.CC -and -not $flag) { $script:SrvFlagsPending = $true }
        $st = Get-PingStats "srv:$($r.Ip)"
        $isMatch = $r.Type -eq 'Match server'
        # Only match servers affect gameplay; matchmaking / STUN are shown in neutral blue.
        $dot = if (-not $st) { $Grey } elseif ($null -eq $st.Avg) { $(if ($isMatch) { $Red } else { $Grey }) } elseif (-not $isMatch) { '#5FA8FF' } elseif ($st.Loss -gt 2 -or $st.Avg -gt 110) { $Amber } else { $Green }
        $loc = if ($r.City) { $r.City } else { $r.Country }
        $last = if ($r.LastUsed.Date -eq (Get-Date).Date) { 'today ' + $r.LastUsed.ToString('HH:mm') } else { $r.LastUsed.ToString('dd MMM HH:mm') }
        [pscustomobject]@{
            Sort = "$([int]$order[$r.Type])"; Avg = $(if ($st -and $null -ne $st.Avg) { $st.Avg } else { 9999 })
            Dot = $dot; Type = $(if ($short[$r.Type]) { $short[$r.Type] } else { $r.Type.ToUpperInvariant() }); Address = "$($r.Ip):$($r.Port)"
            CC = ([string]$r.CC).ToUpperInvariant(); Flag = [Windows.Media.ImageSource]$flag; Tip = "$(((@($r.City, $r.Country) | Where-Object { $_ }) -join ', ').ToUpperInvariant())  //  HOSTED BY $($r.Owner.ToUpperInvariant())"
            GToday = $(if ($isM) { [int]$gc.T } else { '' }); GWeek = $(if ($isM) { [int]$gc.W } else { '' })
            GMonth = $(if ($isM) { [int]$gc.M } else { '' }); GYear = $(if ($isM) { [int]$gc.Y } else { '' })
            Location = $(if ($loc) { $loc.ToUpperInvariant() } else { 'LOOKING UP...' }); Owner = $r.Owner.ToUpperInvariant()
            Ping = $(if (-not $st) { '...' } elseif ($null -eq $st.Avg) { $(if ($isMatch) { 'NO REPLY' } else { 'IGNORES PING' }) } else { "$($st.Avg) MS" })
            PingColor = $(if ($st -and $null -ne $st.Avg) { $(if ($isMatch) { Th-Color $st.Avg 'Ping' } else { '#8FA6D8' }) } else { $Grey })
            Jitter = $(if ($st -and $null -ne $st.Jitter) { "$($st.Jitter) MS" } else { '--' })
            JitColor = $(if ($st -and $null -ne $st.Jitter) { $(if ($isMatch) { Th-Color $st.Jitter 'Jit' } else { '#8FA6D8' }) } else { $Grey })
            Loss = $(if ($st -and ($isMatch -or $null -ne $st.Avg)) { "$($st.Loss) %" } else { '--' }); Last = $last.ToUpperInvariant()
        }
    }
    $rows = @($rows | Sort-Object Sort, Avg)
    $ui.lvServers.ItemsSource = $rows
    $match = @($rows | Where-Object { $_.Type -eq 'MATCH SERVER' })
    $script:SrvGamesToday = @($script:MatchLog | Where-Object { $_.Kind -eq 'server' -and [datetime]$_.Start -ge $now.Date }).Count
    $best = $match | Where-Object { $_.Avg -lt 9999 } | Select-Object -First 1
    $up = @($match | Where-Object { $_.Avg -lt 9999 }).Count
    $ui.tbSrvSummary.Text = "$($rows.Count) servers known  |  $($match.Count) match server(s)" +
        $(if ($best) { "  |  best match server $($best.Ping) ($($best.Location))" } else { '' }) + "  |  $up of $($match.Count) match servers answering  |  server matches today: $($script:SrvGamesToday)"
}

# ---- Connection test ----
$script:Test = $null
function Get-SeriesStats($arr) {
    $ok = @($arr | Where-Object { $_ -ge 0 })
    if (-not $arr.Count) { return $null }
    $loss = [math]::Round(100.0 * ($arr.Count - $ok.Count) / $arr.Count, 1)
    if (-not $ok.Count) { return @{ Avg = $null; Loss = $loss } }
    $j = 0.0; for ($i = 1; $i -lt $ok.Count; $i++) { $j += [math]::Abs($ok[$i] - $ok[$i - 1]) }
    $sorted = @($ok | Sort-Object); $med = $sorted[[int]($sorted.Count / 2)]
    @{ Avg = [math]::Round(($ok | Measure-Object -Average).Average, 1); Min = $sorted[0]; Max = $sorted[-1]; Loss = $loss
       Jitter = $(if ($ok.Count -gt 1) { [math]::Round($j / ($ok.Count - 1), 1) } else { 0 })
       Spikes = @($ok | Where-Object { $_ -gt $med + 30 }).Count }
}
function Start-ConnTest {
    if ($script:Test -and -not $script:Test.Finished) { return }
    $inMatch = [bool]$script:ServerIP
    $load = [bool]$ui.cbLoad.IsChecked -and -not $inMatch
    $cands = @($script:Servers.Values | Where-Object { $_.Type -eq 'Match server' } | Sort-Object { $_.LastOk } -Descending | Select-Object -First 2)
    if (-not $cands.Count) { $cands = @($script:Servers.Values | Sort-Object { $_.LastOk } -Descending | Select-Object -First 2) }
    $labels = New-Object System.Collections.Generic.List[string]; $targets = New-Object System.Collections.Generic.List[string]
    if ($script:Net -and $script:Net.Gateway) { $targets.Add([string]$script:Net.Gateway); $labels.Add('router') }
    $targets.Add('1.1.1.1'); $labels.Add('inet')
    foreach ($c in $cands) { $targets.Add($c.Ip); $labels.Add('srv') }
    $script:Test = @{ Labels = $labels.ToArray(); Targets = $targets.ToArray(); Servers = $cands; Load = $load; InMatch = $inMatch; Started = Get-Date; Finished = $false }
    [EFNT.NetTest]::Start($targets.ToArray(), 40, $(if ($load) { 40 } else { 0 }), 250, 'https://speed.cloudflare.com/__down?bytes=25000000')
    $ui.btnTest.IsEnabled = $false; $ui.btnTest2.IsEnabled = $false
    $ui.tabServers.IsSelected = $true
    Set-Val 'tbTestVerdict' 'testing...' $Amber
    $ui.tbTestDetail.Text = "Pinging your router, the internet and $($cands.Count) eFootball match server(s)" + $(if ($load) { ', then repeating while downloading test data' } else { '' }) + '...'
    Log ('Connection test started' + $(if ($inMatch -and $ui.cbLoad.IsChecked) { ' (load test skipped: a match is in progress)' } else { '' }) + '.')
}
function Check-ConnTest {
    $t = $script:Test
    if (-not $t -or $t.Finished) { return }
    if (-not [EFNT.NetTest]::Done) {
        $total = if ($t.Load) { 22 } else { 10 }
        $ui.tbTestDetail.Text = "Testing... {0:N0} of about {1} seconds" -f ((Get-Date) - $t.Started).TotalSeconds, $total
        return
    }
    $t.Finished = $true; $ui.btnTest.IsEnabled = $true; $ui.btnTest2.IsEnabled = $true
    $res = [EFNT.NetTest]::Results; $idle = [EFNT.NetTest]::IdleRounds
    $part = { param($i, $from, $n) if ($n -le 0) { @() } else { @($res[$i][$from..($from + $n - 1)]) } }
    $router = $null; $inet = $null; $best = $null; $bestIdx = -1; $bestSrv = $null
    for ($i = 0; $i -lt $t.Labels.Count; $i++) {
        $st = Get-SeriesStats (& $part $i 0 $idle)
        switch ($t.Labels[$i]) {
            'router' { $router = $st }
            'inet' { $inet = $st }
            'srv' { if ($st -and $null -ne $st.Avg -and (-not $best -or $st.Avg -lt $best.Avg)) { $best = $st; $bestIdx = $i; $bestSrv = $t.Servers[$i - ($t.Labels.Count - $t.Servers.Count)] } }
        }
    }
    $lines = New-Object System.Collections.Generic.List[string]; $lvl = 0; $where = $null
    if ($best) {
        $place = if ($bestSrv.City) { "$($bestSrv.City) match server" } else { 'Match server' }
        $lines.Add(("{0}: {1} ms avg ({2}-{3}), jitter {4} ms, {5}% loss" -f $place, $best.Avg, $best.Min, $best.Max, $best.Jitter, $best.Loss))
        if ($best.Avg -gt 110 -or $best.Jitter -gt 20 -or $best.Loss -gt 2) { $lvl = 2 } elseif ($best.Avg -gt 60 -or $best.Jitter -gt 8 -or $best.Loss -gt 0) { $lvl = 1 }
    } else { $lines.Add('Match servers: no reply (they may be blocking ping right now)'); $lvl = 1 }
    if ($router) {
        $lines.Add(("Your router: {0} ms avg, jitter {1} ms, {2}% loss" -f $router.Avg, $router.Jitter, $router.Loss))
        if ($null -eq $router.Avg -or $router.Avg -gt 5 -or $router.Jitter -gt 3 -or $router.Loss -gt 0) { $where = 'your home network (router, cable or Wi-Fi)'; $lvl = [math]::Max($lvl, 1) }
    }
    if ($inet) {
        $lines.Add(("Internet (1.1.1.1): {0} ms avg, jitter {1} ms, {2}% loss" -f $inet.Avg, $inet.Jitter, $inet.Loss))
        if (-not $where -and ($null -eq $inet.Avg -or $inet.Loss -gt 0 -or $inet.Jitter -gt 8)) { $where = 'your internet provider'; $lvl = [math]::Max($lvl, 1) }
    }
    if (-not $where -and $best -and $lvl -gt 0) { $where = 'the route to the eFootball servers' }
    if ($t.Load -and $bestIdx -ge 0) {
        $ls = Get-SeriesStats (& $part $bestIdx $idle ([EFNT.NetTest]::LoadRounds))
        $mbps = [EFNT.NetTest]::LoadMbps
        if ($ls -and $null -ne $ls.Avg -and $mbps -gt 0) {
            $rise = [math]::Round($ls.Avg - $best.Avg, 1)
            $lines.Add(("While downloading at {0} Mbps: ping {1} ms (+{2}), jitter {3} ms" -f $mbps, $ls.Avg, [math]::Max(0, $rise), $ls.Jitter))
            if ($rise -gt 30 -or $ls.Jitter -gt 20) { $lvl = [math]::Max($lvl, 2); $lines.Add('Bufferbloat: lag jumps when your line is busy. Turn on SQM / Smart QoS on your router, or keep other downloads off while playing.') }
            elseif ($rise -gt 10 -or $ls.Jitter -gt 8) { $lvl = [math]::Max($lvl, 1); $lines.Add('Mild bufferbloat: other downloads in the house will add some lag.') }
        } else { $lines.Add("Load test could not run ($([EFNT.NetTest]::LoadError)).") }
    }
    if ($script:Hogs.Count) { $lines.Add("$($script:Hogs.Count) bandwidth-hungry app(s) running - see the Optimize tab.") }
    $lines.Add($(if ($where) { "Problem area: $where." } else { 'Your side is clean. Any lag in matches comes from the server or your opponent.' }))
    if ($t.InMatch -and $ui.cbLoad.IsChecked) { $lines.Add('(A match was running, so the load test was skipped.)') }
    $title = @('GOOD - READY TO PLAY', 'OK - SOME RISK', 'POOR - FIX BEFORE PLAYING')[$lvl]
    $color = @($Green, $Amber, $Red)[$lvl]
    Set-Val 'tbTestVerdict' $title $color
    $ui.tbTestDetail.Text = ($lines -join "`n") + "`nTested at $(Get-Date -Format HH:mm:ss)."
    Log "Connection test: $title - $($lines -join '; ')"
    Show-Popup 'CONNECTION TEST' $title $color $lines 20
    Play-Cue $lvl
}
# ---- History page ----
$script:HistDirty = $true; $script:LastHist = [datetime]::MinValue; $script:HistFlagsPending = $false
function Show-History {
    $script:HistDirty = $false; $script:HistFlagsPending = $false
    $all = @($script:MatchLog | Sort-Object { [datetime]$_.Start } -Descending)
    $sel = $ui.lvHistory.SelectedItem
    $rows = foreach ($m in $all) {
        $flag = Get-Flag $m.CC; if ($m.CC -and -not $flag) { $script:HistFlagsPending = $true }
        $full = if ($m.Kind -eq 'server' -and $m.City) { "$($m.City), $($m.Country)" } elseif ($m.Country) { $m.Country } else { 'unknown' }
        $loc = if ($m.Kind -eq 'server' -and $m.City) { $m.City } else { $full }   # the flag shows the country
        $len = [timespan]::FromSeconds([int]$m.DurSec)
        $vd = Get-MatchVerdict $m   # re-graded with MY THRESHOLDS
        $st = if ($null -ne $m.Stutters) { [int]$m.Stutters } elseif ($null -ne $m.Spikes) { [int]$m.Spikes } else { '--' }
        $br = if ($m.Causes) { Format-Causes $m.Causes } else { '' }
        [pscustomobject]@{
            Id = $m.Id; RateImg = [Windows.Media.ImageSource](Get-RateBitmap $m.Rating); RateText = $(if ($m.Rating) { '' } else { 'RATE' })
            Date = ([datetime]$m.Start).ToString('dd MMM yyyy  HH:mm').ToUpperInvariant()
            Type = $(switch ($m.Kind) { 'server' { 'SERVER' } 'p2p' { 'P2P' } default { '?' } })
            CC = ([string]$m.CC).ToUpperInvariant(); Flag = [Windows.Media.ImageSource]$flag; Location = $loc.ToUpperInvariant(); Tip = $full.ToUpperInvariant()
            Km = $(if ($null -ne $m.Km) { '{0:N0}' -f $m.Km } else { '--' })
            Ping = $(if ($null -ne $m.Ping) { "$($m.Ping) MS" } else { 'N/A' })
            Jitter = $(if ($null -ne $m.Jitter) { "$($m.Jitter) MS" } else { '--' })
            Stutters = $st; Length = '{0}M {1:00}S' -f [math]::Floor($len.TotalMinutes), $len.Seconds
            PingColor = $(if ($null -ne $m.Ping) { Th-Color ([double]$m.Ping) 'Ping' } else { $Grey })
            JitColor = $(if ($null -ne $m.Jitter) { Th-Color ([double]$m.Jitter) 'Jit' } else { $Grey })
            StutColor = $(if ($st -ne '--') { Th-Color ([double]$st) 'Stut' } else { $Grey })
            Verdict = @('SMOOTH', 'SOME LAG', 'LAGGY')[$vd.Lvl]; VerdictColor = Lvl-Color $vd.Lvl
            Detail = ("{0}   |   STUTTERS: {1}{2}{3}" -f (Get-Why $vd), $st, $(if ($br) { "  ($br)" } else { '' }),
                      $(if ($m.WorstGap) { "   |   WORST GAP $($m.WorstGap) MS" } else { '' })).ToUpperInvariant()
        }
    }
    $rows = @($rows)
    $ui.lvHistory.ItemsSource = $rows
    if ($sel) { $again = $rows | Where-Object { $_.Id -eq $sel.Id } | Select-Object -First 1; if ($again) { $ui.lvHistory.SelectedItem = $again } }
    # Totals: games played and ratings.
    $now = Get-Date
    $cnt = { param($from) @($all | Where-Object { [datetime]$_.Start -ge $from }).Count }
    $monday = $now.Date.AddDays(-(([int]$now.DayOfWeek + 6) % 7))
    $ui.tbHistSummary.Text = "$($all.Count) matches  |  today $(& $cnt $now.Date)  |  this week $(& $cnt $monday)  |  this month $(& $cnt (Get-Date -Year $now.Year -Month $now.Month -Day 1).Date)  |  this year $(& $cnt (Get-Date -Year $now.Year -Month 1 -Day 1).Date)"
    $tp = $ui.spHistTotals; $tp.Children.Clear()
    foreach ($k in 'up', 'mid', 'down') {
        $ic = New-RateIcon $k $true 26; $ic.Margin = '0,0,6,0'; [void]$tp.Children.Add($ic)
        $tb = New-Object Windows.Controls.TextBlock; $tb.VerticalAlignment = 'Center'; $tb.Margin = '0,0,22,0'; $tb.FontSize = 14; $tb.FontWeight = 'Bold'
        $tb.Foreground = New-Brush $script:Rate[$k].Color; $tb.Text = "$(@($all | Where-Object { $_.Rating -eq $k }).Count) $($script:Rate[$k].Label)"
        [void]$tp.Children.Add($tb)
    }
    $un = @($all | Where-Object { -not $_.Rating }).Count
    $tb = New-Object Windows.Controls.TextBlock; $tb.VerticalAlignment = 'Center'; $tb.Foreground = New-Brush '#8FA6D8'; $tb.Text = "$un NOT RATED"
    [void]$tp.Children.Add($tb)
}
# Rate the selected match from the History page.
function Init-HistoryRate {
    $p = $ui.spHistRate
    $q = New-Object Windows.Controls.TextBlock; $q.Text = 'RATE THE SELECTED MATCH:'; $q.VerticalAlignment = 'Center'; $q.Margin = '0,0,14,0'
    $q.Foreground = New-Brush '#8FA6D8'; [void]$p.Children.Add($q)
    foreach ($k in 'up', 'mid', 'down') {
        $b = New-Object Windows.Controls.Button; $b.Padding = '8,4'; $b.Margin = '0,0,10,0'; $b.Tag = $k
        $sp = New-Object Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'
        $ic = New-RateIcon $k $true 22; $ic.Margin = '0,0,6,0'; [void]$sp.Children.Add($ic)
        $tb = New-Object Windows.Controls.TextBlock; $tb.Text = $script:Rate[$k].Label; $tb.VerticalAlignment = 'Center'; $tb.Foreground = New-Brush $script:Rate[$k].Color
        [void]$sp.Children.Add($tb); $b.Content = $sp
        $b.Add_Click({ param($snd)
            try {
                $it = $ui.lvHistory.SelectedItem
                if (-not $it) { Log 'Select a match in the list first, then choose a rating.'; return }
                Set-MatchRating $it.Id $snd.Tag; Show-History
            } catch { Log "Error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" } })
        [void]$p.Children.Add($b)
    }
}
Init-HistoryRate
function Update-History {
    if (-not $ui.tabHistory.IsSelected) { return }
    if ($script:HistDirty -or ($script:HistFlagsPending -and ((Get-Date) - $script:LastHist).TotalSeconds -ge 2)) { $script:LastHist = Get-Date; Show-History }
}
# Fill the page right after the tab opens: queued until the tab switch has finished (doing it during
# the switch itself is what closed the app in the first 1.2 build), and errors are logged, not fatal.
# Selected match: why it got its verdict, and what caused its stutters.
$ui.lvHistory.Add_SelectionChanged({
    try { $it = $ui.lvHistory.SelectedItem; $ui.tbHistSel.Text = if ($it) { $it.Detail } else { 'Select a match to see why it got its verdict.' } } catch {}
})
$ui.tabHistory.Add_GotFocus({
    if ($script:HistQueued) { return }
    $script:HistQueued = $true
    [void]$window.Dispatcher.BeginInvoke([Windows.Threading.DispatcherPriority]::Background, [Action]{
        $script:HistQueued = $false
        try { if ($ui.tabHistory.IsSelected -and ($script:HistDirty -or ($script:HistFlagsPending -and ((Get-Date) - $script:LastHist).TotalSeconds -ge 2))) { $script:LastHist = Get-Date; Show-History } }
        catch { Log "Error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
    })
})

# ---- MY THRESHOLDS page ----
$script:ThBoxes = @{}; $script:ThChecks = @{}; $script:ThAvg = @{}; $script:ThDirty = $true; $script:ThLoading = $false
function Format-ThNum($v) { ([double]$v).ToString('0.##', [Globalization.CultureInfo]::InvariantCulture) }
function New-ThText([string]$t, [double]$w = 0, [string]$col = '#8FA6D8', [double]$size = 13, [bool]$bold = $false) {
    $tb = New-Object Windows.Controls.TextBlock; $tb.Text = $t.ToUpperInvariant(); $tb.FontSize = $size
    if ($w -gt 0) { $tb.Width = $w }
    $tb.Foreground = New-Brush $col; $tb.VerticalAlignment = 'Center'; $tb.TextWrapping = 'Wrap'
    if ($bold) { $tb.FontWeight = 'Bold' }
    $tb
}
function New-ThRow { $p = New-Object Windows.Controls.StackPanel; $p.Orientation = 'Horizontal'; $p.Margin = '0,3,0,3'; $p }
function New-ThBox([string]$key) {
    $b = New-Object Windows.Controls.TextBox
    $b.Width = 60; $b.Margin = '0,0,6,0'; $b.Padding = '4,2'; $b.FontSize = 14; $b.TextAlignment = 'Right'; $b.VerticalAlignment = 'Center'
    $b.Background = New-Brush '#0B1030'; $b.Foreground = New-Brush '#D8ECFF'; $b.BorderBrush = New-Brush '#2A3A7A'; $b.CaretBrush = New-Brush '#2FD8FF'
    $b.Text = Format-ThNum $script:Th[$key]; $b.Tag = $key
    $b.Add_TextChanged({ param($snd) try { Apply-ThBox $snd } catch { Log "Error: $($_.Exception.Message)" } })
    $script:ThBoxes[$key] = $b
    $b
}
function Apply-ThBox($b) {
    if ($script:ThLoading) { return }
    $v = 0.0
    $ok = [double]::TryParse($b.Text.Trim().Replace(',', '.'), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -ge 0 -and $v -le 100000
    if (-not $ok) { $b.BorderBrush = New-Brush $Red; $ui.tbThStatus.Text = 'Type a number, e.g. 25.'; return }
    $b.BorderBrush = New-Brush '#2A3A7A'
    $script:Th[[string]$b.Tag] = $v
    Save-Thresholds; Thresholds-Changed
}
function Thresholds-Changed {
    $script:HistDirty = $true; $script:SrvDirty = $true
    $warn = @(foreach ($k in 'Ping', 'Jit', 'Loss', 'Stut') {
        if ([double]$script:Th["${k}Good"] -gt [double]$script:Th["${k}Bad"]) { @{ Ping = 'Ping'; Jit = 'Jitter'; Loss = 'Packet loss'; Stut = 'Stutters' }[$k] } })
    $ui.tbThStatus.Text = if ($warn.Count) { "Saved. Note: for $($warn -join ', ') GOOD UP TO is higher than LAGGY ABOVE, so there's no amber band (it goes straight from green to red)." }
        else { "Saved on this PC at $((Get-Date).ToString('HH:mm:ss'))." }
}
function Update-ThAvg {
    $script:ThDirty = $false
    $up = @($script:MatchLog | Where-Object { $_.Rating -eq 'up' }); $dn = @($script:MatchLog | Where-Object { $_.Rating -eq 'down' })
    $fields = @{ Ping = { $_.Ping }; Jit = { $_.Jitter }; Loss = { $_.Loss }; Stut = { if ($null -ne $_.Stutters) { $_.Stutters } else { $_.Spikes } } }
    foreach ($k in $fields.Keys) {
        $get = $fields[$k]
        $avgOf = { param($list) $v = @($list | ForEach-Object $get | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ }); if ($v.Count) { ($v | Measure-Object -Average).Average } else { $null } }
        $a = & $avgOf $up; $d = & $avgOf $dn
        $fmt = if ($k -eq 'Jit' -or $k -eq 'Loss') { '{0:N1}' } else { '{0:N0}' }
        $t = $script:ThAvg[$k]; if (-not $t) { continue }
        $t.Text = if ($null -eq $a -and $null -eq $d) { 'RATE SOME MATCHES TO SEE THIS' } else {
            "GOOD AVG $(if ($null -ne $a) { $fmt -f $a } else { '--' })   |   LAGGY AVG $(if ($null -ne $d) { $fmt -f $d } else { '--' })" }
    }
}
function Init-ThPage {
    $c = $ui.spThConn
    $h = New-ThRow
    foreach ($x in @(@('Connection', 210), @('Good up to', 130), @('Laggy above', 130), @('Your rated matches', 0))) { [void]$h.Children.Add((New-ThText $x[0] $x[1] '#5FA8FF' 12 $true)) }
    [void]$c.Children.Add($h)
    foreach ($r in @(@('Ping', 'Ping', 'ms'), @('Jitter', 'Jit', 'ms'), @('Packet loss', 'Loss', '%'), @('Stutters per match', 'Stut', ''))) {
        $row = New-ThRow
        [void]$row.Children.Add((New-ThText $r[0] 210 '#D8ECFF' 14 $true))
        foreach ($side in 'Good', 'Bad') {
            [void]$row.Children.Add((New-ThBox "$($r[1])$side"))
            [void]$row.Children.Add((New-ThText $r[2] 64 '#8FA6D8' 12))
        }
        $avg = New-ThText '' 0 '#8FA6D8' 12; $script:ThAvg[$r[1]] = $avg; [void]$row.Children.Add($avg)
        [void]$c.Children.Add($row)
    }
    $s = $ui.spThStut
    $h = New-ThRow
    foreach ($x in @(@('What counts as a stutter', 210), @('Count it', 90), @('Spike when...', 0))) { [void]$h.Children.Add((New-ThText $x[0] $x[1] '#5FA8FF' 12 $true)) }
    [void]$s.Children.Add($h)
    foreach ($r in @(@('Packet gap', 'GapOn', 'GapMs', 'gap over', 'ms'),
                     @('Ping spike', 'PingSpkOn', 'PingSpkMs', 'ping above normal by', 'ms (or no reply)'),
                     @('Packet rate dip', 'DipOn', 'DipPct', 'rate below', '% of normal'),
                     @('Router spike', 'RouterOn', 'RouterMs', 'router ping over', 'ms (or no reply)'),
                     @('Frame hitch', 'FrameOn', 'FrameX', 'frame time over', 'x normal'))) {
        $row = New-ThRow
        [void]$row.Children.Add((New-ThText $r[0] 210 '#D8ECFF' 14 $true))
        $cb = New-Object Windows.Controls.CheckBox; $cb.IsChecked = [bool]$script:Th[$r[1]]; $cb.Tag = $r[1]
        $cb.Width = 90; $cb.VerticalAlignment = 'Center'
        $cb.Add_Click({ param($snd) try { $script:Th[[string]$snd.Tag] = [bool]$snd.IsChecked; Save-Thresholds; Thresholds-Changed } catch { Log "Error: $($_.Exception.Message)" } })
        $script:ThChecks[$r[1]] = $cb; [void]$row.Children.Add($cb)
        $pre = New-ThText $r[3] 0 '#8FA6D8' 12; $pre.Margin = '0,0,8,0'; [void]$row.Children.Add($pre)
        [void]$row.Children.Add((New-ThBox $r[2]))
        [void]$row.Children.Add((New-ThText $r[4] 0 '#8FA6D8' 12))
        [void]$s.Children.Add($row)
    }
    $n = New-ThText 'A second counts as one stutter at most, whatever caused it. Unticked causes still show in the match breakdown but are not counted. Packet gaps and rate dips need the app running as administrator. Frame hitches need frame capture, which samples 5 seconds every 30, so it sees some hitches, not all.' 0 '#6F86C0' 12
    $n.Margin = '0,10,0,0'; [void]$s.Children.Add($n)
    Thresholds-Changed; $ui.tbThStatus.Text = 'Saved on this PC.'
}
Init-ThPage
$ui.btnThReset.Add_Click({
    try {
        $script:ThLoading = $true
        Reset-Thresholds
        foreach ($k in @($script:ThBoxes.Keys)) { $script:ThBoxes[$k].Text = Format-ThNum $script:Th[$k]; $script:ThBoxes[$k].BorderBrush = New-Brush '#2A3A7A' }
        foreach ($k in @($script:ThChecks.Keys)) { $script:ThChecks[$k].IsChecked = [bool]$script:Th[$k] }
        $script:ThLoading = $false
        Save-Thresholds; Thresholds-Changed; Log 'MY THRESHOLDS reset to the defaults.'
    } catch { $script:ThLoading = $false; Log "Error: $($_.Exception.Message)" }
})
function Update-ThPage { if ($ui.tabThresh.IsSelected -and $script:ThDirty) { Update-ThAvg } }

$ui.btnTest.Add_Click({ Start-ConnTest })
$ui.btnTest2.Add_Click({ Start-ConnTest })
Load-Servers
# ---------------- In-game monitor (pop-out) ----------------
# A small, see-through, always-on-top panel with the live graph and key stats. Clicking it never
# takes focus from the game. Drag to move, mouse wheel to resize; position is remembered.
$script:Mini = $null; $script:MiniUi = @{}
$script:MiniFile = Join-Path $script:TempDir 'mini.txt'
function Save-MiniPos {
    $w = $script:Mini; if (-not $w) { return }
    try { [IO.File]::WriteAllText($script:MiniFile, ('{0},{1},{2},{3}' -f [int]$w.Left, [int]$w.Top, [int]$w.Width, $(if ($w.IsVisible) { 1 } else { 0 }))) } catch {}
}
# The monitor panel (graph + key stats), shared by the in-game monitor and the stream overlay.
function Get-PanelXaml {
    $stat = { param($n, $label) "<StackPanel Margin='0,0,0,2'><TextBlock Text='$label' FontSize='10' Foreground='#5FA8FF'/><Viewbox Height='24' Stretch='Uniform' StretchDirection='DownOnly' HorizontalAlignment='Left'><TextBlock x:Name='$n' Text='--' FontSize='20' FontWeight='Bold' Foreground='#D8ECFF'/></Viewbox></StackPanel>" }
@"
  <Viewbox Stretch="Uniform">
    <Border Width="560" Height="140" Background="#EE04061A" BorderThickness="1.5">
      <Border.BorderBrush><LinearGradientBrush StartPoint="0,0" EndPoint="1,1"><GradientStop Color="#2FD8FF" Offset="0"/><GradientStop Color="#B44CFF" Offset="1"/></LinearGradientBrush></Border.BorderBrush>
      <Grid Margin="10,5,8,6">
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
        <DockPanel>
          <TextBlock x:Name="mClose" DockPanel.Dock="Right" Text="X" FontSize="13" FontWeight="Bold" Foreground="#B44CFF" Padding="8,0,2,0" Cursor="Hand" ToolTip="Close the monitor"/>
          <TextBlock x:Name="mGrade" DockPanel.Dock="Right" Text="--" FontSize="13" FontWeight="Bold" Foreground="#5F78A8" Margin="8,0,0,0"/>
          <Border x:Name="mGraphBtn" DockPanel.Dock="Right" BorderBrush="#6D7CFF" BorderThickness="1" CornerRadius="3" Padding="7,0,7,1" Margin="8,0,0,0"
                  Background="#331C2A5A" Cursor="Hand" ToolTip="Switch the graph (ping, packet gap, packets/s, internet, router)">
            <TextBlock x:Name="mGraphTxt" Text="&#x25C0; AUTO &#x25B6;" FontSize="11" FontWeight="Bold" Foreground="#2FD8FF"/>
          </Border>
          <TextBlock Text="EFNT // LIVE" FontSize="12" FontWeight="Bold" Foreground="#2FD8FF"/>
          <Grid x:Name="mFlagBox" Width="20" Height="13" Margin="10,1,0,0" VerticalAlignment="Center" Visibility="Collapsed">
            <Border BorderBrush="#4E6AA0" BorderThickness="1" CornerRadius="2"><TextBlock x:Name="mFlagCC" Text="" FontSize="7" Foreground="#8FA6D8" HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
            <Image x:Name="mFlag" Stretch="Fill"/>
          </Grid>
          <TextBlock x:Name="mStatus" Text="NO MATCH" FontSize="12" Foreground="#8FA6D8" Margin="6,0,0,0" TextTrimming="CharacterEllipsis"/>
        </DockPanel>
        <Grid Grid.Row="1" Margin="0,4,0,0">
          <Grid.ColumnDefinitions><ColumnDefinition Width="300"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <Border x:Name="mGraph" BorderBrush="#1C2A5A" BorderThickness="1" Background="#FF020414" Cursor="Hand" ToolTip="Click to switch the graph">
            <Grid>
              <Canvas x:Name="mCv" Width="298" Height="96" ClipToBounds="True"/>
              <TextBlock x:Name="mGraphLbl" Text="PING" FontSize="9" Foreground="#4E6AA0" Margin="4,2,0,0"/>
            </Grid>
          </Border>
          <UniformGrid Grid.Column="1" Columns="3" Rows="2" Margin="12,0,0,0" ClipToBounds="True">
            $(& $stat 'mPing' 'PING') $(& $stat 'mJit' 'JITTER') $(& $stat 'mLoss' 'LOSS')
            $(& $stat 'mSpk' 'STUTTERS') $(& $stat 'mPps' 'IN / S') $(& $stat 'mFps' 'FPS')
          </UniformGrid>
        </Grid>
      </Grid>
    </Border>
  </Viewbox>
"@
}
function New-Mini {
    $mx = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="EFOOTBALL MONITOR" WindowStyle="None" AllowsTransparency="True" Background="Transparent" Topmost="True"
        ShowInTaskbar="False" ShowActivated="False" ResizeMode="NoResize" FontFamily="Bahnschrift" Width="560" Height="140">
$(Get-PanelXaml)
</Window>
"@
    $w = [Windows.Markup.XamlReader]::Parse($mx)
    foreach ($n in 'mGraph', 'mClose', 'mGrade', 'mStatus', 'mCv', 'mGraphLbl', 'mPing', 'mJit', 'mLoss', 'mSpk', 'mPps', 'mFps', 'mGraphBtn', 'mGraphTxt', 'mFlagBox', 'mFlagCC', 'mFlag') { $script:MiniUi[$n] = $w.FindName($n) }
    $script:MiniUi.mGraphBtn.Add_PreviewMouseLeftButtonDown({ param($s, $e) $e.Handled = $true; Switch-Heart })
    # Default spot and size: top-right corner, matching the reference box (~28% of screen width).
    $sw = [System.Windows.SystemParameters]::PrimaryScreenWidth; $sh = [System.Windows.SystemParameters]::PrimaryScreenHeight
    $w.Width = [math]::Round($sw * 0.28); $w.Left = $sw - $w.Width - [math]::Round($sw * 0.01); $w.Top = [math]::Round($sh * 0.013)
    if (Test-Path $script:MiniFile) {
        $v = (Get-Content $script:MiniFile -Raw) -split ','
        if ($v.Count -ge 3) { $w.Left = [double]$v[0]; $w.Top = [double]$v[1]; $w.Width = [double]$v[2] }
    }
    $w.Height = $w.Width / 4
    $script:MiniUi.mClose.Add_PreviewMouseLeftButtonDown({ param($s, $e) $e.Handled = $true; Toggle-Mini $false })
    $script:MiniUi.mGraph.Add_PreviewMouseLeftButtonDown({ param($s, $e) $e.Handled = $true; Switch-Heart })
    $w.Add_MouseLeftButtonDown({ try { $this.DragMove() } catch {}; Save-MiniPos })
    $w.Add_MouseWheel({ param($s, $e)
        $nw = [math]::Max(280, [math]::Min(1400, $s.Width * $(if ($e.Delta -gt 0) { 1.08 } else { 1 / 1.08 })))
        $s.Width = $nw; $s.Height = $nw / 4; Save-MiniPos })
    $h = (New-Object System.Windows.Interop.WindowInteropHelper $w).EnsureHandle()
    try { [EFNT.NoAct]::Apply($h) } catch {}
    $script:Mini = $w
}
function Toggle-Mini([bool]$on) {
    if ($on) {
        if (-not $script:Mini) { New-Mini }
        $script:Mini.Show(); $script:Mini.Topmost = $true
        $ui.btnMini.Content = 'CLOSE IN-GAME MONITOR'
        Update-Mini
        Log 'In-game monitor opened (drag to move, mouse wheel to resize).'
    } elseif ($script:Mini) {
        $script:Mini.Hide()
        $ui.btnMini.Content = 'POP OUT: IN-GAME MONITOR'
    }
    Save-MiniPos
}
$ui.btnGraph.Content = "GRAPH: $($script:HeartNames[$script:HeartMode])"
$ui.btnGraph.Add_Click({ Switch-Heart; Log "Graph shows: $($script:HeartNames[$script:HeartMode])" })
$ui.btnMini.Add_Click({
    if ($script:Mini -and $script:Mini.IsVisible) { Toggle-Mini $false }
    else { Toggle-Mini $true; $window.WindowState = 'Minimized' }
})

function Set-MiniVal([string]$n, $text, [string]$color = $White) {
    $t = $script:CurUi[$n]; $t.Text = ([string]$text).ToUpperInvariant()
    $t.Foreground = New-Brush $color
}
function Update-Panel($u) {
    $script:CurUi = $u
    $srv = Get-PingStats 'server'
    $m = if ($script:Scan -and -not $script:Scan.Error -and $script:ServerIP) { $script:Scan.Main } else { $null }
    $inMatch = [bool]$script:ServerIP
    if ($inMatch) {
        $i = Get-PeerInfo $script:ServerIP
        $kind = if ($i.Kind -like 'P2P*') { 'P2P' } elseif ($i.Kind -like 'dedicated*') { 'SERVER' } else { 'MATCH' }
        Set-MiniVal 'mStatus' "$kind  |  $($i.Country)" '#8FA6D8'
    } else { Set-MiniVal 'mStatus' $(if ($script:Game) { 'NO MATCH' } else { 'EFOOTBALL NOT RUNNING' }) $Grey }
    # Country flag of the server / opponent (the country code until the flag has downloaded).
    if ($u.mFlagBox) {
        $cc = if ($inMatch) { [string]$i.CC } else { '' }
        if ($cc) { $u.mFlagBox.Visibility = 'Visible'; $u.mFlagCC.Text = $cc.ToUpperInvariant(); $u.mFlag.Source = [Windows.Media.ImageSource](Get-Flag $cc) }
        else { $u.mFlagBox.Visibility = 'Collapsed' }
    }
    $gt = $ui.tbGrade.Text; if ($inMatch -and $script:TopReason -and $gt -in 'FAIR', 'POOR') { $gt = "$gt $([char]0x00B7) $($script:TopReason)" }
    Set-MiniVal 'mGrade' $gt $ui.tbGrade.Foreground.ToString()
    if ($u.mGraphTxt) {
        $short = @{ auto = 'AUTO'; ping = 'PING'; gap = 'PACKET GAP'; pps = 'PACKETS/S'; inet = 'INTERNET'; router = 'ROUTER' }
        Set-MiniVal 'mGraphTxt' ("$([char]0x25C0) $($short[$script:HeartMode]) $([char]0x25B6)") '#2FD8FF'
    }

    if ($inMatch -and $srv -and $null -ne $srv.Avg) {
        Set-MiniVal 'mPing' "$($srv.Avg) MS" (Th-Color $srv.Avg 'Ping')
        Set-MiniVal 'mLoss' "$($srv.Loss) %" (Th-Color $srv.Loss 'Loss')
    } elseif ($inMatch -and $srv) { Set-MiniVal 'mPing' 'N/A' $Grey; Set-MiniVal 'mLoss' '--' $Grey }
    else { Set-MiniVal 'mPing' '--' $Grey; Set-MiniVal 'mLoss' '--' $Grey }
    if ($m) {
        Set-MiniVal 'mJit' "$($m.JitterMs) MS" (Th-Color $m.JitterMs 'Jit')
        Set-MiniVal 'mPps' $m.InPps $(if ($m.InPps -ge 20) { $Green } elseif ($m.InPps -ge 10) { $Amber } else { $Red })
    } else { foreach ($n in 'mJit', 'mPps') { Set-MiniVal $n '--' $Grey } }
    # Stutters: running total for the whole match (not just the last few seconds).
    if ($script:Session) { Set-MiniVal 'mSpk' $script:Session.Stut (Th-Color $script:Session.Stut 'Stut') } else { Set-MiniVal 'mSpk' '--' $Grey }
    $fr = $script:Frames
    if ($fr -and -not $fr.Error -and $fr.Fps) { Set-MiniVal 'mFps' ([math]::Round($fr.Fps)) $(if ($fr.Fps -ge 58) { $Green } elseif ($fr.Fps -ge 45) { $Amber } else { $Red }) }
    else { Set-MiniVal 'mFps' '--' $Grey }

    # Graph: ping to the match (or to the internet when the opponent ignores ping / no match).
    $cv = $u.mCv; $cv.Children.Clear(); $W = 298; $H = 96
    $hb = Get-Heart
    $u.mGraphLbl.Text = $(if ($hb) { "$($hb.Label) (60 S)" } else { 'WAITING FOR DATA' })
    if (-not $hb -or $hb.Values.Count -lt 2) { return }
    $hist = $hb.Values; $n = 60
    $ok = @($hist | Where-Object { $_ -ge 0 })
    $avg = if ($ok.Count) { ($ok | Measure-Object -Average).Average } else { 0 }
    $peak = if ($ok.Count) { ($ok | Measure-Object -Maximum).Maximum } else { 0 }
    $max = [math]::Max(100, $peak * 1.25)
    foreach ($g in 50, 100, 200, 500) {
        if ($g -ge $max) { continue }
        $y = 4 + ($H - 8) - ($g / $max) * ($H - 8)
        $ln = New-Object System.Windows.Shapes.Line
        $ln.X1 = 0; $ln.X2 = $W; $ln.Y1 = $y; $ln.Y2 = $y; $ln.Stroke = New-Brush '#1C2A5A'; $ln.StrokeThickness = 1
        [void]$cv.Children.Add($ln)
        $t = New-Object System.Windows.Controls.TextBlock; $t.Text = "$g"; $t.FontSize = 8; $t.Foreground = New-Brush '#4E6AA0'
        [System.Windows.Controls.Canvas]::SetRight($t, 3); [System.Windows.Controls.Canvas]::SetTop($t, $y - 10); [void]$cv.Children.Add($t)
    }
    $col = Get-HeartColor $hb $avg
    $step = $W / ($n - 1); $off = $n - $hist.Count; $poly = $null
    for ($k = 0; $k -lt $hist.Count; $k++) {
        $x = ($off + $k) * $step; $v = $hist[$k]
        if ($v -lt 0) {
            $poly = $null
            $ln = New-Object System.Windows.Shapes.Line
            $ln.X1 = $x; $ln.X2 = $x; $ln.Y1 = 0; $ln.Y2 = $H; $ln.Stroke = New-Brush $Red; $ln.StrokeThickness = 1.5; $ln.Opacity = 0.7
            [void]$cv.Children.Add($ln); continue
        }
        if (-not $poly) {
            $poly = New-Object System.Windows.Shapes.Polyline; $poly.Stroke = New-Brush $col; $poly.StrokeThickness = 2
            $poly.Effect = New-Object System.Windows.Media.Effects.DropShadowEffect -Property @{ Color = [System.Windows.Media.ColorConverter]::ConvertFromString($col); BlurRadius = 8; ShadowDepth = 0; Opacity = 0.9 }
            [void]$cv.Children.Add($poly)
        }
        $y = 4 + ($H - 8) - ([math]::Min($v, $max) / $max) * ($H - 8)
        $poly.Points.Add((New-Object System.Windows.Point $x, $y))
    }
}
function Update-Mini {
    if ($script:Mini -and $script:Mini.IsVisible) { $script:Mini.Topmost = $true; Update-Panel $script:MiniUi }   # re-assert top in case the game raised itself
    if ($script:Stream -and $script:Stream.IsVisible) { Update-Panel $script:StreamUi }
}
if ((Test-Path $script:MiniFile) -and ((Get-Content $script:MiniFile -Raw) -split ',')[3] -match '1') { Toggle-Mini $true }
$ui.btnAnalyze.Add_Click({
    if ($script:LiveMode) { Log 'Live capture is on - match stats already update every second.'; return }
    Start-Analysis -Manual
})

# ----------------------------------------------------------------------------------------
# Main loop (1 s)
# ----------------------------------------------------------------------------------------
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [timespan]::FromSeconds(1)
$timer.Add_Tick({
    try {
        $script:Tick++
        if ($script:Tick % 10 -eq 1) { Update-Adapter }
        if ($script:Tick % 2 -eq 1) { Update-Game }
        if ($script:Tick % 15 -eq 1) { Refresh-Hogs }
        Update-Pinger 'router' $script:Net.Gateway
        Update-Pinger 'inet' '1.1.1.1'
        Update-Pinger 'server' $script:ServerIP
        Update-Live
        Check-Analysis
        Track-MatchSession
        Update-Servers
        Update-History
        Update-ThPage
        Check-ConnTest
        Update-ServerInfo
        Update-Beat
        Update-Map
        Check-FrameCapture
        if ($script:Game -and ((Get-Date) - $script:LastFrameAt).TotalSeconds -ge 30) { Start-FrameCapture }
        Update-Latency
        # Periodic 6-second scans are only the fallback when live capture isn't available.
        if ($ui.cbAuto.IsChecked -and -not $script:Job -and -not $script:LiveMode -and ($script:LiveFailed -or -not $script:IsAdmin) -and
            ((Get-Date) - $script:LastScanAt).TotalSeconds -ge 15) {
            $script:LastScanAt = Get-Date; Start-Analysis
        }
        if (-not $script:ServerIP) { Set-Val 'tbServer' $(if ($script:Game) { 'waiting for match' } else { '--' }) $Grey }
        elseif ($script:ServerSource -eq 'tcp') { Set-Val 'tbServer' "$($script:ServerIP) (lobby)" $Grey }
        Update-Grade
        Update-Mini
    } catch {
        if ($script:LastErr -ne $_.Exception.Message) { Log "Error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
        $script:LastErr = $_.Exception.Message
    }
})

$window.Add_Closing({
    $timer.Stop()
    try { [EFNT.Pad]::Stop() } catch {}
    try { Stop-Live } catch {}
    try { Save-Servers } catch {}
    if ($script:Mini) { Save-MiniPos; try { $script:Mini.Close() } catch {} }
    if ($script:Popup) { try { $script:Popup.Close() } catch {} }
    if ($script:FrameJob) {
        Stop-Job $script:FrameJob -ErrorAction SilentlyContinue; Remove-Job $script:FrameJob -Force -ErrorAction SilentlyContinue
        logman stop EFNT_Frames -ets 2>$null | Out-Null
    }
    if ($script:Job) {
        Stop-Job $script:Job -ErrorAction SilentlyContinue; Remove-Job $script:Job -Force -ErrorAction SilentlyContinue
        pktmon stop 2>$null | Out-Null; pktmon filter remove 2>$null | Out-Null
    }
})

Log $(if ($script:IsAdmin) { 'Started as Administrator.' } else { 'Started in limited mode (no Administrator rights).' })
Update-PowerLabel
try { Build-Map } catch { Log "Map error: $($_.Exception.Message)" }
$b = Load-Backup
if ($b -and $b.PSObject.Properties['Registry']) { $ui.tbTweak.Text = 'Currently applied' }
$timer.Start()
# Run as a normal window (not a dialog): a dialog would block clicks on the in-game monitor and pop-ups.
$window.Add_Closed({ [System.Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown() })
$window.Show()
# Let go of the console now the window is up. On Windows 11 a "hidden" PowerShell can still get a
# Windows Terminal window (a ">_" button on the taskbar); detaching from the console closes it.
if ($env:EFNT_FILE) {
    # With no console, progress bars (e.g. from network cmdlets) would fail, so turn them off.
    $global:ProgressPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'
    try {
        Add-Type -Namespace EFNT -Name Con -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
'@
        $cw = [EFNT.Con]::GetConsoleWindow()
        if ($cw -ne [IntPtr]::Zero) { [void][EFNT.Con]::ShowWindow($cw, 0) }
        [void][EFNT.Con]::FreeConsole()
    } catch {}
}
[System.Windows.Threading.Dispatcher]::Run()
