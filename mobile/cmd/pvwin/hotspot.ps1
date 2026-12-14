# Hotspot sharing through the VPN (run by pvwin as SYSTEM; see hotspot.go).
# Set before this script: $Mode = 'apply' | 'off', $Vpn = the VPN adapter
# now up ('' when the VPN is not connected).
#
#  apply: Windows' Mobile hotspot on; Internet Connection Sharing from the
#         VPN adapter to the hotspot adapter only. With no VPN, no sharing
#         from anything: hotspot devices get no Internet outside the VPN.
#  off:   our sharing removed, the hotspot off.
#
# One JSON line out: ok, hotspot (on), shared (adapter), ssid, pass, error.

$ErrorActionPreference = 'Stop'
$out = [ordered]@{ ok = $true; hotspot = $false; shared = ''; ssid = ''; pass = ''; error = '' }
$problems = @()

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime]

function Await($op, [Type]$type) {
    $m = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
    $task = $m.MakeGenericMethod($type).Invoke($null, @($op))
    $null = $task.Wait(30000)
    $task.Result
}

# our own adapters (never the connection the hotspot is made from)
$ours = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'Persian VPN*' } | ForEach-Object { "$($_.InterfaceGuid)".ToLower() })

function Tethering {
    $TM = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]
    $best = $null
    foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
        try {
            $id = "{$($p.NetworkAdapter.NetworkAdapterId)}".ToLower()
            if ($ours -contains $id) { continue }
            if ("$($TM::GetTetheringCapabilityFromConnectionProfile($p))" -ne 'Enabled') { continue }
            $tm = $TM::CreateFromConnectionProfile($p)
            if ("$($p.GetNetworkConnectivityLevel())" -eq 'InternetAccess') { return $tm }
            if ($null -eq $best) { $best = $tm }
        } catch { }
    }
    return $best
}

function HotspotAdapter {
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -eq 'Up' -and ($_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' -or
            $_.InterfaceDescription -like '*Hosted Network Virtual Adapter*') } | Select-Object -First 1
}

function Connections {
    $share = New-Object -ComObject HNetCfg.HNetShare
    foreach ($c in $share.EnumEveryConnection) {
        $p = $share.NetConnectionProps.Invoke($c)
        [pscustomobject]@{ Name = $p.Name; Guid = "$($p.Guid)".ToLower()
            Cfg = $share.INetSharingConfigurationForINetConnection.Invoke($c) }
    }
}

$tm = $null
try { $tm = Tethering } catch { $problems += "hotspot: $($_.Exception.Message)" }

if ($Mode -eq 'off') {
    $hs = HotspotAdapter
    foreach ($c in Connections) {
        if ($c.Cfg.SharingEnabled -and ($c.Name -like 'Persian VPN*' -or ($hs -and $c.Guid -eq "$($hs.InterfaceGuid)".ToLower()))) {
            try { $c.Cfg.DisableSharing() } catch { $problems += "unshare $($c.Name): $($_.Exception.Message)" }
        }
    }
    if ($tm -and "$($tm.TetheringOperationalState)" -eq 'On') {
        try { $null = Await ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]) }
        catch { $problems += "hotspot off: $($_.Exception.Message)" }
    }
} else {
    # 1. the hotspot
    if (-not $tm) {
        $problems += 'hotspot: no Wi-Fi that can make a hotspot (turn Mobile hotspot on in Windows settings)'
    } elseif ("$($tm.TetheringOperationalState)" -ne 'On') {
        try {
            $r = Await ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
            if ("$($r.Status)" -ne 'Success') { $problems += "hotspot: $($r.Status) $($r.AdditionalErrorMessage)" }
        } catch { $problems += "hotspot: $($_.Exception.Message)" }
    }
    if ($tm) {
        try { $ap = $tm.GetCurrentAccessPointConfiguration(); $out.ssid = $ap.Ssid; $out.pass = $ap.Passphrase } catch { }
    }
    # the hotspot adapter comes up a moment after the hotspot starts
    $hs = $null
    for ($i = 0; $i -lt 15 -and -not $hs; $i++) { $hs = HotspotAdapter; if (-not $hs) { Start-Sleep -Milliseconds 700 } }
    $out.hotspot = [bool]$hs
    # 2. the sharing (a new VPN adapter shows up in the list a moment late too)
    $hsGuid = if ($hs) { "$($hs.InterfaceGuid)".ToLower() } else { '' }
    $vpnConn = $null
    for ($i = 0; $i -lt 10; $i++) {
        $list = @(Connections)
        $vpnConn = if ($Vpn) { $list | Where-Object { $_.Name -eq $Vpn } | Select-Object -First 1 } else { $null }
        if ($vpnConn -or -not $Vpn) { break }
        Start-Sleep -Milliseconds 700
    }
    foreach ($c in $list) {
        if (-not $c.Cfg.SharingEnabled) { continue }
        $type = [int]$c.Cfg.SharingConnectionType     # 0 public, 1 private
        $keep = ($vpnConn -and $c.Name -eq $vpnConn.Name -and $type -eq 0) -or ($hsGuid -and $c.Guid -eq $hsGuid -and $type -eq 1)
        if (-not $keep) {
            try { $c.Cfg.DisableSharing() } catch { $problems += "unshare $($c.Name): $($_.Exception.Message)" }
        }
    }
    if ($Vpn -and -not $vpnConn) { $problems += "sharing: adapter $Vpn not found" }
    if ($vpnConn -and $hsGuid) {
        try {
            if (-not $vpnConn.Cfg.SharingEnabled) { $vpnConn.Cfg.EnableSharing(0) }
            $hc = $list | Where-Object { $_.Guid -eq $hsGuid } | Select-Object -First 1
            if (-not $hc) { $problems += 'sharing: hotspot adapter not in the list' }
            elseif (-not $hc.Cfg.SharingEnabled) { $hc.Cfg.EnableSharing(1) }
            if ($hc) { $out.shared = $vpnConn.Name }
        } catch { $problems += "sharing: $($_.Exception.Message)" }
    }
}

if ($problems.Count) { $out.ok = $false; $out.error = ($problems -join '; ') }
$out | ConvertTo-Json -Compress
