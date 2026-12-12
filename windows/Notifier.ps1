# Family Elevate - background notifier. Runs as the signed-in user, no window.
# Started at sign-in (Startup shortcut) and by the Request Admin window. It follows this
# user's requests and shows a toast for: approved, 5 minutes left, ended, denied, expired,
# and failures. It exits by itself once nothing is in progress, so normally nothing stays running.
# Windows PowerShell 5.1, ASCII only.
param(
    [switch]$Once,          # one pass, then exit
    [string]$PlanFile,      # with -Once: write the toasts to this JSON file instead of showing them (tests)
    [string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'),
    [string]$UserRoot = (Join-Path $env:LOCALAPPDATA 'FamilyElevate')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.User.psm1') -Force

$Paths = Get-FEUserPaths -DataRoot $DataRoot -UserRoot $UserRoot
$AppId = 'FamilyElevate.Notifier'

$created = $false
$mutex = New-Object Threading.Mutex($true, 'Local\FamilyElevateNotifier', [ref]$created)
if (-not $created -and -not $PlanFile) { exit 0 }

function Register-AppId {
    # A desktop script needs a registered AppUserModelID for its toasts to show under a
    # proper name. Per user, so no admin rights needed.
    $k = "HKCU:\Software\Classes\AppUserModelId\$AppId"
    try {
        if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
        Set-ItemProperty -Path $k -Name DisplayName -Value 'Family Elevate'
        $icon = Join-Path $env:SystemRoot 'System32\SecurityAndMaintenance.png'
        if (Test-Path -LiteralPath $icon) { Set-ItemProperty -Path $k -Name IconUri -Value $icon }
    } catch { }
}

$script:WinRtReady = $null
function Show-Toast($T) {
    $urgent = $T.Key -eq 'ending'
    if ($null -eq $script:WinRtReady) {
        try {
            [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
            [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
            $script:WinRtReady = $true
        } catch { $script:WinRtReady = $false }
    }
    if ($script:WinRtReady) {
        try {
            $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
            $xml.LoadXml((Get-FEToastXml -Title $T.Title -Body $T.Body -Urgent:$urgent))
            $toast = New-Object Windows.UI.Notifications.ToastNotification($xml)
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId).Show($toast)
            return
        } catch { }
    }
    # Fallback: a tray balloon, which Windows 10/11 also shows as a notification.
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $n = New-Object Windows.Forms.NotifyIcon
        $n.Icon = [Drawing.SystemIcons]::Shield
        $n.Visible = $true
        $icon = if ($T.Key -in 'active', 'removed') { 'Info' } elseif ($urgent) { 'Warning' } else { 'Error' }
        $n.ShowBalloonTip(10000, $T.Title, $T.Body, $icon)
        Start-Sleep -Seconds 8
        $n.Dispose()
    } catch { }
}

if (-not $PlanFile) { Register-AppId }

while ($true) {
    $input0 = @(Read-FETracked $Paths)
    $plan = Get-FENotifierPlan -Tracked $input0 -ReadStatus { param($r) Read-FEStatus $Paths $r }
    if ($PlanFile) {
        $out = [pscustomobject]@{ toasts = @($plan.Toasts); open = $plan.Open }
        [IO.File]::WriteAllText($PlanFile, (ConvertTo-Json -InputObject $out -Depth 5), (New-Object Text.UTF8Encoding $false))
    } else {
        foreach ($t in @($plan.Toasts)) { Show-Toast $t }
    }
    # Save after showing, so a crash in between repeats a toast rather than losing it.
    # Keep anything the window added while we were working.
    $seen = @($input0 | ForEach-Object { $_.client_ref })
    $added = @(Read-FETracked $Paths | Where-Object { $seen -notcontains $_.client_ref })
    try { Save-FETracked $Paths (@($plan.Tracked) + $added) } catch { }
    if ($added.Count) { continue }
    if ($Once -or -not $plan.Open) { break }
    Start-Sleep -Seconds 5
}

if ($created) { $mutex.ReleaseMutex() }
