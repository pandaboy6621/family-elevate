# Family Elevate - "Request Admin Access" window. Runs as the signed-in standard user.
# Started from the Start Menu shortcut via RequestAdmin.vbs (no console window).
# Windows PowerShell 5.1, ASCII only.
param(
    [switch]$SelfTest,      # build the window without showing it, then exit (CI)
    [string]$DataRoot = (Join-Path $env:ProgramData 'FamilyElevate'),
    [string]$UserRoot = (Join-Path $env:LOCALAPPDATA 'FamilyElevate')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'FamilyElevate.User.psm1') -Force

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$Paths = Get-FEUserPaths -DataRoot $DataRoot -UserRoot $UserRoot

# One window per sign-in session.
$created = $false
$mutex = New-Object Threading.Mutex($true, 'Local\FamilyElevateRequestWindow', [ref]$created)
if (-not $created -and -not $SelfTest) { exit 0 }

function Start-Notifier {
    # The notifier shows toasts after this window is closed (approved, ending soon, ended...).
    $vbs = Join-Path $PSScriptRoot 'RequestAdmin.vbs'
    if (Test-Path -LiteralPath $vbs) {
        try { Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wscript.exe') -ArgumentList "`"$vbs`" notifier" -WindowStyle Hidden } catch { }
    }
}

# ---------------------------------------------------------------- window

$font = New-Object Drawing.Font('Segoe UI', 10)
$bold = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Bold)
$colors = @{
    busy = [Drawing.Color]::FromArgb(0, 90, 158); ok = [Drawing.Color]::FromArgb(16, 124, 16)
    warn = [Drawing.Color]::FromArgb(157, 93, 0); bad = [Drawing.Color]::FromArgb(196, 43, 28)
    done = [Drawing.Color]::FromArgb(64, 64, 64)
}
$W = 440

$form = New-Object Windows.Forms.Form
$form.Text = 'Request Admin Access'
$form.Font = $font
$form.AutoScaleMode = [Windows.Forms.AutoScaleMode]::Dpi
$form.FormBorderStyle = [Windows.Forms.FormBorderStyle]::FixedDialog
$form.MaximizeBox = $false; $form.MinimizeBox = $true
$form.StartPosition = [Windows.Forms.FormStartPosition]::CenterScreen
$form.AutoSize = $true; $form.AutoSizeMode = [Windows.Forms.AutoSizeMode]::GrowAndShrink
$form.Padding = New-Object Windows.Forms.Padding(14)
try { $form.Icon = [Drawing.Icon]::ExtractAssociatedIcon((Join-Path $env:SystemRoot 'System32\UserAccountControlSettings.exe')) } catch { }

function New-Label([string]$Text, $Font = $font) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $Text; $l.Font = $Font; $l.AutoSize = $true
    $l.MaximumSize = New-Object Drawing.Size($W, 0)
    $l.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 8)
    $l
}
function New-Button([string]$Text) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $Text; $b.AutoSize = $true; $b.MinimumSize = New-Object Drawing.Size(96, 30)
    $b.Margin = New-Object Windows.Forms.Padding(8, 0, 0, 0)
    $b
}
function New-Column {
    $p = New-Object Windows.Forms.FlowLayoutPanel
    $p.FlowDirection = [Windows.Forms.FlowDirection]::TopDown
    $p.WrapContents = $false; $p.AutoSize = $true
    $p.AutoSizeMode = [Windows.Forms.AutoSizeMode]::GrowAndShrink
    $p
}
function New-ButtonRow {
    $p = New-Object Windows.Forms.FlowLayoutPanel
    $p.FlowDirection = [Windows.Forms.FlowDirection]::RightToLeft
    $p.AutoSize = $true; $p.Width = $W; $p.MinimumSize = New-Object Drawing.Size($W, 0)
    $p.Margin = New-Object Windows.Forms.Padding(0, 10, 0, 0)
    $p
}

$root = New-Column
$form.Controls.Add($root)

# --- request form
$ask = New-Column
$ask.Controls.Add((New-Label 'Ask for temporary administrator access' $bold))
$ask.Controls.Add((New-Label 'Your request is sent for approval. If it is approved, your account gets admin rights for the time you choose, then goes back to normal by itself.'))
$ask.Controls.Add((New-Label 'Why do you need it? (for example, what you want to install)'))
$reason = New-Object Windows.Forms.TextBox
$reason.Multiline = $true; $reason.Width = $W; $reason.Height = 80; $reason.MaxLength = 500
$reason.ScrollBars = [Windows.Forms.ScrollBars]::Vertical
$reason.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 4)
$ask.Controls.Add($reason)
$hint = New-Label ''
$hint.ForeColor = [Drawing.Color]::DimGray
$ask.Controls.Add($hint)
$ask.Controls.Add((New-Label 'For how long?'))
$durRow = New-Object Windows.Forms.FlowLayoutPanel
$durRow.AutoSize = $true; $durRow.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 4)
$durations = @{}
foreach ($m in Get-FEDurations) {
    $rb = New-Object Windows.Forms.RadioButton
    $rb.Text = "$m minutes"; $rb.AutoSize = $true; $rb.Tag = $m
    $rb.Margin = New-Object Windows.Forms.Padding(0, 0, 18, 0)
    if ($m -eq 15) { $rb.Checked = $true }
    $durRow.Controls.Add($rb); $durations[$m] = $rb
}
$ask.Controls.Add($durRow)
$askButtons = New-ButtonRow
$cancel = New-Button 'Cancel'
$send = New-Button 'Send request'
$askButtons.Controls.Add($cancel); $askButtons.Controls.Add($send)
$ask.Controls.Add($askButtons)

# --- status view
$show = New-Column
$statusTitle = New-Label '' $bold
$statusBody = New-Label ''
$statusBody.MaximumSize = New-Object Drawing.Size($W, 0); $statusBody.MinimumSize = New-Object Drawing.Size($W, 0)
$show.Controls.Add($statusTitle); $show.Controls.Add($statusBody)
$showButtons = New-ButtonRow
$close = New-Button 'Close'
$again = New-Button 'New request'
$showButtons.Controls.Add($close); $showButtons.Controls.Add($again)
$show.Controls.Add($showButtons)

$form.AcceptButton = $send
$form.CancelButton = $cancel

# ---------------------------------------------------------------- behaviour

$script:Current = $null      # tracked request being shown

function Update-Hint {
    $bad = Test-FEReason $reason.Text
    if ($bad) { $hint.Text = $bad; $send.Enabled = $false } else { $hint.Text = 'Looks good.'; $send.Enabled = $true }
}

function Show-Ask {
    $script:Current = $null
    $root.Controls.Clear(); $root.Controls.Add($ask)
    $form.AcceptButton = $send; $form.CancelButton = $cancel
    Update-Hint
    $reason.Focus() | Out-Null
}

function Update-Status {
    if (-not $script:Current) { return }
    $st = Read-FEStatus $Paths $script:Current.client_ref
    $v = Get-FEStatusView $st ([long]$script:Current.created_utc)
    $statusTitle.Text = $v.Title
    $statusTitle.ForeColor = $colors[$v.Kind]
    $statusBody.Text = $v.Body
    $again.Visible = -not (Test-FEOpenKey $v.Key)
}

function Show-Request($Tracked) {
    $script:Current = $Tracked
    $root.Controls.Clear(); $root.Controls.Add($show)
    $form.AcceptButton = $close; $form.CancelButton = $close
    Update-Status
}

$reason.Add_TextChanged({ Update-Hint })
$cancel.Add_Click({ $form.Close() })
$close.Add_Click({ $form.Close() })
$again.Add_Click({ Show-Ask })
$send.Add_Click({
    if (Test-FEReason $reason.Text) { return }
    $minutes = 15
    foreach ($m in $durations.Keys) { if ($durations[$m].Checked) { $minutes = [int]$m } }
    $send.Enabled = $false
    try {
        $ref = Submit-FERequest -Reason $reason.Text -Minutes $minutes -Paths $Paths
    } catch {
        [Windows.Forms.MessageBox]::Show($form,
            "The request couldn't be saved. Is Family Elevate installed on this computer?`r`n`r`n$($_.Exception.Message)",
            'Request Admin Access', 'OK', 'Error') | Out-Null
        $send.Enabled = $true
        return
    }
    $reason.Text = ''
    Start-Notifier
    Show-Request (@(Read-FETracked $Paths) | Where-Object { $_.client_ref -eq $ref } | Select-Object -First 1)
})

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 2000
$timer.Add_Tick({ try { Update-Status } catch { } })

# Open on the request that's still going, if there is one; otherwise the form.
$open = Get-FEOpenRequest $Paths
if ($open) { Show-Request $open; Start-Notifier } else { Show-Ask }

if ($SelfTest) {
    # Exercise the views without a desktop: every state must render.
    foreach ($s in 'submitting', 'pending', 'active', 'denied', 'expired', 'rejected', 'error', 'removed') {
        $script:Current = [pscustomobject]@{ client_ref = '00000000-0000-0000-0000-000000000000'; created_utc = (Get-FENow) }
        $v = Get-FEStatusView ([pscustomobject]@{ state = $s; expires_utc = (Get-FENow) + 600; message = 'x' })
        if (-not $v.Title) { throw "No view for $s" }
    }
    $form.Dispose(); if ($created) { $mutex.ReleaseMutex() }
    Write-Output 'RequestAdmin self-test OK'
    exit 0
}

$timer.Start()
$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
$timer.Stop(); $timer.Dispose(); $form.Dispose()
if ($created) { $mutex.ReleaseMutex() }
