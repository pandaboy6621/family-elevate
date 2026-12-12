# Builds FamilyElevateCP.dll (the UAC prompt tile) and, with -Test, the fecptest.exe harness,
# into windows\credprov\bin. Needs Visual Studio (or Build Tools) with the C++ x64 tools.
# Windows PowerShell 5.1, ASCII only.
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$bin = Join-Path $here 'bin'
New-Item -ItemType Directory -Path $bin -Force | Out-Null

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { throw 'Visual Studio not found (no vswhere.exe)' }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'Visual Studio C++ x64 tools not found' }
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    # Take the build environment from vcvars64.bat.
    cmd.exe /c "`"$vcvars`" >nul && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
    }
}

$common = @('/nologo', '/W4', '/EHsc', '/O2', '/MT', '/std:c++17', '/utf-8', '/permissive-', '/DUNICODE', '/D_UNICODE', '/guard:cf', '/sdl')
$libs = @('advapi32.lib', 'ole32.lib', 'user32.lib', 'gdi32.lib', 'secur32.lib', 'wtsapi32.lib', 'crypt32.lib', 'uuid.lib')

Push-Location $bin
try {
    $def = '/DEF:' + (Join-Path $here 'FamilyElevateCP.def')
    & cl.exe @common /LD (Join-Path $here 'FamilyElevateCP.cpp') /Fe:FamilyElevateCP.dll /link $def /GUARD:CF /DYNAMICBASE /NXCOMPAT @libs
    if ($LASTEXITCODE -ne 0) { throw "cl.exe failed for FamilyElevateCP.dll ($LASTEXITCODE)" }
    if ($Test) {
        & cl.exe @common (Join-Path $here 'fecptest.cpp') /Fe:fecptest.exe /link @libs
        if ($LASTEXITCODE -ne 0) { throw "cl.exe failed for fecptest.exe ($LASTEXITCODE)" }
    }
    Remove-Item -Path *.obj, *.exp, *.lib -ErrorAction SilentlyContinue
} finally { Pop-Location }
Get-ChildItem -LiteralPath $bin -File | Where-Object Name -ne '.gitkeep' | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
}
