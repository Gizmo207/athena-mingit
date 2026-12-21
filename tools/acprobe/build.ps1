# Builds tools/acprobe/acprobe.c with MSVC (US-22.P9, packet 155 rev 1.9a): x64 on x64 runners, arm64 on arm64 runners.
# The r1.9a probe only: nothing built here goes into a release.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -property installationPath
if (-not $vs) { throw 'no Visual Studio installation found by vswhere' }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvarsall.bat'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$src = Join-Path $PSScriptRoot 'acprobe.c'
$exe = Join-Path $Out 'acprobe.exe'
$obj = Join-Path $Out 'acprobe.obj'
cmd /c "call ""$vcvars"" $arch >nul && cl /nologo /W4 /WX /O2 ""$src"" /Fe:""$exe"" /Fo:""$obj"" advapi32.lib userenv.lib shell32.lib ole32.lib uuid.lib"
if ($LASTEXITCODE -ne 0) { throw "cl failed with exit code $LASTEXITCODE" }
Remove-Item -LiteralPath $obj -Force
Write-Host "acprobe.exe ($arch) sha256 $((Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant())"
