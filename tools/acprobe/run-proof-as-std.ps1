# Runs the r1.9b proof as a standard local user made for this run (US-22.P9, packet 155 rev 1.9b), the same pattern as
# run-as-std.ps1: a member of Users only, Start-Process -Credential -LoadUserProfile, bounded by a timeout; the user and
# its profile are removed in a finally. Only this run's own folders get an entry for the user: full control on the copy
# of the probe and on the two git copies, and modify on the reports folder. No shared or system folder is changed.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Root,
  [Parameter(Mandatory)][string]$Report,
  [int]$TimeoutSeconds = 900
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$name = 'acproof_std'
$bin = Join-Path $Root 'bin'
$patched = Join-Path $Root 'patched'
$control = Join-Path $Root 'control'
$reports = Split-Path -Parent $Report
$errFile = "$Report.err"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Expected the runner step to be an administrator: this script creates the standard user.' }

$password = [guid]::NewGuid().ToString('N') + 'aA1!'
Write-Host "::add-mask::$password"
$secure = ConvertTo-SecureString $password -AsPlainText -Force
$credential = [PSCredential]::new(".\$name", $secure)
$process = $null
$exit = $null
$timedOut = $false
$dRun = $null
$dSetupError = $null
try {
  New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -AccountNeverExpires | Out-Null
  Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-545') -Member $name
  foreach ($d in @($bin, $patched, $control)) { icacls $d /grant "${name}:(OI)(CI)F" /Q | Out-Null }
  icacls $reports /grant "${name}:(OI)(CI)(M)" /Q | Out-Null
  $pg = Get-ChildItem -LiteralPath $patched -Recurse -Filter git.exe | Where-Object { $_.FullName -match '\\cmd\\git\.exe$' } | Select-Object -First 1
  $cg = Get-ChildItem -LiteralPath $control -Recurse -Filter git.exe | Where-Object { $_.FullName -match '\\cmd\\git\.exe$' } | Select-Object -First 1
  if (-not $pg -or -not $cg) { throw 'cmd\git.exe not found in the patched or the athena.1 copy' }
  $prel = $pg.FullName.Substring($patched.Length + 1)
  $crel = $cg.FullName.Substring($control.Length + 1)
  Write-Host "[acproof] patched git: $prel; athena.1 git: $crel"
  # Assertion 9: a per-run folder on D:, made and initialised here (elevated), before the standard user runs.
  # Only this folder gets entries for the standard user; D:\ itself is never changed.
  $proofArgs = @('proof', "`"$patched`"", "`"$control`"", "`"$prel`"", "`"$crel`"")
  if (-not (Test-Path -LiteralPath 'D:\')) {
    $dSetupError = 'D:\ is not on this runner'
  } else {
    try {
      $dBase = if (Test-Path -LiteralPath 'D:\a\_temp' -PathType Container) { 'D:\a\_temp' } else { 'D:\' }
      $dRun = Join-Path $dBase ('acproof-' + [guid]::NewGuid().ToString('N'))
      if (Test-Path -LiteralPath $dRun) { throw "$dRun already exists" }
      New-Item -ItemType Directory -Path $dRun -ErrorAction Stop | Out-Null
      if (-not (Test-Path -LiteralPath $dRun -PathType Container)) { throw "$dRun was not created" }
      icacls $dRun /grant "${name}:(OI)(CI)F" /Q | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "could not grant the standard user on $dRun" }
      $initOut = & $pg.FullName init -q $dRun 2>&1
      $initExit = $LASTEXITCODE
      Write-Host "[acproof] assertion 9 setup: git init $dRun exit $initExit $initOut"
      if ($initExit -ne 0) { throw "git init on $dRun exited $initExit" }
      if (-not (Test-Path -LiteralPath (Join-Path $dRun '.git') -PathType Container)) { throw "$dRun\.git does not exist after git init" }
      Write-Host "[acproof] assertion 9 setup: $dRun created, git init exit 0, .git exists"
      $proofArgs += "`"$dRun`""
    } catch {
      $dSetupError = $_.Exception.Message
    }
  }
  if ($dSetupError) { Write-Host "[acproof] assertion 9 setup FAILED: $dSetupError (assertion 9 will fail: not proven)" }
  $process = Start-Process -FilePath (Join-Path $bin 'acprobe.exe') `
    -ArgumentList $proofArgs `
    -Credential $credential -LoadUserProfile -PassThru -WorkingDirectory $bin `
    -RedirectStandardOutput $Report -RedirectStandardError $errFile
  $null = $process.Handle
  $process | Wait-Process -Timeout $TimeoutSeconds -ErrorAction SilentlyContinue
  if (-not $process.HasExited) {
    $timedOut = $true
    & taskkill.exe /PID $process.Id /T /F | Out-Host
    $process.WaitForExit(30000) | Out-Null
  } else {
    $process.WaitForExit()
    $exit = $process.ExitCode
  }
  Write-Host "[acproof] standard-user proof: timed out=$timedOut; exit code $exit"
  Get-Content -LiteralPath $Report -ErrorAction Continue
  Get-Content -LiteralPath $errFile -ErrorAction Continue
} finally {
  if ($dRun -and (Test-Path -LiteralPath $dRun)) { Remove-Item -LiteralPath $dRun -Recurse -Force -ErrorAction SilentlyContinue }
  Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -like "*\$name" -or $_.LocalPath -like "*\$name.*" } | Remove-CimInstance -ErrorAction SilentlyContinue
  Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
}
if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw "The standard user $name was not removed." }
if ($dRun -and (Test-Path -LiteralPath $dRun)) { throw "The per-run folder $dRun on D: was not removed." }
if ($timedOut) { throw "The standard-user proof did not finish in $TimeoutSeconds s and was killed." }
if ($null -eq $exit -or $exit -ne 0) { throw "The standard-user proof failed (exit code $exit)." }
foreach ($id in @('1', '2', '3', '4', '5', '6', '7', '8', '9', '10a', 'cleanup')) {
  if (-not (Select-String -LiteralPath $Report -Pattern ('^ACPROBE PROOF ' + [regex]::Escape($id) + ' PASS '))) { throw "Assertion $id did not print PASS." }
}
if (Select-String -LiteralPath $Report -Pattern '^ACPROBE PROOF \S+ FAIL ') { throw 'An assertion printed FAIL.' }
Write-Host '[acproof] assertions 1-9, 10a and cleanup: PASS'
