# Runs the r1.9a probe as a standard local user made for this run (US-22.P9, packet 155 rev 1.9a), the way
# athena-harness's windows-standard-user job runs its live tests: a member of Users only, Start-Process -Credential
# -LoadUserProfile, bounded by a timeout (the tree is killed and the step fails), output to a file; the user and its
# profile are removed in a finally. Only this run's own folders get an entry for the user: full control on the copies of
# the probe and of the git copy (the probe's launcher must give its AppContainer read and execute there and take it back,
# which needs WRITE_DAC), and modify on the reports folder.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Root,
  [Parameter(Mandatory)][string]$Report,
  [int]$TimeoutSeconds = 600
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$name = 'acprobe_std'
$bin = Join-Path $Root 'bin'
$git = Join-Path $Root 'mingit'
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
try {
  New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -AccountNeverExpires | Out-Null
  Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
  Write-Host "[acprobe] created local user $name, a member of Users only"
  icacls $bin /grant "${name}:(OI)(CI)F" /Q | Out-Null
  icacls $git /grant "${name}:(OI)(CI)F" /Q | Out-Null
  icacls $reports /grant "${name}:(OI)(CI)(M)" /Q | Out-Null
  $process = Start-Process -FilePath (Join-Path $bin 'acprobe.exe') -ArgumentList @('launch', "`"$bin`"", "`"$git`"") `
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
  Write-Host "[acprobe] standard-user probe: timed out=$timedOut; exit code $exit"
  Get-Content -LiteralPath $Report -ErrorAction Continue
  Get-Content -LiteralPath $errFile -ErrorAction Continue
} finally {
  Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -like "*\$name" -or $_.LocalPath -like "*\$name.*" } | Remove-CimInstance -ErrorAction SilentlyContinue
  Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
}
if ($timedOut) { throw "The standard-user probe did not finish in $TimeoutSeconds s and was killed." }
if ($null -eq $exit -or $exit -ne 0) { throw "The standard-user probe failed (exit code $exit)." }
