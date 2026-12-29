<#
  SohobOTP: puts a Windows TEST computer back to "never had the agent".
  Removes, in this order (so nobody is locked out half way):
    1. the SohobOTP agent   2. SohobOTP Sign-in   3. the other local Windows accounts and their files
  Always kept: the account you are signed in with, the built-in Windows accounts
  (Administrator, Guest, ...), and every name given with -Keep.

  Run in PowerShell as administrator:
    powershell -ExecutionPolicy Bypass -File .\Reset-TestComputer.ps1
  With tamper protection on, add  -Code XXXX-XXXX-XXXX  (portal: Computers, this computer).
  It lists what it will remove and does nothing until you type DELETE.
#>
[CmdletBinding()]
param([string]$Code = '', [string[]]$Keep = @())
$ErrorActionPreference = 'Stop'
# powershell -File passes "a,b" as one text: split it, or both accounts would be deleted
$Keep = @($Keep | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

function Select-AccountsToDelete($Accounts, [string]$CurrentSid, [string[]]$KeepNames) {
    # built-in accounts have relative ids below 1000 (Administrator 500, Guest 501, ...)
    @($Accounts | Where-Object {
        [int64](([string]$_.SID -split '-')[-1]) -ge 1000 -and [string]$_.SID -ne $CurrentSid -and $KeepNames -notcontains $_.Name
    })
}
function Get-SignIn {
    @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'SohobOTP Sign-in*' })
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell with "Run as administrator" first.'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
    throw 'This is a domain controller: its accounts are the whole domain''s. Nothing was changed.'
}
$agent = Join-Path $env:ProgramFiles 'SohobOTP\Agent\sohobotp-agent.exe'
$delete = Select-AccountsToDelete (Get-LocalUser) $me.User.Value $Keep

Write-Host "Agent:      $(if (Test-Path $agent) { 'will be removed' } else { 'not installed' })"
Write-Host "Sign-in:    $(if (Get-SignIn) { 'will be removed' } else { 'not installed' })"
Write-Host "You stay:   $($me.Name)"
Write-Host "Accounts and files to DELETE for good: $(if ($delete) { ($delete.Name) -join ', ' } else { 'none' })"
if ((Read-Host 'Type DELETE to continue') -cne 'DELETE') { Write-Host 'Nothing was changed.'; return }

# 1. the agent first: while it runs it would install Sign-in again
if (Test-Path $agent) {
    $arguments = @('uninstall'); if ($Code) { $arguments += @('--code', $Code) }
    & $agent @arguments
    if ($LASTEXITCODE -ne 0) { throw 'The agent was not removed (see above). Nothing else was changed.' }
}
for ($i = 0; $i -lt 60 -and (Get-Service SohobOTPAgent -ErrorAction SilentlyContinue); $i++) { Start-Sleep 2 }
if (Get-Service SohobOTPAgent -ErrorAction SilentlyContinue) { throw 'The agent service is still there. Accounts were not touched: restart and run this again.' }

# 2. Sign-in, so the sign-in screen asks only for the Windows password again
foreach ($entry in Get-SignIn) {
    if ($entry.PSChildName -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "Remove '$($entry.DisplayName)' in Settings > Apps, then run this again. Do not lock or restart before." }
    $p = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList '/x', $entry.PSChildName, '/qn', '/norestart' -Wait -PassThru
    if ($p.ExitCode -notin 0, 1605, 1641, 3010) { throw "SohobOTP Sign-in was not removed (code $($p.ExitCode)). Accounts were not touched. Do not lock or restart: remove it in Settings > Apps." }
}
if (Get-SignIn) { throw 'SohobOTP Sign-in is still installed. Accounts were not touched. Do not lock or restart before it is removed.' }

# 3. the accounts, with their profile folders
foreach ($user in $delete) {
    $userProfile = Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID)'"
    if ($userProfile -and $userProfile.Loaded) { Write-Warning "$($user.Name) is still signed in: skipped. Sign that user out and run this again."; continue }
    if ($userProfile) { $userProfile | Remove-CimInstance }
    Remove-LocalUser -SID $user.SID
    Write-Host "Deleted $($user.Name)"
}
Write-Host 'Done. Restart, sign in with your password only, then delete this computer on the portal (Computers).'
