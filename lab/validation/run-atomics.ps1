<#
TechDetechtives lab runner: run the Atomic Red Team tests paired with the
TechDetechtives rules, one at a time, and write down when each ran.
Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).

Runs in Windows PowerShell 5.1 and later, and in PowerShell 7 (pwsh) on Linux.
LAB MACHINES ONLY: never on a production machine, the platform itself, the
ticketing machine or a domain controller.

  .\run-atomics.ps1                                   dry run: list what would run
  .\run-atomics.ps1 -Execute -AllowHost 'WIN-VICTIM*' run the tests on this machine
  ./run-atomics.sh -Execute -AllowHost 'lnx-victim*' -Value 'host=10.10.20.20'

The plan (plan-windows.json or plan-linux.json next to this script, or -Plan)
is written by scripts/validation_plan.py. For each test: get its
prerequisites, run it, clean up, then wait. The results file (-Results,
default results-<host>-<utc>.json in the current folder) is read by
scripts/validation_check.py on the analytics machine.

Parameters
  -Plan <path>            plan file (default: plan-<platform>.json next to this script)
  -Platform windows|linux which plan, when -Plan is not given (default: this machine's)
  -Execute                run the tests; without it nothing runs
  -AllowHost <pattern>    required with -Execute: wildcard that must match this
                          machine's name ($env:COMPUTERNAME or the host name)
  -Guid <ids>             only these tests: GUIDs or their first characters, separated by , or ;
  -Value 'name=value;...' values for the plan's <placeholders> (else you are asked)
  -IncludeDestructive     also run the tests marked destructive (take a snapshot first)
  -Install                install Invoke-AtomicRedTeam from the PowerShell Gallery, and the
                          test definitions at the plan's commit, when they are missing
  -ModulePath <path>      Invoke-AtomicRedTeam.psd1 (or its folder) to import
  -AtomicsPath <path>     the atomics folder (default C:\AtomicRedTeam\atomics on Windows,
                          ~/AtomicRedTeam/atomics on Linux)
  -Results <path>         results file
  -PauseSeconds <n>       wait after each test (default 20)
  -RuleGapSeconds <n>     minimum time between two tests paired with the same rule
                          (default 360: validation_check.py looks from 1 minute before
                          a test to 5 minutes after it); other tests run in between
  -TimeoutSeconds <n>     passed to Invoke-AtomicTest (default 300)

Exit status: 0 done, 1 a test could not be run, 2 refused or usage problem.
#>
[CmdletBinding()]
param(
  [string]$Plan = "",
  [ValidateSet("", "windows", "linux")][string]$Platform = "",
  [switch]$Execute,
  [string]$AllowHost = "",
  [string]$Guid = "",
  [string]$Value = "",
  [switch]$IncludeDestructive,
  [switch]$Install,
  [string]$ModulePath = "",
  [string]$AtomicsPath = "",
  [string]$Results = "",
  [ValidateRange(0, 3600)][int]$PauseSeconds = 20,
  [ValidateRange(0, 7200)][int]$RuleGapSeconds = 360,
  [ValidateRange(1, 3600)][int]$TimeoutSeconds = 300
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Log([string]$Message) { Write-Host "[validation] $Message" }
function Refuse([string]$Message) {
  [Console]::Error.WriteLine("[validation] refused: $Message")
  exit 2
}
function UtcNow { (Get-Date).ToUniversalTime() }
function IsoUtc([datetime]$Moment) { $Moment.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", [Globalization.CultureInfo]::InvariantCulture) }
function Tail([string]$Text, [int]$Length = 2000) {
  if ($null -eq $Text) { return "" }
  $Text = $Text.Trim()
  if ($Text.Length -le $Length) { return $Text }
  return "..." + $Text.Substring($Text.Length - $Length)
}

# ------------------------------------------------------------------ this machine
$onWindows = ($PSVersionTable.PSEdition -eq "Desktop") -or ($IsWindows -eq $true)
$onLinux = ($IsLinux -eq $true)
if (-not $onWindows -and -not $onLinux) { Refuse "this runner supports Windows and Linux only" }
if (-not $Platform) { $Platform = if ($onWindows) { "windows" } else { "linux" } }

$hostName = [System.Net.Dns]::GetHostName()
$names = @($hostName, $hostName.Split(".")[0])
if ($env:COMPUTERNAME) { $names += $env:COMPUTERNAME }
$names = @($names | Where-Object { $_ } | Select-Object -Unique)
$shortHost = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { $hostName.Split(".")[0] }

$addresses = @()
try {
  foreach ($card in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($card.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
    if ($card.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
    foreach ($unicast in $card.GetIPProperties().UnicastAddresses) {
      $address = $unicast.Address
      if ([System.Net.IPAddress]::IsLoopback($address) -or $address.IsIPv6LinkLocal) { continue }
      $addresses += ($address.ToString() -replace "%.*$", "")
    }
  }
} catch { Log "could not list this machine's addresses: $($_.Exception.Message)" }
$addresses = @($addresses | Select-Object -Unique)

$elevated = $false
if ($onWindows) {
  $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
} else {
  try { $elevated = ((& id -u) -eq "0") } catch { $elevated = $false }
}

# Domain controller (Windows: DomainRole 4 backup, 5 primary). $null = could not tell.
$domainController = $false
if ($onWindows) {
  $role = $null
  try { $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole } catch {
    try { $role = (Get-WmiObject -Class Win32_ComputerSystem).DomainRole } catch { $role = $null }
  }
  if ($null -eq $role) { $domainController = $null } elseif ($role -in 4, 5) { $domainController = $true }
} elseif (Test-Path "/etc/samba/smb.conf") {
  if (Select-String -Path "/etc/samba/smb.conf" -Pattern "^\s*server role\s*=\s*(active directory domain controller|domain controller|dc)\s*$" -Quiet) {
    $domainController = $true
  }
}
$platformHost = (Test-Path "/opt/so/saltstack") -or (Test-Path "/opt/so/conf")

# ------------------------------------------------------------------ plan
if (-not $Plan) { $Plan = Join-Path $PSScriptRoot "plan-$Platform.json" }
if (-not (Test-Path -LiteralPath $Plan)) { Refuse "no plan at $Plan (python3 scripts/validation_plan.py writes it)" }
$planData = Get-Content -LiteralPath $Plan -Raw -Encoding UTF8 | ConvertFrom-Json
if ($planData.platform -ne $Platform) {
  if ($PSBoundParameters.ContainsKey("Platform")) { Refuse "the plan is for $($planData.platform), not $Platform" }
  $Platform = $planData.platform
}
if ($Execute -and (($Platform -eq "windows") -ne $onWindows)) { Refuse "the plan is for $Platform; this machine is not" }

$given = @{}
foreach ($pair in ($Value -split ";")) {
  if (-not $pair.Trim()) { continue }
  $parts = $pair.Split("=", 2)
  if ($parts.Count -ne 2 -or -not $parts[0].Trim()) { Refuse "-Value takes 'name=value', separated by ';': $pair" }
  $given[$parts[0].Trim()] = $parts[1].Trim()
}
$wanted = @($Guid -split "[,;]" | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })

# ------------------------------------------------------------------ safety
if ($Execute) {
  if (-not $AllowHost) { Refuse "-Execute needs -AllowHost <pattern matching this machine's name: $($names -join ', ')>" }
  if ($AllowHost -match "^[\*\?]*$") { Refuse "-AllowHost must name this machine, not match every machine" }
  if (-not @($names | Where-Object { $_ -like $AllowHost })) { Refuse "-AllowHost '$AllowHost' does not match this machine ($($names -join ', '))" }
  if ($domainController -eq $true) { Refuse "this machine is a domain controller" }
  if ($null -eq $domainController) { Refuse "cannot tell whether this machine is a domain controller (Win32_ComputerSystem unreadable)" }
  if ($platformHost) { Refuse "this machine looks like the platform (Security Onion); use a lab endpoint" }
  if (-not $elevated) { Log "warning: not elevated; several tests need an administrator (Windows) or root (Linux)" }
}

# ------------------------------------------------------------------ Invoke-AtomicRedTeam
if (-not $AtomicsPath) {
  $AtomicsPath = if ($onWindows) { "C:\AtomicRedTeam\atomics" } else { Join-Path $HOME "AtomicRedTeam/atomics" }
}
$moduleVersion = ""
function Import-Atomic {
  if ($ModulePath) {
    Import-Module $ModulePath -Force -ErrorAction Stop
  } elseif (Get-Module -ListAvailable -Name Invoke-AtomicRedTeam) {
    Import-Module Invoke-AtomicRedTeam -Force -ErrorAction Stop
  } else {
    $known = @("C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1",
               (Join-Path $HOME "AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1")) | Where-Object { Test-Path $_ }
    if ($known) {
      Import-Module @($known)[0] -Force -ErrorAction Stop
    } elseif ($Install) {
      Log "installing Invoke-AtomicRedTeam and powershell-yaml from the PowerShell Gallery (current user)"
      if ($onWindows) { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
      Install-Module -Name Invoke-AtomicRedTeam, powershell-yaml -Repository PSGallery -Scope CurrentUser -Force
      Import-Module Invoke-AtomicRedTeam -Force -ErrorAction Stop
    } else {
      return $false
    }
  }
  return $true
}
$moduleLoaded = $false
try { $moduleLoaded = Import-Atomic } catch { Log "cannot import Invoke-AtomicRedTeam: $($_.Exception.Message)" }
if ($moduleLoaded) {
  $moduleVersion = [string](Get-Module Invoke-AtomicRedTeam | Select-Object -First 1).Version
  Log "Invoke-AtomicRedTeam $moduleVersion"
} elseif ($Execute) {
  Refuse "Invoke-AtomicRedTeam not found: pass -Install (PowerShell Gallery) or -ModulePath"
} else {
  Log "Invoke-AtomicRedTeam not found (dry run continues; -Install or -ModulePath to use it)"
}
if (-not (Test-Path -LiteralPath $AtomicsPath)) {
  if ($Execute -and $Install -and $moduleLoaded) {
    Log "installing the test definitions at Atomic Red Team commit $($planData.art_commit)"
    Install-AtomicsFolder -InstallPath (Split-Path $AtomicsPath -Parent) -Branch $planData.art_commit -Force
  } elseif ($Execute) {
    Refuse "no atomics folder at ${AtomicsPath}: pass -AtomicsPath, or -Install (downloads it at the plan's commit)"
  } else {
    Log "no atomics folder at $AtomicsPath (dry run continues)"
  }
}

# ------------------------------------------------------------------ results file
$started = UtcNow
if (-not $Results) {
  $stamp = $started.ToString("yyyyMMddTHHmmssZ", [Globalization.CultureInfo]::InvariantCulture)
  $Results = Join-Path (Get-Location).Path "results-$($shortHost.ToLowerInvariant())-$stamp.json"
}
$record = [ordered]@{
  about = "Results of lab/validation/run-atomics.ps1; check them with: python3 scripts/validation_check.py <this file>"
  runner = "lab/validation/run-atomics.ps1"
  plan = (Resolve-Path -LiteralPath $Plan).Path
  platform = $Platform
  art_commit = $planData.art_commit
  execute = [bool]$Execute
  host = $shortHost
  host_names = $names
  host_addresses = $addresses
  user = [Environment]::UserName
  elevated = [bool]$elevated
  powershell = $PSVersionTable.PSVersion.ToString()
  invoke_atomicredteam = $moduleVersion
  atomics_path = $AtomicsPath
  started_utc = IsoUtc $started
  finished_utc = $null
  tests = @()
}
function Save {
  $json = $record | ConvertTo-Json -Depth 12
  [System.IO.File]::WriteAllText($Results, $json + "`n", (New-Object System.Text.UTF8Encoding $false))
}

# ------------------------------------------------------------------ one test
function Input-Args($Test) {
  $values = [ordered]@{}
  foreach ($property in $Test.input_args.PSObject.Properties) { $values[$property.Name] = [string]$property.Value }
  foreach ($name in @($Test.placeholders)) {
    if (-not $name) { continue }
    $answer = $given[$name]
    if (-not $answer -and $Execute) {
      try { $answer = Read-Host "Value for '$name' ($($values[$name])) of test $($Test.guid) $($Test.name); empty to skip" }
      catch { $answer = "" }
    }
    if (-not $answer) { return $null }
    $values[$name] = $values[$name] -replace "<[^<>]+>", $answer.Replace('$', '$$')
  }
  return $values
}

function Run-Test($Test, $Entry) {
  $values = Input-Args $Test
  if ($null -eq $values) {
    $Entry.status = "skipped"
    $Entry.message = "no value for " + (@($Test.placeholders) -join ", ") + " (-Value 'name=value')"
    return
  }
  $Entry.input_args = $values
  $arguments = @{ PathToAtomicsFolder = $AtomicsPath; TestGuids = @($Test.guid); TimeoutSeconds = $TimeoutSeconds }
  if ($values.Count) {
    $table = @{}
    foreach ($key in $values.Keys) { $table[$key] = $values[$key] }
    $arguments.InputArgs = $table
  }
  $log = Join-Path ([System.IO.Path]::GetTempPath()) ("td-atomic-" + [guid]::NewGuid().ToString() + ".csv")
  try {
    Log "prerequisites"
    Invoke-AtomicTest $Test.technique @arguments -GetPrereqs *>&1 | Tee-Object -Variable prereqs | Out-Host
    $Entry.prereqs_output = Tail ($prereqs | Out-String)
  } catch {
    $Entry.status = "error"
    $Entry.message = "prerequisites: " + $_.Exception.Message
    return
  }
  $Entry.start_utc = IsoUtc (UtcNow)
  try {
    Log "run"
    Invoke-AtomicTest $Test.technique @arguments -ExecutionLogPath $log *>&1 | Tee-Object -Variable ran | Out-Host
    $Entry.end_utc = IsoUtc (UtcNow)
    $Entry.status = "ran"
    $Entry.output = Tail ($ran | Out-String)
    if (Test-Path -LiteralPath $log) {
      $row = Import-Csv -LiteralPath $log | Select-Object -Last 1
      if ($row -and $row.PSObject.Properties["ExitCode"] -and "$($row.ExitCode)" -match "^-?\d+$") { $Entry.exit_code = [long]$row.ExitCode }
    }
  } catch {
    $Entry.end_utc = IsoUtc (UtcNow)
    $Entry.status = "error"
    $Entry.message = "run: " + $_.Exception.Message
  } finally {
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
  }
  try {
    Log "clean-up"
    Invoke-AtomicTest $Test.technique @arguments -Cleanup *>&1 | Tee-Object -Variable cleaned | Out-Host
    $Entry.cleanup_utc = IsoUtc (UtcNow)
    $Entry.cleanup_output = Tail ($cleaned | Out-String) 1000
  } catch {
    $Entry.cleanup_error = $_.Exception.Message
    Log "clean-up failed: $($_.Exception.Message)"
  }
}

# ------------------------------------------------------------------ selection and order
$queue = New-Object System.Collections.ArrayList
foreach ($test in @($planData.tests)) {
  $entry = [ordered]@{
    guid = $test.guid; technique = $test.technique; name = $test.name; executor = $test.executor
    input_args = $test.input_args; status = ""; message = ""
    start_utc = $null; end_utc = $null; cleanup_utc = $null; exit_code = $null
    rules = @($test.rules)
  }
  $skip = ""
  if ($wanted.Count -and -not @($wanted | Where-Object { $test.guid.StartsWith($_) })) { $skip = "not selected (-Guid)" }
  elseif ($test.needs_domain_controller) { $skip = "needs a domain controller; this runner does not run on one (see docs/DETECTION-VALIDATION.md)" }
  elseif ($test.destructive -and -not $IncludeDestructive) { $skip = "destructive: pass -IncludeDestructive after taking a snapshot" }
  if ($skip) {
    $entry.status = "skipped"; $entry.message = $skip
    $record.tests += $entry
  } else {
    [void]$queue.Add(@{ test = $test; entry = $entry })
  }
}

if (-not $Execute) {
  Log "dry run on $shortHost ($Platform plan, $(@($planData.tests).Count) tests, Atomic Red Team commit $($planData.art_commit)); nothing is executed"
  foreach ($item in $queue) {
    $test = $item.test
    $command = "Invoke-AtomicTest $($test.technique) -TestGuids $($test.guid)"
    $pairs = @($test.input_args.PSObject.Properties | ForEach-Object { "`"$($_.Name)`" = `"$($_.Value)`"" })
    if ($pairs.Count) { $command += " -InputArgs @{ " + ($pairs -join "; ") + " }" }
    $definition = Join-Path $AtomicsPath "$($test.technique)/$($test.technique).yaml"
    $notes = @()
    if (-not (Test-Path -LiteralPath $definition)) { $notes += "definition not found under $AtomicsPath" }
    foreach ($name in @($test.placeholders)) { if ($name -and -not $given[$name]) { $notes += "needs -Value '$name=...'" } }
    $expect = @($test.rules | ForEach-Object { "$($_.expect): $($_.titles -join ' / ')" }) -join "; "
    Write-Host ("  {0}  {1,-10} {2}" -f $test.guid.Substring(0, 8), $test.technique, $test.name)
    Write-Host "      $command"
    Write-Host "      expect $expect"
    if ($notes.Count) { Write-Host ("      note: " + ($notes -join "; ")) }
    $item.entry.status = "dry run"
    $item.entry.message = "would run: $command"
    $record.tests += $item.entry
  }
  foreach ($entry in $record.tests) {
    if ($entry.status -eq "skipped" -and $entry.message -ne "not selected (-Guid)") {
      Write-Host ("  {0}  {1,-10} {2}: skipped, {3}" -f $entry.guid.Substring(0, 8), $entry.technique, $entry.name, $entry.message)
    }
  }
  $record.finished_utc = IsoUtc (UtcNow)
  Save
  Log "would run $($queue.Count) tests; plan written to $Results. To run: -Execute -AllowHost '<this machine's name>'"
  exit 0
}

Log "running $($queue.Count) tests on $shortHost ($($addresses -join ', ')); results: $Results"
Save
$lastEnd = @{}            # rule -> time the last test paired with it ended
$failed = $false
$first = $true
while ($queue.Count) {
  # Next: the first test none of whose rules was tested in the last RuleGapSeconds; else wait for the earliest.
  $now = UtcNow
  $choice = $null
  $soonest = $null
  foreach ($item in $queue) {
    $ready = $now
    foreach ($rule in @($item.test.rules)) {
      if ($lastEnd.ContainsKey($rule.rule)) {
        $free = $lastEnd[$rule.rule].AddSeconds($RuleGapSeconds)
        if ($free -gt $ready) { $ready = $free }
      }
    }
    if ($ready -le $now) { $choice = $item; break }
    if ($null -eq $soonest -or $ready -lt $soonest.ready) { $soonest = @{ item = $item; ready = $ready } }
  }
  if (-not $first -and $PauseSeconds) { Start-Sleep -Seconds $PauseSeconds }
  if ($null -eq $choice) {
    $wait = [int][Math]::Ceiling(($soonest.ready - (UtcNow)).TotalSeconds)
    if ($wait -gt 0) {
      Log "waiting $wait s: the next test is paired with a rule tested less than $RuleGapSeconds s ago"
      Start-Sleep -Seconds $wait
    }
    $choice = $soonest.item
  }
  $queue.Remove($choice)
  $first = $false
  $test = $choice.test
  Log "--- $($test.guid) $($test.technique) $($test.name)"
  Run-Test $test $choice.entry
  if ($choice.entry.status -eq "ran") {
    $ended = UtcNow       # after the clean-up: the gap is counted from here, which only lengthens it
    foreach ($rule in @($test.rules)) { $lastEnd[$rule.rule] = $ended }
    Log "ran $($choice.entry.start_utc) to $($choice.entry.end_utc), exit code $($choice.entry.exit_code)"
  } else {
    if ($choice.entry.status -eq "error") { $failed = $true }
    Log "$($choice.entry.status): $($choice.entry.message)"
  }
  $record.tests += $choice.entry
  Save
}
$record.finished_utc = IsoUtc (UtcNow)
Save
Log "done. On the analytics machine, after five minutes: python3 scripts/validation_check.py $(Split-Path $Results -Leaf)"
if ($failed) { exit 1 }
exit 0
