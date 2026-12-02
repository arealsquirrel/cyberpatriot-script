#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only compliance audit script for CIS Benchmark rules adapted for Windows 11.
.PARAMETER StrictServerMode
    Audits 2.2.6 and 2.2.37 strictly against Administrators only (omitting Windows 11 Users group).
.PARAMETER ForceLocalAccountNetworkDeny
    Audits 2.2.17 and 2.2.21 for S-1-5-113 and S-1-5-114 even on standalone (non-domain) machines.
.PARAMETER ShowAll
    Displays both PASS and FAIL items in the console output (by default, only FAIL items are listed in detail).
.PARAMETER CsvReportPath
    Path to save the full CSV compliance report.
#>
[CmdletBinding()]
param (
    [switch]$StrictServerMode,
    [switch]$ForceLocalAccountNetworkDeny,
    [switch]$ShowAll,
    [string]$CsvReportPath = (Join-Path $env:USERPROFILE "Desktop\CIS_Win11_Audit_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv")
)

$ErrorActionPreference = 'Stop'
$Results = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-AuditResult {
    param (
        [string]$Id,
        [string]$Section,
        [string]$Title,
        [string]$Expected,
        [string]$Actual,
        [bool]$Passed
    )
    $Results.Add([PSCustomObject]@{
        ID       = $Id
        Section  = $Section
        Status   = if ($Passed) { "PASS" } else { "FAIL" }
        Title    = $Title
        Expected = $Expected
        Actual   = $Actual
    })
}

function Normalize-PrivilegeSet {
    param ([string]$RawValue)
    if ([string]::IsNullOrWhiteSpace($RawValue)) { return "" }
    # Map common localized/English principal names to Well-Known SIDs for consistent comparison
    $NameToSid = @{
        'Administrators'                             = '*S-1-5-32-544'
        'BUILTIN\Administrators'                     = '*S-1-5-32-544'
        'Users'                                      = '*S-1-5-32-545'
        'BUILTIN\Users'                              = '*S-1-5-32-545'
        'Guests'                                     = '*S-1-5-32-546'
        'BUILTIN\Guests'                             = '*S-1-5-32-546'
        'Backup Operators'                           = '*S-1-5-32-551'
        'BUILTIN\Backup Operators'                   = '*S-1-5-32-551'
        'Remote Desktop Users'                       = '*S-1-5-32-555'
        'BUILTIN\Remote Desktop Users'               = '*S-1-5-32-555'
        'Everyone'                                   = '*S-1-1-0'
        'Authenticated Users'                        = '*S-1-5-11'
        'NT AUTHORITY\Authenticated Users'           = '*S-1-5-11'
        'SERVICE'                                    = '*S-1-5-6'
        'NT AUTHORITY\SERVICE'                       = '*S-1-5-6'
        'LOCAL SERVICE'                              = '*S-1-5-19'
        'NT AUTHORITY\LOCAL SERVICE'                 = '*S-1-5-19'
        'NETWORK SERVICE'                            = '*S-1-5-20'
        'NT AUTHORITY\NETWORK SERVICE'               = '*S-1-5-20'
        'Local account'                              = '*S-1-5-113'
        'NT AUTHORITY\Local account'                 = '*S-1-5-113'
        'Local account and member of Administrators group' = '*S-1-5-114'
        'Window Manager\Window Manager Group'        = '*S-1-5-90-0'
        'NT VIRTUAL MACHINE\Virtual Machines'        = '*S-1-5-83-0'
        'NT SERVICE\WdiServiceHost'                  = '*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420'
        'WdiServiceHost'                             = '*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420'
    }

    $Tokens = $RawValue -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
    $Normalized = foreach ($Token in $Tokens) {
        if ($NameToSid.ContainsKey($Token)) {
            $NameToSid[$Token]
        } elseif (-not $Token.StartsWith('*') -and $Token -match '^S-1-') {
            "*$Token"
        } else {
            $Token.ToUpperInvariant()
        }
    }
    return (($Normalized | Sort-Object -Unique) -join ',')
}

# ==============================================================================
# 1. AUDIT ACCOUNT POLICIES & USER RIGHTS (SECEDIT)
# ==============================================================================
Write-Host "[*] Exporting Local Security Policy for read-only audit..." -ForegroundColor Cyan
$TempInf = Join-Path $env:TEMP "CIS_Audit_Secedit_$([guid]::NewGuid().ToString('N')).inf"
$TempAuditCsv = Join-Path $env:TEMP "CIS_Audit_Auditpol_$([guid]::NewGuid().ToString('N')).csv"

try {
    secedit.exe /export /cfg $TempInf /quiet

    $SecSettings = @{}
    if (Test-Path $TempInf) {
        foreach ($Line in (Get-Content -Path $TempInf)) {
            if ($Line -match '^\s*([^;\[=]+?)\s*=\s*(.*)$') {
                $SecSettings[$Matches[1].Trim()] = $Matches[2].Trim()
            }
        }
    }

    # Section 1.1 & 1.2 Account Policies
    $AccountChecks = @(
        @{ Id = "1.1.1"; Title = "Enforce password history"; Key = "PasswordHistorySize"; Expected = ">= 24"; Test = { param($v) [int]$v -ge 24 } }
        @{ Id = "1.1.2"; Title = "Maximum password age"; Key = "MaximumPasswordAge"; Expected = "1..60"; Test = { param($v) [int]$v -ge 1 -and [int]$v -le 60 } }
        @{ Id = "1.1.3"; Title = "Minimum password age"; Key = "MinimumPasswordAge"; Expected = ">= 1"; Test = { param($v) [int]$v -ge 1 } }
        @{ Id = "1.1.4"; Title = "Minimum password length"; Key = "MinimumPasswordLength"; Expected = ">= 14"; Test = { param($v) [int]$v -ge 14 } }
        @{ Id = "1.1.5"; Title = "Password must meet complexity requirements"; Key = "PasswordComplexity"; Expected = "1"; Test = { param($v) [int]$v -eq 1 } }
        @{ Id = "1.1.6"; Title = "Store passwords using reversible encryption"; Key = "ClearTextPassword"; Expected = "0"; Test = { param($v) [int]$v -eq 0 } }
        @{ Id = "1.2.1"; Title = "Account lockout duration"; Key = "LockoutDuration"; Expected = ">= 15"; Test = { param($v) [int]$v -ge 15 } }
        @{ Id = "1.2.2"; Title = "Account lockout threshold"; Key = "LockoutBadCount"; Expected = "1..5"; Test = { param($v) [int]$v -ge 1 -and [int]$v -le 5 } }
        @{ Id = "1.2.3"; Title = "Reset account lockout counter after"; Key = "ResetLockoutCount"; Expected = ">= 15"; Test = { param($v) [int]$v -ge 15 } }
        @{ Id = "2.3.1.2"; Title = "Accounts: Rename administrator account"; Key = "NewAdministratorName"; Expected = "!= Administrator"; Test = { param($v) ($v.Trim('"') -ne "Administrator") -and (-not [string]::IsNullOrWhiteSpace($v)) } }
        @{ Id = "2.3.1.3"; Title = "Accounts: Rename guest account"; Key = "NewGuestName"; Expected = "!= Guest"; Test = { param($v) ($v.Trim('"') -ne "Guest") -and (-not [string]::IsNullOrWhiteSpace($v)) } }
        @{ Id = "2.3.11.1"; Title = "Network access: Allow anonymous SID/Name translation"; Key = "LSAAnonymousNameLookup"; Expected = "0"; Test = { param($v) [int]$v -eq 0 } }
        @{ Id = "2.3.12.4"; Title = "Network security: Force logoff when logon hours expire"; Key = "EnableForcedLogOff"; Expected = "1"; Test = { param($v) [int]$v -eq 1 } }
    )

    foreach ($Chk in $AccountChecks) {
        $RawVal = if ($SecSettings.ContainsKey($Chk.Key)) { $SecSettings[$Chk.Key] } else { $null }
        $Passed = if ($null -ne $RawVal) { & $Chk.Test $RawVal } else { $false }
        $DisplayVal = if ($null -ne $RawVal) { $RawVal } else { "<Not Found>" }
        Add-AuditResult -Id $Chk.Id -Section "Account & Secedit" -Title $Chk.Title -Expected $Chk.Expected -Actual $DisplayVal -Passed $Passed
    }

    # Section 2.2 User Rights Assignment
    $IsDomainJoined = (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
    $HasHyperV      = (Get-Service -Name "vmms" -ErrorAction SilentlyContinue) -ne $null

    $InteractiveLogonSids = if ($StrictServerMode) { "*S-1-5-32-544" } else { "*S-1-5-32-544,*S-1-5-32-545" }
    $ShutdownSids         = if ($StrictServerMode) { "*S-1-5-32-544" } else { "*S-1-5-32-544,*S-1-5-32-545" }
    $SymlinkSids          = if ($HasHyperV) { "*S-1-5-32-544,*S-1-5-83-0" } else { "*S-1-5-32-544" }

    if ($IsDomainJoined -or $ForceLocalAccountNetworkDeny) {
        $DenyNetworkSids = "*S-1-5-32-546,*S-1-5-114"
        $DenyRdpSids     = "*S-1-5-32-546,*S-1-5-113"
    } else {
        $DenyNetworkSids = "*S-1-5-32-546"
        $DenyRdpSids     = "*S-1-5-32-546"
    }

    $UserRightsChecks = @(
        @{ Id = "2.2.1";  Title = "Access Credential Manager as a trusted caller"; Key = "SeTrustedCredManAccessPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.2";  Title = "Access this computer from the network"; Key = "SeNetworkLogonRight"; Expected = "*S-1-5-32-544,*S-1-5-11"; Mode = "Exact" }
        @{ Id = "2.2.3";  Title = "Act as part of the operating system"; Key = "SeTcbPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.5";  Title = "Adjust memory quotas for a process"; Key = "SeIncreaseQuotaPrivilege"; Expected = "*S-1-5-32-544,*S-1-5-19,*S-1-5-20"; Mode = "Exact" }
        @{ Id = "2.2.6";  Title = "Allow log on locally"; Key = "SeInteractiveLogonRight"; Expected = $InteractiveLogonSids; Mode = "Exact" }
        @{ Id = "2.2.7";  Title = "Allow log on through Remote Desktop Services"; Key = "SeRemoteInteractiveLogonRight"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.8";  Title = "Back up files and directories"; Key = "SeBackupPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.9";  Title = "Change the system time"; Key = "SeSystemtimePrivilege"; Expected = "*S-1-5-32-544,*S-1-5-19"; Mode = "Exact" }
        @{ Id = "2.2.10"; Title = "Change the time zone"; Key = "SeTimeZonePrivilege"; Expected = "*S-1-5-32-544,*S-1-5-19"; Mode = "Exact" }
        @{ Id = "2.2.11"; Title = "Create a pagefile"; Key = "SeCreatePagefilePrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.12"; Title = "Create a token object"; Key = "SeCreateTokenPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.13"; Title = "Create global objects"; Key = "SeCreateGlobalPrivilege"; Expected = "*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6"; Mode = "Exact" }
        @{ Id = "2.2.14"; Title = "Create permanent shared objects"; Key = "SeCreatePermanentPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.15"; Title = "Create symbolic links"; Key = "SeCreateSymbolicLinkPrivilege"; Expected = $SymlinkSids; Mode = "Exact" }
        @{ Id = "2.2.16"; Title = "Debug programs"; Key = "SeDebugPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.17"; Title = "Deny access to this computer from the network"; Key = "SeDenyNetworkLogonRight"; Expected = $DenyNetworkSids; Mode = "Contains" }
        @{ Id = "2.2.18"; Title = "Deny log on as a batch job"; Key = "SeDenyBatchLogonRight"; Expected = "*S-1-5-32-546"; Mode = "Contains" }
        @{ Id = "2.2.19"; Title = "Deny log on as a service"; Key = "SeDenyServiceLogonRight"; Expected = "*S-1-5-32-546"; Mode = "Contains" }
        @{ Id = "2.2.20"; Title = "Deny log on locally"; Key = "SeDenyInteractiveLogonRight"; Expected = "*S-1-5-32-546"; Mode = "Contains" }
        @{ Id = "2.2.21"; Title = "Deny log on through Remote Desktop Services"; Key = "SeDenyRemoteInteractiveLogonRight"; Expected = $DenyRdpSids; Mode = "Contains" }
        @{ Id = "2.2.22"; Title = "Enable computer and user accounts to be trusted for delegation"; Key = "SeEnableDelegationPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.23"; Title = "Force shutdown from a remote system"; Key = "SeRemoteShutdownPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.24"; Title = "Generate security audits"; Key = "SeAuditPrivilege"; Expected = "*S-1-5-19,*S-1-5-20"; Mode = "Exact" }
        @{ Id = "2.2.25"; Title = "Impersonate a client after authentication"; Key = "SeImpersonatePrivilege"; Expected = "*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6"; Mode = "Exact" }
        @{ Id = "2.2.26"; Title = "Increase scheduling priority"; Key = "SeIncreaseBasePriorityPrivilege"; Expected = "*S-1-5-32-544,*S-1-5-90-0"; Mode = "Subset" }
        @{ Id = "2.2.27"; Title = "Load and unload device drivers"; Key = "SeLoadDriverPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.28"; Title = "Lock pages in memory"; Key = "SeLockMemoryPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.29"; Title = "Manage auditing and security log"; Key = "SeSecurityPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.30"; Title = "Modify an object label"; Key = "SeRelabelPrivilege"; Expected = ""; Mode = "Exact" }
        @{ Id = "2.2.31"; Title = "Modify firmware environment values"; Key = "SeSystemEnvironmentPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.32"; Title = "Perform volume maintenance tasks"; Key = "SeManageVolumePrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.33"; Title = "Profile single process"; Key = "SeProfileSingleProcessPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.34"; Title = "Profile system performance"; Key = "SeSystemProfilePrivilege"; Expected = "*S-1-5-32-544,*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"; Mode = "Exact" }
        @{ Id = "2.2.35"; Title = "Replace a process level token"; Key = "SeAssignPrimaryTokenPrivilege"; Expected = "*S-1-5-19,*S-1-5-20"; Mode = "Exact" }
        @{ Id = "2.2.36"; Title = "Restore files and directories"; Key = "SeRestorePrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
        @{ Id = "2.2.37"; Title = "Shut down the system"; Key = "SeShutdownPrivilege"; Expected = $ShutdownSids; Mode = "Exact" }
        @{ Id = "2.2.39"; Title = "Take ownership of files or other objects"; Key = "SeTakeOwnershipPrivilege"; Expected = "*S-1-5-32-544"; Mode = "Exact" }
    )

    foreach ($Right in $UserRightsChecks) {
        $RawActual = if ($SecSettings.ContainsKey($Right.Key)) { $SecSettings[$Right.Key] } else { "" }
        $NormActual = Normalize-PrivilegeSet $RawActual
        $NormExpect = Normalize-PrivilegeSet $Right.Expected

        $Passed = switch ($Right.Mode) {
            "Exact" { $NormActual -eq $NormExpect }
            "Contains" {
                $ActualList = $NormActual -split ',' | Where-Object { $_ }
                $ExpectList = $NormExpect -split ',' | Where-Object { $_ }
                (@($ExpectList | Where-Object { $_ -notin $ActualList }).Count -eq 0)
            }
            "Subset" {
                # Must contain Administrators (*S-1-5-32-544) and only allowed SIDs (*S-1-5-32-544, *S-1-5-90-0)
                $ActualList = $NormActual -split ',' | Where-Object { $_ }
                $AllowedList = $NormExpect -split ',' | Where-Object { $_ }
                ('*S-1-5-32-544' -in $ActualList) -and (@($ActualList | Where-Object { $_ -notin $AllowedList }).Count -eq 0)
            }
        }

        $DisplayExpect = if ($NormExpect) { $NormExpect } else { "<No One>" }
        $DisplayActual = if ($NormActual) { $NormActual } else { "<No One>" }
        Add-AuditResult -Id $Right.Id -Section "User Rights" -Title $Right.Title -Expected $DisplayExpect -Actual $DisplayActual -Passed $Passed
    }

    # ==============================================================================
    # 2. AUDIT SECURITY OPTIONS, FIREWALL & ADMIN TEMPLATES (REGISTRY)
    # ==============================================================================
    Write-Host "[*] Auditing Section 2.3 Security Options, Section 9 Firewall, and Sections 18/19 Registry keys..." -ForegroundColor Cyan

    $AllowedExactPaths = @(
        "System\CurrentControlSet\Control\ProductOptions",
        "System\CurrentControlSet\Control\Server Applications",
        "Software\Microsoft\Windows NT\CurrentVersion"
    )
    $AllowedSubPaths = @(
        "System\CurrentControlSet\Control\Print\Printers",
        "System\CurrentControlSet\Services\Eventlog",
        "Software\Microsoft\OLAP Server",
        "Software\Microsoft\Windows NT\CurrentVersion\Print",
        "Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "System\CurrentControlSet\Control\ContentIndex",
        "System\CurrentControlSet\Control\Terminal Server",
        "System\CurrentControlSet\Control\Terminal Server\UserConfig",
        "System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration",
        "Software\Microsoft\Windows NT\CurrentVersion\Perflib",
        "System\CurrentControlSet\Services\SysmonLog"
    )

    $RegChecks = @(
        # Section 2.3 Security Options
        @{ Id = "2.3.1.1"; Section = "Security Options"; Title = "Accounts: Limit blank passwords to console"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LimitBlankPasswordUse"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.2.1"; Section = "Security Options"; Title = "Audit: Force subcategory override"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "SCENoApplyLegacyAuditPolicy"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.2.2"; Section = "Security Options"; Title = "Audit: Shut down immediately if unable to log"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "CrashOnAuditFail"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.4.1"; Section = "Security Options"; Title = "Devices: Allowed to format and eject removable media"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "AllocateDASD"; Expected = "0"; Op = "str_eq" }
        @{ Id = "2.3.4.2"; Section = "Security Options"; Title = "Devices: Prevent users from installing printer drivers"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers"; Name = "AddPrinterDrivers"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.6.1"; Section = "Security Options"; Title = "Domain member: Digitally encrypt or sign secure channel (always)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "RequireSignOrSeal"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.6.2"; Section = "Security Options"; Title = "Domain member: Digitally encrypt secure channel (when possible)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "SealSecureChannel"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.6.3"; Section = "Security Options"; Title = "Domain member: Digitally sign secure channel (when possible)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "SignSecureChannel"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.6.4"; Section = "Security Options"; Title = "Domain member: Disable machine account password changes"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "DisablePasswordChange"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.6.5"; Section = "Security Options"; Title = "Domain member: Maximum machine account password age"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "MaximumPasswordAge"; Expected = "1..30"; Op = "range"; Min = 1; Max = 30 }
        @{ Id = "2.3.6.6"; Section = "Security Options"; Title = "Domain member: Require strong session key"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "RequireStrongKey"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.7.1"; Section = "Security Options"; Title = "Interactive logon: Do not display last user name"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "DontDisplayLastUserName"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.7.2"; Section = "Security Options"; Title = "Interactive logon: Do not require CTRL+ALT+DEL"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "DisableCAD"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.7.3"; Section = "Security Options"; Title = "Interactive logon: Machine inactivity limit"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "InactivityTimeoutSecs"; Expected = "1..900"; Op = "range"; Min = 1; Max = 900 }
        @{ Id = "2.3.7.4"; Section = "Security Options"; Title = "Interactive logon: Message text for users"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LegalNoticeText"; Expected = "<Non-Empty>"; Op = "nonempty" }
        @{ Id = "2.3.7.5"; Section = "Security Options"; Title = "Interactive logon: Message title for users"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LegalNoticeCaption"; Expected = "<Non-Empty>"; Op = "nonempty" }
        @{ Id = "2.3.7.6"; Section = "Security Options"; Title = "Interactive logon: Number of previous logons to cache"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "CachedLogonsCount"; Expected = "0..4"; Op = "range"; Min = 0; Max = 4 }
        @{ Id = "2.3.7.7"; Section = "Security Options"; Title = "Interactive logon: Prompt user to change password before expiration"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "PasswordExpiryWarning"; Expected = "5..14"; Op = "range"; Min = 5; Max = 14 }
        @{ Id = "2.3.7.8"; Section = "Security Options"; Title = "Interactive logon: Smart card removal behavior"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "ScRemoveOption"; Expected = "1, 2, or 3"; Op = "range"; Min = 1; Max = 3 }
        @{ Id = "2.3.8.1"; Section = "Security Options"; Title = "Microsoft network client: Digitally sign communications (always)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "RequireSecuritySignature"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.8.2"; Section = "Security Options"; Title = "Microsoft network client: Digitally sign communications (if server agrees)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "EnableSecuritySignature"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.8.3"; Section = "Security Options"; Title = "Microsoft network client: Send unencrypted password to third-party SMB"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "EnablePlainTextPassword"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.9.1"; Section = "Security Options"; Title = "Microsoft network server: Idle time before suspending session"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "autodisconnect"; Expected = "0..15"; Op = "range"; Min = 0; Max = 15 }
        @{ Id = "2.3.9.2"; Section = "Security Options"; Title = "Microsoft network server: Digitally sign communications (always)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "requiresecuritysignature"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.9.3"; Section = "Security Options"; Title = "Microsoft network server: Digitally sign communications (if client agrees)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "enablesecuritysignature"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.9.4"; Section = "Security Options"; Title = "Microsoft network server: Disconnect clients when logon hours expire"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "enableforcedlogoff"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.9.5"; Section = "Security Options"; Title = "Microsoft network server: Server SPN target name validation level"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "SMBServerNameHardeningLevel"; Expected = "1 or 2"; Op = "range"; Min = 1; Max = 2 }
        @{ Id = "2.3.10.1"; Section = "Security Options"; Title = "MSS: (AutoAdminLogon) Enable Automatic Logon"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "AutoAdminLogon"; Expected = "0"; Op = "str_eq" }
        @{ Id = "2.3.10.2"; Section = "Security Options"; Title = "MSS: (DisableIPSourceRouting IPv6) protection level"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"; Name = "DisableIPSourceRouting"; Expected = "2"; Op = "eq" }
        @{ Id = "2.3.10.3"; Section = "Security Options"; Title = "MSS: (DisableIPSourceRouting) IPv4 protection level"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"; Name = "DisableIPSourceRouting"; Expected = "2"; Op = "eq" }
        @{ Id = "2.3.10.4"; Section = "Security Options"; Title = "MSS: (SafeDllSearchMode) Enable Safe DLL search mode"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"; Name = "SafeDllSearchMode"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.10.5"; Section = "Security Options"; Title = "MSS: (ScreenSaverGracePeriod) Screen saver grace period"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "ScreenSaverGracePeriod"; Expected = "0..5"; Op = "range"; Min = 0; Max = 5 }
        @{ Id = "2.3.10.6"; Section = "Security Options"; Title = "MSS: (WarningLevel) Security event log warning threshold"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security"; Name = "WarningLevel"; Expected = "<= 90"; Op = "range"; Min = 0; Max = 90 }
        @{ Id = "2.3.11.2"; Section = "Security Options"; Title = "Network access: Do not allow anonymous enumeration of SAM accounts"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "RestrictAnonymousSAM"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.11.3"; Section = "Security Options"; Title = "Network access: Do not allow anonymous enumeration of SAM accounts and shares"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "RestrictAnonymous"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.11.4"; Section = "Security Options"; Title = "Network access: Let Everyone permissions apply to anonymous users"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "EveryoneIncludesAnonymous"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.11.5"; Section = "Security Options"; Title = "Network access: Remotely accessible registry paths"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths"; Name = "Machine"; Expected = ($AllowedExactPaths -join '; '); Op = "multisz"; RefArray = $AllowedExactPaths }
        @{ Id = "2.3.11.6"; Section = "Security Options"; Title = "Network access: Remotely accessible registry paths and sub-paths"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths"; Name = "Machine"; Expected = ($AllowedSubPaths -join '; '); Op = "multisz"; RefArray = $AllowedSubPaths }
        @{ Id = "2.3.11.7"; Section = "Security Options"; Title = "Network access: Restrict anonymous access to Named Pipes and Shares"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "restrictnullsessaccess"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.11.8"; Section = "Security Options"; Title = "Network access: Sharing and security model for local accounts"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "ForceGuest"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.12.1"; Section = "Security Options"; Title = "Network security: Allow Local System to use computer identity for NTLM"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "UseMachineId"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.12.2"; Section = "Security Options"; Title = "Network security: Allow LocalSystem NULL session fallback"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "allownullsessionfallback"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.12.3"; Section = "Security Options"; Title = "Network security: Do not store LAN Manager hash value"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "NoLMHash"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.12.5"; Section = "Security Options"; Title = "Network security: LAN Manager authentication level"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LmCompatibilityLevel"; Expected = "5"; Op = "eq" }
        @{ Id = "2.3.12.6"; Section = "Security Options"; Title = "Network security: LDAP client signing requirements"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LDAP"; Name = "LDAPClientIntegrity"; Expected = ">= 1"; Op = "ge"; Min = 1 }
        @{ Id = "2.3.12.7"; Section = "Security Options"; Title = "Network security: Minimum session security for NTLM SSP clients"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "NTLMMinClientSec"; Expected = "537395200"; Op = "eq" }
        @{ Id = "2.3.12.8"; Section = "Security Options"; Title = "Network security: Minimum session security for NTLM SSP servers"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "NTLMMinServerSec"; Expected = "537395200"; Op = "eq" }
        @{ Id = "2.3.13.1"; Section = "Security Options"; Title = "Recovery console: Allow automatic administrative logon"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole"; Name = "SecurityLevel"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.13.2"; Section = "Security Options"; Title = "Recovery console: Allow floppy copy and access to all drives"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole"; Name = "SetCommand"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.14.1"; Section = "Security Options"; Title = "Shutdown: Allow system to be shut down without having to log on"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ShutdownWithoutLogon"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.14.2"; Section = "Security Options"; Title = "Shutdown: Clear virtual memory pagefile"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"; Name = "ClearPageFileAtShutdown"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.16.1"; Section = "Security Options"; Title = "System objects: Require case insensitivity for non-Windows subsystems"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel"; Name = "ObCaseInsensitive"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.16.2"; Section = "Security Options"; Title = "System objects: Strengthen default permissions of internal system objects"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"; Name = "ProtectionMode"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.1"; Section = "Security Options"; Title = "UAC: Admin Approval Mode for the Built-in Administrator account"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "FilterAdministratorToken"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.2"; Section = "Security Options"; Title = "UAC: Allow UIAccess applications to prompt without secure desktop"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableUIADesktopToggle"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.18.3"; Section = "Security Options"; Title = "UAC: Behavior of the elevation prompt for administrators"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ConsentPromptBehaviorAdmin"; Expected = "5 (or stricter 1..4)"; Op = "range"; Min = 1; Max = 5 }
        @{ Id = "2.3.18.4"; Section = "Security Options"; Title = "UAC: Behavior of the elevation prompt for standard users"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ConsentPromptBehaviorUser"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.18.5"; Section = "Security Options"; Title = "UAC: Detect application installations and prompt for elevation"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableInstallerDetection"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.6"; Section = "Security Options"; Title = "UAC: Only elevate executables that are signed and validated"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ValidateAdminCodeSignatures"; Expected = "0"; Op = "eq" }
        @{ Id = "2.3.18.7"; Section = "Security Options"; Title = "UAC: Only elevate UIAccess applications in secure locations"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableSecureUIAPaths"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.8"; Section = "Security Options"; Title = "UAC: Run all administrators in Admin Approval Mode"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableLUA"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.9"; Section = "Security Options"; Title = "UAC: Switch to the secure desktop when prompting for elevation"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "PromptOnSecureDesktop"; Expected = "1"; Op = "eq" }
        @{ Id = "2.3.18.10"; Section = "Security Options"; Title = "UAC: Virtualize file and registry write failures to per-user locations"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableVirtualization"; Expected = "1"; Op = "eq" }
    )

    # Section 9 Windows Firewall Profile Checks
    $FwMap = @(
        @{ Prefix = "9.1"; Name = "Domain";  SubKey = "DomainProfile";  Log = "%SYSTEMROOT%\System32\logfiles\firewall\domainfw.log";  IPsecMerge = "1" }
        @{ Prefix = "9.2"; Name = "Private"; SubKey = "PrivateProfile"; Log = "%SYSTEMROOT%\System32\logfiles\firewall\privatefw.log"; IPsecMerge = "1" }
        @{ Prefix = "9.3"; Name = "Public";  SubKey = "PublicProfile";  Log = "%SYSTEMROOT%\System32\logfiles\firewall\publicfw.log";  IPsecMerge = "0" }
    )
    foreach ($Fw in $FwMap) {
        $Base = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($Fw.SubKey)"
        $LogK = "$Base\Logging"
        $RegChecks += @(
            @{ Id = "$($Fw.Prefix).1";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Firewall state"; Path = $Base; Name = "EnableFirewall"; Expected = "1"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).2";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Inbound connections"; Path = $Base; Name = "DefaultInboundAction"; Expected = "1"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).3";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Outbound connections"; Path = $Base; Name = "DefaultOutboundAction"; Expected = "0"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).4";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Display a notification"; Path = $Base; Name = "DisableNotifications"; Expected = "0"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).5";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Allow unicast response"; Path = $Base; Name = "DisableUnicastResponsesToMulticastBroadcast"; Expected = "1"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).6";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Apply local firewall rules"; Path = $Base; Name = "AllowLocalPolicyMerge"; Expected = "1"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).7";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Apply local connection security rules"; Path = $Base; Name = "AllowLocalIPsecPolicyMerge"; Expected = $Fw.IPsecMerge; Op = "eq" }
            @{ Id = "$($Fw.Prefix).8";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Logging: Name"; Path = $LogK; Name = "LogFilePath"; Expected = $Fw.Log; Op = "str_eq" }
            @{ Id = "$($Fw.Prefix).9";  Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Logging: Size limit (KB)"; Path = $LogK; Name = "LogFileSize"; Expected = ">= 16384"; Op = "ge"; Min = 16384 }
            @{ Id = "$($Fw.Prefix).10"; Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Logging: Log dropped packets"; Path = $LogK; Name = "LogDroppedPackets"; Expected = "1"; Op = "eq" }
            @{ Id = "$($Fw.Prefix).11"; Section = "Windows Firewall"; Title = "Firewall: $($Fw.Name): Logging: Log successful connections"; Path = $LogK; Name = "LogSuccessfulConnections"; Expected = "1"; Op = "eq" }
        )
    }

    # Sections 18 & 19 Administrative Template Checks
    $RegChecks += @(
        @{ Id = "18.1.1"; Section = "Admin Templates"; Title = "Prevent enabling lock screen camera"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"; Name = "NoLockScreenCamera"; Expected = "1"; Op = "eq" }
        @{ Id = "18.1.2"; Section = "Admin Templates"; Title = "Prevent enabling lock screen slide show"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"; Name = "NoLockScreenSlideshow"; Expected = "1"; Op = "eq" }
        @{ Id = "18.4.1"; Section = "Admin Templates"; Title = "WDigest Authentication (Disabling may require KB2871997)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Expected = "0"; Op = "eq" }
        @{ Id = "18.4.2"; Section = "Admin Templates"; Title = "Apply UAC restrictions to local accounts on network logons"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LocalAccountTokenFilterPolicy"; Expected = "0"; Op = "eq" }
        @{ Id = "18.7.1"; Section = "Admin Templates"; Title = "Set the default behavior for AutoRun"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = "NoAutorun"; Expected = "1"; Op = "eq" }
        @{ Id = "18.7.2"; Section = "Admin Templates"; Title = "Turn off Autoplay (All drives)"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = "NoDriveTypeAutoRun"; Expected = "255"; Op = "eq" }
        @{ Id = "18.7.3"; Section = "Admin Templates"; Title = "Disallow Autoplay for non-volume devices"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer"; Name = "NoAutoplayfornonVolume"; Expected = "1"; Op = "eq" }
        @{ Id = "18.7.4"; Section = "Admin Templates"; Title = "Include command line in process creation events"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; Name = "ProcessCreationIncludeCmdLine_Enabled"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.1"; Section = "Admin Templates"; Title = "Application Event Log maximum size (>= 32768 KB)"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application"; Name = "MaxSize"; Expected = ">= 32768"; Op = "ge"; Min = 32768 }
        @{ Id = "18.8.2"; Section = "Admin Templates"; Title = "Security Event Log maximum size (>= 196608 KB)"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security"; Name = "MaxSize"; Expected = ">= 196608"; Op = "ge"; Min = 196608 }
        @{ Id = "18.8.3"; Section = "Admin Templates"; Title = "System Event Log maximum size (>= 32768 KB)"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System"; Name = "MaxSize"; Expected = ">= 32768"; Op = "ge"; Min = 32768 }
        @{ Id = "18.8.4"; Section = "Admin Templates"; Title = "RDP: Require user authentication for remote connections by NLA"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "UserAuthentication"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.5"; Section = "Admin Templates"; Title = "RDP: Set client connection encryption level to High"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "MinEncryptionLevel"; Expected = "3"; Op = "eq" }
        @{ Id = "18.8.6"; Section = "Admin Templates"; Title = "RDP: Always prompt for password upon connection"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fPromptForPassword"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.7"; Section = "Admin Templates"; Title = "RDP: Require secure RPC communication"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fEncryptRPCTraffic"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.8"; Section = "Admin Templates"; Title = "RDP: Do not allow drive redirection"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fDisableCdm"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.9"; Section = "Admin Templates"; Title = "WinRM Client: Disallow Basic authentication"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"; Name = "AllowBasic"; Expected = "0"; Op = "eq" }
        @{ Id = "18.8.10"; Section = "Admin Templates"; Title = "WinRM Client: Disallow unencrypted traffic"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"; Name = "AllowUnencryptedTraffic"; Expected = "0"; Op = "eq" }
        @{ Id = "18.8.11"; Section = "Admin Templates"; Title = "WinRM Client: Disallow Digest authentication"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"; Name = "AllowDigest"; Expected = "0"; Op = "eq" }
        @{ Id = "18.8.12"; Section = "Admin Templates"; Title = "WinRM Service: Disallow Basic authentication"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowBasic"; Expected = "0"; Op = "eq" }
        @{ Id = "18.8.13"; Section = "Admin Templates"; Title = "WinRM Service: Disallow unencrypted traffic"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowUnencryptedTraffic"; Expected = "0"; Op = "eq" }
        @{ Id = "18.8.14"; Section = "Admin Templates"; Title = "WinRM Service: Disallow WinRM from storing RunAs credentials"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "DisableRunAs"; Expected = "1"; Op = "eq" }
        @{ Id = "18.8.15"; Section = "Admin Templates"; Title = "Windows Installer: Always install with elevated privileges (HKLM)"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; Name = "AlwaysInstallElevated"; Expected = "0"; Op = "eq" }
        @{ Id = "19.1.1"; Section = "Admin Templates (User)"; Title = "Enable screen saver"; Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaveActive"; Expected = "1"; Op = "str_eq" }
        @{ Id = "19.1.2"; Section = "Admin Templates (User)"; Title = "Password protect the screen saver"; Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaverIsSecure"; Expected = "1"; Op = "str_eq" }
        @{ Id = "19.1.3"; Section = "Admin Templates (User)"; Title = "Screen saver timeout (<= 900 seconds)"; Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaveTimeOut"; Expected = "1..900"; Op = "range"; Min = 1; Max = 900 }
        @{ Id = "19.7.1"; Section = "Admin Templates (User)"; Title = "Do not preserve zone information in file attachments"; Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; Name = "SaveZoneInformation"; Expected = "2"; Op = "eq" }
        @{ Id = "19.7.2"; Section = "Admin Templates (User)"; Title = "Notify antivirus programs when opening attachments"; Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; Name = "ScanWithAntiVirus"; Expected = "3"; Op = "eq" }
    )

    foreach ($Reg in $RegChecks) {
        $Prop = Get-ItemProperty -Path $Reg.Path -Name $Reg.Name -ErrorAction SilentlyContinue
        $Val  = if ($null -ne $Prop) { $Prop.($Reg.Name) } else { $null }
        $Passed = $false
        $ActualStr = "<Not Configured>"

        if ($null -ne $Val) {
            switch ($Reg.Op) {
                "eq"       { $Passed = ([int64]$Val -eq [int64]$Reg.Expected); $ActualStr = "$Val" }
                "str_eq"   { $Passed = ("$Val".Trim() -ieq "$($Reg.Expected)".Trim()); $ActualStr = "$Val" }
                "ge"       { $Passed = ([int64]$Val -ge [int64]$Reg.Min); $ActualStr = "$Val" }
                "range"    { $Passed = ([int64]$Val -ge [int64]$Reg.Min -and [int64]$Val -le [int64]$Reg.Max); $ActualStr = "$Val" }
                "nonempty" { $Passed = (-not [string]::IsNullOrWhiteSpace("$Val")); $ActualStr = if ($Passed) { "<Configured>" } else { "<Empty>" } }
                "multisz"  {
                    $CurArr = @($Val | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
                    $ExpArr = @($Reg.RefArray | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
                    $Passed = (($CurArr -join '|') -ieq ($ExpArr -join '|'))
                    $ActualStr = ($Val -join '; ')
                }
            }
        }
        Add-AuditResult -Id $Reg.Id -Section $Reg.Section -Title $Reg.Title -Expected $Reg.Expected -Actual $ActualStr -Passed $Passed
    }

    # ==============================================================================
    # 3. AUDIT SECTION 17 ADVANCED AUDIT POLICIES (AUDITPOL)
    # ==============================================================================
    Write-Host "[*] Exporting Advanced Audit Policy state via auditpol..." -ForegroundColor Cyan
    auditpol.exe /backup /file:$TempAuditCsv | Out-Null

    $AuditBackupMap = @{}
    if (Test-Path $TempAuditCsv) {
        foreach ($Row in (Import-Csv -Path $TempAuditCsv)) {
            if (-not [string]::IsNullOrWhiteSpace($Row.'Subcategory GUID')) {
                $AuditBackupMap[$Row.'Subcategory GUID'.ToLowerInvariant()] = [int]$Row.'Setting Value'
            }
        }
    }

    # Setting Value bitmask in auditpol backup CSV: 0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure
    $ValueToText = @{ 0 = "No Auditing"; 1 = "Success"; 2 = "Failure"; 3 = "Success and Failure" }

    $AuditChecks = @(
        @{ Id = "17.1.1"; Name = "Credential Validation";            Guid = "{0cce923f-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.2.1"; Name = "Application Group Management";     Guid = "{0cce9239-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.2.2"; Name = "Computer Account Management";      Guid = "{0cce9236-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.2.3"; Name = "Distribution Group Management";    Guid = "{0cce9238-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.2.4"; Name = "Other Account Management Events";  Guid = "{0cce923a-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.2.5"; Name = "Security Group Management";        Guid = "{0cce9237-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.2.6"; Name = "User Account Management";          Guid = "{0cce9235-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.3.1"; Name = "Process Creation";                 Guid = "{0cce922b-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.5.1"; Name = "Account Lockout";                  Guid = "{0cce9217-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.5.2"; Name = "Logoff";                           Guid = "{0cce9216-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.5.3"; Name = "Logon";                            Guid = "{0cce9215-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.5.4"; Name = "Other Logon/Logoff Events";        Guid = "{0cce921c-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.5.5"; Name = "Special Logon";                    Guid = "{0cce921b-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.6.1"; Name = "File System";                      Guid = "{0cce921d-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.6.2"; Name = "Handle Manipulation";              Guid = "{0cce9223-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.6.3"; Name = "Registry";                         Guid = "{0cce921e-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.6.4"; Name = "Removable Storage";                Guid = "{0cce9245-69ae-11d9-bed3-505054503030}"; ExpectedVal = 0 }
        @{ Id = "17.7.1"; Name = "Audit Policy Change";              Guid = "{0cce922f-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.7.2"; Name = "Authentication Policy Change";     Guid = "{0cce9230-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.7.3"; Name = "Authorization Policy Change";      Guid = "{0cce9231-69ae-11d9-bed3-505054503030}"; ExpectedVal = 1 }
        @{ Id = "17.8.1"; Name = "Sensitive Privilege Use";          Guid = "{0cce9228-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.9.1"; Name = "IPsec Driver";                     Guid = "{0cce9213-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.9.2"; Name = "Other System Events";              Guid = "{0cce9214-69ae-11d9-bed3-505054503030}"; ExpectedVal = 2 }
        @{ Id = "17.9.3"; Name = "Security State Change";            Guid = "{0cce9210-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.9.4"; Name = "Security System Extension";        Guid = "{0cce9211-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
        @{ Id = "17.9.5"; Name = "System Integrity";                 Guid = "{0cce9212-69ae-11d9-bed3-505054503030}"; ExpectedVal = 3 }
    )

    foreach ($Aud in $AuditChecks) {
        $GuidKey = $Aud.Guid.ToLowerInvariant()
        $ActualNum = if ($AuditBackupMap.ContainsKey($GuidKey)) { $AuditBackupMap[$GuidKey] } else { -1 }
        $Passed = ($ActualNum -eq $Aud.ExpectedVal)
        $ExpectedLabel = $ValueToText[$Aud.ExpectedVal]
        $ActualLabel   = if ($ValueToText.ContainsKey($ActualNum)) { $ValueToText[$ActualNum] } else { "<Unknown>" }
        Add-AuditResult -Id $Aud.Id -Section "Advanced Audit" -Title "Audit Policy: $($Aud.Name)" -Expected $ExpectedLabel -Actual $ActualLabel -Passed $Passed
    }

} finally {
    Remove-Item -Path $TempInf, $TempAuditCsv -Force -ErrorAction SilentlyContinue
}

# ==============================================================================
# 4. REPORT GENERATION & CONSOLE SUMMARY
# ==============================================================================
$TotalCount = $Results.Count
$PassCount  = @($Results | Where-Object { $_.Status -eq "PASS" }).Count
$FailCount  = $TotalCount - $PassCount
$ScorePct   = if ($TotalCount -gt 0) { [math]::Round(($PassCount / $TotalCount) * 100, 1) } else { 0 }

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host " CIS WINDOWS 11 COMPLIANCE AUDIT SUMMARY" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host (" Total Controls Checked : {0}" -f $TotalCount)
Write-Host (" Passed                 : {0}" -f $PassCount) -ForegroundColor Green
Write-Host (" Failed                 : {0}" -f $FailCount) -ForegroundColor $(if ($FailCount -eq 0) { "Green" } else { "Yellow" })
Write-Host (" Compliance Score       : {0}%" -f $ScorePct) -ForegroundColor $(if ($ScorePct -ge 90) { "Green" } elseif ($ScorePct -ge 70) { "Yellow" } else { "Red" })
Write-Host "==================================================================`n" -ForegroundColor Cyan

$ToDisplay = if ($ShowAll) { $Results } else { $Results | Where-Object { $_.Status -eq "FAIL" } }
if ($ToDisplay) {
    if (-not $ShowAll) {
        Write-Host "[!] Non-Compliant (FAIL) Controls:" -ForegroundColor Yellow
    }
    $ToDisplay | Format-Table -Property ID, Status, Section, Title, Expected, Actual -AutoSize | Out-String -Width 160 | Write-Host
} else {
    Write-Host "[+] All audited controls passed!" -ForegroundColor Green
}

$Results | Export-Csv -Path $CsvReportPath -NoTypeInformation -Encoding UTF8
Write-Host "[+] Full CSV audit report saved to: $CsvReportPath" -ForegroundColor Cyan

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies CIS Benchmark Sections 1.1, 1.2, and 2.2 adapted for Windows 11.
.PARAMETER StrictServerMode
    Restricts local logon and shutdown strictly to Administrators (Server 2012 R2 behavior).
.PARAMETER ForceLocalAccountNetworkDeny
    Applies S-1-5-113 and S-1-5-114 network/RDP deny rules even on non-domain-joined PCs.
#>
[CmdletBinding()]
param (
    [switch]$StrictServerMode,
    [switch]$ForceLocalAccountNetworkDeny,
    [string]$NewAdminName,
    [string]$NewGuestName
)

$ErrorActionPreference = 'Stop'
$WorkDir = Join-Path $env:TEMP "CIS_Win11_Secedit"
New-Item -Path $WorkDir -ItemType Directory -Force | Out-Null

$BackupInf = Join-Path $WorkDir "Backup_SecPolicy_$(Get-Date -Format 'yyyyMMdd_HHmmss').inf"
$TargetInf = Join-Path $WorkDir "CIS_Apply.inf"
$SecDb     = Join-Path $WorkDir "CIS_Apply.sdb"

Write-Host "[*] Backing up current Local Security Policy to $BackupInf..." -ForegroundColor Cyan
secedit.exe /export /cfg $BackupInf /quiet

$IsDomainJoined = (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
$HasHyperV      = (Get-Service -Name "vmms" -ErrorAction SilentlyContinue) -ne $null

# 2.2.6 & 2.2.37: Keep Users (*S-1-5-32-545) on Windows 11 unless -StrictServerMode is used
$InteractiveLogonSids = if ($StrictServerMode) { "*S-1-5-32-544" } else { "*S-1-5-32-544,*S-1-5-32-545" }
$ShutdownSids         = if ($StrictServerMode) { "*S-1-5-32-544" } else { "*S-1-5-32-544,*S-1-5-32-545" }

# 2.2.15: Include Virtual Machines group (*S-1-5-83-0) if Hyper-V is present
$SymlinkSids = if ($HasHyperV) { "*S-1-5-32-544,*S-1-5-83-0" } else { "*S-1-5-32-544" }

# 2.2.17 & 2.2.21: Apply S-1-5-113 / S-1-5-114 if Domain-Joined or explicitly forced
if ($IsDomainJoined -or $ForceLocalAccountNetworkDeny) {
    $DenyNetworkSids = "*S-1-5-32-546,*S-1-5-114"
    $DenyRdpSids     = "*S-1-5-32-546,*S-1-5-113"
} else {
    Write-Warning "Machine is not domain-joined. Applying Guests (*S-1-5-32-546) only to 2.2.17 and 2.2.21 to prevent local admin RDP/SMB lockout. Use -ForceLocalAccountNetworkDeny to override."
    $DenyNetworkSids = "*S-1-5-32-546"
    $DenyRdpSids     = "*S-1-5-32-546"
}

$InfContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1

[System Access]
; 1.1 Password Policy
PasswordHistorySize = 24
MaximumPasswordAge = 60
MinimumPasswordAge = 1
MinimumPasswordLength = 14
PasswordComplexity = 1
ClearTextPassword = 0

; 1.2 Account Lockout Policy
LockoutBadCount = 5
LockoutDuration = 15
ResetLockoutCount = 15

; 2.3.11.1 Network access: Allow anonymous SID/Name translation -> Disabled
LSAAnonymousNameLookup = 0

; 2.3.12.4 Network security: Force logoff when logon hours expire -> Enabled
EnableForcedLogOff = 1
"@

if ($PSBoundParameters.ContainsKey('NewAdminName') -and $NewAdminName) {
    $InfContent += "`r`n; 2.3.1.2 Rename administrator account`r`nNewAdministratorName = `"$NewAdminName`""
}
if ($PSBoundParameters.ContainsKey('NewGuestName') -and $NewGuestName) {
    $InfContent += "`r`n; 2.3.1.3 Rename guest account`r`nNewGuestName = `"$NewGuestName`""
}

$InfContent += @"

[Privilege Rights]
; 2.2.1 Access Credential Manager as a trusted caller -> No One
SeTrustedCredManAccessPrivilege =
; 2.2.2 Access this computer from the network -> Administrators, Authenticated Users
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
; 2.2.3 Act as part of the operating system -> No One
SeTcbPrivilege =
; 2.2.5 Adjust memory quotas for a process -> Administrators, LOCAL SERVICE, NETWORK SERVICE
SeIncreaseQuotaPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20
; 2.2.6 Allow log on locally
SeInteractiveLogonRight = $InteractiveLogonSids
; 2.2.7 Allow log on through Remote Desktop Services -> Administrators
SeRemoteInteractiveLogonRight = *S-1-5-32-544
; 2.2.8 Back up files and directories -> Administrators
SeBackupPrivilege = *S-1-5-32-544
; 2.2.9 Change the system time -> Administrators, LOCAL SERVICE
SeSystemtimePrivilege = *S-1-5-32-544,*S-1-5-19
; 2.2.10 Change the time zone -> Administrators, LOCAL SERVICE
SeTimeZonePrivilege = *S-1-5-32-544,*S-1-5-19
; 2.2.11 Create a pagefile -> Administrators
SeCreatePagefilePrivilege = *S-1-5-32-544
; 2.2.12 Create a token object -> No One
SeCreateTokenPrivilege =
; 2.2.13 Create global objects -> Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE
SeCreateGlobalPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
; 2.2.14 Create permanent shared objects -> No One
SeCreatePermanentPrivilege =
; 2.2.15 Create symbolic links -> Administrators (plus Virtual Machines if Hyper-V enabled)
SeCreateSymbolicLinkPrivilege = $SymlinkSids
; 2.2.16 Debug programs -> Administrators
SeDebugPrivilege = *S-1-5-32-544
; 2.2.17 Deny access to this computer from the network
SeDenyNetworkLogonRight = $DenyNetworkSids
; 2.2.18 Deny log on as a batch job -> Guests
SeDenyBatchLogonRight = *S-1-5-32-546
; 2.2.19 Deny log on as a service -> Guests
SeDenyServiceLogonRight = *S-1-5-32-546
; 2.2.20 Deny log on locally -> Guests
SeDenyInteractiveLogonRight = *S-1-5-32-546
; 2.2.21 Deny log on through Remote Desktop Services
SeDenyRemoteInteractiveLogonRight = $DenyRdpSids
; 2.2.22 Enable computer and user accounts to be trusted for delegation -> No One
SeEnableDelegationPrivilege =
; 2.2.23 Force shutdown from a remote system -> Administrators
SeRemoteShutdownPrivilege = *S-1-5-32-544
; 2.2.24 Generate security audits -> LOCAL SERVICE, NETWORK SERVICE
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
; 2.2.25 Impersonate a client after authentication -> Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
; 2.2.26 Increase scheduling priority -> Administrators, Window Manager Group (Win 11 DWM compatibility)
SeIncreaseBasePriorityPrivilege = *S-1-5-32-544,*S-1-5-90-0
; 2.2.27 Load and unload device drivers -> Administrators
SeLoadDriverPrivilege = *S-1-5-32-544
; 2.2.28 Lock pages in memory -> No One
SeLockMemoryPrivilege =
; 2.2.29 Manage auditing and security log -> Administrators
SeSecurityPrivilege = *S-1-5-32-544
; 2.2.30 Modify an object label -> No One
SeRelabelPrivilege =
; 2.2.31 Modify firmware environment values -> Administrators
SeSystemEnvironmentPrivilege = *S-1-5-32-544
; 2.2.32 Perform volume maintenance tasks -> Administrators
SeManageVolumePrivilege = *S-1-5-32-544
; 2.2.33 Profile single process -> Administrators
SeProfileSingleProcessPrivilege = *S-1-5-32-544
; 2.2.34 Profile system performance -> Administrators, NT SERVICE\WdiServiceHost
SeSystemProfilePrivilege = *S-1-5-32-544,*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420
; 2.2.35 Replace a process level token -> LOCAL SERVICE, NETWORK SERVICE
SeAssignPrimaryTokenPrivilege = *S-1-5-19,*S-1-5-20
; 2.2.36 Restore files and directories -> Administrators
SeRestorePrivilege = *S-1-5-32-544
; 2.2.37 Shut down the system
SeShutdownPrivilege = $ShutdownSids
; 2.2.39 Take ownership of files or other objects -> Administrators
SeTakeOwnershipPrivilege = *S-1-5-32-544
"@

Set-Content -Path $TargetInf -Value $InfContent -Encoding Unicode
Write-Host "[*] Applying Account Policies and User Rights Assignment via secedit..." -ForegroundColor Cyan
secedit.exe /configure /db $SecDb /cfg $TargetInf /areas SECURITYPOLICY USER_RIGHTS /quiet
Write-Host "[+] Script 1 completed. Backup saved at: $BackupInf" -ForegroundColor Green

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies CIS Benchmark Section 2.3 (Security Options) registry settings on Windows 11.
#>
[CmdletBinding()]
param (
    [string]$LegalNoticeTitle = "Authorized Use Only",
    [string]$LegalNoticeText  = "This system is restricted to authorized users. All activities on this system may be monitored, recorded, and subject to audit."
)

$ErrorActionPreference = 'Stop'

$AllowedExactPaths = @(
    "System\CurrentControlSet\Control\ProductOptions",
    "System\CurrentControlSet\Control\Server Applications",
    "Software\Microsoft\Windows NT\CurrentVersion"
)

$AllowedSubPaths = @(
    "System\CurrentControlSet\Control\Print\Printers",
    "System\CurrentControlSet\Services\Eventlog",
    "Software\Microsoft\OLAP Server",
    "Software\Microsoft\Windows NT\CurrentVersion\Print",
    "Software\Microsoft\Windows NT\CurrentVersion\Windows",
    "System\CurrentControlSet\Control\ContentIndex",
    "System\CurrentControlSet\Control\Terminal Server",
    "System\CurrentControlSet\Control\Terminal Server\UserConfig",
    "System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration",
    "Software\Microsoft\Windows NT\CurrentVersion\Perflib",
    "System\CurrentControlSet\Services\SysmonLog"
)

$RegistrySettings = @(
    # 2.3.1 Accounts
    @{ Id = "2.3.1.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LimitBlankPasswordUse"; Type = "DWord"; Value = 1 }

    # 2.3.2 Audit
    @{ Id = "2.3.2.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "SCENoApplyLegacyAuditPolicy"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.2.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "CrashOnAuditFail"; Type = "DWord"; Value = 0 }

    # 2.3.4 Devices
    @{ Id = "2.3.4.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "AllocateDASD"; Type = "String"; Value = "0" }
    @{ Id = "2.3.4.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers"; Name = "AddPrinterDrivers"; Type = "DWord"; Value = 1 }

    # 2.3.6 Domain member
    @{ Id = "2.3.6.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "RequireSignOrSeal"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.6.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "SealSecureChannel"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.6.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "SignSecureChannel"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.6.4"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "DisablePasswordChange"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.6.5"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "MaximumPasswordAge"; Type = "DWord"; Value = 30 }
    @{ Id = "2.3.6.6"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"; Name = "RequireStrongKey"; Type = "DWord"; Value = 1 }

    # 2.3.7 Interactive logon
    @{ Id = "2.3.7.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "DontDisplayLastUserName"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.7.2"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "DisableCAD"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.7.3"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "InactivityTimeoutSecs"; Type = "DWord"; Value = 900 }
    @{ Id = "2.3.7.4"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LegalNoticeText"; Type = "String"; Value = $LegalNoticeText }
    @{ Id = "2.3.7.5"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LegalNoticeCaption"; Type = "String"; Value = $LegalNoticeTitle }
    @{ Id = "2.3.7.6"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "CachedLogonsCount"; Type = "String"; Value = "4" }
    @{ Id = "2.3.7.7"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "PasswordExpiryWarning"; Type = "DWord"; Value = 14 }
    @{ Id = "2.3.7.8"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "ScRemoveOption"; Type = "String"; Value = "1" }

    # 2.3.8 Microsoft network client
    @{ Id = "2.3.8.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "RequireSecuritySignature"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.8.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "EnableSecuritySignature"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.8.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; Name = "EnablePlainTextPassword"; Type = "DWord"; Value = 0 }

    # 2.3.9 Microsoft network server
    @{ Id = "2.3.9.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "autodisconnect"; Type = "DWord"; Value = 15 }
    @{ Id = "2.3.9.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "requiresecuritysignature"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.9.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "enablesecuritysignature"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.9.4"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "enableforcedlogoff"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.9.5"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "SMBServerNameHardeningLevel"; Type = "DWord"; Value = 1 }

    # 2.3.10 MSS
    @{ Id = "2.3.10.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "AutoAdminLogon"; Type = "String"; Value = "0" }
    @{ Id = "2.3.10.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"; Name = "DisableIPSourceRouting"; Type = "DWord"; Value = 2 }
    @{ Id = "2.3.10.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"; Name = "DisableIPSourceRouting"; Type = "DWord"; Value = 2 }
    @{ Id = "2.3.10.4"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"; Name = "SafeDllSearchMode"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.10.5"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "ScreenSaverGracePeriod"; Type = "String"; Value = "5" }
    @{ Id = "2.3.10.6"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security"; Name = "WarningLevel"; Type = "DWord"; Value = 90 }

    # 2.3.11 Network access
    @{ Id = "2.3.11.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "RestrictAnonymousSAM"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.11.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "RestrictAnonymous"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.11.4"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "EveryoneIncludesAnonymous"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.11.5"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths"; Name = "Machine"; Type = "MultiString"; Value = $AllowedExactPaths }
    @{ Id = "2.3.11.6"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths"; Name = "Machine"; Type = "MultiString"; Value = $AllowedSubPaths }
    @{ Id = "2.3.11.7"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name = "restrictnullsessaccess"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.11.8"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "ForceGuest"; Type = "DWord"; Value = 0 }

    # 2.3.12 Network security
    @{ Id = "2.3.12.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "UseMachineId"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.12.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "allownullsessionfallback"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.12.3"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "NoLMHash"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.12.5"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LmCompatibilityLevel"; Type = "DWord"; Value = 5 }
    @{ Id = "2.3.12.6"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LDAP"; Name = "LDAPClientIntegrity"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.12.7"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "NTLMMinClientSec"; Type = "DWord"; Value = 537395200 }
    @{ Id = "2.3.12.8"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"; Name = "NTLMMinServerSec"; Type = "DWord"; Value = 537395200 }

    # 2.3.13 Recovery console (Legacy compliance keys)
    @{ Id = "2.3.13.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole"; Name = "SecurityLevel"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.13.2"; Path = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole"; Name = "SetCommand"; Type = "DWord"; Value = 0 }

    # 2.3.14 Shutdown
    @{ Id = "2.3.14.1"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ShutdownWithoutLogon"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.14.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"; Name = "ClearPageFileAtShutdown"; Type = "DWord"; Value = 0 }

    # 2.3.16 System objects
    @{ Id = "2.3.16.1"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel"; Name = "ObCaseInsensitive"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.16.2"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"; Name = "ProtectionMode"; Type = "DWord"; Value = 1 }

    # 2.3.18 User Account Control (UAC)
    @{ Id = "2.3.18.1";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "FilterAdministratorToken"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.18.2";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableUIADesktopToggle"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.18.3";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ConsentPromptBehaviorAdmin"; Type = "DWord"; Value = 5 }
    @{ Id = "2.3.18.4";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ConsentPromptBehaviorUser"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.18.5";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableInstallerDetection"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.18.6";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ValidateAdminCodeSignatures"; Type = "DWord"; Value = 0 }
    @{ Id = "2.3.18.7";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableSecureUIAPaths"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.18.8";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableLUA"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.18.9";  Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "PromptOnSecureDesktop"; Type = "DWord"; Value = 1 }
    @{ Id = "2.3.18.10"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableVirtualization"; Type = "DWord"; Value = 1 }
)

Write-Host "[*] Applying Section 2.3 Security Options..." -ForegroundColor Cyan
foreach ($Item in $RegistrySettings) {
    if (-not (Test-Path -Path $Item.Path)) {
        New-Item -Path $Item.Path -Force | Out-Null
    }
    New-ItemProperty -Path $Item.Path -Name $Item.Name -Value $Item.Value -PropertyType $Item.Type -Force | Out-Null
}
Write-Host "[+] Applied $($RegistrySettings.Count) Security Option registry rules." -ForegroundColor Green

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies CIS Benchmark Section 9 (Windows Firewall with Advanced Security) for Domain, Private, and Public profiles.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$LogDir = Join-Path $env:SystemRoot "System32\logfiles\firewall"
if (-not (Test-Path -Path $LogDir)) {
    New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
}

$Profiles = @(
    @{
        Name                = "Domain"
        RegSubKey           = "DomainProfile"
        LogFile             = "%SYSTEMROOT%\System32\logfiles\firewall\domainfw.log"
        AllowLocalIPsecRule = 1 # 9.1.7: Yes (default)
    },
    @{
        Name                = "Private"
        RegSubKey           = "PrivateProfile"
        LogFile             = "%SYSTEMROOT%\System32\logfiles\firewall\privatefw.log"
        AllowLocalIPsecRule = 1 # 9.2.7: Yes (default)
    },
    @{
        Name                = "Public"
        RegSubKey           = "PublicProfile"
        LogFile             = "%SYSTEMROOT%\System32\logfiles\firewall\publicfw.log"
        AllowLocalIPsecRule = 0 # 9.3.7: No
    }
)

Write-Host "[*] Configuring Windows Firewall profiles (Section 9)..." -ForegroundColor Cyan

foreach ($Prof in $Profiles) {
    $BaseKey = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($Prof.RegSubKey)"
    $LogKey  = "$BaseKey\Logging"

    if (-not (Test-Path $BaseKey)) { New-Item -Path $BaseKey -Force | Out-Null }
    if (-not (Test-Path $LogKey))  { New-Item -Path $LogKey -Force | Out-Null }

    # 9.x.1 Firewall state: On (1)
    New-ItemProperty -Path $BaseKey -Name "EnableFirewall" -Value 1 -PropertyType DWord -Force | Out-Null
    # 9.x.2 Inbound connections: Block (1)
    New-ItemProperty -Path $BaseKey -Name "DefaultInboundAction" -Value 1 -PropertyType DWord -Force | Out-Null
    # 9.x.3 Outbound connections: Allow (0)
    New-ItemProperty -Path $BaseKey -Name "DefaultOutboundAction" -Value 0 -PropertyType DWord -Force | Out-Null
    # 9.x.4 Display a notification: Yes (DisableNotifications = 0)
    New-ItemProperty -Path $BaseKey -Name "DisableNotifications" -Value 0 -PropertyType DWord -Force | Out-Null
    # 9.x.5 Allow unicast response: No (DisableUnicastResponsesToMulticastBroadcast = 1)
    New-ItemProperty -Path $BaseKey -Name "DisableUnicastResponsesToMulticastBroadcast" -Value 1 -PropertyType DWord -Force | Out-Null
    # 9.x.6 Apply local firewall rules: Yes (1)
    New-ItemProperty -Path $BaseKey -Name "AllowLocalPolicyMerge" -Value 1 -PropertyType DWord -Force | Out-Null
    # 9.x.7 Apply local connection security rules: Yes (1) for Domain/Private, No (0) for Public
    New-ItemProperty -Path $BaseKey -Name "AllowLocalIPsecPolicyMerge" -Value $Prof.AllowLocalIPsecRule -PropertyType DWord -Force | Out-Null

    # 9.x.8 - 9.x.11 Logging settings
    New-ItemProperty -Path $LogKey -Name "LogFilePath" -Value $Prof.LogFile -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $LogKey -Name "LogFileSize" -Value 16384 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $LogKey -Name "LogDroppedPackets" -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $LogKey -Name "LogSuccessfulConnections" -Value 1 -PropertyType DWord -Force | Out-Null

    # Also apply immediately to active Windows 11 NetSecurity profile
    Set-NetFirewallProfile -Profile $Prof.Name `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -NotifyOnListen True `
        -AllowUnicastResponseToMulticast False `
        -AllowLocalFirewallRules True `
        -AllowLocalIPsecRules ([bool]$Prof.AllowLocalIPsecRule) `
        -LogFileName $Prof.LogFile `
        -LogMaxSizeKilobytes 16384 `
        -LogBlocked True `
        -LogAllowed True
}

Write-Host "[+] Domain, Private, and Public Firewall profiles configured." -ForegroundColor Green

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies CIS Benchmark Section 17 (Advanced Audit Policy) and Sections 18/19 (Administrative Templates).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

# Section 17: Advanced Audit Policy Configuration (using immutable Subcategory GUIDs)
$AuditPolicies = @(
    # 17.1 Account Logon
    @{ Id = "17.1.1"; Name = "Credential Validation";            Guid = "{0cce923f-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }

    # 17.2 Account Management
    @{ Id = "17.2.1"; Name = "Application Group Management";     Guid = "{0cce9239-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.2.2"; Name = "Computer Account Management";      Guid = "{0cce9236-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }
    @{ Id = "17.2.3"; Name = "Distribution Group Management";    Guid = "{0cce9238-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.2.4"; Name = "Other Account Management Events";  Guid = "{0cce923a-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.2.5"; Name = "Security Group Management";        Guid = "{0cce9237-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.2.6"; Name = "User Account Management";          Guid = "{0cce9235-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }

    # 17.3 Detailed Tracking
    @{ Id = "17.3.1"; Name = "Process Creation";                 Guid = "{0cce922b-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }

    # 17.5 Logon/Logoff
    @{ Id = "17.5.1"; Name = "Account Lockout";                  Guid = "{0cce9217-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.5.2"; Name = "Logoff";                           Guid = "{0cce9216-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }
    @{ Id = "17.5.3"; Name = "Logon";                            Guid = "{0cce9215-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.5.4"; Name = "Other Logon/Logoff Events";        Guid = "{0cce921c-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.5.5"; Name = "Special Logon";                    Guid = "{0cce921b-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }

    # 17.6 Object Access
    @{ Id = "17.6.1"; Name = "File System";                      Guid = "{0cce921d-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.6.2"; Name = "Handle Manipulation";              Guid = "{0cce9223-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.6.3"; Name = "Registry";                         Guid = "{0cce921e-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }
    @{ Id = "17.6.4"; Name = "Removable Storage";                Guid = "{0cce9245-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "disable" }

    # 17.7 Policy Change
    @{ Id = "17.7.1"; Name = "Audit Policy Change";              Guid = "{0cce922f-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.7.2"; Name = "Authentication Policy Change";     Guid = "{0cce9230-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }
    @{ Id = "17.7.3"; Name = "Authorization Policy Change";      Guid = "{0cce9231-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "disable" }

    # 17.8 Privilege Use
    @{ Id = "17.8.1"; Name = "Sensitive Privilege Use";          Guid = "{0cce9228-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }

    # 17.9 System
    @{ Id = "17.9.1"; Name = "IPsec Driver";                     Guid = "{0cce9213-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.9.2"; Name = "Other System Events";              Guid = "{0cce9214-69ae-11d9-bed3-505054503030}"; Success = "disable"; Failure = "enable"  }
    @{ Id = "17.9.3"; Name = "Security State Change";            Guid = "{0cce9210-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.9.4"; Name = "Security System Extension";        Guid = "{0cce9211-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
    @{ Id = "17.9.5"; Name = "System Integrity";                 Guid = "{0cce9212-69ae-11d9-bed3-505054503030}"; Success = "enable";  Failure = "enable"  }
)

Write-Host "[*] Configuring Section 17 Advanced Audit Policies..." -ForegroundColor Cyan
foreach ($Policy in $AuditPolicies) {
    auditpol.exe /set /subcategory:"$($Policy.Guid)" /success:$($Policy.Success) /failure:$($Policy.Failure) | Out-Null
}

# Section 18 & 19: Administrative Templates (Computer & Current User)
$AdminTemplates = @(
    # 18.1 Control Panel -> Personalization (Prevent lock screen camera & slide show)
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"; Name = "NoLockScreenCamera"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"; Name = "NoLockScreenSlideshow"; Type = "DWord"; Value = 1 }

    # 18.4 SCM: Pass the Hash Mitigations (WDigest & UAC restrictions over network)
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name = "UseLogonCredential"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "LocalAccountTokenFilterPolicy"; Type = "DWord"; Value = 0 }

    # 18.7 System -> AutoPlay / AutoRun Policies & Process Creation Command Line Auditing
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = "NoAutorun"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name = "NoDriveTypeAutoRun"; Type = "DWord"; Value = 255 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer"; Name = "NoAutoplayfornonVolume"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; Name = "ProcessCreationIncludeCmdLine_Enabled"; Type = "DWord"; Value = 1 }

    # 18.8 Windows Components -> Event Log Service Sizes
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application"; Name = "MaxSize"; Type = "DWord"; Value = 32768 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security";    Name = "MaxSize"; Type = "DWord"; Value = 196608 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System";      Name = "MaxSize"; Type = "DWord"; Value = 32768 }

    # 18.8 Windows Components -> Remote Desktop Services (Require NLA, Client Encryption, Disable Drive Redirection)
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "UserAuthentication"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "MinEncryptionLevel"; Type = "DWord"; Value = 3 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fPromptForPassword"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fEncryptRPCTraffic"; Type = "DWord"; Value = 1 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name = "fDisableCdm"; Type = "DWord"; Value = 1 }

    # 18.8 Windows Components -> WinRM Client & Service hardening
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client";  Name = "AllowBasic"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client";  Name = "AllowUnencryptedTraffic"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client";  Name = "AllowDigest"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowBasic"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowUnencryptedTraffic"; Type = "DWord"; Value = 0 }
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "DisableRunAs"; Type = "DWord"; Value = 1 }

    # 18.8 Windows Components -> Windows Installer (Never AlwaysInstallElevated)
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; Name = "AlwaysInstallElevated"; Type = "DWord"; Value = 0 }
    @{ Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"; Name = "AlwaysInstallElevated"; Type = "DWord"; Value = 0 }

    # 19.1 User Administrative Templates -> Screen Saver Lock & Attachment Manager
    @{ Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaveActive"; Type = "String"; Value = "1" }
    @{ Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaverIsSecure"; Type = "String"; Value = "1" }
    @{ Path = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"; Name = "ScreenSaveTimeOut"; Type = "String"; Value = "900" }
    @{ Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; Name = "SaveZoneInformation"; Type = "DWord"; Value = 2 }
    @{ Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; Name = "ScanWithAntiVirus"; Type = "DWord"; Value = 3 }
)

Write-Host "[*] Applying Sections 18 & 19 Administrative Template policies..." -ForegroundColor Cyan
foreach ($Rule in $AdminTemplates) {
    if (-not (Test-Path -Path $Rule.Path)) {
        New-Item -Path $Rule.Path -Force | Out-Null
    }
    New-ItemProperty -Path $Rule.Path -Name $Rule.Name -Value $Rule.Value -PropertyType $Rule.Type -Force | Out-Null
}

Write-Host "[+] Audit policies and Administrative Templates applied. Reboot Windows 11 to finalize all changes." -ForegroundColor Green

