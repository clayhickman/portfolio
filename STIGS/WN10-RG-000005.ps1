<#
.SYNOPSIS
    This PowerShell script ensures that non-privileged groups (Everyone, Users, or Authenticated Users) do not have more than Read permission on critical registry hives.

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2026-12-21
    Version         : 1.1
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-RG-000005

.EXAMPLE
    PS C:\> .\WN10-RG-000005.ps1

    Run from an elevated PowerShell session.
#>

# Well-known SIDs, so that the script does not depend on the Windows display language
$SystemSid       = "S-1-5-18"
$AdminsSid       = "S-1-5-32-544"
$CreatorOwnerSid = "S-1-3-0"
$AppPackagesSid  = "S-1-15-2-1"
$UsersSid        = "S-1-5-32-545"
$EveryoneSid     = "S-1-1-0"
$AuthUsersSid    = "S-1-5-11"

# Groups that must not have more than Read permission
$NonPrivilegedSids = @($EveryoneSid, $AuthUsersSid, $UsersSid, $AppPackagesSid)

# Required permissions for SOFTWARE and SYSTEM
$StandardPermissions = @(
    @{Sid = $SystemSid; Rights = "FullControl"},
    @{Sid = $AdminsSid; Rights = "FullControl"},
    @{Sid = $CreatorOwnerSid; Rights = "FullControl"},
    @{Sid = $AppPackagesSid; Rights = "ReadKey"},
    @{Sid = $UsersSid; Rights = "ReadKey"}
)

# SECURITY holds secrets. Non-privileged groups must have no access to it.
$SecurityPermissions = @(
    @{Sid = $SystemSid; Rights = "FullControl"},
    @{Sid = $AdminsSid; Rights = "ReadPermissions, ChangePermissions"}
)

$Hives = @(
    @{Path = "HKLM:\SECURITY"; Permissions = $SecurityPermissions; AllowRead = $false},
    @{Path = "HKLM:\SOFTWARE"; Permissions = $StandardPermissions; AllowRead = $true},
    @{Path = "HKLM:\SYSTEM"; Permissions = $StandardPermissions; AllowRead = $true}
)

# Function to find an access rule that gives a non-privileged group too much access
function Test-UnauthorizedRule {
    param (
        [string]$Sid,
        [string]$AccessType,
        [int]$Rights,
        [bool]$AllowRead
    )

    if ($AccessType -ne "Allow" -or $NonPrivilegedSids -notcontains $Sid) { return $false }
    if (-not $AllowRead) { return $true }

    # Read is ReadKey (0x20019) or GENERIC_READ (the high bit). Any other bit is too much.
    $ReadMask = [int][System.Security.AccessControl.RegistryRights]::ReadKey -bor [int]::MinValue
    return (($Rights -band (-bnot $ReadMask)) -ne 0)
}

# Function to correct permissions on a registry hive
function Set-RegistryPermissions {
    param (
        [string]$RegPath,
        [array]$Permissions,
        [bool]$AllowRead
    )

    Write-Host "Checking and fixing permissions for: $RegPath"
    $Acl = Get-Acl -Path $RegPath -ErrorAction Stop

    # Remove unauthorized entries. Read the rules as SIDs.
    $Rules = $Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($Rule in $Rules) {
        if (Test-UnauthorizedRule -Sid $Rule.IdentityReference.Value -AccessType $Rule.AccessControlType `
                -Rights ([int]$Rule.RegistryRights) -AllowRead $AllowRead) {
            Write-Host "Removing unauthorized permission: $($Rule.IdentityReference) from $RegPath"
            $Acl.RemoveAccessRuleSpecific($Rule)
        }
    }

    # Apply required permissions
    foreach ($Entry in $Permissions) {
        $Identity = New-Object System.Security.Principal.SecurityIdentifier($Entry.Sid)
        $NewRule = New-Object System.Security.AccessControl.RegistryAccessRule(
            $Identity, $Entry.Rights, "ContainerInherit, ObjectInherit", "None", "Allow"
        )
        $Acl.SetAccessRule($NewRule)
    }

    # Apply updated ACL
    Set-Acl -Path $RegPath -AclObject $Acl -ErrorAction Stop
    Write-Host "Permissions updated for $RegPath"
}

# Correct each hive and record failures
$Failed = @()
foreach ($Hive in $Hives) {
    try {
        Set-RegistryPermissions -RegPath $Hive.Path -Permissions $Hive.Permissions -AllowRead $Hive.AllowRead
    } catch {
        Write-Warning "Could not update $($Hive.Path): $($_.Exception.Message)"
        $Failed += $Hive.Path
    }
}

if ($Failed.Count -eq 0) {
    Write-Output "Registry permissions have been successfully configured."
} else {
    Write-Output "Registry permissions were not configured for: $($Failed -join ', '). Please check manually."
}
