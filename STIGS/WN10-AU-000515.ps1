<#
.SYNOPSIS
    This PowerShell script secures permissions on the Application Event Log.

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2026-12-21
    Version         : 1.1
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-AU-000515

.EXAMPLE
    PS C:\> .\WN10-AU-000515.ps1

    Run from an elevated PowerShell session.
#>

# Define the log file path
$LogPath = "C:\Windows\System32\winevt\Logs\Application.evtx"

# Function to set correct permissions
function Set-ApplicationLogPermissions {
    # Import required module
    Import-Module NtObjectManager -ErrorAction SilentlyContinue

    # Get the current ACL
    $Acl = Get-Acl -Path $LogPath

    # Define allowed security principals
    $AllowedPrincipals = @(
        "NT SERVICE\Eventlog",
        "NT AUTHORITY\SYSTEM",
        "BUILTIN\Administrators"
    )

    # Stop inheritance and discard inherited permissions. RemoveAccessRule cannot remove them.
    $Acl.SetAccessRuleProtection($true, $false)

    # Remove all remaining permissions
    $Acl.Access | Where-Object { -not $_.IsInherited } | ForEach-Object {
        $Acl.RemoveAccessRule($_) | Out-Null
    }

    # Grant Full Control to required accounts
    foreach ($Principal in $AllowedPrincipals) {
        $AccessRule = New-Object System.Security.AccessControl.FileSystemAccessRule($Principal, "FullControl", "Allow")
        $Acl.SetAccessRule($AccessRule)
    }

    # Apply the new ACL
    Set-Acl -Path $LogPath -AclObject $Acl

    Write-Output "Permissions on Application.evtx have been corrected."
}

# Execute the function
Set-ApplicationLogPermissions
