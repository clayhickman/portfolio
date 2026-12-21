<#
.SYNOPSIS
    This PowerShell script restricts anonymous access to certain system resources to prevent information gathering about the system.

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2025-02-26
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-SO-000150

.EXAMPLE
    PS C:\> .\WN10-SO-000150.ps1

    Run from an elevated PowerShell session.
#>

# Define registry path and values
$RegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
$RegistryName = "RestrictAnonymous"
$RegistryValue = 1  # Restrict anonymous access

# Ensure the registry path exists
if (!(Test-Path $RegistryPath)) {
    Write-Output "Creating registry path: $RegistryPath"
    New-Item -Path $RegistryPath -Force | Out-Null
}

# Set the required registry value
Set-ItemProperty -Path $RegistryPath -Name $RegistryName -Value $RegistryValue -Type DWord -Force

# Verify the setting
$CurrentValue = (Get-ItemProperty -Path $RegistryPath -Name $RegistryName).$RegistryName
if ($CurrentValue -eq $RegistryValue) {
    Write-Output "Anonymous access restrictions have been successfully applied."
} else {
    Write-Output "Failed to configure RestrictAnonymous. Please check manually."
}
