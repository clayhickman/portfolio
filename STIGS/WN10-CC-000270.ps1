<#
.SYNOPSIS
    This PowerShell script disables password saving in RDP.

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2025-02-26
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-CC-000270

.EXAMPLE
    PS C:\> .\WN10-CC-000270.ps1

    Run from an elevated PowerShell session.
#>

# Define registry path and values
$RegistryPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
$RegistryName = "DisablePasswordSaving"
$RegistryValue = 1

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
    Write-Output "Password saving in Remote Desktop has been successfully disabled."
} else {
    Write-Output "Failed to configure DisablePasswordSaving. Please check manually."
}
