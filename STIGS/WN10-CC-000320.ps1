<#
.SYNOPSIS
    This PowerShell script requires that Internet Explorer prompts users before allowing web-based programs to install software
    
.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2026-12-21
    Version         : 1.1
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-CC-000320

.EXAMPLE
    PS C:\> .\WN10-CC-000320.ps1

    Run from an elevated PowerShell session.
#>

# Define registry path and value
$RegistryPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
$RegistryName = "SafeForScripting"

# Check if the registry key exists
if (Test-Path $RegistryPath) {
    $CurrentValue = (Get-ItemProperty -Path $RegistryPath -Name $RegistryName -ErrorAction SilentlyContinue).$RegistryName

    if ($CurrentValue -eq 1) {
        Write-Output "SafeForScripting is incorrectly set to 1. Fixing the issue..."
        
        # Remove the registry value to restore default behavior
        Remove-ItemProperty -Path $RegistryPath -Name $RegistryName -Force -ErrorAction SilentlyContinue
        Write-Output "SafeForScripting has been removed, restoring the default secure behavior."

    } elseif ($CurrentValue -eq 0) {
        Write-Output "SafeForScripting is correctly set to 0. No action needed."
    } else {
        Write-Output "SafeForScripting is not set to 1. No action needed."
    }

} else {
    Write-Output "Registry path does not exist. The system is compliant by default."
}

# Verify the change
$FinalValue = (Get-ItemProperty -Path $RegistryPath -Name $RegistryName -ErrorAction SilentlyContinue).$RegistryName
if ($FinalValue -ne 1) {
    Write-Output "Verification: SafeForScripting is not set to 1. The system is compliant."
} else {
    Write-Output "Verification: SafeForScripting is still set to 1. Please check manually."
}
