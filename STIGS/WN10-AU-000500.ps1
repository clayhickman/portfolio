<#
.SYNOPSIS
    This PowerShell script ensures that the maximum size of the Windows Application event log is at least 32768 KB (32 MB).

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-25
    Last Modified   : 2026-12-21
    Version         : 1.1
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-AU-000500

.EXAMPLE
    PS C:\> .\WN10-AU-000500.ps1

    Run from an elevated PowerShell session.
#>

# Define the registry path and value
$registryPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application"
$valueName = "MaxSize"
$valueData = 32768  # 0x00008000 in hexadecimal

# Check if the registry path exists, if not create it
if (-not (Test-Path $registryPath)) {
    New-Item -Path $registryPath -Force
}

# Read the current size. Keep it if it already meets the minimum.
$currentValue = (Get-ItemProperty -Path $registryPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
if ($null -ne $currentValue -and $currentValue -ge $valueData) {
    Write-Host "Registry value '$valueName' is already '$currentValue'. No action needed."
} else {
    Set-ItemProperty -Path $registryPath -Name $valueName -Value $valueData -Type DWord

    # Verify the setting
    $newValue = (Get-ItemProperty -Path $registryPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($newValue -eq $valueData) {
        Write-Host "Registry value '$valueName' set to '$valueData' at '$registryPath'."
    } else {
        Write-Host "Failed to configure '$valueName'. Please check manually."
    }
}
  
