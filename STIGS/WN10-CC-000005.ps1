<#
.SYNOPSIS
    This PowerShell script disables camera access on the lock screen.

.NOTES
    Author          : Clay Hickman
    GitHub          : github.com/clayhickman
    Date Created    : 2025-02-26
    Last Modified   : 2026-12-21
    Version         : 1.1
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN10-CC-000005

.EXAMPLE
    PS C:\> .\WN10-CC-000005.ps1

    Run from an elevated PowerShell session.
#>

# Function to check if a camera is present. Messages use Write-Host so that only
# the Boolean goes to the output stream and the "if" test below is correct.
function Check-CameraPresence {
    $cameras = Get-PnpDevice -Class Camera -Status OK -ErrorAction SilentlyContinue
    if ($cameras) {
        Write-Host "Camera detected. Proceeding with registry update..."
        return $true
    } else {
        Write-Host "No camera detected. This STIG is Not Applicable (NA)."
        return $false
    }
}

# Function to disable camera on the lock screen
function Disable-LockScreenCamera {
    $RegistryPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization"
    $RegistryName = "NoLockScreenCamera"
    $RegistryValue = 1

    # Ensure the registry path exists
    if (!(Test-Path $RegistryPath)) {
        Write-Output "Creating registry path: $RegistryPath"
        New-Item -Path $RegistryPath -Force | Out-Null
    }

    # Set the NoLockScreenCamera registry value
    Set-ItemProperty -Path $RegistryPath -Name $RegistryName -Value $RegistryValue -Type DWord -Force

    Write-Output "Camera on lock screen has been disabled."
}

# Main Execution
if (Check-CameraPresence) {
    Disable-LockScreenCamera
}
