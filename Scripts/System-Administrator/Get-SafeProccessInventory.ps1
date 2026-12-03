<#
.SYNOPSIS
    Retrieves a list of running processes.

.DESCRIPTION
    Collects process names, process IDs,
    and CPU utilization.

.AUTHOR
    Donovan Surgick

.VERSION
    1.0

.NOTES
    PowerShell learning project.
#>

function Get-SafeProcessInventory {

    try {
        $Processes = Get-Process -ErrorAction Stop

        $Processes |
            Select-Object Name, Id, CPU

        Write-Output "Process inventory completed successfully."
    }
    catch {
        Write-Output "Process inventory failed."
        Write-Output $_.Exception.Message
    }
    finally {
        Write-Output "Process inventory operation finished."
    }
}