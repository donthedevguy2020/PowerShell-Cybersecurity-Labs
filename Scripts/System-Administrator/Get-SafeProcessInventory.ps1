<#
.SYNOPSIS
    Retrieves a list of running processes.

.DESCRIPTION
    Collects process names, process IDs,
    CPU utilization, and post data to CSV file
    natively.

.AUTHOR
    Donovan Surgick

.VERSION
    2.0

.NOTES
    Author: Donovan Surgick
    Version: 2.1    
    PowerShell learning project.

#>

function Get-SafeProcessInventory {

    try {

        Write-Host "=== Process Inventory==="

        #Retrieve running process
        $Processes = Get-Process -ErrorAction Stop
        
        #Display top 10 processes by accumulated CPU time
        Write-Host "`n--- TOP 10 CPU CONSUMING PROCESSES ---"

        $Processes |
            Sort-Object CPU -Descending |    
            Select-Object -First 10 Name, Id, CPU |
            Format-Table -AutoSize
        
        #Search for Powershell processes
        Write-Host "`n--- PowerShell Process ---"

        $Processes |
            Where-Object {
                $_.Name -in @("powershell", "pwsh")
            } |
            Select-Object Name, Id, CPU |
            Format-Table -AutoSize

        #Export process inventory
        $OutputPath = Join-Path $HOME "ProcessesInventory.csv"

        $Processes |
            Select-Object Name, Id, CPU |
            Export-Csv -Path $OutputPath -IncludeTypeInformation

        Write-Output "Process inventory completed successfully."
        Write-Output "Report saved to: $OutputPath"
    }
    catch {
        Write-Output "Process inventory failed."
        Write-Output $_.Exception.Message
    }
    finally {
        Write-Output "Process inventory operation finished."
    }
}

Get-SafeProcessInventory