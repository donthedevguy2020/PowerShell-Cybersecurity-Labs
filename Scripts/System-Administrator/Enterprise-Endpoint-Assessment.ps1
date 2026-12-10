<#
.SYNOPSIS
    Retrieves a system information and running processes.

.DESCRIPTION
    Collects operating system information, start time, running processes,
    and posts data to CSV file
    natively.

.AUTHOR
    Donovan Surgick

.VERSION
    1.0

.NOTES
    Author: Donovan Surgick
    Version: 1.0    
    PowerShell learning project.

#>

#Saves the report outside the repo, in the user's home directory, unless another folder is given
param(
    [string]$OutputDirectory = (Join-Path $HOME "EndpointReports")
)

$OutputPath = Join-Path $OutputDirectory "endpoint-inventory.csv"

try{

#Creates the report folder on first run
    if (-not (Test-Path -Path $OutputDirectory)) {
        New-Item -Path $OutputDirectory -ItemType Directory -ErrorAction Stop | Out-Null
    }

#Collects OS details using the method available on the current platform
    if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') {
        $OS = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $OSName = $OS.Caption
        $Version = $OS.Version
        $LastBoot = $OS.LastBootUpTime
    }
    else {
        $OSName = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        $Version = [System.Environment]::OSVersion.Version.ToString()
        $LastBoot = (Get-Date) - (New-TimeSpan -Milliseconds ([System.Environment]::TickCount64))
    }

    $Processes = Get-Process

#Captures OS Details and provides running processes
    $Inventory = [PSCustomObject]@{
        ComputerName = [System.Environment]::MachineName
        OperatingSystem = $OSName
        Version = $Version
        LastBootTime = $LastBoot
        CollectAt = Get-Date
        Count = $Processes.Count
        RunningProcesses = ($Processes.ProcessName | Where-Object { $_ } | Sort-Object -Unique) -join '; '

    }

#Sends the captures details to the designated csv
    $Inventory |
        Export-CSV -Path $OutputPath -IncludeTypeInformation -ErrorAction Stop

    Write-Host "Endpoint inventory completed successfully."

    $Inventory | Format-List

    Write-Host "Report saved to: $OutputPath"

}

catch {
    Write-Error "Endpoint inventory failed: $($_.Exception.Message)"
}
