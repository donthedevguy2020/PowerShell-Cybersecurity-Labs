<#Requires -Version 5.1
.Author
    Donovan Surgick

.Version
    v3.0.0
.Notes
    Author: Donovan Surgick
    Version: 3.0    
    Security triage project

# Read-only process triage for Windows. See README.md for usage.
# Load with:  . .\Get-SafeProcessInventory.ps1
#>
function Test-UserWritablePath {
    <#
    .SYNOPSIS
        Returns $true when a path is in a location a standard user can write to.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }

    $userWritablePatterns = @(
        '\\AppData\\',
        '\\Temp\\',
        '\\Downloads\\',
        '\\Users\\Public\\'
    )

    foreach ($pattern in $userWritablePatterns) {
        if ($Path -match $pattern) {
            return $true
        }
    }

    return $false
}

function Get-ProcessRiskFlag {
    <#
    .SYNOPSIS
        Applies triage heuristics to one process and returns the flags raised.

    .DESCRIPTION
        Pure function with no system calls, so the detection logic can be
        unit tested on any platform.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$Path,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$CommandLine,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$ParentName,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$SignatureStatus
    )

    $flags = [System.Collections.Generic.List[string]]::new()

    $baseName = ($Name -replace '\.exe$', '').ToLowerInvariant()
    $parentBaseName = ''
    if ($ParentName) {
        $parentBaseName = ($ParentName -replace '\.exe$', '').ToLowerInvariant()
    }

    # Unsigned or broken signature. A null status means the file could not
    # be read (common without elevation), so it is not flagged.
    if ($SignatureStatus -and $SignatureStatus -ne 'Valid') {
        $flags.Add('SignatureNotValid')
    }

    if (Test-UserWritablePath -Path $Path) {
        $flags.Add('UserWritablePath')
    }

    # T1036.005: a core Windows binary name running from the wrong folder.
    # Skipped when the path is unknown, to avoid false positives.
    $systemBinaries = @(
        'svchost', 'lsass', 'csrss', 'winlogon', 'services', 'smss',
        'wininit', 'spoolsv', 'taskhostw', 'conhost', 'dllhost',
        'rundll32', 'lsm'
    )
    if ($Path -and ($baseName -in $systemBinaries) -and
        ($Path -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\')) {
        $flags.Add('Masquerading')
    }

    # T1027.010 / T1059.001: PowerShell accepts any prefix of
    # -EncodedCommand (-e, -en, -enc ...) and the alias -ec.
    if (($baseName -in @('powershell', 'pwsh')) -and $CommandLine) {
        foreach ($token in ($CommandLine -split '\s+')) {
            if ($token -match '^[-/](?<switch>[a-z]+)$') {
                $switchName = $Matches['switch'].ToLowerInvariant()
                if ($switchName -eq 'ec' -or
                    'encodedcommand'.StartsWith($switchName, [System.StringComparison]::Ordinal)) {
                    $flags.Add('EncodedCommand')
                    break
                }
            }
        }
    }

    # T1204.002: Office document spawning a shell or script host.
    $officeApps = @('winword', 'excel', 'powerpnt', 'outlook', 'msaccess', 'onenote', 'mspub', 'visio')
    $shellHosts = @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32')
    if (($parentBaseName -in $officeApps) -and ($baseName -in $shellHosts)) {
        $flags.Add('OfficeSpawnedShell')
    }

    return $flags.ToArray()
}

function Get-SafeProcessInventory {
    <#
    .SYNOPSIS
        Collects a security-focused inventory of running processes and flags
        the ones worth a closer look.

    .DESCRIPTION
        Read-only triage tool for Windows hosts. For each running process it
        collects the image path, parent process, command line, owner, SHA256
        hash and Authenticode signature status. It then applies simple
        heuristics and adds a Flags list to each result.

        Flags (with MITRE ATT&CK references):
          SignatureNotValid   Image is unsigned or its signature does not verify
          UserWritablePath    Image runs from AppData, Temp, Downloads or Users\Public
          Masquerading        Windows system binary name running outside
                              System32/SysWOW64 (T1036.005)
          EncodedCommand      PowerShell started with an encoded command
                              (T1027.010, T1059.001)
          OfficeSpawnedShell  Office application started a shell or script host
                              (T1204.002)

        Results are returned as objects, so they can be filtered, sorted or
        piped. Use -OutputPath to also save a CSV or JSON report.

        This tool only reads system state. It does not change anything.

    .PARAMETER OutputPath
        Optional. File to save the report to. A .json extension writes JSON;
        any other extension writes CSV. The folder must already exist.

    .PARAMETER FlaggedOnly
        Return only processes with at least one flag.

    .PARAMETER SkipHash
        Skip SHA256 hashing. Faster on hosts with many processes.

    .EXAMPLE
        . .\Get-SafeProcessInventory.ps1
        Get-SafeProcessInventory -FlaggedOnly | Format-Table Name, Id, ParentName, Flags

    .EXAMPLE
        Get-SafeProcessInventory -OutputPath C:\IR\processes.json -Verbose

    .EXAMPLE
        Get-SafeProcessInventory | Where-Object Flags -contains 'Masquerading'

    .NOTES
        Author : Donovan Surgick
        Version: 3.0.0
        Requires Windows. Run from an elevated session to see paths, command
        lines and owners for processes owned by other users and SYSTEM.
    #>
    [CmdletBinding()]
    param(
        [string]$OutputPath,

        [switch]$FlaggedOnly,

        [switch]$SkipHash
    )

    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
        throw 'Get-SafeProcessInventory requires Windows.'
    }

    if ($OutputPath) {
        $outputFolder = Split-Path -Path $OutputPath -Parent
        if ($outputFolder -and -not (Test-Path -LiteralPath $outputFolder)) {
            throw "Output folder does not exist: $outputFolder"
        }
    }

    Write-Verbose 'Collecting process list from Win32_Process.'
    $cimProcesses = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)

    $processById = @{}
    foreach ($process in $cimProcesses) {
        $processById[[int]$process.ProcessId] = $process
    }

    # Many processes share one image, so hash and verify each path once.
    $hashCache = @{}
    $signatureCache = @{}

    $results = foreach ($process in $cimProcesses) {
        $path = $process.ExecutablePath
        $hash = $null
        $signatureStatus = $null
        $signer = $null

        if ($path) {
            if (-not $SkipHash) {
                if (-not $hashCache.ContainsKey($path)) {
                    $hashCache[$path] = $null
                    try {
                        $hashCache[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
                    }
                    catch {
                        Write-Verbose "Could not hash ${path}: $($_.Exception.Message)"
                    }
                }
                $hash = $hashCache[$path]
            }

            if (-not $signatureCache.ContainsKey($path)) {
                $signatureCache[$path] = $null
                try {
                    $signatureCache[$path] = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                }
                catch {
                    Write-Verbose "Could not check signature for ${path}: $($_.Exception.Message)"
                }
            }
            $signature = $signatureCache[$path]
            if ($signature) {
                $signatureStatus = [string]$signature.Status
                if ($signature.SignerCertificate) {
                    $signer = $signature.SignerCertificate.Subject
                }
            }
        }

        # Process IDs get reused. Only trust the parent name if the parent
        # started before the child.
        $parentName = $null
        $parent = $processById[[int]$process.ParentProcessId]
        if ($parent -and $parent.CreationDate -and $process.CreationDate -and
            $parent.CreationDate -le $process.CreationDate -and
            $parent.ProcessId -ne $process.ProcessId) {
            $parentName = $parent.Name
        }

        $owner = $null
        try {
            $ownerInfo = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop
            if ($ownerInfo.ReturnValue -eq 0) {
                $owner = "$($ownerInfo.Domain)\$($ownerInfo.User)"
            }
        }
        catch {
            Write-Verbose "Could not get owner for PID $($process.ProcessId): $($_.Exception.Message)"
        }

        # @() keeps an empty result as an empty array instead of $null.
        $flags = @(Get-ProcessRiskFlag -Name $process.Name -Path $path -CommandLine $process.CommandLine `
            -ParentName $parentName -SignatureStatus $signatureStatus)

        [PSCustomObject]@{
            Name            = $process.Name
            Id              = [int]$process.ProcessId
            ParentId        = [int]$process.ParentProcessId
            ParentName      = $parentName
            Owner           = $owner
            StartTime       = $process.CreationDate
            Path            = $path
            CommandLine     = $process.CommandLine
            SHA256          = $hash
            SignatureStatus = $signatureStatus
            Signer          = $signer
            Flags           = $flags
        }
    }

    $results = @($results | Sort-Object -Property @{ Expression = { $_.Flags.Count }; Descending = $true }, Name)
    $flaggedCount = @($results | Where-Object { $_.Flags.Count -gt 0 }).Count
    Write-Verbose "Inventoried $($results.Count) processes; $flaggedCount flagged."

    if ($FlaggedOnly) {
        $results = @($results | Where-Object { $_.Flags.Count -gt 0 })
    }

    if ($OutputPath) {
        $startTimeProperty = @{
            Name       = 'StartTime'
            Expression = { if ($_.StartTime) { $_.StartTime.ToString('o') } }
        }
        $baseProperties = @('Name', 'Id', 'ParentId', 'ParentName', 'Owner', $startTimeProperty,
            'Path', 'CommandLine', 'SHA256', 'SignatureStatus', 'Signer')

        if ([System.IO.Path]::GetExtension($OutputPath) -eq '.json') {
            $rows = @($results | Select-Object -Property ($baseProperties + @('Flags')))
            ConvertTo-Json -InputObject $rows -Depth 3 |
                Set-Content -LiteralPath $OutputPath -Encoding UTF8
        }
        else {
            $flagsProperty = @{ Name = 'Flags'; Expression = { $_.Flags -join ';' } }
            $results |
                Select-Object -Property ($baseProperties + @($flagsProperty)) |
                Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
        }
        Write-Verbose "Report saved to $OutputPath"
    }

    $results
}