#Requires -Version 7.2
<#
.SYNOPSIS
    Read-only NTLM evidence collection and HTML/CSV/JSON reporting.
.DESCRIPTION
    Queries explicitly named Windows computers or all DCs in one domain through
    WinRM, or analyzes exported event XML offline. Collects enhanced NTLM/Security-
    Netlogon, classic NTLM and explicitly identified Security evidence.
    Never enables logging or changes policy.
.PARAMETER ComputerName
    Explicit computers to query. Use localhost for local collection without WinRM.
.PARAMETER AllDomainControllers
    Discover all DCs, including RODCs, in one domain. Requires the ActiveDirectory
    module on the reporting host. Cannot be combined with ComputerName or EventXmlPath.
.PARAMETER Domain
    Domain DNS name for DC discovery. Requires AllDomainControllers.
    If omitted, uses the ActiveDirectory module's default domain context.
.PARAMETER EventXmlPath
    Offline XML files containing an Event root or an Events root with Event children.
.PARAMETER StartTime
    Inclusive observation start, with offset. Live collection requires both
    StartTime and EndTime, or LastHours. Offline default: 24 hours ago.
.PARAMETER EndTime
    Inclusive observation end, with offset. Offline default: now.
.PARAMETER LastHours
    Live observation hours preceding a fixed launch endpoint, shared by all targets.
    Cannot be combined with StartTime or EndTime.
.PARAMETER MaxEventsPerSource
    Optional intentional live cap per computer/provider/channel (1-1000000).
    Default: unlimited. Collection uses bounded pages regardless of this cap.
.PARAMETER Credential
    Optional credential for remote collection and DC discovery when requested.
    Not used for local collection.
.PARAMETER OutputDir
    New local output directory. Existing directories are rejected.
.PARAMETER OpenReport
    Open the HTML report after writing all outputs, including partial reports.
.EXAMPLE
    .\Invoke-NtlmAudit.ps1 -ComputerName workstation01,app01,dc01 -LastHours 1 -OpenReport
.EXAMPLE
    .\Invoke-NtlmAudit.ps1 -AllDomainControllers -LastHours 1 -OpenReport
.EXAMPLE
    .\Invoke-NtlmAudit.ps1 -AllDomainControllers -Domain example.test -LastHours 1 -Credential (Get-Credential)
.EXAMPLE
    .\Invoke-NtlmAudit.ps1 -EventXmlPath .\events.xml -StartTime '2026-11-01T00:00:00Z' -EndTime '2026-11-04T00:00:00Z'
.NOTES
    PowerShell 7.2+ on the reporting host; Windows PowerShell 5.1-compatible
    collection on Windows targets. The ActiveDirectory module is required only
    for AllDomainControllers; explicit targets and offline analysis do not need it.
    Collection/import/normalization errors produce warnings and partial results.
    Direct script invocation sets exit code 1 for these errors, or 0 without them.
    Invalid input, discovery and output failures remain terminating errors.
    Reports contain account, process and network information. Protect the outputs.
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter(Mandatory, ParameterSetName = 'DomainControllers')]
    [switch]$AllDomainControllers,

    [Parameter(ParameterSetName = 'DomainControllers')]
    [ValidateNotNullOrEmpty()]
    [ValidatePattern('\S')]
    [string]$Domain,

    [Parameter(Mandatory, ParameterSetName = 'Xml')]
    [ValidateNotNullOrEmpty()]
    [string[]]$EventXmlPath,

    [datetimeoffset]$StartTime,
    [datetimeoffset]$EndTime,

    [Parameter(ParameterSetName = 'Live')]
    [Parameter(ParameterSetName = 'DomainControllers')]
    [ValidateRange(1, 876000)]
    [int]$LastHours,

    [Parameter(ParameterSetName = 'Live')]
    [Parameter(ParameterSetName = 'DomainControllers')]
    [ValidateRange(1, 1000000)]
    [int]$MaxEventsPerSource = 0,

    [Parameter(ParameterSetName = 'Live')]
    [Parameter(ParameterSetName = 'DomainControllers')]
    [pscredential]$Credential,

    [string]$OutputDir = (Join-Path $PSScriptRoot ('Outputs\NtlmAudit_{0}_{1}' -f
        (Get-Date -Format 'yyyyMMdd_HHmmssfff'), [guid]::NewGuid().ToString('N').Substring(0, 8))),

    [switch]$OpenReport
)

function Get-NtlmReason {
    param([AllowNull()][string]$Id)

    $reasons = @{
        '0' = @('Unknown reason', 'Correlate the process, target and authentication evidence.')
        '1' = @('NTLM called directly', 'Review supported authentication APIs/configuration with the application owner.')
        '2' = @('Local account', 'Confirm the identity design; do not assume domain Kerberos is a replacement.')
        '3' = @('Reserved', 'Preserve the value; no cause is assigned.')
        '4' = @('Cloud account', 'Identify the identity/application flow and its supported authentication methods.')
        '5' = @('Missing target name', 'Inspect the target name supplied by the calling application.')
        '6' = @('Target not resolved by Kerberos or other protocols', 'Investigate service naming, DNS, SPNs and connectivity.')
        '7' = @('Target contains an IP address', 'Test a supported DNS/service name and correct SPN.')
        '8' = @('Duplicate target in Active Directory', 'Identify the legitimate name/SPN owner before correcting duplicates.')
        '9' = @('No line of sight to a domain controller', 'Verify DNS, routing, firewall rules and DC reachability.')
        '10' = @('Loopback', 'Qualify the local application flow separately.')
        '11' = @('Null session', 'Separate anonymous activity from credential-bearing authentication.')
    }
    if ($null -ne $Id -and $reasons.ContainsKey($Id)) {
        return [pscustomobject]@{ Description = $reasons[$Id][0]; Investigation = $reasons[$Id][1] }
    }
    [pscustomobject]@{
        Description = 'Not established'
        Investigation = 'Correlate the available evidence; no client selection reason has been established.'
    }
}

function Read-NtlmXml {
    param([Parameter(Mandatory)][string]$Text)

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $inputReader = [System.IO.StringReader]::new($Text)
    $reader = [System.Xml.XmlReader]::Create($inputReader, $settings)
    try {
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        return ,$document
    }
    finally {
        $reader.Dispose()
        $inputReader.Dispose()
    }
}

function Test-NtlmAnonymousContext {
    param([string]$AccountName, [string]$TargetUserSid, [string]$ReasonId)

    $TargetUserSid -eq 'S-1-5-7' -or $AccountName -eq 'ANONYMOUS LOGON' -or $ReasonId -eq '11'
}

function Convert-NtlmAuditEvent {
    param([Parameter(Mandatory)][string]$Xml)

    $document = Read-NtlmXml -Text $Xml
    $event = $document.DocumentElement
    if ($event.LocalName -ne 'Event') { throw 'Expected an Event XML root.' }
    $system = $event.SelectSingleNode("*[local-name()='System']")
    if ($null -eq $system) { throw 'Event XML has no System element.' }
    $providerNode = $system.SelectSingleNode("*[local-name()='Provider']")
    $idNode = $system.SelectSingleNode("*[local-name()='EventID']")
    $timeNode = $system.SelectSingleNode("*[local-name()='TimeCreated']")
    $computerNode = $system.SelectSingleNode("*[local-name()='Computer']")
    $channelNode = $system.SelectSingleNode("*[local-name()='Channel']")
    $recordNode = $system.SelectSingleNode("*[local-name()='EventRecordID']")
    if ($null -eq $providerNode -or $null -eq $idNode -or $null -eq $timeNode -or
        $null -eq $computerNode -or $null -eq $channelNode -or $null -eq $recordNode) {
        throw 'Event XML is missing required provenance fields.'
    }
    $provider = $providerNode.GetAttribute('Name')
    $id = [int]$idNode.InnerText
    $channel = $channelNode.InnerText
    $sourceComputer = $computerNode.InnerText
    if ([string]::IsNullOrWhiteSpace($sourceComputer)) { throw 'Event Computer is empty.' }
    $time = [datetimeoffset]::Parse($timeNode.GetAttribute('SystemTime'), [cultureinfo]::InvariantCulture)
    $recordId = [long]$recordNode.InnerText
    $versionNode = $system.SelectSingleNode("*[local-name()='Version']")
    $version = if ($null -eq $versionNode) { 0 } else { [int]$versionNode.InnerText }
    $levelNode = $system.SelectSingleNode("*[local-name()='Level']")
    $level = if ($null -eq $levelNode) { $null } else { $levelNode.InnerText }

    $enhancedClient = $provider -eq 'Microsoft-Windows-NTLM' -and $id -in 4020,4021
    $enhancedServer = $provider -eq 'Microsoft-Windows-NTLM' -and $id -in 4022,4023
    $enhancedDc = $provider -eq 'Microsoft-Windows-Security-Netlogon' -and $id -in 4030,4031,4032,4033
    $classic = ($provider -eq 'Microsoft-Windows-NTLM' -and $id -in 8001,8002,8003) -or
        ($provider -eq 'Microsoft-Windows-Security-Netlogon' -and $id -eq 8004)
    $security = $provider -eq 'Microsoft-Windows-Security-Auditing' -and $id -in 4624,4625,4776
    if (-not ($enhancedClient -or $enhancedServer -or $enhancedDc -or $classic -or $security)) { return }
    if (($security -and $channel -ne 'Security') -or
        (-not $security -and $channel -ne 'Microsoft-Windows-NTLM/Operational')) {
        throw "Unexpected channel '$channel' for $provider/$id."
    }

    $fields = [ordered]@{}
    $index = 0
    foreach ($node in $event.SelectNodes("*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        if ([string]::IsNullOrWhiteSpace($name)) { $name = "#Unnamed$index" }
        if ($fields.Contains($name)) { throw "Duplicate XML data field '$name'." }
        $fields[$name] = $node.InnerText
        $index++
    }
    if ($security -and $id -in 4624,4625 -and $fields['AuthenticationPackageName'] -ne 'NTLM') { return }

    $point = 'ResourceServer'
    $family = 'Classic'
    $accountName = $null
    $accountDomain = $null
    $client = $null
    $clientIp = $null
    $target = $null
    $targetDomain = $null
    $targetIp = $null
    $targetService = $null
    $localProcess = $fields['ProcessName']
    $processId = $null
    $rawVersion = $null
    $reasonId = $null
    $status = $null
    $result = 'Not established'
    $warnings = [System.Collections.Generic.List[string]]::new()

    if ($enhancedClient -or $enhancedServer) {
        $family = 'Enhanced'
        $accountName = $fields['Username']
        $accountDomain = $fields['DomainName']
        $target = $fields['TargetMachine']
        $targetDomain = $fields['TargetDomain']
        $rawVersion = $fields['NtlmVersion']
        $processId = $fields['ProcessPID']
        if ($enhancedClient) {
            $point = 'Client'
            $client = $fields['Hostname']
            $targetIp = $fields['TargetIP']
            $targetService = $fields['TargetService']
            $reasonId = $fields['NtlmUsageId']
            $result = 'Attempt'
        }
        else {
            $client = $fields['RemoteClientMachine']
            $clientIp = $fields['ClientIP']
            $status = $fields['Status']
        }
    }
    elseif ($enhancedDc) {
        $family = 'Enhanced'
        $point = 'DomainController'
        $accountName = $fields['AccountName']
        $accountDomain = $fields['AccountDomain']
        $client = $fields['AccountMachine']
        $target = $fields['ServerName']
        $targetDomain = $fields['ServerDomain']
        $targetIp = $fields['ServerIP']
        $rawVersion = $fields['NtlmVersion']
        $status = $fields['Status']
    }
    elseif ($security) {
        $family = 'Security'
        if ($id -eq 4776) {
            $point = 'CredentialAuthority'
            $accountName = $fields['TargetUserName']
            $client = $fields['Workstation']
            $localProcess = $null
            $status = $fields['Status']
        }
        else {
            $accountName = $fields['TargetUserName']
            $accountDomain = $fields['TargetDomainName']
            $client = $fields['WorkstationName']
            $clientIp = $fields['IpAddress']
            $target = $sourceComputer
            $rawVersion = $fields['LmPackageName']
            $processId = $fields['ProcessId']
            if ($id -eq 4624) { $result = 'LogonSuccess' }
            else { $result = 'LogonFailure'; $status = $fields['Status'] }
        }
    }
    else {
        $processId = $fields['CallerPID']
        if ($id -eq 8001) {
            $point = 'Client'
            $accountName = $fields['UserName']
            $accountDomain = $fields['DomainName']
            $client = $sourceComputer
            $targetService = $fields['TargetName']
        }
        elseif ($id -eq 8002) {
            $accountName = $fields['ClientUserName']
            $accountDomain = $fields['ClientDomainName']
        }
        elseif ($id -eq 8003) {
            $accountName = $fields['UserName']
            $accountDomain = $fields['DomainName']
            $client = $fields['Workstation']
            $target = $sourceComputer
        }
        else {
            $point = 'DomainController'
            $accountName = $fields['UserName']
            $accountDomain = $fields['DomainName']
            $client = $fields['WorkstationName']
        }
    }

    if ($null -ne $status -and $result -eq 'Not established') {
        $statusText = ([string]$status).Trim()
        $code = [uint32]0
        $parsed = if ($statusText -match '^0x[0-9a-fA-F]+$') {
            [uint32]::TryParse($statusText.Substring(2), [Globalization.NumberStyles]::HexNumber,
                [cultureinfo]::InvariantCulture, [ref]$code)
        }
        else { [uint32]::TryParse($statusText, [ref]$code) }
        if ($parsed) {
            $result = if ($code -eq 0) { 'ProcessingSuccess' } else { 'ProcessingFailure' }
        }
        else { $warnings.Add('Unrecognized status code; raw value retained.') }
    }
    $ntlmVersion = 'Unknown'
    if ($null -ne $rawVersion) {
        switch -Regex (([string]$rawVersion) -replace '\s', '') {
            '^NTLMV1$' { $ntlmVersion = 'NTLMv1'; break }
            '^NTLMV2$' { $ntlmVersion = 'NTLMv2'; break }
            '^LM$' { $ntlmVersion = 'LM'; break }
        }
    }
    if (Test-NtlmAnonymousContext -AccountName $accountName -TargetUserSid $fields['TargetUserSid'] -ReasonId $reasonId) {
        $ntlmVersion = if ($ntlmVersion -eq 'NTLMv1') { 'NTLMv1Anonymous' } else { 'Unknown' }
        $warnings.Add('Anonymous/null-session evidence is not proof of a credential-bearing NTLMv1 exchange.')
    }
    if ($family -eq 'Enhanced' -and $version -ne 0) {
        $warnings.Add('Enhanced event version is not a verified v0 schema; inspect raw XML.')
    }
    $reason = Get-NtlmReason -Id $reasonId
    $key = @($sourceComputer, $provider, $channel, $recordId, $id, $version, $time.UtcDateTime.ToString('o'))
    $hashBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $key -Compress))
    $evidenceId = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($hashBytes))
    [pscustomobject][ordered]@{
        EvidenceId = $evidenceId
        TimeUtc = $time.UtcDateTime.ToString('o')
        SourceComputer = $sourceComputer
        Provider = $provider
        Channel = $channel
        EventId = $id
        EventVersion = $version
        RecordId = $recordId
        Level = $level
        EventFamily = $family
        ObservationPoint = $point
        AccountDomain = $accountDomain
        AccountName = $accountName
        ClientName = $client
        ClientIP = $clientIp
        TargetName = $target
        TargetDomain = $targetDomain
        TargetIP = $targetIp
        TargetService = $targetService
        InitiatingProcess = $(if ($point -eq 'Client') { $localProcess } else { $null })
        LocalProcess = $localProcess
        ProcessId = $processId
        NtlmVersion = $ntlmVersion
        RawNtlmVersion = $rawVersion
        ReasonId = $reasonId
        ReasonDescription = $reason.Description
        RawReason = $fields['NtlmUsageReason']
        Investigation = $reason.Investigation
        AuthenticationResult = $result
        RawStatus = $status
        RawStatusMessage = $fields['StatusMsg']
        ChannelBindingStatus = $fields['ChannelBindingStatus']
        MicStatus = $fields['Mic Status']
        SessionKeyStatus = $fields['SessionKeyStatus']
        NegotiatedFlags = $fields['NegotiatedFlags']
        ServiceBinding = $fields['ServiceBinding']
        AvFlags = $(if ($fields.Contains('AvFlags')) { $fields['AvFlags'] } else { $fields['AvlFlags'] })
        AvFlagsText = $(if ($fields.Contains('AvFlagsStr')) { $fields['AvFlagsStr'] } else { $fields['AvlFlagsStr'] })
        ForwarderName = $fields['ForwarderName']
        ForwarderDomain = $fields['ForwarderDomain']
        ForwarderIP = $fields['ForwarderIP']
        ParsingWarnings = @($warnings.ToArray())
        RawFields = $fields
        RawXml = $event.OuterXml
    }
}

function Get-NtlmSourceData {
    param([datetime]$StartUtc, [datetime]$EndUtc, [int]$Limit = 0,
        [ValidateRange(1, 10000)][int]$BatchSize = 1000)

    # This function is also the WinRM payload and must remain Windows PowerShell 5.1 compatible.
    $metadataErrors = New-Object 'System.Collections.Generic.List[string]'
    $osName = $null
    $build = $null
    $domainRole = $null
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $osName = $os.Caption
        $build = $os.BuildNumber
        $domainRole = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole
    }
    catch { $metadataErrors.Add("OS/role metadata: $($_.Exception.Message)") }

    $profiles = @(
        @{ Log = 'Microsoft-Windows-NTLM/Operational'; Provider = 'Microsoft-Windows-NTLM'; Ids = @(4020,4021,4022,4023,8001,8002,8003) },
        @{ Log = 'Microsoft-Windows-NTLM/Operational'; Provider = 'Microsoft-Windows-Security-Netlogon'; Ids = @(4030,4031,4032,4033,8004) },
        @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = @(4624,4625,4776) }
    )
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $xmlEvents = New-Object 'System.Collections.Generic.List[string]'
    foreach ($profile in $profiles) {
        $row = [ordered]@{
            Computer = $env:COMPUTERNAME
            OS = $osName
            Build = $build
            DomainRole = $domainRole
            Channel = $profile.Log
            Provider = $profile.Provider
            Status = 'Error'
            RequestedStartUtc = $StartUtc.ToUniversalTime().ToString('o')
            RequestedEndUtc = $EndUtc.ToUniversalTime().ToString('o')
            Enabled = $null
            MaximumSizeInBytes = $null
            LogMode = $null
            OldestAvailableUtc = $null
            RetentionUnproven = $false
            Truncated = $false
            Collected = 0
            SupportedIds = @()
            UnsupportedIds = @()
            Templates = @()
            AuditPolicyCoverage = 'NotVerified'
            Error = $null
        }
        try {
            $log = Get-WinEvent -ListLog $profile.Log -ErrorAction Stop
            $row.Enabled = $log.IsEnabled
            $row.MaximumSizeInBytes = $log.MaximumSizeInBytes
            $row.LogMode = [string]$log.LogMode
            if (-not $log.IsEnabled) {
                $row.Status = 'Disabled'
                $rows.Add([pscustomobject]$row)
                continue
            }
            $provider = Get-WinEvent -ListProvider $profile.Provider -ErrorAction Stop
            $definitions = @($provider.Events | Where-Object { $_.Id -in $profile.Ids })
            $row.SupportedIds = @($definitions | ForEach-Object { [int]$_.Id } | Sort-Object -Unique)
            $row.UnsupportedIds = @($profile.Ids | Where-Object { $_ -notin $row.SupportedIds })
            $row.Templates = @($definitions | ForEach-Object {
                [pscustomobject]@{ Id = $_.Id; Version = $_.Version; Template = $_.Template }
            })
            if ($row.SupportedIds.Count -eq 0) {
                $row.Status = 'Unsupported'
                $rows.Add([pscustomobject]$row)
                continue
            }
            if ($log.RecordCount -gt 0) {
                $oldest = Get-WinEvent -LogName $profile.Log -Oldest -MaxEvents 1 -ErrorAction Stop
                $row.OldestAvailableUtc = $oldest.TimeCreated.ToUniversalTime().ToString('o')
                $row.RetentionUnproven = $oldest.TimeCreated.ToUniversalTime() -gt $StartUtc.ToUniversalTime()
            }
            $start = $StartUtc.ToUniversalTime().ToString('o')
            $end = $EndUtc.ToUniversalTime().ToString('o')
            $idPredicate = ($row.SupportedIds | ForEach-Object { "EventID=$_" }) -join ' or '
            $selection = "*[System[Provider[@Name='$($profile.Provider)'] and ($idPredicate) and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']]]"
            if ($profile.Log -eq 'Security') {
                $selection += " and (*[System[EventID=4776]] or *[EventData[Data[@Name='AuthenticationPackageName']='NTLM']])"
            }
            $cursor = $null
            while ($true) {
                # Record IDs, not timestamps: equal timestamps can span any number of pages.
                $pageSelection = $selection
                if ($null -ne $cursor) { $pageSelection += " and *[System[EventRecordID < $cursor]]" }
                $escaped = [System.Security.SecurityElement]::Escape($pageSelection)
                $query = "<QueryList><Query Id='0' Path='$($profile.Log)'><Select Path='$($profile.Log)'>$escaped</Select></Query></QueryList>"
                $pageSize = $BatchSize
                if ($Limit -gt 0) { $pageSize = [Math]::Min($BatchSize, $Limit - $row.Collected + 1) }
                $found = New-Object 'System.Collections.Generic.List[object]'
                $pageError = $null
                try {
                    Get-WinEvent -FilterXml $query -MaxEvents $pageSize -ErrorAction Stop |
                        ForEach-Object { $found.Add($_) }
                }
                catch {
                    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $pageError = $_ }
                }
                try {
                    foreach ($record in $found) {
                        $recordId = [long]$record.RecordId
                        if ($recordId -le 0 -or ($null -ne $cursor -and $recordId -ge $cursor)) {
                            throw 'Event record cursor did not decrease; collection cannot safely continue.'
                        }
                        if ($Limit -gt 0 -and $row.Collected -ge $Limit) {
                            $row.Truncated = $true
                            break
                        }
                        $xmlEvents.Add($record.ToXml())
                        $row.Collected++
                        $cursor = $recordId
                    }
                }
                finally {
                    foreach ($record in $found) {
                        if ($record -is [System.IDisposable]) { $record.Dispose() }
                    }
                }
                if ($null -ne $pageError) { throw $pageError }
                if ($row.Truncated -or $found.Count -lt $pageSize) { break }
            }
            $row.Status = if ($row.Collected -eq 0) { 'NoEvents' } else { 'Collected' }
        }
        catch {
            $row.Status = if ($_.FullyQualifiedErrorId -like 'NoMatchingProvidersFound*' -or
                $_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { 'Unsupported' } else { 'Error' }
            if ($row.Status -eq 'Unsupported') { $row.UnsupportedIds = @($profile.Ids) }
            $row.Error = $_.Exception.Message
        }
        $rows.Add([pscustomobject]$row)
    }
    [pscustomobject]@{
        Coverage = @($rows.ToArray())
        Events = @($xmlEvents.ToArray())
        MetadataErrors = @($metadataErrors.ToArray())
    }
}

function Get-NtlmDependency {
    param([AllowEmptyCollection()][object[]]$Events)

    $groups = @{}
    foreach ($event in $Events) {
        $key = ConvertTo-Json -InputObject @($event.ObservationPoint, $event.SourceComputer,
            $event.ClientName, $event.ClientIP, $event.AccountDomain, $event.AccountName,
            $event.TargetName, $event.TargetDomain, $event.TargetIP, $event.TargetService,
            $event.InitiatingProcess, $event.LocalProcess, $event.ServiceBinding, $event.ReasonId) -Compress
        if (-not $groups.ContainsKey($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
        $groups[$key].Add($event)
    }
    foreach ($key in ($groups.Keys | Sort-Object)) {
        $items = @($groups[$key].ToArray() | Sort-Object TimeUtc)
        $first = $items[0]
        [pscustomobject][ordered]@{
            ObservationPoint = $first.ObservationPoint
            SourceComputer = $first.SourceComputer
            ClientName = $first.ClientName
            ClientIP = $first.ClientIP
            AccountDomain = $first.AccountDomain
            AccountName = $first.AccountName
            TargetName = $first.TargetName
            TargetDomain = $first.TargetDomain
            TargetIP = $first.TargetIP
            TargetService = $first.TargetService
            InitiatingProcess = $first.InitiatingProcess
            LocalProcess = $first.LocalProcess
            ServiceBinding = $first.ServiceBinding
            ReasonId = $first.ReasonId
            ReasonDescription = $first.ReasonDescription
            Versions = (@($items.NtlmVersion | Sort-Object -Unique) -join ', ')
            ObservationCount = $items.Count
            FirstObservedUtc = $first.TimeUtc
            LastObservedUtc = $items[-1].TimeUtc
            Owner = 'Unassigned'
            Investigation = $first.Investigation
            EvidenceIds = @($items.EvidenceId)
        }
    }
}

function Get-NtlmAccountInvestigation {
    param([AllowEmptyCollection()][object[]]$Events)

    $groups = @{}
    $anonymousRecords = 0
    $unattributedRecords = 0
    $endpoints = @(
        @{ Name = 'Origins'; Fields = @('ClientName','ClientIP'); Missing = 'MissingOriginRecords' }
        @{ Name = 'Destinations'; Fields = @('TargetService','TargetName','TargetIP'); Missing = 'MissingDestinationRecords' }
    )
    foreach ($event in $Events) {
        if ($event.NtlmVersion -eq 'NTLMv1Anonymous' -or
            (Test-NtlmAnonymousContext -AccountName $event.AccountName -TargetUserSid $event.RawFields.TargetUserSid -ReasonId $event.ReasonId)) {
            $anonymousRecords++
            continue
        }
        if ([string]::IsNullOrWhiteSpace($event.AccountName) -or $event.AccountName -eq '-') {
            $unattributedRecords++
            continue
        }
        $domain = if (-not [string]::IsNullOrWhiteSpace($event.AccountDomain) -and $event.AccountDomain -notin '-','N/A','NULL') {
            $event.AccountDomain
        } else { $null }
        $unqualifiedLogComputer = if ($null -eq $domain) { $event.SourceComputer } else { $null }
        $key = ConvertTo-Json -InputObject @($domain, $event.AccountName, $unqualifiedLogComputer) -Compress
        if (-not $groups.ContainsKey($key)) {
            $groups[$key] = [pscustomobject]@{
                AccountName = $event.AccountName; AccountDomain = $domain
                UnqualifiedLogComputer = $unqualifiedLogComputer; Observations = [long]0
                VersionCounts = @{ LM = [long]0; NTLMv1 = [long]0; NTLMv2 = [long]0; Unknown = [long]0 }
                Origins = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                Destinations = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                MissingOriginRecords = [long]0; MissingDestinationRecords = [long]0
            }
        }
        $group = $groups[$key]
        $group.Observations++
        $version = if ($event.NtlmVersion -in 'LM','NTLMv1','NTLMv2') { $event.NtlmVersion } else { 'Unknown' }
        $group.VersionCounts[$version]++
        foreach ($endpoint in $endpoints) {
            $value = $null
            foreach ($field in $endpoint.Fields) {
                $candidate = [string]$event.$field
                if (-not [string]::IsNullOrWhiteSpace($candidate) -and $candidate -notin '-','N/A','Not Found','NULL') {
                    $value = $candidate
                    break
                }
            }
            if ($null -eq $value) { $group.($endpoint.Missing)++ }
            else { [void]$group.($endpoint.Name).Add($value) }
        }
    }
    $accounts = @(
        foreach ($group in $groups.Values) {
            $counts = $group.VersionCounts
            if ($counts.LM -gt 0 -or $counts.NTLMv1 -gt 0) {
                $rank = 1
                $reason = 'Explicit LM / NTLMv1 evidence outside anonymous context.'
                $nextCheck = 'Identify the application and outcome; test a supported replacement before restrictions.'
            }
            elseif ($counts.Unknown -gt 0) {
                $rank = 2
                $reason = 'Version evidence incomplete; not proof of NTLMv1.'
                $nextCheck = 'Identify the application and collect version-bearing client/server evidence for the same flow.'
            }
            else {
                $rank = 3
                $reason = 'NTLMv2 observed; an NTLM dependency remains.'
                $nextCheck = 'Check the application and service/SPNs; test Kerberos or another supported method.'
            }
            if ($null -eq $group.AccountDomain) { $nextCheck += ' Confirm the account domain.' }
            if ($group.Origins.Count -eq 0) { $nextCheck += ' Find the initiating endpoint.' }
            if ($group.Destinations.Count -eq 0) { $nextCheck += ' Find the resource; do not substitute the validating DC.' }
            $versionEvidence = foreach ($version in 'LM','NTLMv1','NTLMv2','Unknown') {
                if ($counts[$version] -gt 0) {
                    $label = if ($version -eq 'Unknown') { 'Version not established' } else { $version }
                    '{0}: {1}' -f $label, $counts[$version]
                }
            }
            [pscustomobject]@{
                ReviewRank = $rank; AccountName = $group.AccountName; AccountDomain = $group.AccountDomain
                UnqualifiedLogComputer = $group.UnqualifiedLogComputer
                Observations = $group.Observations; LmRecords = $counts.LM; NtlmV1Records = $counts.NTLMv1
                NtlmV2Records = $counts.NTLMv2; UnknownVersionRecords = $counts.Unknown
                AccountVersions = $versionEvidence -join '; '
                Origins = @($group.Origins | Sort-Object); Destinations = @($group.Destinations | Sort-Object)
                MissingOriginRecords = $group.MissingOriginRecords; MissingDestinationRecords = $group.MissingDestinationRecords
                ReviewReason = $reason; NextCheck = $nextCheck
            }
        }
    )
    [pscustomobject]@{
        Accounts = @($accounts | Sort-Object ReviewRank,AccountDomain,AccountName,UnqualifiedLogComputer)
        AnonymousRecords = $anonymousRecords; UnattributedRecords = $unattributedRecords
    }
}

function Export-NtlmCsv {
    param(
        [AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string[]]$Columns,
        [Parameter(Mandatory)][string]$Path
    )

    $safeRows = @(
        foreach ($row in $Rows) {
            $safe = [ordered]@{}
            foreach ($column in $Columns) {
                $value = $row.$column
                if ($value -is [array]) { $value = $value -join '; ' }
                if ($value -is [string] -and $value -match '^[\s]*[=+@-]') { $value = "'" + $value }
                $safe[$column] = $value
            }
            [pscustomobject]$safe
        }
    )
    if ($safeRows.Count -gt 0) {
        $safeRows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8BOM -ErrorAction Stop
    }
    else {
        $empty = [ordered]@{}
        foreach ($column in $Columns) { $empty[$column] = $null }
        $header = ([pscustomobject]$empty | ConvertTo-Csv -NoTypeInformation)[0]
        Set-Content -LiteralPath $Path -Value $header -Encoding utf8BOM -ErrorAction Stop
    }
}

function Get-NtlmVersionOrder {
    param([string]$Versions)

    $order = @('LM','NTLMv1','NTLMv1Anonymous','NTLMv2')
    for ($index = 0; $index -lt $order.Count; $index++) {
        if ($Versions -match ('\b' + $order[$index] + '\b')) { return $index }
    }
    4
}

function ConvertTo-NtlmHtmlTable {
    param(
        [AllowEmptyCollection()][object[]]$Rows,
        [string[]]$Columns,
        [ValidatePattern('^[a-z][a-z0-9-]*$')][string]$Id,
        [switch]$Deferred,
        [string[]]$RowDetailColumns = @(),
        [switch]$Paginated,
        [hashtable]$SortKeys = @{},
        [string[]]$SearchColumns = @()
    )

    if ($Deferred -and -not $Id) { throw 'Deferred HTML tables require an ID.' }
    if ($Deferred -and $RowDetailColumns.Count -gt 0) { throw 'Inline row details cannot be combined with deferred tables.' }
    if ($Paginated -and (-not $Id -or $Deferred)) { throw 'Paginated tables require an ID and cannot be deferred.' }
    $count = @($Rows).Count
    if ($count -eq 0) { return '<p class="empty-state">No rows to display in the collected evidence.</p>' }
    $limit = if ($Paginated) { 50 } else { 500 }
    $shown = [math]::Min($count, $limit)
    $labels = @{
        TimeUtc = 'Recorded at (UTC)'; NtlmVersion = 'NTLM version'; Versions = 'NTLM versions'
        Version = 'NTLM version'; ObservationCount = 'Event records in group'; ObservationPoint = 'Evidence type'
        Observations = 'Event records'; SourceComputer = 'Log computer'; Computer = 'Computer checked'
        ClientName = 'Initiating computer'; TargetName = 'Target server'; AccountName = 'Account used'
        InitiatingProcess = 'App starting the connection'; LocalProcess = 'Process on log computer'
        Provider = 'Windows event provider'; Channel = 'Windows log'; Status = 'Collection result'; OS = 'Windows version'
        AuthenticationResult = 'Reported outcome'; Result = 'Reported outcome'
        Description = 'Reason reported'; Investigation = 'Suggested next check'
        Enabled = 'Log enabled'; Truncated = 'Event limit reached'
        EventId = 'Event ID'; RecordId = 'Record ID'; ReasonId = 'Reason ID'
        OldestAvailableUtc = 'Oldest retained (UTC)'; FirstObservedUtc = 'First observed (UTC)'
        LastObservedUtc = 'Last observed (UTC)'; RequestedStartUtc = 'Requested start (UTC)'
        RequestedEndUtc = 'Requested end (UTC)'; RetentionUnproven = 'Retention uncertain'
        Collected = 'Matching events read'; EvidenceId = 'Evidence ID'; EvidenceIds = 'Evidence IDs'
        CollectionState = 'Collection state'; CollectionSummary = 'Limits / notes'
        SecuritySpan = 'Security span (hh:mm:ss)'; NetlogonSpan = 'Netlogon span (hh:mm:ss)'
        Stage = 'Authentication stage'; Outcome = 'Recorded outcome'
        Caller = 'Initiating computer / IP'; QualifiedAccount = 'Account used'
        Destination = 'Target server / service'; GroupNumber = 'Group'; EvidenceCount = 'Referenced records'
        RecordingComputer = 'Event recorded on'
        AccountVersions = 'Version evidence (records)'; OriginSummary = 'Origins recorded'
        DestinationSummary = 'Destinations recorded'; ReviewRank = 'Why investigate?'; NextCheck = 'Next check'
    }
    $collectionLabels = @{
        Collected = 'Events read'; NoEvents = 'No matching events'; Disabled = 'Log disabled'
        Unsupported = 'Not supported here'; Error = 'Could not collect'; ImportedEvidenceOnly = 'Imported XML only'
    }
    $roleLabels = @{
        Client = 'Client / initiator'; ResourceServer = 'Server / receiver'
        DomainController = 'Domain validation - NTLM/Operational'; CredentialAuthority = 'Credential validation - Security 4776'
    }
    $outcomeLabels = @{
        Attempt = 'NTLM attempt recorded'; LogonSuccess = 'Windows logon succeeded'; LogonFailure = 'Windows logon failed'
        ProcessingSuccess = 'NTLM processing succeeded'; ProcessingFailure = 'NTLM processing failed'
        'Not established' = 'Outcome not established'
    }
    $reviewLabels = @{ '1' = 'Explicit LM/NTLMv1'; '2' = 'Establish version'; '3' = 'NTLMv2 migration' }
    $html = [Text.StringBuilder]::new()
    $deferredRows = [System.Collections.Generic.List[object]]::new()
    $pageRows = [System.Collections.Generic.List[object]]::new()
    if ($Id) {
        $placeholder = if ($Paginated) { 'Search all rows...' } else { 'Search displayed rows...' }
        [void]$html.Append(@"
<div class="table-tools" hidden><label for="$Id-filter">Filter rows
<input id="$Id-filter" type="search" data-table="$Id" placeholder="$placeholder" autocomplete="off"></label>
<span class="table-count" id="$Id-count" role="status">$shown displayed / $count total</span></div>
"@)
    }
    [void]$html.Append('<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable audit data"><table')
    if ($Id) { [void]$html.Append(' id="' + $Id + '"') }
    if ($Deferred) { [void]$html.Append(' data-deferred="' + $Id + '-data"') }
    if ($Paginated) { [void]$html.Append(' data-paginated="' + $Id + '-data"') }
    [void]$html.Append('><thead><tr>')
    foreach ($column in $Columns) {
        $label = if ($labels.ContainsKey($column)) { $labels[$column] } else { $column -creplace '([a-z0-9])([A-Z])', '$1 $2' }
        if ($Paginated) {
            [void]$html.Append('<th scope="col" aria-sort="none"><button class="sort-button" type="button" disabled title="Sort ascending or descending">' + [Net.WebUtility]::HtmlEncode($label) + '</button></th>')
        } else {
            [void]$html.Append('<th scope="col">' + [Net.WebUtility]::HtmlEncode($label) + '</th>')
        }
    }
    if ($RowDetailColumns.Count -gt 0) { [void]$html.Append('<th scope="col">Details</th>') }
    [void]$html.Append('</tr></thead><tbody>')
    $rowsToProcess = if ($Paginated) { $Rows } else { $Rows | Select-Object -First $limit }
    $rowIndex = 0
    foreach ($row in $rowsToProcess) {
        $renderRow = -not $Deferred -and $rowIndex -lt $limit
        $cells = [System.Collections.Generic.List[object]]::new()
        $sortValues = [System.Collections.Generic.List[object]]::new()
        $detailValues = [System.Collections.Generic.List[object]]::new()
        if ($renderRow) { [void]$html.Append('<tr>') }
        foreach ($column in $Columns) {
            $value = $row.$column
            if ($value -is [array]) { $value = $value -join '; ' }
            if ($column -match 'Utc$' -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
                $value = ([datetimeoffset]$value).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')
            }
            $rawValue = [string]$value
            $displayValue = $rawValue
            if ($column -eq 'Status' -and $collectionLabels.ContainsKey($rawValue)) { $displayValue = $collectionLabels[$rawValue] }
            elseif ($column -eq 'ObservationPoint' -and $roleLabels.ContainsKey($rawValue)) { $displayValue = $roleLabels[$rawValue] }
            elseif ($column -eq 'ReviewRank' -and $reviewLabels.ContainsKey($rawValue)) { $displayValue = $reviewLabels[$rawValue] }
            elseif ($column -in 'AuthenticationResult','Result' -and $outcomeLabels.ContainsKey($rawValue)) { $displayValue = $outcomeLabels[$rawValue] }
            elseif ($column -in 'NtlmVersion','Versions','Version' -and $rawValue -eq 'Unknown') { $displayValue = 'Version not established' }
            elseif ($column -in 'NtlmVersion','Versions','Version') { $displayValue = $rawValue -replace '\bNTLMv1Anonymous\b', 'NTLMv1 label - anonymous context' }
            elseif ($value -is [bool]) {
                if ($column -eq 'RetentionUnproven') { $displayValue = if ($value) { 'Yes - history may be incomplete' } else { 'No retention gap flagged' } }
                elseif ($column -eq 'Truncated') { $displayValue = if ($value) { 'Yes - results were capped' } else { 'No cap flagged' } }
                elseif ($column -eq 'Enabled') { $displayValue = if ($value) { 'Enabled' } else { 'Disabled' } }
            }
            $cell = $displayValue
            if ([string]::IsNullOrWhiteSpace([string]$value)) { $cell = $null }
            elseif ($column -in 'Status','NtlmVersion','Versions','Version','AuthenticationResult','ObservationPoint','RetentionUnproven','Truncated','Enabled','ReviewRank') {
                $tone = switch ([string]$value) {
                    { $column -eq 'ReviewRank' -and $_ -eq '1' } { 'danger'; break }
                    { $column -eq 'ReviewRank' -and $_ -eq '2' } { 'warning'; break }
                    { $_ -in 'NTLMv1','Error','LogonFailure','ProcessingFailure' } { 'danger'; break }
                    { $_ -in 'NTLMv1Anonymous','Unknown','Partial','Disabled','Unsupported','ImportedEvidenceOnly' } { 'warning'; break }
                    'True' { if ($column -in 'RetentionUnproven','Truncated') { 'warning' } else { 'info' }; break }
                    default { 'info' }
                }
                $cell = [ordered]@{ text = $displayValue; raw = $rawValue; tone = $tone }
            }
            if ($Deferred -or $Paginated) { $cells.Add($cell) }
            if ($Paginated) {
                $sortValue = if ($SortKeys.ContainsKey($column)) { $row.($SortKeys[$column]) }
                    elseif ($value -is [string]) { $displayValue } else { $value }
                if ($sortValue -is [array]) { $sortValue = $sortValue -join '; ' }
                if ($sortValue -is [string] -and [string]::IsNullOrWhiteSpace($sortValue)) { $sortValue = $null }
                $sortValues.Add($sortValue)
            }
            if ($renderRow) {
                $encoded = if ($null -eq $cell) { '<span class="missing">Not recorded</span>' }
                elseif ($cell -is [System.Collections.IDictionary]) {
                    '<span class="badge ' + $cell.tone + '" data-raw="' + [Net.WebUtility]::HtmlEncode($cell.raw) + '" title="Export value: ' + [Net.WebUtility]::HtmlEncode($cell.raw) + '">' + [Net.WebUtility]::HtmlEncode($cell.text) + '</span>'
                } else { [Net.WebUtility]::HtmlEncode($cell) }
                [void]$html.Append('<td><span class="cell-value">' + $encoded + '</span></td>')
            }
        }
        if ($RowDetailColumns.Count -gt 0) {
            $detailLabel = if ($null -ne $row.GroupNumber) { 'Details for group ' + $row.GroupNumber } else { 'Details for this row' }
            if ($renderRow) { [void]$html.Append('<td><details class="row-details"><summary aria-label="' + [Net.WebUtility]::HtmlEncode($detailLabel) + '">Details</summary><dl class="row-facts" tabindex="0">') }
            foreach ($detailColumn in $RowDetailColumns) {
                $label = if ($labels.ContainsKey($detailColumn)) { $labels[$detailColumn] } else { $detailColumn -creplace '([a-z0-9])([A-Z])', '$1 $2' }
                $detailValue = $row.$detailColumn
                if ($detailValue -is [array]) { $detailValue = $detailValue -join '; ' }
                if ($detailColumn -match 'Utc$' -and -not [string]::IsNullOrWhiteSpace([string]$detailValue)) {
                    $detailValue = ([datetimeoffset]$detailValue).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')
                }
                if ([string]::IsNullOrWhiteSpace([string]$detailValue)) { $detailValue = $null }
                if ($Paginated) { $detailValues.Add($detailValue) }
                if ($renderRow) {
                    $encoded = if ($null -eq $detailValue) { '<span class="missing">Not recorded</span>' }
                        else { [Net.WebUtility]::HtmlEncode([string]$detailValue) }
                    [void]$html.Append('<div><dt>' + [Net.WebUtility]::HtmlEncode($label) + '</dt><dd>' + $encoded + '</dd></div>')
                }
            }
            if ($renderRow) { [void]$html.Append('</dl></details></td>') }
        }
        if ($Deferred) { $deferredRows.Add($cells.ToArray()) }
        if ($Paginated) {
            $extraSearch = foreach ($column in $SearchColumns) { $row.$column -join '; ' }
            $pageRows.Add(@{
                cells = $cells.ToArray(); sort = $sortValues.ToArray(); details = $detailValues.ToArray()
                label = $(if ($RowDetailColumns.Count -gt 0) { $detailLabel } else { $null })
                search = $extraSearch -join ' '
            })
        }
        if ($renderRow) { [void]$html.Append('</tr>') }
        $rowIndex++
    }
    [void]$html.Append('</tbody></table></div>')
    if ($Deferred) {
        $payload = ConvertTo-Json -InputObject @{ rows = $deferredRows.ToArray() } -Depth 6 -Compress -EscapeHandling EscapeHtml
        [void]$html.Append('<script type="application/json" id="' + $Id + '-data">' + $payload + '</script>')
        [void]$html.Append('<p class="table-note" id="' + $Id + '-pending" role="status">Technical rows load when these details are opened (JavaScript required). Complete fields are also available in the CSV/JSON exports.</p>')
    }
    if ($Paginated) {
        $detailLabels = @(
            foreach ($column in $RowDetailColumns) {
                if ($labels.ContainsKey($column)) { $labels[$column] } else { $column -creplace '([a-z0-9])([A-Z])', '$1 $2' }
            }
        )
        $payload = ConvertTo-Json -InputObject @{ rows = $pageRows.ToArray(); detailLabels = $detailLabels } -Depth 8 -Compress -EscapeHandling EscapeHtml
        [void]$html.Append('<script type="application/json" id="' + $Id + '-data">' + $payload + '</script>')
        [void]$html.Append('<div class="table-pager" id="' + $Id + '-pager" hidden aria-label="Table pages"><button type="button" data-page="previous" disabled>Previous</button><span data-page-status></span><button type="button" data-page="next" disabled>Next</button><button type="button" data-page="reset">Initial order</button></div>')
        [void]$html.Append('<p class="table-note" id="' + $Id + '-pending" role="status">Without JavaScript, only the first 50 rows are shown. Use the complete CSV/JSON exports. Pagination, full-table search and sorting require JavaScript.</p>')
    }
    if ($Id) {
        $emptyMessage = if ($Paginated) { 'No matching rows in this table. Clear the filter.' } else { 'No matching displayed rows. Clear the filter or search the complete exports.' }
        [void]$html.Append('<p class="no-matches empty-state" data-for="' + $Id + '" hidden>' + $emptyMessage + '</p>')
    }
    if (-not $Paginated -and $count -gt 500) {
        [void]$html.Append("<p class=`"table-note`">Showing the first 500 rows of $count. Complete data is in the CSV and JSON exports. Filters search only these displayed rows.</p>")
    }
    $html.ToString()
}

function Export-NtlmReport {
    param([Parameter(Mandatory)]$Report, [Parameter(Mandatory)][string]$Directory)

    if (Test-Path -LiteralPath $Directory) { throw "Output path already exists: $Directory" }
    $null = New-Item -ItemType Directory -Path $Directory -ErrorAction Stop
    $jsonPath = Join-Path $Directory 'NtlmAudit.json'
    $Report | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $jsonPath -Encoding utf8 -ErrorAction Stop
    $eventColumns = @('EvidenceId','TimeUtc','SourceComputer','Provider','Channel','EventId','EventVersion',
        'RecordId','Level','EventFamily','ObservationPoint','AccountDomain','AccountName','ClientName','ClientIP',
        'TargetName','TargetDomain','TargetIP','TargetService','InitiatingProcess','LocalProcess','ProcessId',
        'NtlmVersion','RawNtlmVersion','ReasonId','ReasonDescription','RawReason','AuthenticationResult',
        'RawStatus','ChannelBindingStatus','MicStatus','SessionKeyStatus','Investigation','ParsingWarnings')
    $dependencyColumns = @('ObservationPoint','SourceComputer','ClientName','ClientIP','AccountDomain',
        'AccountName','TargetName','TargetDomain','TargetIP','TargetService','InitiatingProcess',
        'LocalProcess','ServiceBinding','ReasonId','ReasonDescription',
        'Versions','ObservationCount','FirstObservedUtc','LastObservedUtc','Owner','Investigation','EvidenceIds')
    $coverageColumns = @('Computer','OS','Build','DomainRole','Channel','Provider','Status','RequestedStartUtc',
        'RequestedEndUtc','Enabled','MaximumSizeInBytes','LogMode','OldestAvailableUtc','RetentionUnproven',
        'Truncated','Collected','SupportedIds','UnsupportedIds','AuditPolicyCoverage','Error')
    $accountSummary = Get-NtlmAccountInvestigation -Events $Report.Events
    $accountColumns = @('ReviewRank','AccountName','AccountDomain','UnqualifiedLogComputer','Observations',
        'LmRecords','NtlmV1Records','NtlmV2Records','UnknownVersionRecords','Origins','Destinations',
        'MissingOriginRecords','MissingDestinationRecords','ReviewReason','NextCheck')
    Export-NtlmCsv -Rows $accountSummary.Accounts -Columns $accountColumns -Path (Join-Path $Directory 'Accounts.csv')
    Export-NtlmCsv -Rows $Report.Events -Columns $eventColumns -Path (Join-Path $Directory 'Events.csv')
    Export-NtlmCsv -Rows $Report.Dependencies -Columns $dependencyColumns -Path (Join-Path $Directory 'Dependencies.csv')
    Export-NtlmCsv -Rows $Report.Coverage -Columns $coverageColumns -Path (Join-Path $Directory 'Coverage.csv')
    $reasonRows = @($Report.Events | Where-Object { $null -ne $_.ReasonId } | Group-Object ReasonId |
        Sort-Object Count -Descending | ForEach-Object {
            [pscustomobject]@{
                ReasonId = $_.Name
                Description = $_.Group[0].ReasonDescription
                Observations = $_.Count
                Investigation = $_.Group[0].Investigation
            }
        })
    $stageRows = @($Report.Events | Group-Object ObservationPoint,AuthenticationResult | ForEach-Object {
        $event = $_.Group[0]
        $stage = if ($event.ObservationPoint -in 'DomainController','CredentialAuthority') { 'Credential validation' }
            elseif ($event.AuthenticationResult -in 'LogonSuccess','LogonFailure') { 'Windows logon' }
            elseif ($event.ObservationPoint -eq 'Client') { 'Client attempt' }
            else { 'NTLM processing' }
        $outcome = switch ($event.AuthenticationResult) {
            { $_ -in 'ProcessingSuccess','LogonSuccess' } { 'Success'; break }
            { $_ -in 'ProcessingFailure','LogonFailure' } { 'Failure'; break }
            'Attempt' { 'Attempt only - outcome unknown'; break }
            default { $event.AuthenticationResult }
        }
        [pscustomobject]@{ Stage = $stage; Outcome = $outcome; Observations = $_.Count }
    })
    $resultRows = @($stageRows | Group-Object Stage,Outcome | ForEach-Object {
        [pscustomobject]@{
            Stage = $_.Group[0].Stage; Outcome = $_.Group[0].Outcome
            Observations = ($_.Group | Measure-Object Observations -Sum).Sum
        }
    } | Sort-Object Stage,Outcome)
    $roleRows = @($Report.Events | Group-Object ObservationPoint | ForEach-Object {
        [pscustomobject]@{ ObservationPoint = $_.Name; Observations = $_.Count }
    })
    $accountNextChecks = @{
        1 = 'Identify the app; test a supported replacement.'
        2 = 'Identify the app; establish the NTLM version.'
        3 = 'Check service/SPNs; test Kerberos.'
    }
    $accountRows = @(
        foreach ($account in $accountSummary.Accounts) {
            $endpointSummaries = @{}
            foreach ($field in 'Origins','Destinations') {
                $names = @($account.$field)
                $missing = if ($field -eq 'Origins') { $account.MissingOriginRecords } else { $account.MissingDestinationRecords }
                $missingLabel = 'Non renseigné — {0} {1}' -f $missing, $(if ($missing -eq 1) { 'événement' } else { 'événements' })
                $text = if ($names.Count -eq 0) { $missingLabel } else {
                    '{0} recorded: {1}' -f $names.Count, (($names | Select-Object -First 3) -join '; ')
                }
                if ($names.Count -gt 3) { $text += '; +' + ($names.Count - 3) + ' more (Accounts.csv)' }
                if ($names.Count -gt 0 -and $missing -gt 0) { $text += "; $missingLabel" }
                $endpointSummaries[$field] = $text
            }
            $identity = if ($null -ne $account.AccountDomain) { '{0}\{1}' -f $account.AccountDomain, $account.AccountName }
                else { '{0} (domain not recorded; log: {1})' -f $account.AccountName, $account.UnqualifiedLogComputer }
            [pscustomobject]@{
                QualifiedAccount = $identity; AccountVersions = $account.AccountVersions
                OriginSummary = $endpointSummaries.Origins; DestinationSummary = $endpointSummaries.Destinations
                ReviewRank = $account.ReviewRank; NextCheck = $accountNextChecks[$account.ReviewRank]
                OriginCount = @($account.Origins).Count; DestinationCount = @($account.Destinations).Count
                Origins = $account.Origins; Destinations = $account.Destinations
                VersionOrder = Get-NtlmVersionOrder -Versions $account.AccountVersions
            }
        }
    )
    $dependencyEvidence = @($Report.Dependencies | Sort-Object ObservationCount -Descending)
    $groupNumber = 0
    $dependencyRows = @(
        foreach ($dependency in $dependencyEvidence) {
            $groupNumber++
            $caller = if (-not [string]::IsNullOrWhiteSpace($dependency.ClientName)) { $dependency.ClientName }
                else { $dependency.ClientIP }
            $account = if (-not [string]::IsNullOrWhiteSpace($dependency.AccountName)) {
                if (-not [string]::IsNullOrWhiteSpace($dependency.AccountDomain)) {
                    '{0}\{1}' -f $dependency.AccountDomain, $dependency.AccountName
                } else { $dependency.AccountName }
            } else { $null }
            $destination = if (-not [string]::IsNullOrWhiteSpace($dependency.TargetService)) { $dependency.TargetService }
                elseif (-not [string]::IsNullOrWhiteSpace($dependency.TargetName)) { $dependency.TargetName }
                else { $dependency.TargetIP }
            [pscustomobject]@{
                GroupNumber = $groupNumber; Caller = $caller; QualifiedAccount = $account; Destination = $destination
                Versions = $dependency.Versions; ObservationCount = $dependency.ObservationCount
                ObservationPoint = $dependency.ObservationPoint; RecordingComputer = $dependency.SourceComputer
                VersionOrder = Get-NtlmVersionOrder -Versions $dependency.Versions
                InitiatingProcess = $dependency.InitiatingProcess; LocalProcess = $dependency.LocalProcess
                FirstObservedUtc = $dependency.FirstObservedUtc; LastObservedUtc = $dependency.LastObservedUtc
                Owner = $dependency.Owner; Investigation = $dependency.Investigation
                EvidenceCount = @($dependency.EvidenceIds).Count
            }
        }
    )
    $eventIssueKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $recordWarnings = @(
        foreach ($event in $Report.Events) {
            foreach ($warning in $event.ParsingWarnings) {
                [void]$eventIssueKeys.Add("$($event.EvidenceId): $warning")
                [pscustomobject]@{ Message = [string]$warning; EvidenceId = $event.EvidenceId }
            }
        }
    )
    $collectionIssues = @($Report.Issues | Where-Object { -not $eventIssueKeys.Contains($_) })
    $recordNotes = @($recordWarnings | Group-Object Message | Sort-Object Count -Descending | ForEach-Object {
        $title = 'Event interpretation needs review'
        $explanation = $_.Name
        if ($_.Name -eq 'Anonymous/null-session evidence is not proof of a credential-bearing NTLMv1 exchange.') {
            $title = 'Anonymous activity is not proof of NTLMv1 with credentials'
            $explanation = 'These records describe anonymous or null-session activity. Explicit NTLMv1 labels are classified separately as NTLMv1 label - anonymous context (export code: NTLMv1Anonymous); other anonymous records stay in Version not established. A raw NTLMv1 label here does not establish that an account''s credentials were used in NTLMv1. This is a classification caution, not a collection failure or a claim that the activity is harmless.'
        }
        elseif ($_.Name -eq 'Enhanced event version is not a verified v0 schema; inspect raw XML.') {
            $title = 'An event format needs technical verification'
            $explanation = 'These records use an enhanced event version that the parser has not verified. Inspect the original XML before relying on its interpretation; the records have not been discarded.'
        }
        [pscustomobject]@{
            Title = $title; Explanation = $explanation
            Records = @($_.Group.EvidenceId | Sort-Object -Unique).Count
        }
    })
    $recordsToInterpret = @($recordWarnings.EvidenceId | Sort-Object -Unique).Count
    $retentionRows = @($Report.Coverage | Where-Object {
        $_.RetentionUnproven -and -not [string]::IsNullOrWhiteSpace($_.OldestAvailableUtc) -and
        ([datetimeoffset]$_.OldestAvailableUtc -gt [datetimeoffset]$_.RequestedStartUtc)
    })
    $collectionIssueHtml = if ($collectionIssues.Count -gt 0) {
        '<ul class="issue-list">' + (($collectionIssues | ForEach-Object {
            $message = [string]$_
            if ($message -match '^(?<Computer>.+?) / (?<Channel>.+): oldest retained event is newer than the requested start; retention coverage is unproven\.$') {
                $message = 'History may be incomplete on {0} ({1}): the earliest retained log entry is later than the requested start.' -f $Matches.Computer, $Matches.Channel
            }
            '<li>' + [Net.WebUtility]::HtmlEncode($message) + '</li>'
        }) -join '') + '</ul>'
    } else { '<p class="muted">No collection limitations recorded. Logging policy coverage is still not verified.</p>' }
    $sourceNames = if ($Report.Run.Mode -eq 'Live') { $Report.Coverage.Computer } else { $Report.Events.SourceComputer }
    $sourceComputers = @($sourceNames | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    $computerLabel = if ($Report.Run.Mode -eq 'Live') { 'Computers checked' } else { 'Computers in imported logs' }
    $observedWindows = @{}
    foreach ($event in $Report.Events) {
        if ($event.Provider -notin 'Microsoft-Windows-Security-Auditing','Microsoft-Windows-Security-Netlogon') { continue }
        if (-not $observedWindows.ContainsKey($event.SourceComputer)) { $observedWindows[$event.SourceComputer] = @{} }
        $providers = $observedWindows[$event.SourceComputer]
        $time = [datetimeoffset]$event.TimeUtc
        if (-not $providers.ContainsKey($event.Provider)) {
            $providers[$event.Provider] = @{ First = $time; Last = $time; Count = 1 }
        } else {
            $window = $providers[$event.Provider]
            if ($time -lt $window.First) { $window.First = $time }
            if ($time -gt $window.Last) { $window.Last = $time }
            $window.Count++
        }
    }
    $observedWindowRows = [System.Collections.Generic.List[object]]::new()
    $computerRows = @(
        foreach ($name in $sourceComputers) {
            $windowComputer = $name
            if (-not $observedWindows.ContainsKey($windowComputer)) {
                $aliases = @($observedWindows.Keys | Where-Object { ($_ -split '\.', 2)[0] -eq $name })
                if ($aliases.Count -eq 1) { $windowComputer = $aliases[0] }
            }
            $spans = @{}
            foreach ($provider in 'Microsoft-Windows-Security-Auditing','Microsoft-Windows-Security-Netlogon') {
                $spans[$provider] = 'No exported evidence'
                if ($observedWindows.ContainsKey($windowComputer) -and $observedWindows[$windowComputer].ContainsKey($provider)) {
                    $window = $observedWindows[$windowComputer][$provider]
                    $duration = $window.Last - $window.First
                    $spans[$provider] = '{0:00}:{1:00}:{2:00}' -f [math]::Floor($duration.TotalHours), $duration.Minutes, $duration.Seconds
                    if ($window.Count -eq 1) { $spans[$provider] += ' (1 record)' }
                    $observedWindowRows.Add([pscustomobject]@{
                        Computer = $name; Provider = $provider; ObservationCount = $window.Count
                        FirstObservedUtc = $window.First.UtcDateTime.ToString('o')
                        LastObservedUtc = $window.Last.UtcDateTime.ToString('o')
                    })
                }
            }
            if ($Report.Run.Mode -eq 'Live') {
                $checks = @($Report.Coverage | Where-Object Computer -eq $name)
                $counts = @($checks | Where-Object { $null -ne $_.Collected } | ForEach-Object Collected)
                $readCount = if ($counts.Count -gt 0) { ($counts | Measure-Object -Sum).Sum } else { $null }
                $notes = @(
                    if (@($checks | Where-Object { $_.Status -eq 'Error' -or -not [string]::IsNullOrWhiteSpace($_.Error) }).Count -gt 0) { 'Collection errors' }
                    if ($checks.Status -contains 'Disabled') { 'Log disabled' }
                    if ($checks.Status -contains 'Unsupported') { 'Unsupported source' }
                    if (@($checks | Where-Object RetentionUnproven).Count -gt 0) { 'History uncertain' }
                    if (@($checks | Where-Object Truncated).Count -gt 0) { 'Event limit reached' }
                )
                $collectionSummary = if ($notes.Count -gt 0) { $notes -join '; ' }
                    elseif ($null -eq $readCount -or @($checks | Where-Object { $_.Status -notin 'Collected','NoEvents' }).Count -gt 0) { 'Check source details' }
                    elseif ($readCount -eq 0) { 'No matching events' }
                    else { 'Queries completed' }
                [pscustomobject]@{
                    Computer = $name
                    CollectionState = if (@($checks | Where-Object { $_.Status -in 'Collected','NoEvents' }).Count -eq 0) { 'Unavailable / unverified' }
                        elseif ($notes.Count -gt 0) { 'Partial' } else { $collectionSummary }
                    SecuritySpan = $spans['Microsoft-Windows-Security-Auditing']
                    NetlogonSpan = $spans['Microsoft-Windows-Security-Netlogon']
                    CollectionSummary = $collectionSummary
                }
            }
            else {
                [pscustomobject]@{
                    SourceComputer = $name
                    CollectionState = 'Imported evidence only'
                    SecuritySpan = $spans['Microsoft-Windows-Security-Auditing']
                    NetlogonSpan = $spans['Microsoft-Windows-Security-Netlogon']
                    CollectionSummary = 'Imported XML only - not contacted'
                }
            }
        }
    )
    $computerColumns = if ($Report.Run.Mode -eq 'Live') { @('Computer','CollectionState','SecuritySpan','NetlogonSpan','CollectionSummary') }
        else { @('SourceComputer','CollectionState','SecuritySpan','NetlogonSpan','CollectionSummary') }
    $computerIntro = if ($Report.Run.Mode -eq 'Live') {
        'One row per checked computer, including failed collections. Spans run from the first to the last exported matching event, not the requested period or a guarantee of continuous logging.'
    } else {
        'One row per log computer named in the imported event records, not per XML file. These computers were not contacted. Counts describe the normalized records included in this report, not unique connections.'
    }
    $metrics = @(
        @{ Label = 'Records showing NTLMv1'; Value = @($Report.Events | Where-Object NtlmVersion -eq 'NTLMv1').Count; Note = 'Explicit version evidence. Investigate first.'; Tone = 'danger' }
        @{ Label = 'NTLMv1 label - anonymous context'; Value = @($Report.Events | Where-Object NtlmVersion -eq 'NTLMv1Anonymous').Count; Note = 'Not proof that an account password was used.'; Tone = 'warning' }
        @{ Label = 'Records showing NTLMv2'; Value = @($Report.Events | Where-Object NtlmVersion -eq 'NTLMv2').Count; Note = 'Does not by itself prove a protected connection.'; Tone = 'info' }
        @{ Label = 'Version not established'; Value = @($Report.Events | Where-Object NtlmVersion -eq 'Unknown').Count; Note = 'Insufficient evidence to determine the version.'; Tone = 'warning' }
    )
    $metricHtml = foreach ($metric in $metrics) {
        $tone = if ($metric.Value -eq 0) { 'info' } else { $metric.Tone }
        '<article class="metric {0}"><span class="metric-label">{1}</span><strong class="metric-value">{2:N0}</strong><span class="metric-note">{3}</span></article>' -f
            $tone, $metric.Label, $metric.Value, $metric.Note
    }
    $statusTone = if ($Report.Run.ErrorCount -gt 0) { 'danger' } elseif ($Report.Run.Status -eq 'Partial') { 'warning' } else { 'info' }
    $statusLabel = switch ($Report.Run.Status) {
        'Partial' { 'Review required' }
        'Collected' { 'Queries completed' }
        default { $Report.Run.Status }
    }
    $collectionExplanation = if ($collectionIssues.Count -gt 0 -or $Report.Run.ErrorCount -gt 0) {
        'Collection or processing limitations are listed under Collection checks. Event interpretation notes are shown separately: they are not additional collection failures. Neither category automatically means that NTLMv1 was used or that authentication failed.'
    } elseif ($recordNotes.Count -gt 0) {
        'No collection limitations were recorded, but some event records need interpretation notes. These notes are not collection failures. Logging policy coverage is still not verified for the whole time window.'
    } else {
        'No collection limitations were recorded. This still does not prove that logging was enabled for the whole time window or that NTLM is absent from other computers.'
    }
    $scopeExplanation = if ($Report.Run.Mode -eq 'Xml') {
        'Offline analysis: only exported XML files were read. Computer access, logging settings and missing history were not checked.'
    } elseif ($Report.Run.Scope -eq 'AllDomainControllers') {
        'DC-only collection: domain controllers were discovered in one domain. Member servers and client computers were not automatically included.'
    } else {
        'Explicit computer list: only the computers supplied to the script were checked. Other clients, servers and domain controllers were not automatically scanned.'
    }
    $windowStart = ([datetimeoffset]$Report.Run.StartUtc).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')
    $windowEnd = ([datetimeoffset]$Report.Run.EndUtc).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')
    $coverageSummary = if ($Report.Run.Mode -eq 'Live') {
        $requestedComputers = @($Report.Run.Computers |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
        $expectedComputers = if ($requestedComputers.Count -gt 0) { $requestedComputers } else { $sourceComputers }
        $expectedComputers = @($expectedComputers)
        $respondingComputers = @(
            foreach ($name in $expectedComputers) {
                $checks = @($Report.Coverage | Where-Object Computer -eq $name)
                $shortName = ($name -split '\.', 2)[0]
                if ($checks.Count -eq 0 -and $name -ne $shortName -and
                    @($expectedComputers | Where-Object { ($_ -split '\.', 2)[0] -eq $shortName }).Count -eq 1) {
                    $checks = @($Report.Coverage | Where-Object Computer -eq $shortName)
                }
                if (@($checks | Where-Object {
                    -not [string]::IsNullOrWhiteSpace($_.OS) -or $_.Status -in 'Collected','NoEvents','Disabled','Unsupported'
                }).Count -gt 0) { $name }
            }
        )
        $targetLabel = if ($Report.Run.Scope -eq 'AllDomainControllers') { 'Responding DCs' } else { 'Responding computers' }
        '{0}: {1} / {2} expected. A response does not mean all logs were readable.' -f
            $targetLabel, $respondingComputers.Count, $expectedComputers.Count
    } else {
        'Offline evidence: {0} computers in imported logs. No computers were contacted; source coverage cannot be verified.' -f $sourceComputers.Count
    }
    $hasCollectionGaps = $Report.Run.Mode -ne 'Live' -or $Report.Run.ErrorCount -gt 0 -or
        $collectionIssues.Count -gt 0 -or
        @($Report.Coverage | Where-Object {
            $_.Truncated -or $_.RetentionUnproven -or $_.Status -notin 'Collected','NoEvents' -or
            -not [string]::IsNullOrWhiteSpace($_.Error)
        }).Count -gt 0
    if ($Report.Run.Mode -eq 'Live' -and
        ($expectedComputers.Count -eq 0 -or $respondingComputers.Count -lt $expectedComputers.Count)) {
        $hasCollectionGaps = $true
    }
    $coverageNotice = if ($hasCollectionGaps) {
        '<aside class="notice" id="summary-coverage"><strong>Collection incomplete or unverified.</strong> The requested period is not guaranteed to be fully covered. Counts describe only the available evidence. <a href="#coverage">See collection limits.</a></aside>'
    } else {
        '<p class="muted" id="summary-coverage">No collection gaps flagged. Continuous auditing is not verified; these results do not prove that NTLM is absent.</p>'
    }
    $summary = [Net.WebUtility]::HtmlEncode((
        'Mode: {0} | Scope: {1} | Duplicate records ignored: {2}' -f
        $Report.Run.Mode, $Report.Run.Scope, $Report.Run.DuplicateRecords))
    $html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><title>NTLM audit report</title>
<style>
:root{--bg:#09111f;--card:#111e32;--border:#2a405d;--text:#e3edf9;--muted:#a3b5ce;--accent:#78c7ff;--warning:#f0c45c;--danger:#ff9393}
*{box-sizing:border-box}[hidden]{display:none!important}html{scroll-behavior:smooth;scroll-padding-top:5rem}
body{margin:0;background:radial-gradient(ellipse at top,#163254,var(--bg) 42%);color:var(--text);font:14px/1.6 'Segoe UI',system-ui,sans-serif}
a{color:var(--accent)}a:focus-visible,summary:focus-visible,input:focus-visible,.table-scroll:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.container{max-width:1480px;margin:auto;padding:2rem}h1,h2,h3,p{margin:0}h1{font-size:clamp(1.8rem,4vw,2.7rem);line-height:1.15;letter-spacing:-.03em}
h2{font-size:1.25rem}h3{font-size:1.05rem}p+p{margin-top:.65rem}.muted,.section-intro,.table-note{color:var(--muted)}
.hero{padding:2rem;border:1px solid #365a7b;border-radius:20px;background:linear-gradient(120deg,#193a5a,#102336);box-shadow:0 20px 60px #0003}
.eyebrow{color:var(--accent);font-size:.75rem;font-weight:700;letter-spacing:.15em;text-transform:uppercase}.hero-heading{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin:.5rem 0 1rem}
.hero .muted{margin-top:.45rem}.window{margin-top:1.2rem;padding-top:1rem;border-top:1px solid #ffffff20;font-variant-numeric:tabular-nums}.window strong{color:var(--accent)}
.section-nav{position:sticky;top:0;z-index:5;display:flex;gap:.45rem;overflow:auto;padding:.85rem 0;margin:1rem 0;background:#09111f;border-bottom:1px solid var(--border)}
.section-nav a,.export-links a{flex:none;padding:.45rem .85rem;border:1px solid var(--border);border-radius:8px;text-decoration:none;background:#14243a}.section-nav a:hover,.export-links a:hover{background:#203d59}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem;margin:1.2rem 0}.metric{display:flex;flex-direction:column;min-width:0;padding:1.1rem;background:var(--card);border:1px solid var(--border);border-top:3px solid var(--accent);border-radius:12px}
.metric.warning{border-top-color:var(--warning)}.metric.danger{border-top-color:var(--danger)}.metric-label{color:var(--muted);font-size:.76rem;text-transform:uppercase;letter-spacing:.05em}.metric-value{font-size:2rem;line-height:1.3;margin:.35rem 0;color:var(--accent)}.metric.warning .metric-value{color:var(--warning)}.metric.danger .metric-value{color:var(--danger)}.metric-note{font-size:.76rem;color:var(--muted)}
.notice{padding:1rem 1.2rem;border:1px solid #69592f;border-left:4px solid var(--warning);border-radius:10px;background:#282719;margin:1.2rem 0}.notice strong{color:var(--warning)}
.card{min-width:0;padding:1.4rem;background:var(--card);border:1px solid var(--border);border-radius:14px;margin:1.2rem 0}.section-heading{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.6rem}.section-intro{font-size:.88rem;margin-bottom:1rem}
.insights-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1.2rem}.insights-grid .card{margin:0}.badge{display:inline-block;padding:.2rem .65rem;border:1px solid #396183;border-radius:999px;font-size:.76rem;font-weight:600;background:#173650;color:#a6ddff;white-space:nowrap}
.badge.warning{background:#3a3018;border-color:#73602e;color:#ffe091}.badge.danger{background:#3d242d;border-color:#824455;color:#ffb5b5}.issue-list{padding-left:1.2rem;margin:.5rem 0;overflow-wrap:anywhere}.issue-list li+li{margin-top:.6rem}
.table-tools{display:flex;flex-wrap:wrap;align-items:end;justify-content:space-between;gap:.6rem 1rem;margin:1rem 0 .65rem}.table-tools label{display:flex;flex:1 1 200px;min-width:0;align-items:center;gap:.6rem;font-size:.8rem;color:var(--muted)}input[type=search]{flex:1;min-width:0;width:240px;max-width:100%;padding:.55rem .7rem;border:1px solid #446080;border-radius:7px;background:#0b1728;color:var(--text);font:inherit}
.table-count,.table-note{font-size:.78rem}.table-count{color:var(--muted)}.table-scroll{overflow:auto;max-height:34rem;border:1px solid var(--border);border-radius:9px;overscroll-behavior:contain}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:.8rem}th{position:sticky;top:0;z-index:1;background:#20354e;color:#c4e7ff;padding:.8rem .85rem;text-align:left;white-space:nowrap;border-bottom:1px solid #47617f}
td{padding:.75rem .85rem;vertical-align:top;border-bottom:1px solid #ffffff0c;min-width:9rem;max-width:28rem;overflow-wrap:anywhere}tr:last-child td{border-bottom:0}tbody tr:nth-child(even){background:#ffffff03}tbody tr:hover{background:#78c7ff0b}.cell-value{display:block;min-width:6rem;max-width:28rem}.missing{color:var(--muted);font-style:italic;font-size:.75rem}
.empty-state{padding:1rem;color:var(--muted);border:1px dashed var(--border);border-radius:8px;font-size:.85rem}.table-note{margin-top:.65rem}.technical{margin-top:1rem;border-top:1px solid var(--border);padding-top:.8rem}.technical>summary{cursor:pointer;color:var(--accent);font-size:.85rem;font-weight:600}.technical[open]>summary{margin-bottom:1rem}
.reading-steps{padding-left:1.3rem;margin:.75rem 0}.reading-steps li+li{margin-top:.6rem}.terms{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.8rem 1.4rem;margin:1rem 0}.terms>div{min-width:0;padding:.75rem;border-left:2px solid #365a7b;background:#ffffff03}.terms dt{color:#d5ecff;font-weight:600;margin-bottom:.3rem}.terms dd{margin:0;color:var(--muted);font-size:.85rem;overflow-wrap:anywhere}.read-next{padding:.75rem 1rem;margin:1rem 0 0;border-radius:8px;background:#173650;color:#d0eaff;font-size:.85rem}.reading-example{padding:.9rem 1rem;margin-top:1rem;background:#0b1728;border:1px solid var(--border);border-radius:8px}.technical p{font-size:.85rem;color:var(--muted);margin-bottom:.75rem}.metric-note{font-size:.8rem}
.interpretation-note{padding:1rem;margin-top:.9rem;border-left:3px solid var(--accent);border-radius:8px;background:#173650}.interpretation-note p{margin-top:.5rem}.section-heading{flex-wrap:wrap}
.row-details{min-width:8rem}.row-details>summary{cursor:pointer;color:var(--accent);font-weight:600}.row-details[open]{min-width:18rem}.row-facts{margin:.75rem 0 0;max-height:20rem;overflow:auto}.row-facts>div+div{margin-top:.65rem}.row-facts dt{color:var(--muted);font-size:.75rem}.row-facts dd{margin:0;overflow-wrap:anywhere}#dependencies-table td:first-child{min-width:3rem}
#accounts-table .badge{white-space:normal}#dependencies-table td:first-child .cell-value{min-width:0}
.sort-button{border:0;background:transparent;color:inherit;font:inherit;font-weight:700;text-align:left;cursor:pointer;padding:0}.sort-button:enabled::after{content:' \2195'}.sort-button:disabled{cursor:default}th[aria-sort=ascending] .sort-button::after{content:' \2191'}th[aria-sort=descending] .sort-button::after{content:' \2193'}.sort-button:focus-visible,.table-pager button:focus-visible{outline:2px solid var(--accent);outline-offset:3px}.table-pager{display:flex;flex-wrap:wrap;align-items:center;gap:.65rem;margin-top:.75rem;color:var(--muted);font-size:.8rem}.table-pager button{padding:.4rem .7rem;border:1px solid #446080;border-radius:7px;background:#14243a;color:var(--text);font:inherit;cursor:pointer}.table-pager button:disabled{opacity:.45;cursor:default}
.export-links{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0}.footer{text-align:center;color:var(--muted);font-size:.78rem;padding:1rem}.sr-only{position:absolute;width:1px;height:1px;padding:0;overflow:hidden;clip:rect(0,0,0,0)}
@media(max-width:1100px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:760px){.container{padding:1rem}.hero{padding:1.3rem}.insights-grid,.terms{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.hero-heading{align-items:flex-start;flex-wrap:wrap}.card{padding:1rem}.table-tools{align-items:stretch;flex-direction:column;gap:.4rem}.table-tools label{flex:initial;flex-wrap:wrap}input[type=search]{flex:1 1 100%;width:100%}.window span{display:block}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
@media print{body{background:white;color:#111}.container{max-width:none;padding:0}.hero,.card,.metric,.notice{background:white;box-shadow:none;border-color:#aaa;color:#111}.section-nav,.table-tools,.export-links{display:none!important}.metrics{grid-template-columns:repeat(3,1fr)}.metric-value,h2,.hero .muted,.muted,.section-intro,.metric-label,.metric-note,.window strong{color:#222!important}.table-scroll{max-height:none;overflow:visible}table{font-size:8pt}th{position:static;background:#eee;color:#111}td{min-width:0}.cell-value{min-width:0}.badge{background:white!important;color:#111!important;border-color:#888!important}}
</style></head>
<body><div class="container">
<header class="hero" id="overview">
<p class="eyebrow">Summary / read-only audit</p>
<div class="hero-heading"><h1>NTLM audit report</h1><span class="badge $statusTone">$([Net.WebUtility]::HtmlEncode($statusLabel))</span></div>
<p class="window"><strong>Requested period (UTC)</strong><br><span>$windowStart &nbsp; to &nbsp; $windowEnd</span></p>
<p class="muted">$coverageSummary</p>
$coverageNotice
<p class="muted">Version counts are observations, not unique connections. One connection can produce several records.</p>
<section class="metrics" aria-label="Version summary">$($metricHtml -join "`n")</section>
</header>
<nav class="section-nav" aria-label="Report sections"><a href="#overview">Overview</a><a href="#coverage">Collection coverage</a><a href="#reading-guide">Understanding the results</a><a href="#signals">Authentication results</a><a href="#accounts">Accounts to investigate</a><a href="#dependencies">Usage groups</a><a href="#observations">Event records</a><a href="#exports">Exports</a></nav>
<main>
<section class="card" id="coverage">
<span id="computers"></span>
<div class="section-heading"><h2>Collection coverage</h2><span class="badge $statusTone">$($sourceComputers.Count) computers / $($Report.Run.ErrorCount) errors</span></div>
<p class="section-intro">$computerIntro</p>
<p class="table-note">Security: selected 4624/4625/4776 records. Netlogon: selected 8004/4030-4033 records in NTLM/Operational, not the entire channel. No exported evidence does not mean zero NTLM activity. A single record has a zero-length span.</p>
$(ConvertTo-NtlmHtmlTable -Rows $computerRows -Columns $computerColumns -Id 'computers-table')
<details class="technical" id="collection-details"><summary>Technical collection details, errors and retained history ($($Report.Coverage.Count) checks)</summary>
<h3>$computerLabel</h3>
<p>Matching events read sums the provider queries before deduplication and parsing; it is not a count of connections. Missing sources and interpretation notes are not equivalent.</p>
<p>Errors: $($Report.Run.ErrorCount) / collection notes: $($collectionIssues.Count)</p>
$collectionIssueHtml
$(if ($retentionRows.Count -gt 0) {
    '<h3>History starts later than requested</h3><p class="section-intro">Only affected logs are listed here, not all checked computers. All times are UTC. Activity before the oldest retained entry cannot be verified from this log.</p>' +
    (ConvertTo-NtlmHtmlTable -Rows $retentionRows -Columns @('Computer','Channel','RequestedStartUtc','OldestAvailableUtc','RequestedEndUtc') -Id 'retention-table')
})
<h3>Exported event bounds (UTC)</h3>
$(ConvertTo-NtlmHtmlTable -Rows $observedWindowRows.ToArray() -Columns @('Computer','Provider','ObservationCount','FirstObservedUtc','LastObservedUtc') -Id 'observed-windows-table')
<p>Each check below concerns one computer and one Windows event provider. Several rows do not mean several computers or connections.</p>
<dl class="terms">
<div><dt>Events read / No matching events</dt><dd>The query returned matching records, or it returned none in the selected time window. Neither result proves that NTLM is absent elsewhere or that logging was active throughout the window.</dd></div>
<div><dt>Could not collect / Log disabled / Not supported here</dt><dd>The script could not read this source, its log was disabled, or the required log/provider/events were unavailable. Do not treat these rows as zero usage.</dd></div>
<div><dt>Retention uncertain</dt><dd>The history could not be verified, or the oldest retained log entry is newer than the requested start. Earlier activity may be missing, but this alone does not prove records were overwritten. No retention gap flagged is not proof of complete logging.</dd></div>
<div><dt>Event limit reached</dt><dd>The query found more records than an explicitly configured cap and kept only the newest matching records. Omit the cap or use a shorter time window, then rerun. No cap flagged does not prove that collection succeeded.</dd></div>
<div><dt>Imported XML only</dt><dd>The script did not contact the original computer or verify its logging settings or retention.</dd></div>
<div><dt>Review required, even with zero errors</dt><dd>Uncertain history or a capped query can limit collection. Separately, interpretation cautions such as anonymous activity are not additional collection failures or proof of NTLMv1.</dd></div>
</dl>
$(if ($retentionRows.Count -gt 0) {
    '<p>Compare Requested start with Oldest retained above (all times are UTC). The interval between them cannot be verified from this log. A small or cleared log, recently enabled logging, or no earlier recorded activity are possible explanations; the script does not determine the cause. This warning is not a WinRM failure or an NTLM authentication error.</p>'
})
$(ConvertTo-NtlmHtmlTable -Rows $Report.Coverage -Columns @('Computer','Provider','Status','Collected','RetentionUnproven','Truncated','Error') -Id 'coverage-table')
<details class="technical"><summary>Full provider, OS, retention and event-definition fields</summary>
<p>The log channel is the Windows log being read; the provider is the component writing events. Event IDs identify record types, and OS/build fields help check feature support.</p>
$(ConvertTo-NtlmHtmlTable -Rows $Report.Coverage -Columns $coverageColumns -Id 'coverage-details' -Deferred)
</details></details>
<p class="read-next"><strong>Next step:</strong> resolve access/logging problems and decide whether the available history covers the business activity you need to audit before interpreting the usage counts.</p></section>
<section class="card" id="reading-guide">
<p class="muted">$(if ($recordsToInterpret -gt 0) { 'Some observations need interpretation - see the explanations below.' } else { 'Reading guidance and interpretation limits are available below.' })</p>
<details class="technical" id="reading-details"><summary>Understanding the results</summary>
<h3>How to read this report</h3>
<p>Check collection limits, identify the roles, then review usage groups with their owners. Counts describe event records, not unique connections.</p>
<aside class="notice"><strong>This report is not proof that NTLM has been eliminated.</strong> It describes the logs collected, not all activity on your network. Logging may not have been active for the whole time window. One connection can produce several records. A Warning event does not automatically mean NTLMv1. Imported files do not prove that the original collection was complete. Keep these reports private.</aside>
<p>$summary</p>
<p>$scopeExplanation</p>
<p>$collectionExplanation</p>
<p><strong>Evidence totals:</strong> $($Report.Events.Count) event records; $($Report.Dependencies.Count) usage groups (not a count of applications). These are technical counts, not unique connections.</p>
<ol class="reading-steps">
<li><strong>Check the collection first.</strong> Missing, inaccessible or incomplete logs can hide usage. A zero count only describes the evidence collected for this time window.</li>
<li><strong>Identify the roles, then the applications.</strong> Find which computer starts the connection, which resource receives it and which account is used. A Windows server can also act as a client.</li>
<li><strong>Review the usage groups with the application owners.</strong> Confirm the business flow and a supported replacement before blocking NTLM. Use the individual records and exports to verify your conclusions.</li>
</ol>
<dl class="terms">
<div><dt>Log computer: where the record was written</dt><dd>The computer that recorded the Windows event. It is not necessarily the computer that started the connection.</dd></div>
<div><dt>Client / initiating computer: who starts the connection</dt><dd>A workstation, server or service requesting access to another resource. This is a role, not an operating-system type.</dd></div>
<div><dt>Server / requested destination: who receives the connection</dt><dd>The computer or service being accessed, such as a file share or an application. Its local process is not the remote client's application.</dd></div>
<div><dt>Domain controller: who validates a domain account</dt><dd>A DC may check the credentials for a domain account. Local-account activity is not fully visible from DC logs alone.</dd></div>
</dl>
<p class="reading-example"><strong>Illustration, not a reconstruction of your records:</strong> PC01 accesses a share on FILE01, which may ask DC01 to validate a domain account. PC01 is the client, FILE01 is the resource server and DC01 is the validator. Each can write its own log entry about the activity. This report does not automatically link those entries into one unique connection.</p>
$(if ($recordNotes.Count -gt 0) {
    '<section id="record-notes"><div class="section-heading"><h3>How should these event records be interpreted?</h3><span class="badge info">Note types: ' + $recordNotes.Count + ' / records affected: ' + $recordsToInterpret + '</span></div><p class="section-intro">The same caution is shown once, with its affected event count. These are interpretation notes, not additional collection failures or unique authentication counts. A record can contribute to more than one note type.</p>' +
    (($recordNotes | ForEach-Object {
        '<article class="interpretation-note"><h3>' + [Net.WebUtility]::HtmlEncode($_.Title) + '</h3><p><strong>Event records affected: ' + $_.Records + '.</strong> ' + [Net.WebUtility]::HtmlEncode($_.Explanation) + '</p></article>'
    }) -join '') +
    '<p class="table-note">The long hexadecimal strings in the original warnings are technical evidence references, not error codes. Individual references and original warnings remain in the full event fields and JSON export; they are not repeated here. <a href="#exports">Open the complete exports.</a></p></section>'
})
<h3>Interpreting version evidence</h3>
<p>NTLMv1 is the older, weaker version. NTLMv2 is newer but still NTLM; its presence alone is not proof that all security protections were used.</p>
<p><strong>Version not established</strong> means the event did not provide conclusive version evidence. <strong>NTLMv1 label - anonymous context</strong> separates explicit NTLMv1 labels with anonymous/null-session evidence from both unknown versions and credential-bearing version claims. Unknown does not mean NTLMv1, NTLMv2 or failed authentication.</p>
<section id="anonymous-logon-guide"><h3>Understanding ANONYMOUS LOGON and NTLMv1 labels</h3>
<p><strong>ANONYMOUS LOGON (SID S-1-5-7)</strong> is a Windows security identity for a session without an authenticated user identity, not a regular user account.</p>
<p><strong>Possible sources, not diagnoses:</strong> applications using empty user names and passwords or opening anonymous sessions; SMB/RPC services that permit anonymous access; anonymous SID-to-name translation; legacy discovery such as Computer Browser; and inventory or scanning tools attempting these operations. The collected identity alone does not establish which cause applies.</p>
<p><strong>Why can event 4624 say NTLM V1?</strong> Microsoft documents that its audit logic can report NTLMv1 when NTLMv2 key material is absent, including anonymous sessions. This label does not prove that an account password was used in NTLMv1. This explanation concerns 4624; do not assume every enhanced event uses the same audit logic.</p>
<p>The report keeps explicit NTLMv1 labels with anonymous/null-session evidence in <strong>NTLMv1 label - anonymous context</strong> (CSV/JSON code: <code>NTLMv1Anonymous</code>). These records are separate from ordinary NTLMv1 and unknown versions; raw evidence remains available.</p>
<p><strong>What if NTLMv1 is refused by policy?</strong> LAN Manager authentication level 5 refuses LM/NTLMv1 credential validation; it does not by itself prohibit anonymous SMB/RPC access, SID/name translation or legacy discovery. Those anonymous mechanisms may continue if their own service/access rules allow them, and anonymous 4624 records may still display NTLM V1. This is not proof that the refusal failed and does not by itself justify an exception. Blocking all NTLM with Restrict NTLM is a different control. Enhanced 4023 records need flow-specific pilot validation; do not assume the documented 4624 explanation guarantees their behavior.</p>
<p><strong>Neither automatically malicious nor automatically harmless.</strong> A successful anonymous logon does not prove access to a protected resource, and anonymous records do not prove that credential-bearing NTLMv1 is absent elsewhere.</p>
<p><strong>Investigation:</strong> identify the source machine/IP and destination, correlate timestamps with the original XML, then investigate the initiating application or service on the source. A local server process is not necessarily the initiating client process. Review the intended anonymous access before changing policy; do not weaken signing or authentication to suppress these events.</p>
<p>Reference (Internet access required only to open this link): <a href="https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/audit-domain-controller-ntlmv1">Microsoft: audit NTLMv1 and interpret anonymous sessions</a>.</p>
</section>
</details></section>
<section class="card" id="signals"><h2>Authentication results</h2>
<p class="section-intro">Counts are event observations, not unique connections. Credential validation, NTLM processing and Windows logon are different stages; success does not prove access to the application.</p>
$(ConvertTo-NtlmHtmlTable -Rows $resultRows -Columns @('Stage','Outcome','Observations') -Id 'results-table')
<h3>Client NTLM reasons</h3>
$(if ($reasonRows.Count -gt 0) {
    '<p class="section-intro">Client-reported reasons are investigation leads, not proven root causes. Only events supplying a reason contribute to these counts.</p>' +
    (ConvertTo-NtlmHtmlTable -Rows $reasonRows -Columns @('ReasonId','Description','Observations','Investigation') -Id 'reasons-table')
} else {
    '<p class="empty-state" id="client-reason-note">No client-side NTLM reason is available in this evidence. This does not mean no NTLM was used.</p>'
})
<details class="technical" id="authentication-details"><summary>Roles and outcome definitions</summary>
<h3>Which role recorded the activity?</h3>
<p>These are event counts by role, not counts of client machines or servers. One computer can appear in more than one role, and one connection can produce multiple records.</p>
<dl class="terms">
<div><dt>Client / initiator</dt><dd>The event describes a connection started by this computer.</dd></div>
<div><dt>Server / receiver</dt><dd>The event describes activity received by a resource computer.</dd></div>
<div><dt>Domain validation - NTLM/Operational</dt><dd>A DC records domain-validation evidence in NTLM/Operational (8004 or 4030-4033).</dd></div>
<div><dt>Credential validation - Security 4776</dt><dd>A credential-check event in Security. The authority can be a DC for a domain account or a computer checking its own local account. This label alone does not prove the computer is a DC.</dd></div>
</dl>
<p>These are evidence categories, not necessarily different machines: the same DC can record 4776 in Security and 4032 in NTLM/Operational for related validation activity. Do not count them as two independent authentications.</p>
$(ConvertTo-NtlmHtmlTable -Rows $roleRows -Columns @('ObservationPoint','Observations') -Id 'roles-table')
<p>A missing role means no records for that role were collected, not that the role has no NTLM usage. Enhanced client events can explain NTLM selection; older events and server/DC records may not supply a reason.</p>
<h3>What outcome did Windows record?</h3>
<dl class="terms">
<div><dt>NTLM attempt recorded</dt><dd>NTLM use was attempted. This record alone does not establish success.</dd></div>
<div><dt>NTLM processing succeeded / failed</dt><dd>The NTLM processing or credential-check step reported success or failure. A successful check does not prove access to the application was granted.</dd></div>
<div><dt>Windows logon succeeded / failed</dt><dd>Windows recorded a successful or failed logon. This is still not an application authorization result.</dd></div>
<div><dt>Outcome not established</dt><dd>The record does not establish a success/failure outcome. This is not a failure finding and does not determine the NTLM version.</dd></div>
</dl>
</details>
<p class="read-next"><strong>Next step:</strong> inspect detailed status codes for failures, use client reasons when available, and confirm the application flow with its owner before changing authentication.</p>
</section>
<section class="card" id="accounts"><h2>Accounts to investigate</h2>
<p class="section-intro"><strong>One row = one account summary</strong> (recorded domain + name), combining its observed usages. See <a href="#dependencies">usage groups</a> for the detail.</p>
<p class="table-note"><strong>$($accountSummary.Accounts.Count) account/scope rows</strong>, from all $(@($Report.Events).Count) collected event records.</p>
<p class="table-note" id="account-review-counts">Account/scope rows by next investigation: <strong>Explicit LM/NTLMv1: $(@($accountSummary.Accounts | Where-Object ReviewRank -eq 1).Count)</strong>; <strong>Establish version: $(@($accountSummary.Accounts | Where-Object ReviewRank -eq 2).Count)</strong>; <strong>NTLMv2 migration: $(@($accountSummary.Accounts | Where-Object ReviewRank -eq 3).Count)</strong>. Counts include all pages, independent of filters.</p>
<p class="notice"><strong>Separate investigation:</strong> anonymous/null-session context: $($accountSummary.AnonymousRecords) event records; no usable account name: $($accountSummary.UnattributedRecords) event records. Neither category is included below.</p>
<p class="table-note">50 rows per page. Search and column sorting use all accounts; origins/destinations sort by their recorded label count. <a href="Accounts.csv" download>Download the complete account action list (CSV).</a></p>
<details class="technical" id="account-reading-details"><summary>Reading details and example</summary>
<p class="table-note"><strong>One row = one recorded domain/account pair</strong>, combining evidence across log computers and evidence types. Without a domain, records stay separate per log computer and are not merged with qualified accounts. This is not an AD object inventory; aliases can remain separate and a trailing $ does not distinguish computer from managed service accounts.</p>
<p class="table-note">Start with explicit LM/NTLMv1 evidence, then version gaps, then NTLMv2 migration. This is an investigation order, not a risk score or proof of successful access. Investigate anonymous mechanisms separately, not as regular AD accounts; improve attribution for records with no usable account name.</p>
<p class="table-note"><strong>Example (illustration only):</strong> EXAMPLE\svc_app seen from CLIENT01 towards FILE01 and from CLIENT02 towards FILE02 appears here once, with both origins and both destinations. The usage groups keep those two combinations separate.</p>
<p class="table-note">Origins/destinations are distinct recorded labels, not resolved computer counts. Missing fields and placeholder values are not known endpoints. Version counts are event records, not unique authentications. Accounts.csv retains every account/scope, all known endpoint labels and full investigation reasons/next checks. Red marks explicit LM/NTLMv1, amber marks version gaps and blue marks NTLMv2 migration, not proof of a secure connection.</p>
<p class="table-note">Click a column heading to sort ascending, then descending; Initial order restores the investigation order. Each endpoint cell shows up to three labels, but search includes all recorded labels. Version sorting uses LM, NTLMv1, anonymous NTLMv1 labels, NTLMv2, then unknown; mixed-version rows use their first matching category. This is not a risk score.</p>
</details>
$(ConvertTo-NtlmHtmlTable -Rows $accountRows -Columns @('QualifiedAccount','AccountVersions','OriginSummary','DestinationSummary','ReviewRank','NextCheck') -Id 'accounts-table' -Paginated -SortKeys @{ AccountVersions = 'VersionOrder'; OriginSummary = 'OriginCount'; DestinationSummary = 'DestinationCount' } -SearchColumns @('Origins','Destinations'))
</section>
<section class="card" id="dependencies"><h2>NTLM dependencies to investigate</h2>
<p class="section-intro"><strong>One row = a group of similar NTLM events</strong>, not one event or connection. The same <a href="#accounts">account</a> can appear on several rows.</p>
<p class="table-note">Sorted by event volume, not risk. <a href="Dependencies.csv" download>Download all groups (CSV).</a></p>
<p class="table-note">50 rows per page. Search and column sorting use all usage groups.</p>
<details class="technical" id="dependency-reading-details"><summary>Reading details and example</summary>
<p class="table-note">Groups preserve recorded combinations of account, origin, destination, log computer, evidence type, processes and other grouping fields.</p>
<p class="table-note">Click a column heading to sort ascending, then descending; Initial order restores the volume order. Version sorting uses LM, NTLMv1, anonymous NTLMv1 labels, NTLMv2, then unknown; mixed-version groups use their first matching category. This is not a risk score.</p>
<p class="table-note"><strong>One row = a group of similar NTLM event records, not one account or one event.</strong> For example, 100 event records with the same grouping fields produce one row with <strong>Event records in group = 100</strong>. A different origin, destination, log computer or process creates a separate group. Versions can differ within a group and are summarized in NTLM versions.</p>
<p class="table-note">These are investigation groups, not confirmed applications or unique connections. Several groups can describe different observations of the same authentication. For one row per collected Windows event, use the separate <a href="#observations">individual event records</a> block.</p>
<p class="table-note"><strong>Target server / service</strong> is the resource the caller requested, not the DC validating the account. Event 4776 generally does not identify that resource. Missing evidence stays Not recorded.</p>
<p class="table-note">Validation labels distinguish Security 4776 from NTLM/Operational evidence; the same DC may appear in both.</p>
<p class="table-note"><strong>Event recorded on</strong> is the computer writing the evidence: the validator for a 4776, or the receiver for incoming NTLM records. It is not necessarily the requested resource. Open Details on a row for its processes, UTC dates and next check; group numbers are local to this report.</p>
<p class="table-note">App starting the connection is known only when client-side evidence supplies it; on a receiving server it is not the remote client's application. First/last dates bound the group's evidence, not continuous activity. Referenced records counts evidence references, not unique connections. Long evidence-ID lists and all original fields remain in CSV/JSON exports.</p>
</details>
$(ConvertTo-NtlmHtmlTable -Rows $dependencyRows -Columns @('GroupNumber','RecordingComputer','Caller','QualifiedAccount','Destination','Versions','ObservationCount','ObservationPoint') -Id 'dependencies-table' -RowDetailColumns @('InitiatingProcess','LocalProcess','FirstObservedUtc','LastObservedUtc','Owner','Investigation','EvidenceCount') -Paginated -SortKeys @{ Versions = 'VersionOrder' })
<p class="read-next"><strong>Next step:</strong> assign each relevant group to an owner, confirm the business dependency and test a supported authentication change before introducing restrictions.</p></section>
<section class="card" id="observations"><h2>Individual events - technical investigation</h2>
<p class="section-intro">Optional evidence review for a specific case, not another summary. Tables show at most the first 500 event records; their filters do not search the remaining records. Use <a href="Events.csv" download>Events.csv</a> for all collected events or <a href="NtlmAudit.json" download>NtlmAudit.json</a> for complete evidence and raw XML.</p>
<details class="technical" id="observation-details"><summary>Inspect individual event records</summary>
<p class="section-intro">Each row is one collected Windows log entry. The log computer tells you where it was written; the role tells you which step it describes. The initiating computer and requested destination come from the event's fields, not from assumptions about the log computer.</p>
<p class="section-intro"><strong>Recorded at (UTC)</strong> is the event time, not your browser's local time. <strong>Event ID</strong> identifies the Windows event type. <strong>Reported outcome</strong> has the meanings explained above; Not recorded means Windows did not provide that field in this evidence.</p>
$(ConvertTo-NtlmHtmlTable -Rows $Report.Events -Columns @('TimeUtc','SourceComputer','ObservationPoint','EventId','AccountName','ClientName','TargetName','InitiatingProcess','LocalProcess','NtlmVersion','AuthenticationResult') -Id 'events-table')
<details class="technical"><summary>Full event fields, protection indicators and provenance</summary>
<p>For technical verification: provider and Event ID identify the event type; Record ID identifies an entry within its Windows log, not a unique authentication. MIC helps protect the NTLM exchange from modification, while channel/service binding tie authentication to the intended channel or service. Missing indicators do not prove protection was absent. Use the retained raw XML for the exact original fields.</p>
$(ConvertTo-NtlmHtmlTable -Rows $Report.Events -Columns $eventColumns -Id 'events-details' -Deferred)
</details><p class="read-next"><strong>Next step:</strong> use the log computer, Windows log, timestamp, Event ID and Record ID to verify the original record when investigating a flow.</p></details></section>
<section class="card" id="exports"><h2>Where can I find the complete data?</h2>
<p class="section-intro">Accounts and usage groups show 50 rows per page, with search and sorting across all their rows. Other tables show up to 500 rows; their filters apply only to displayed rows. CSV/JSON retain the complete collected datasets. Summary counts use all collected records, not just the current page or filter.</p>
<dl class="terms">
<div><dt>Events.csv</dt><dd>One row per normalized event record, for detailed investigation or spreadsheet analysis.</dd></div>
<div><dt>Accounts.csv</dt><dd>Complete account/scope action list, including version counts, all recorded origins/destinations and missing-field counts. Anonymous and unattributed records are separate in the report.</dd></div>
<div><dt>Dependencies.csv</dt><dd>One row per usage group, to prepare owner follow-up and remediation work.</dd></div>
<div><dt>Coverage.csv</dt><dd>One row per computer/provider collection check, including failures and limitations.</dd></div>
<div><dt>NtlmAudit.json</dt><dd>The complete collected evidence, including run context, raw event XML and the original named fields. Offline coverage rows describe imports, not live collection checks.</dd></div>
</dl>
<div class="export-links"><a href="Accounts.csv" download>Account action list CSV</a><a href="Events.csv" download>Events CSV</a><a href="Dependencies.csv" download>Dependencies CSV</a><a href="Coverage.csv" download>Coverage CSV</a><a href="NtlmAudit.json" download>Full evidence JSON</a></div>
<p class="muted">Full raw XML, named fields and provider templates are retained in NtlmAudit.json. CSV formula-like values are prefixed with an apostrophe; JSON preserves the originals.</p>
<p class="read-next"><strong>Keep these files private.</strong> They contain account names, computer names and application paths. HTML labels are simplified for reading; original field names and status/role codes remain unchanged in the exports.</p>
</section>
<noscript><p class="notice">JavaScript is disabled. Summary tables and native expandable explanations remain accessible; account/usage tables show only their first 50 rows. Row filters, sorting, pagination and on-demand technical tables are unavailable. Use the complete CSV/JSON exports for all technical fields.</p></noscript>
</main><footer class="footer">Generated by Invoke-NtlmAudit.ps1 / Self-contained report / Sensitive authentication evidence - do not publish</footer>
</div>
<script>
function createAuditCell(cell) {
    var td = document.createElement('td');
    var value = document.createElement('span');
    value.className = 'cell-value';
    if (cell === null) {
        value.classList.add('missing');
        value.textContent = 'Not recorded';
    } else if (typeof cell === 'object') {
        var badge = document.createElement('span');
        badge.className = 'badge ' + cell.tone;
        badge.dataset.raw = cell.raw;
        badge.title = 'Export value: ' + cell.raw;
        badge.textContent = cell.text;
        value.appendChild(badge);
    } else {
        value.textContent = cell;
    }
    td.appendChild(value);
    return td;
}
function initializePagedTable(table) {
    var pending = document.getElementById(table.id + '-pending');
    try {
        var data = document.getElementById(table.dataset.paginated);
        var payload = JSON.parse(data.textContent);
        var buttons = Array.from(table.querySelectorAll('thead .sort-button'));
        if (!Array.isArray(payload.rows) || !Array.isArray(payload.detailLabels) ||
            payload.rows.some(function (row) {
                return !Array.isArray(row.cells) || row.cells.length !== buttons.length ||
                    !Array.isArray(row.sort) || row.sort.length !== buttons.length ||
                    !Array.isArray(row.details) || row.details.length !== payload.detailLabels.length;
            })) throw new Error('Invalid paginated table data.');
        function cellText(cell) {
            return cell === null ? 'Not recorded' : typeof cell === 'object' ? cell.text + ' ' + cell.raw : String(cell);
        }
        var records = payload.rows.map(function (row, index) {
            return {
                row: row, index: index,
                search: (row.cells.map(cellText).join(' ') + ' ' + row.details.map(cellText).join(' ') + ' ' + row.search).toLowerCase()
            };
        });
        var input = document.getElementById(table.id + '-filter');
        var count = document.getElementById(table.id + '-count');
        var empty = document.querySelector('[data-for="' + table.id + '"]');
        var pager = document.getElementById(table.id + '-pager');
        var previous = pager.querySelector('[data-page="previous"]');
        var next = pager.querySelector('[data-page="next"]');
        var reset = pager.querySelector('[data-page="reset"]');
        var status = pager.querySelector('[data-page-status]');
        var collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
        var filtered = records.slice();
        var pageIndex = 0;
        var sortIndex = null;
        var direction = 1;
        function render() {
            var pages = Math.ceil(filtered.length / 50);
            pageIndex = Math.max(0, Math.min(pageIndex, pages - 1));
            var start = pageIndex * 50;
            var fragment = document.createDocumentFragment();
            filtered.slice(start, start + 50).forEach(function (record) {
                var row = document.createElement('tr');
                record.row.cells.forEach(function (cell) { row.appendChild(createAuditCell(cell)); });
                if (payload.detailLabels.length) {
                    var td = document.createElement('td');
                    var details = document.createElement('details');
                    details.className = 'row-details';
                    var summary = document.createElement('summary');
                    summary.textContent = 'Details';
                    summary.setAttribute('aria-label', record.row.label);
                    var facts = document.createElement('dl');
                    facts.className = 'row-facts';
                    facts.tabIndex = 0;
                    payload.detailLabels.forEach(function (label, index) {
                        var fact = document.createElement('div');
                        var dt = document.createElement('dt');
                        dt.textContent = label;
                        var dd = document.createElement('dd');
                        var value = record.row.details[index];
                        dd.textContent = value === null ? 'Not recorded' : String(value);
                        if (value === null) dd.className = 'missing';
                        fact.append(dt, dd);
                        facts.appendChild(fact);
                    });
                    details.append(summary, facts);
                    td.appendChild(details);
                    row.appendChild(td);
                }
                fragment.appendChild(row);
            });
            table.tBodies[0].replaceChildren(fragment);
            count.textContent = (filtered.length ? start + 1 : 0) + '-' + Math.min(start + 50, filtered.length) +
                ' of ' + filtered.length + ' matching / ' + records.length + ' total';
            status.textContent = 'Page ' + (pages ? pageIndex + 1 : 0) + ' of ' + pages;
            previous.disabled = pageIndex === 0;
            next.disabled = pageIndex + 1 >= pages;
            reset.disabled = sortIndex === null;
            empty.hidden = filtered.length !== 0;
            table.closest('.table-scroll').scrollTop = 0;
        }
        function apply() {
            var query = input.value.trim().toLowerCase();
            filtered = records.filter(function (record) { return record.search.includes(query); });
            if (sortIndex !== null) filtered.sort(function (a, b) {
                var left = a.row.sort[sortIndex], right = b.row.sort[sortIndex];
                if (left === null) return right === null ? a.index - b.index : 1;
                if (right === null) return -1;
                var comparison = typeof left === 'number' && typeof right === 'number' ?
                    left - right : collator.compare(String(left), String(right));
                return comparison * direction || a.index - b.index;
            });
            pageIndex = 0;
            render();
        }
        input.addEventListener('input', apply);
        buttons.forEach(function (button, index) {
            button.addEventListener('click', function () {
                direction = sortIndex === index ? -direction : 1;
                sortIndex = index;
                buttons.forEach(function (other, otherIndex) {
                    other.closest('th').setAttribute('aria-sort', otherIndex === index ?
                        direction === 1 ? 'ascending' : 'descending' : 'none');
                });
                apply();
            });
        });
        previous.addEventListener('click', function () { pageIndex--; render(); });
        next.addEventListener('click', function () { pageIndex++; render(); });
        reset.addEventListener('click', function () {
            sortIndex = null;
            buttons.forEach(function (button) { button.closest('th').setAttribute('aria-sort', 'none'); });
            apply();
        });
        render();
        buttons.forEach(function (button) { button.disabled = false; });
        input.closest('.table-tools').hidden = false;
        pager.hidden = false;
        pending.hidden = true;
        data.remove();
    } catch (error) {
        pending.textContent = 'Could not enable pagination, sorting and full-table search. Use the complete CSV/JSON exports. ' + error.message;
        pending.setAttribute('role', 'alert');
        console.error('Could not initialize paginated table ' + table.id, error);
    }
}
function initializeFilter(input) {
    var table = document.getElementById(input.dataset.table);
    var rows = Array.from(table.tBodies[0].rows);
    var count = document.getElementById(input.dataset.table + '-count');
    var originalCount = count.textContent;
    var empty = document.querySelector('[data-for="' + input.dataset.table + '"]');
    var searchable = rows.map(function (row) {
        var raw = Array.from(row.querySelectorAll('[data-raw]')).map(function (cell) { return cell.dataset.raw; }).join(' ');
        return (row.textContent + ' ' + raw).toLowerCase();
    });
    input.addEventListener('input', function () {
        var query = input.value.trim().toLowerCase();
        var visible = 0;
        rows.forEach(function (row, index) {
            row.hidden = !searchable[index].includes(query);
            if (!row.hidden) visible++;
        });
        count.textContent = query ? visible + ' matching / ' + rows.length + ' displayed rows' : originalCount;
        empty.hidden = visible !== 0;
    });
    input.closest('.table-tools').hidden = false;
}
document.querySelectorAll('input[data-table]').forEach(function (input) {
    var table = document.getElementById(input.dataset.table);
    if (!table.hasAttribute('data-deferred') && !table.hasAttribute('data-paginated')) initializeFilter(input);
});
document.querySelectorAll('table[data-paginated]').forEach(initializePagedTable);
document.querySelectorAll('table[data-deferred]').forEach(function (table) {
    var details = table.closest('details');
    function loadRows() {
        if (!details.open || !table.hasAttribute('data-deferred')) return;
        var pending = document.getElementById(table.id + '-pending');
        try {
            var data = document.getElementById(table.dataset.deferred);
            var rows = JSON.parse(data.textContent).rows;
            var fragment = document.createDocumentFragment();
            rows.forEach(function (cells) {
                var row = document.createElement('tr');
                cells.forEach(function (cell) {
                    row.appendChild(createAuditCell(cell));
                });
                fragment.appendChild(row);
            });
            table.tBodies[0].replaceChildren(fragment);
            initializeFilter(document.getElementById(table.id + '-filter'));
            table.removeAttribute('data-deferred');
            data.remove();
            pending.hidden = true;
        } catch (error) {
            pending.textContent = 'Could not display this technical table. Use the complete CSV/JSON exports. ' + error.message;
            pending.setAttribute('role', 'alert');
            console.error('Could not display technical table ' + table.id, error);
        }
    }
    details.addEventListener('toggle', loadRows);
    loadRows();
});
</script>
</body></html>
"@
    $htmlPath = Join-Path $Directory 'NtlmAudit.html'
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding utf8 -ErrorAction Stop
    $htmlPath
}

function Invoke-NtlmAuditRun {
    [CmdletBinding()]
    param(
        [string[]]$ComputerName,
        [switch]$AllDomainControllers,
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\S')]
        [string]$Domain,
        [string[]]$EventXmlPath,
        [datetimeoffset]$StartTime,
        [datetimeoffset]$EndTime,
        [ValidateRange(1, 876000)]
        [int]$LastHours,
        [ValidateRange(1, 1000000)]
        [int]$MaxEventsPerSource = 0,
        [pscredential]$Credential,
        [Parameter(Mandatory)][string]$OutputDir,
        [switch]$OpenReport
    )

    $ErrorActionPreference = 'Stop'
    $launchTime = [datetimeoffset]::Now
    $offline = $EventXmlPath.Count -gt 0
    $hasStart = $PSBoundParameters.ContainsKey('StartTime')
    $hasEnd = $PSBoundParameters.ContainsKey('EndTime')
    if ($PSBoundParameters.ContainsKey('LastHours')) {
        if ($offline -or $hasStart -or $hasEnd) { throw 'LastHours is live-only and cannot be combined with StartTime or EndTime.' }
        $EndTime = $launchTime
        $StartTime = $EndTime.AddHours(-$LastHours)
    }
    elseif (-not $offline -and (-not $hasStart -or -not $hasEnd)) {
        throw 'Live collection requires LastHours or both StartTime and EndTime.'
    }
    elseif ($offline) {
        if (-not $hasStart) { $StartTime = $launchTime.AddDays(-1) }
        if (-not $hasEnd) { $EndTime = $launchTime }
    }
    if ($StartTime -ge $EndTime) { throw 'StartTime must be earlier than EndTime.' }
    if ($EndTime -gt [datetimeoffset]::Now.AddMinutes(5)) { throw 'EndTime must not be in the future.' }
    $scopeCount = [int]($ComputerName.Count -gt 0) + [int]($EventXmlPath.Count -gt 0) + [int]$AllDomainControllers.IsPresent
    if ($scopeCount -ne 1) {
        throw 'Specify either ComputerName, AllDomainControllers or EventXmlPath; choose exactly one scope.'
    }
    if ($PSBoundParameters.ContainsKey('Domain') -and -not $AllDomainControllers) { throw 'Domain requires AllDomainControllers.' }
    if (Test-Path -LiteralPath $OutputDir) { throw "Output path already exists: $OutputDir" }
    $observations = [System.Collections.Generic.List[object]]::new()
    $coverage = [System.Collections.Generic.List[object]]::new()
    $issues = [System.Collections.Generic.List[string]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()
    $rejectedEvents = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.Dictionary[string,string]]::new()
    $duplicates = 0
    $mode = if ($EventXmlPath.Count -gt 0) { 'Xml' } else { 'Live' }
    $batches = [System.Collections.Generic.List[object]]::new()

    if ($mode -eq 'Live') {
        if (-not $IsWindows) { throw 'Live collection requires Windows. Use EventXmlPath for offline analysis.' }
        if ($AllDomainControllers) {
            Import-Module -Name ActiveDirectory -ErrorAction Stop
            $discoveryArguments = @{ Filter = '*'; ErrorAction = 'Stop' }
            if ($Domain) { $discoveryArguments.Server = $Domain }
            if ($null -ne $Credential) { $discoveryArguments.Credential = $Credential }
            $controllers = @(Get-ADDomainController @discoveryArguments)
            if ($controllers.Count -eq 0) { throw 'No domain controllers were discovered. Check the domain and directory access.' }
            $ComputerName = @($controllers | ForEach-Object {
                if ([string]::IsNullOrWhiteSpace($_.HostName)) { throw 'Domain controller discovery returned an empty HostName.' }
                $_.HostName
            } | Sort-Object -Unique)
        }
        $collector = ${function:Get-NtlmSourceData}
        foreach ($computer in ($ComputerName | Sort-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($computer)) { throw 'ComputerName contains an empty value.' }
            try {
                if ($computer -in @('.', 'localhost', $env:COMPUTERNAME)) {
                    $batch = & $collector $StartTime.UtcDateTime $EndTime.UtcDateTime $MaxEventsPerSource
                }
                else {
                    $arguments = @{
                        ComputerName = $computer
                        ScriptBlock = $collector
                        ArgumentList = @($StartTime.UtcDateTime, $EndTime.UtcDateTime, $MaxEventsPerSource)
                        ErrorAction = 'Stop'
                    }
                    if ($null -ne $Credential) { $arguments.Credential = $Credential }
                    $batch = Invoke-Command @arguments
                }
                if ($null -eq $batch -or $batch -is [array] -or
                    $batch.PSObject.Properties.Name -notcontains 'Coverage' -or
                    $batch.PSObject.Properties.Name -notcontains 'Events' -or
                    $batch.PSObject.Properties.Name -notcontains 'MetadataErrors' -or
                    @($batch.Coverage).Count -eq 0) {
                    throw 'The source did not return the expected collection/coverage object.'
                }
                foreach ($row in $batch.Coverage) {
                    $coverage.Add($row)
                    if ($row.Status -eq 'Error') { $errors.Add("$computer / $($row.Provider): $($row.Error)") }
                    if ($row.Status -in 'Disabled','Unsupported','Error') { $issues.Add("$computer / $($row.Provider): $($row.Status)") }
                    if ($row.RetentionUnproven) { $issues.Add("$computer / $($row.Channel): oldest retained event is newer than the requested start; retention coverage is unproven.") }
                    if ($row.Truncated) { $issues.Add("$computer / $($row.Provider): collection truncated at $MaxEventsPerSource newest matching events.") }
                }
                foreach ($message in $batch.MetadataErrors) { $issues.Add("$computer / $message"); $errors.Add("$computer / $message") }
                $batches.Add([pscustomobject]@{ Label = $computer; Events = @($batch.Events) })
            }
            catch {
                $message = "$computer / remote collection: $($_.Exception.Message)"
                $errors.Add($message)
                $issues.Add($message)
                $coverage.Add([pscustomobject]@{
                    Computer = $computer; OS = $null; Build = $null; DomainRole = $null
                    Channel = '*'; Provider = '*'; Status = 'Error'
                    RequestedStartUtc = $StartTime.UtcDateTime.ToString('o')
                    RequestedEndUtc = $EndTime.UtcDateTime.ToString('o')
                    Enabled = $null; MaximumSizeInBytes = $null; LogMode = $null
                    OldestAvailableUtc = $null; RetentionUnproven = $true; Truncated = $false
                    Collected = 0; SupportedIds = @(); UnsupportedIds = @(); Templates = @()
                    AuditPolicyCoverage = 'NotVerified'; Error = $_.Exception.Message
                })
            }
        }
    }
    else {
        $issues.Add('Offline XML import: source machine coverage, logging policy, retention and export completeness are not assessed.')
        foreach ($path in ($EventXmlPath | Sort-Object -Unique)) {
            try {
                $file = Get-Item -LiteralPath $path -ErrorAction Stop
                if ($file.PSIsContainer) { throw 'Expected an XML file, not a directory.' }
                $document = Read-NtlmXml -Text (Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop)
                $root = $document.DocumentElement
                $nodes = if ($root.LocalName -eq 'Event') { @($root) }
                    elseif ($root.LocalName -eq 'Events') { @($root.SelectNodes("*[local-name()='Event']")) }
                    else { throw 'Expected an Event or Events XML root.' }
                if ($nodes.Count -eq 0) { throw 'No Event elements found in the XML file.' }
                $batches.Add([pscustomobject]@{ Label = $file.Name; Events = @($nodes | ForEach-Object { $_.OuterXml }) })
                $coverage.Add([pscustomobject]@{
                    Computer = $file.Name; OS = $null; Build = $null; DomainRole = $null
                    Channel = 'Offline XML'; Provider = '*'; Status = 'ImportedEvidenceOnly'
                    RequestedStartUtc = $StartTime.UtcDateTime.ToString('o')
                    RequestedEndUtc = $EndTime.UtcDateTime.ToString('o')
                    Enabled = $null; MaximumSizeInBytes = $null; LogMode = $null
                    OldestAvailableUtc = $null; RetentionUnproven = $true; Truncated = $false
                    Collected = $nodes.Count; SupportedIds = @(); UnsupportedIds = @(); Templates = @()
                    AuditPolicyCoverage = 'NotVerified'; Error = $null
                })
            }
            catch {
                $message = "$path / XML import: $($_.Exception.Message)"
                $errors.Add($message)
                $issues.Add($message)
            }
        }
    }
    $ignored = 0
    foreach ($batch in $batches) {
        foreach ($xml in $batch.Events) {
            try {
                $event = Convert-NtlmAuditEvent -Xml $xml
                if ($null -eq $event) { $ignored++; continue }
                $time = [datetimeoffset]::Parse($event.TimeUtc, [cultureinfo]::InvariantCulture)
                if ($time -lt $StartTime -or $time -gt $EndTime) { $ignored++; continue }
                if ($seen.ContainsKey($event.EvidenceId)) {
                    if ($seen[$event.EvidenceId] -ne $event.RawXml) { throw 'Conflicting payloads share the same event provenance.' }
                    $duplicates++
                    continue
                }
                $seen.Add($event.EvidenceId, $event.RawXml)
                $observations.Add($event)
                foreach ($warning in $event.ParsingWarnings) { $issues.Add("$($event.EvidenceId): $warning") }
            }
            catch {
                $message = "$($batch.Label) / event normalization: $($_.Exception.Message)"
                $errors.Add($message)
                $issues.Add($message)
                $rejectedEvents.Add([pscustomobject]@{
                    Source = $batch.Label; Error = $_.Exception.Message; RawXml = $xml
                })
            }
        }
    }
    $events = @($observations.ToArray() | Sort-Object TimeUtc, SourceComputer, RecordId)
    $dependencies = @(Get-NtlmDependency -Events $events | Sort-Object ObservationCount -Descending)
    $status = if ($errors.Count -gt 0 -or $issues.Count -gt 0) { 'Partial' } else { 'Collected' }
    $report = [pscustomobject][ordered]@{
        Run = [pscustomobject]@{
            ToolVersion = '1.1.1'; Mode = $mode; Status = $status
            Scope = $(if ($AllDomainControllers) { 'AllDomainControllers' } elseif ($mode -eq 'Xml') { 'EventXmlPath' } else { 'ComputerName' })
            Domain = $(if ($AllDomainControllers -and $Domain) { $Domain } else { $null })
            Computers = @($ComputerName | Sort-Object -Unique)
            GeneratedUtc = [datetime]::UtcNow.ToString('o')
            StartUtc = $StartTime.UtcDateTime.ToString('o'); EndUtc = $EndTime.UtcDateTime.ToString('o')
            MaxEventsPerSource = $(if ($mode -eq 'Live' -and $MaxEventsPerSource -gt 0) { $MaxEventsPerSource } else { $null })
            DuplicateRecords = $duplicates; IgnoredRecords = $ignored
            ErrorCount = $errors.Count; AuditPolicyCoverage = 'NotVerified'
            CountMeaning = 'Observations, not unique authentications. Dependency groups remain separate by observation point.'
        }
        Issues = @($issues.ToArray() | Sort-Object -Unique)
        Coverage = @($coverage.ToArray())
        Dependencies = $dependencies
        Events = $events
        RejectedEvents = @($rejectedEvents.ToArray())
    }
    $htmlPath = Export-NtlmReport -Report $report -Directory $OutputDir
    foreach ($issue in $report.Issues) { Write-Warning $issue }
    Write-Host ("NTLM report: {0}" -f $htmlPath)
    if ($errors.Count -gt 0) {
        Write-Warning "Audit incomplete: $($errors.Count) collection/normalization error(s). Partial reports were saved to $OutputDir. Review Collection checks in the HTML report."
    }
    if ($OpenReport) { Invoke-Item -LiteralPath $htmlPath -ErrorAction Stop }
    [pscustomobject]@{
        Status = $status; ObservationCount = $events.Count; DependencyGroupCount = $dependencies.Count
        ErrorCount = $errors.Count; HtmlPath = $htmlPath; JsonPath = (Join-Path $OutputDir 'NtlmAudit.json')
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $arguments = @{} + $PSBoundParameters
    $arguments.OutputDir = $OutputDir
    $result = Invoke-NtlmAuditRun @arguments
    $result
    if ($result.ErrorCount -gt 0) { exit 1 }
    exit 0
}
