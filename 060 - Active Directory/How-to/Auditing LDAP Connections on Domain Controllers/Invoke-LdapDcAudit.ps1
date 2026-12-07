#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 8760)][int]$Hours = 24,
    [ValidateRange(1, 1000000)][int]$MaxEventsPerSource = 10000,
    [ValidateRange(1, 10000)][int]$Samples = 12,
    [ValidateRange(1, 3600)][int]$IntervalSeconds = 5,
    [ValidateNotNullOrEmpty()][string]$OutDir = (Join-Path $PWD ('LDAP_Audit_{0}_{1}' -f
        (Get-Date -Format 'yyyyMMdd_HHmmss'), [guid]::NewGuid().ToString('N').Substring(0, 8))),
    [switch]$ResolveClientNames
)

$DCs = @(
    'dc01.example.test'
    'dc02.example.test'
)

function ConvertFrom-LdapAuditEvent {
    param([xml]$Xml, [string]$DC)

    # Classic events carry Qualifiers: read the node text, not the XmlElement object.
    $eventId = $Xml.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']/*[local-name()='EventID']")
    if ($null -eq $eventId -or [string]::IsNullOrWhiteSpace($eventId.InnerText)) { throw 'Missing System/EventID.' }
    $id = [int]$eventId.InnerText
    $data = @($Xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))
    $fields = @{}
    foreach ($node in $data) {
        $name = $node.GetAttribute('Name')
        if ($name) { $fields[$name] = [string]$node.InnerText }
    }
    $time = ([datetimeoffset]::Parse([string]$Xml.Event.System.TimeCreated.SystemTime)).UtcDateTime.ToString('o')
    $row = [ordered]@{
        RecordType = 'Observation'; DC = $DC; Source = ''; Status = 'Observed'
        FirstSeenUtc = $time; LastSeenUtc = $time
        ClientIP = $null; ClientPort = $null; DCIP = $null; DCPort = $null
        AttemptedIdentity = $null; BindingType = $null
        ContextSID = $null; ContextIdentity = $null; IdentityResolutionStatus = $null
        EventUserSID = $null; Operation = $null; OperationId = $null; ElapsedMilliseconds = $null
        RecordId = [string]$Xml.Event.System.EventRecordID; Details = ''
    }
    $endpoint = $null
    if ($id -eq 5156) {
        if ([string]$Xml.Event.System.Provider.Name -ne 'Microsoft-Windows-Security-Auditing') {
            throw 'Unexpected provider for event 5156.'
        }
        foreach ($name in 'Direction', 'Protocol', 'SourceAddress', 'SourcePort', 'DestAddress', 'DestPort') {
            if ([string]::IsNullOrWhiteSpace($fields[$name])) { throw "Missing 5156 field: $name" }
        }
        # %%14592 = inbound. Filtering is repeated here to reject unrelated input.
        if ($fields.Direction -ne '%%14592' -or $fields.Protocol -ne '6' -or
            $fields.DestPort -notin @('389', '636', '3268', '3269')) { return }
        foreach ($name in 'SourceAddress', 'DestAddress') {
            $address = [System.Net.IPAddress]::None
            if (-not [System.Net.IPAddress]::TryParse($fields[$name], [ref]$address)) {
                throw "Invalid 5156 $name : $($fields[$name])"
            }
        }
        [uint16]$port = 0
        if (-not [uint16]::TryParse($fields.SourcePort, [ref]$port)) { throw 'Invalid 5156 source port.' }
        $row.Source = 'Security/5156'
        $row.ClientIP = $fields.SourceAddress
        $row.ClientPort = $port
        $row.DCIP = $fields.DestAddress
        $row.DCPort = [int]$fields.DestPort
        $row.Details = 'WFP permitted inbound TCP; not proof of LDAP, TLS or successful bind.'
    } elseif ($id -eq 2889) {
        if ([string]$Xml.Event.System.Provider.Name -ne 'Microsoft-Windows-ActiveDirectory_DomainService') {
            throw 'Unexpected provider for event 2889.'
        }
        if ($data.Count -lt 2) { throw 'Event 2889 has unexpected fields.' }
        $endpoint = [string]$data[0].InnerText
        $row.Source = 'Directory Service/2889'
        $row.AttemptedIdentity = [string]$data[1].InnerText
        if ($data.Count -gt 2) { $row.BindingType = [string]$data[2].InnerText }
        $row.Details = "Attempted identity only; DC destination IP/port not reported. Endpoint: $endpoint"
    } elseif ($id -in @(1138, 1139)) {
        if ([string]$Xml.Event.System.Provider.Name -ne 'Microsoft-Windows-ActiveDirectory_DomainService') {
            throw "Unexpected provider for event $id."
        }
        # The published templates have eight parameters; 1139 inserts elapsed time before the SID.
        if ($data.Count -ne 8) { throw "Event $id has an unsupported field layout: expected 8, found $($data.Count)." }
        $offset = if ($id -eq 1139) { 1 } else { 0 }
        foreach ($index in @(0, (1 + $offset), (2 + $offset), (3 + $offset))) {
            if ([string]::IsNullOrWhiteSpace([string]$data[$index].InnerText)) {
                throw "Event $id is missing required parameter $($index + 1)."
            }
        }
        $row.Source = "Directory Service/$id"
        $row.Operation = [string]$data[0].InnerText
        $row.ContextSID = [System.Security.Principal.SecurityIdentifier]::new([string]$data[1 + $offset].InnerText).Value
        $endpoint = [string]$data[2 + $offset].InnerText
        $row.OperationId = [string]$data[3 + $offset].InnerText
        if ($id -eq 1139) {
            [long]$elapsed = 0
            if (-not [long]::TryParse([string]$data[1].InnerText, [ref]$elapsed) -or $elapsed -lt 0) {
                throw 'Event 1139 has an invalid elapsed time.'
            }
            $row.ElapsedMilliseconds = $elapsed
        }
        $security = $Xml.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']/*[local-name()='Security']")
        if ($null -ne $security -and $security.GetAttribute('UserID')) {
            $row.EventUserSID = [System.Security.Principal.SecurityIdentifier]::new($security.GetAttribute('UserID')).Value
        }
        $extra = for ($index = 4 + $offset; $index -lt $data.Count; $index++) {
            "Data$($index - 3 - $offset)=$($data[$index].InnerText)"
        }
        $phase = if ($id -eq 1138) { 'entry' } else { 'exit' }
        $row.Details = "LDAP function $phase; SID is operation context, not proof of a successful bind. Destination port, TLS and signing are not established. $($extra -join '; ')"
    } else {
        throw "Unsupported event ID: $id"
    }
    if ($null -ne $endpoint) {
        $separator = $endpoint.LastIndexOf(':')
        $address = [System.Net.IPAddress]::None
        [uint16]$port = 0
        if ($separator -lt 1 -or
            -not [System.Net.IPAddress]::TryParse(
                $endpoint.Substring(0, $separator).TrimStart('[').TrimEnd(']'), [ref]$address) -or
            -not [uint16]::TryParse($endpoint.Substring($separator + 1), [ref]$port)) {
            throw "Cannot parse $id client endpoint: $endpoint"
        }
        $row.ClientIP = $address.ToString()
        $row.ClientPort = $port
    }
    [pscustomobject]$row
}

function Resolve-LdapAuditIdentity {
    param([string]$Sid)

    $identifier = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $identifier.Translate([System.Security.Principal.NTAccount]).Value
}

function Get-LdapDcData {
    param($DC, $StartUtc, $EndUtc, $MaxEvents, $SampleCount, $DelaySeconds, $Parser, $SidResolver)

    $parseEvent = [scriptblock]::Create($Parser)
    $resolveIdentity = [scriptblock]::Create($SidResolver)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $identityCache = @{}
    $identityFailures = New-Object 'System.Collections.Generic.List[string]'
    function Add-Coverage($Source, $Status, $Count, $Errors, $Details) {
        $rows.Add([pscustomobject]@{
            RecordType = 'Coverage'; DC = $DC; Source = $Source; Status = $Status
            Records = $Count; Errors = $Errors; Details = $Details
        })
    }
    try {
        $policy = & auditpol.exe /get '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' 2>&1
        if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $($policy -join ' ')" }
        Add-Coverage 'WFP policy (current)' 'Checked' $null 0 ($policy -join [Environment]::NewLine)
    } catch {
        Add-Coverage 'WFP policy (current)' 'Failed' $null 1 $_.Exception.Message
    }
    try {
        $diagnostics = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' -ErrorAction Stop
        $level = $diagnostics.'16 LDAP Interface Events'
        $state = if ($null -ne $level -and $level -ge 2) { 'Checked' } else { 'NotEnabled' }
        Add-Coverage 'LDAP diagnostics (current)' $state $null 0 "16 LDAP Interface Events = $level. Current settings do not establish past coverage."
        $traceState = if ($level -eq 5) { 'Checked' } else { 'NotEnabled' }
        Add-Coverage 'LDAP verbose diagnostics (current)' $traceState $null 0 "16 LDAP Interface Events = $level. Events 1138/1139 require level 5 during the observation window. Retained events are queried regardless of the current level."
    } catch {
        Add-Coverage 'LDAP diagnostics (current)' 'Failed' $null 1 $_.Exception.Message
        Add-Coverage 'LDAP verbose diagnostics (current)' 'Failed' $null 1 $_.Exception.Message
    }

    $startText = ([datetime]$StartUtc).ToUniversalTime().ToString('o')
    $endText = ([datetime]$EndUtc).ToUniversalTime().ToString('o')
    $window = "TimeCreated[@SystemTime >= '$startText' and @SystemTime <= '$endText']"
    $queries = @(
        @{
            Source = 'Security/5156'; Log = 'Security'
            XPath = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=5156 and $window]] and *[EventData[Data[@Name='Direction']='%%14592' and Data[@Name='Protocol']='6' and (Data[@Name='DestPort']='389' or Data[@Name='DestPort']='636' or Data[@Name='DestPort']='3268' or Data[@Name='DestPort']='3269')]]"
        }
        @{
            Source = 'Directory Service/2889'; Log = 'Directory Service'
            XPath = "*[System[Provider[@Name='Microsoft-Windows-ActiveDirectory_DomainService'] and EventID=2889 and $window]]"
        }
        @{
            Source = 'Directory Service/1138'; Log = 'Directory Service'
            XPath = "*[System[Provider[@Name='Microsoft-Windows-ActiveDirectory_DomainService'] and EventID=1138 and $window]]"
        }
        @{
            Source = 'Directory Service/1139'; Log = 'Directory Service'
            XPath = "*[System[Provider[@Name='Microsoft-Windows-ActiveDirectory_DomainService'] and EventID=1139 and $window]]"
        }
    )
    foreach ($query in $queries) {
        $parsed = 0; $parseErrors = 0; $eventsRead = 0; $queryError = $null
        $oldestText = 'Oldest retained event unavailable.'
        try {
            $oldest = Get-WinEvent -LogName $query.Log -Oldest -MaxEvents 1 -ErrorAction Stop
            $oldestText = "Oldest retained channel event: $($oldest.TimeCreated.ToUniversalTime().ToString('o')). This does not certify continuous logging."
            if ($oldest.TimeCreated.ToUniversalTime() -gt $StartUtc) {
                $oldestText += ' Channel retention does not reach the requested start.'
                Add-Coverage "$($query.Source) retention" 'RetentionGap' $null 0 $oldestText
            }
        } catch {
            if ($_.FullyQualifiedErrorId.Split(',')[0] -eq 'NoMatchingEventsFound') {
                $oldestText = 'Channel has no retained events; historical coverage is unknown.'
            } else {
                $oldestText = "Retention check failed: $($_.Exception.Message)"
                Add-Coverage "$($query.Source) retention" 'Failed' $null 1 $_.Exception.Message
            }
        }
        try {
            Get-WinEvent -LogName $query.Log -FilterXPath $query.XPath -MaxEvents ($MaxEvents + 1) -ErrorAction Stop |
                ForEach-Object {
                    $eventRecord = $_
                    $eventsRead++
                    if ($eventsRead -le $MaxEvents) {
                        try {
                            $row = & $parseEvent -Xml ([xml]$eventRecord.ToXml()) -DC $DC
                            if ($null -eq $row) { throw 'Event did not match the requested LDAP evidence filter.' }
                            if ($row.ContextSID) {
                                if (-not $identityCache.ContainsKey($row.ContextSID)) {
                                    $identity = @{ Name = $null; Status = 'Failed' }
                                    try {
                                        $identity.Name = & $resolveIdentity -Sid $row.ContextSID
                                        if ([string]::IsNullOrWhiteSpace($identity.Name)) { throw 'SID lookup returned no account name.' }
                                        $identity.Status = 'Resolved'
                                    } catch [System.Security.Principal.IdentityNotMappedException] {
                                        $identity.Status = 'Unresolved'
                                        $identityFailures.Add("$($row.ContextSID): $($_.Exception.Message)")
                                    } catch {
                                        $identityFailures.Add("$($row.ContextSID): $($_.Exception.Message)")
                                    }
                                    $identityCache[$row.ContextSID] = $identity
                                }
                                $row.ContextIdentity = $identityCache[$row.ContextSID].Name
                                $row.IdentityResolutionStatus = $identityCache[$row.ContextSID].Status
                            }
                            $rows.Add($row)
                            $parsed++
                        } catch {
                            $parseErrors++
                            $rows.Add([pscustomobject]@{
                                RecordType = 'ParseError'; DC = $DC; Source = $query.Source
                                Status = 'Failed'; RecordId = $eventRecord.RecordId; Details = $_.Exception.Message
                            })
                        }
                    }
                }
        } catch {
            if ($_.FullyQualifiedErrorId.Split(',')[0] -ne 'NoMatchingEventsFound') {
                $queryError = $_.Exception.Message
            }
        }
        $state = if ($queryError) { 'Failed' }
            elseif ($eventsRead -gt $MaxEvents) { 'Truncated' }
            elseif ($parseErrors -gt 0) { 'Partial' }
            elseif ($parsed -gt 0) { 'Collected' }
            else { 'NoData' }
        $detail = "$oldestText Read: $eventsRead; parsed: $parsed; parse errors: $parseErrors."
        if ($eventsRead -gt $MaxEvents) { $detail += " Only the newest $MaxEvents events were processed." }
        if ($queryError) { $detail += " Query failed: $queryError" }
        $errorCount = $parseErrors
        if ($queryError) { $errorCount++ }
        Add-Coverage $query.Source $state $parsed $errorCount $detail
    }

    $resolved = @($identityCache.Values | Where-Object Status -eq 'Resolved').Count
    $state = if ($identityFailures.Count) { 'Partial' } elseif ($identityCache.Count) { 'Collected' } else { 'NoData' }
    $detail = "$resolved of $($identityCache.Count) unique context SID(s) resolved on this DC. Names reflect current SID mappings, not historical names."
    if ($identityFailures.Count) { $detail += " Lookup failures: $($identityFailures -join '; ')" }
    Add-Coverage 'LDAP context SID resolution' $state $resolved $identityFailures.Count $detail

    $connections = @{}
    $samplingError = $null
    try {
        for ($sample = 0; $sample -lt $SampleCount; $sample++) {
            $time = [datetime]::UtcNow.ToString('o')
            $current = Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName MSFT_NetTCPConnection `
                -Filter 'State = 5 AND (LocalPort = 389 OR LocalPort = 636 OR LocalPort = 3268 OR LocalPort = 3269)' -ErrorAction Stop
            foreach ($connection in $current) {
                $key = '{0}|{1}|{2}|{3}' -f $connection.RemoteAddress,
                    $connection.RemotePort, $connection.LocalAddress, $connection.LocalPort
                if (-not $connections.ContainsKey($key)) {
                    $connections[$key] = [pscustomobject]@{
                        RecordType = 'Observation'; DC = $DC; Source = 'TCP snapshot'; Status = 'Observed'
                        FirstSeenUtc = $time; LastSeenUtc = $time
                        ClientIP = $connection.RemoteAddress; ClientPort = $connection.RemotePort
                        DCIP = $connection.LocalAddress; DCPort = $connection.LocalPort
                        Details = 'Sampled TCP endpoint; repeated samples collapsed, port reuse remains possible.'
                    }
                } else { $connections[$key].LastSeenUtc = $time }
            }
            if ($sample -lt ($SampleCount - 1)) { Start-Sleep -Seconds $DelaySeconds }
        }
    } catch { $samplingError = $_.Exception.Message }
    foreach ($row in $connections.Values) { $rows.Add($row) }
    $state = if ($samplingError) { 'Failed' } elseif ($connections.Count) { 'Collected' } else { 'NoData' }
    $detail = if ($samplingError) { $samplingError } else { "$SampleCount sample(s), $DelaySeconds second(s) between queries; short connections can be missed." }
    $errorCount = if ($samplingError) { 1 } else { 0 }
    Add-Coverage 'TCP snapshot' $state $connections.Count $errorCount $detail
    $rows.ToArray()
}

function Add-LdapClientDnsData {
    param([object[]]$Rows, [string[]]$Controllers)

    $cache = @{}
    $keysByDC = @{}
    foreach ($dc in $Controllers) { $keysByDC[$dc] = New-Object 'System.Collections.Generic.HashSet[string]' }
    foreach ($row in @($Rows | Where-Object { $_.RecordType -eq 'Observation' -and $_.ClientIP })) {
        $address = [System.Net.IPAddress]::None
        $valid = [System.Net.IPAddress]::TryParse([string]$row.ClientIP, [ref]$address)
        if ($valid -and $address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
        $key = if ($valid) { $address.ToString() } else { [string]$row.ClientIP }
        if (-not $cache.ContainsKey($key)) {
            $lookup = [pscustomobject]@{ Names = $null; Status = 'Skipped'; Details = '' }
            if (-not $valid) {
                $lookup.Status = 'Failed'
                $lookup.Details = "Invalid client IP address: $key"
            } elseif ([System.Net.IPAddress]::IsLoopback($address)) {
                $lookup.Details = 'Loopback is local to the observed DC, not the administration machine. Use the DC column.'
            } else {
                $bytes = $address.GetAddressBytes()
                $ipv4 = $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
                $skip = $address.Equals([System.Net.IPAddress]::Any) -or
                    $address.Equals([System.Net.IPAddress]::IPv6Any) -or
                    $address.IsIPv6LinkLocal -or $address.IsIPv6Multicast -or
                    ($ipv4 -and (($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or $bytes[0] -ge 224))
                if ($skip) {
                    $lookup.Details = 'Unspecified, link-local, multicast or reserved address; no PTR lookup from the administration machine.'
                } else {
                    if ($ipv4) {
                        [array]::Reverse($bytes)
                        $queryName = ($bytes -join '.') + '.in-addr.arpa'
                    } else {
                        $digits = (-join ($bytes | ForEach-Object { $_.ToString('x2') })).ToCharArray()
                        [array]::Reverse($digits)
                        $queryName = ($digits -join '.') + '.ip6.arpa'
                    }
                    try {
                        $answers = @(Resolve-DnsName -Name $queryName -Type PTR -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
                        $names = @($answers | Where-Object { $_.Type -eq 'PTR' -and $_.NameHost } |
                            ForEach-Object { ([string]$_.NameHost).Trim().TrimEnd('.') } |
                            Where-Object { $_ } | Sort-Object -Unique)
                        if ($names.Count) {
                            $lookup.Names = $names -join '; '
                            $lookup.Status = 'Resolved'
                            $lookup.Details = "Current PTR answer for $queryName; not a verified machine identity."
                        } else {
                            $lookup.Status = 'NotFound'
                            $lookup.Details = "No PTR names returned for $queryName."
                        }
                    } catch {
                        $errorId = $_.FullyQualifiedErrorId.Split(',')[0]
                        if ($errorId -in @('DNS_ERROR_RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) {
                            $lookup.Status = 'NotFound'
                            $lookup.Details = "No PTR record for $queryName. $($_.Exception.Message)"
                        } else {
                            $lookup.Status = 'Failed'
                            $lookup.Details = "PTR lookup failed for $queryName. $($_.Exception.Message)"
                        }
                    }
                }
            }
            $cache[$key] = $lookup
        }
        [void]$keysByDC[$row.DC].Add($key)
        Add-Member -InputObject $row -NotePropertyMembers @{
            ClientDnsNames = $cache[$key].Names
            DnsResolutionStatus = $cache[$key].Status
            DnsResolutionDetails = $cache[$key].Details
        } -Force
    }

    foreach ($dc in $Controllers) {
        $keys = @($keysByDC[$dc])
        $resolved = @($keys | Where-Object { $cache[$_].Status -eq 'Resolved' }).Count
        $notFound = @($keys | Where-Object { $cache[$_].Status -eq 'NotFound' }).Count
        $skipped = @($keys | Where-Object { $cache[$_].Status -eq 'Skipped' }).Count
        $failed = @($keys | Where-Object { $cache[$_].Status -eq 'Failed' })
        $state = if ($failed.Count) { 'Partial' } elseif ($keys.Count) { 'Checked' } else { 'NoData' }
        $detail = "$($keys.Count) unique IP value(s) annotated: $resolved resolved, $notFound without PTR, $skipped skipped, $($failed.Count) failed. DNS-only queries use the administration machine's configured resolvers; results are cached across DCs."
        if ($failed.Count) {
            $examples = @($failed | Select-Object -First 5 | ForEach-Object { "$($_): $($cache[$_].Details)" })
            $detail += " First failures: $($examples -join '; '). Per-IP details are in the CSV."
        }
        [pscustomobject]@{
            RecordType = 'Coverage'; DC = $dc; Source = 'DNS PTR (admin)'; Status = $state
            Records = $keys.Count; Errors = $failed.Count; Details = $detail
        }
    }
}

function ConvertTo-LdapHtmlReport {
    param([object[]]$Rows, [string[]]$Controllers, [datetime]$StartUtc, [datetime]$EndUtc)

    function Encode($Text) { [System.Net.WebUtility]::HtmlEncode([string]$Text) }
    function Table([object[]]$Items, [System.Collections.IDictionary]$Columns) {
        if (-not $Items.Count) { return '<p class="empty">No observations available. Review collection coverage.</p>' }
        $head = foreach ($key in $Columns.Keys) { "<th scope='col'>$(Encode $Columns[$key])</th>" }
        $body = foreach ($item in $Items) {
            $cells = foreach ($key in $Columns.Keys) {
                $text = Encode $item.$key
                if ($key -eq 'Status') {
                    $class = switch ($item.Status) {
                        'Failed' { 'bad' }
                        { $_ -in 'Partial', 'Truncated', 'RetentionGap', 'NotEnabled' } { 'warn' }
                        default { 'neutral' }
                    }
                    $text = "<span class='badge $class'>$text</span>"
                }
                "<td>$text</td>"
            }
            "<tr>$($cells -join '')</tr>"
        }
        "<div class='table-wrap' tabindex='0'><table><thead><tr>$($head -join '')</tr></thead><tbody>$($body -join '')</tbody></table></div>"
    }
    function SourceCount([object[]]$DcCoverage, [string]$Source, [int]$Count) {
        $status = @($DcCoverage | Where-Object Source -eq $Source | Select-Object -First 1)
        if (-not $status.Count) {
            if ($Count) { return "$Count (status unavailable)" }
            return 'Not collected'
        }
        switch ($status[0].Status) {
            'Failed' {
                if ($Count) { return "$Count (partial; failed)" }
                return 'Unavailable'
            }
            'Partial' { return "$Count (partial)" }
            'Truncated' { return "$Count (truncated)" }
            default { return [string]$Count }
        }
    }

    $observations = @($Rows | Where-Object RecordType -eq 'Observation')
    $coverage = @($Rows | Where-Object RecordType -eq 'Coverage')
    $dnsRequested = @($coverage | Where-Object Source -eq 'DNS PTR (admin)').Count -gt 0
    $issues = @($coverage | Where-Object Status -in @('Failed', 'Partial', 'Truncated', 'RetentionGap', 'NotEnabled'))
    $networkEvents = @($observations | Where-Object Source -eq 'Security/5156')
    $bindEvents = @($observations | Where-Object Source -eq 'Directory Service/2889')
    $traceEvents = @($observations | Where-Object Source -in @('Directory Service/1138', 'Directory Service/1139'))
    $tcpSamples = @($observations | Where-Object Source -eq 'TCP snapshot')
    $clientGroups = @($observations | Where-Object ClientIP | Group-Object ClientIP | Sort-Object Count -Descending)

    $attention = @(foreach ($entry in $coverage) {
        $problem = $null
        $action = $null
        switch ($entry.Status) {
            'RetentionGap' {
                $problem = 'The oldest retained event is newer than the start of the requested window.'
                if ($entry.Details -match 'Oldest retained channel event: (?<time>\S+Z)') {
                    $oldest = [datetime]::MinValue
                    if ([datetime]::TryParse($Matches.time, [ref]$oldest) -and
                        $oldest.ToUniversalTime() -gt $EndUtc.ToUniversalTime()) {
                        $problem = 'The oldest retained event is after the requested event window.'
                    }
                }
                $action = 'Check log retention and when auditing was enabled. The available history may be incomplete.'
            }
            'Truncated' {
                $problem = 'Some matching events were not collected because the limit was reached.'
                $action = 'Increase MaxEventsPerSource or use a shorter event window.'
            }
            'Partial' {
                if ($entry.Source -eq 'LDAP context SID resolution') {
                    $problem = 'Some context SIDs could not be resolved to account names.'
                    $action = 'Review the SID lookup details. The original SIDs and parsed traces are retained; do not infer a missing account name.'
                } elseif ($entry.Source -eq 'DNS PTR (admin)') {
                    $problem = 'Some client IP reverse-DNS lookups failed.'
                    $action = 'Check the configured internal DNS resolvers and per-IP status. LDAP evidence and original IPs are retained; an absent PTR record alone is not a collection error.'
                } else {
                    $problem = 'Some events could not be interpreted.'
                    $action = 'Review the parsing diagnostics and event record IDs below.'
                }
            }
            'Failed' {
                $problem = 'This collection or verification failed.'
                $action = 'Review the details and permissions, then retry the affected source.'
            }
            'NotEnabled' {
                if ($entry.Source -eq 'LDAP verbose diagnostics (current)') {
                    $problem = 'LDAP function-trace logging is not currently set to level 5.'
                    $action = '1138/1139 require level 5 during the observation window. Use a short, approved campaign on selected DCs; retained traces are still collected if logging was later reduced.'
                } else {
                    $problem = 'LDAP diagnostics are currently below level 2.'
                    $action = 'Event 2889 requires level 2 or higher when the bind occurs. Check the current and previous settings.'
                }
            }
        }
        if ($problem) {
            [pscustomobject]@{ DC=$entry.DC; Source=$entry.Source; Finding=$problem; Action=$action; Details=$entry.Details }
        } elseif ($entry.Source -eq 'LDAP verbose diagnostics (current)' -and
            $entry.Details -match '16 LDAP Interface Events =\s*(?<level>\d+)\.' -and
            [long]$Matches.level -eq 5) {
            [pscustomobject]@{
                DC=$entry.DC; Source=$entry.Source
                Finding='LDAP function-trace logging is currently at level 5.'
                Action='Expected during the detailed audit only. Monitor volume, performance and retention; restore the recorded previous value after collection.'
                Details=$entry.Details
            }
        }
    })
    $attentionHtml = if ($attention.Count) {
        Table $attention ([ordered]@{ DC='DC'; Source='Source'; Finding='What needs attention'; Action='Suggested check'; Details='Details' })
    } else {
        '<p class="empty">No collection issues or diagnostic-level warnings were reported. This does not prove that logging was enabled throughout the requested window.</p>'
    }

    $dcSummary = @(foreach ($dc in $Controllers) {
        $dcObservations = @($observations | Where-Object DC -eq $dc)
        $dcCoverage = @($coverage | Where-Object DC -eq $dc)
        [pscustomobject]@{
            DC=$dc
            Network=SourceCount $dcCoverage 'Security/5156' @($dcObservations | Where-Object Source -eq 'Security/5156').Count
            Binds=SourceCount $dcCoverage 'Directory Service/2889' @($dcObservations | Where-Object Source -eq 'Directory Service/2889').Count
            TraceEntry=SourceCount $dcCoverage 'Directory Service/1138' @($dcObservations | Where-Object Source -eq 'Directory Service/1138').Count
            TraceExit=SourceCount $dcCoverage 'Directory Service/1139' @($dcObservations | Where-Object Source -eq 'Directory Service/1139').Count
            TCP=SourceCount $dcCoverage 'TCP snapshot' @($dcObservations | Where-Object Source -eq 'TCP snapshot').Count
        }
    })
    $dcSummaryHtml = Table $dcSummary ([ordered]@{
        DC='DC'; Network='Network events (5156)'; Binds='Insecure binds (2889)'
        TraceEntry='Function entries (1138)'; TraceExit='Function exits (1139)'; TCP='TCP endpoints sampled'
    })

    $portRows = @(foreach ($port in 389, 636, 3268, 3269) {
        $label = switch ($port) {
            389 { 'LDAP' }
            636 { 'LDAPS' }
            3268 { 'Global Catalog' }
            3269 { 'Global Catalog over TLS' }
        }
        [pscustomobject]@{
            Port=$port; TypicalUse=$label
            Network=@($networkEvents | Where-Object DCPort -eq $port).Count
            TCP=@($tcpSamples | Where-Object DCPort -eq $port).Count
        }
    })
    $portsHtml = Table $portRows ([ordered]@{ Port='Port'; TypicalUse='Typical use'; Network='Allowed network events (5156)'; TCP='TCP endpoints sampled' })

    $clientRows = @(foreach ($group in @($clientGroups | Select-Object -First 25)) {
        $items = @($group.Group)
        [pscustomobject]@{
            IP=$group.Name
            ReverseDns=if ($items[0].DnsResolutionStatus -eq 'Resolved') {
                "$($items[0].ClientDnsNames)`nResolved (PTR)"
            } elseif ($items[0].DnsResolutionStatus) {
                "$($items[0].DnsResolutionStatus)`n$($items[0].DnsResolutionDetails)"
            } else { $null }
            Network=@($items | Where-Object Source -eq 'Security/5156').Count
            Binds=@($items | Where-Object Source -eq 'Directory Service/2889').Count
            Traces=@($items | Where-Object Source -in @('Directory Service/1138', 'Directory Service/1139')).Count
            TCP=@($items | Where-Object Source -eq 'TCP snapshot').Count
            DCs=(@($items | Select-Object -ExpandProperty DC -Unique) -join ', ')
        }
    })
    $clientColumns = [ordered]@{ IP='Observed IP' }
    if ($dnsRequested) { $clientColumns['ReverseDns'] = 'Reverse DNS (PTR)' }
    foreach ($entry in ([ordered]@{ Network='5156 events'; Binds='2889 events'; Traces='1138/1139 traces'; TCP='TCP endpoints'; DCs='DCs observed' }).GetEnumerator()) {
        $clientColumns[$entry.Key] = $entry.Value
    }
    $clientsHtml = Table $clientRows $clientColumns
    $dnsMessage = if ($dnsRequested) {
        'Optional PTR lookups ran from the administration machine using its configured DNS resolvers, without LLMNR, NetBIOS or hosts-file fallback. Results, including failures, are cached per IP across DCs. Names describe current DNS, not a verified machine or the historical owner of an IP.'
    } else {
        'Reverse DNS was not requested. Use -ResolveClientNames to add best-effort PTR lookups; IP addresses remain unchanged.'
    }
    $bindShown = @($bindEvents | Sort-Object FirstSeenUtc -Descending | Select-Object -First 25)
    $bindColumns = [ordered]@{
        DC='DC'; FirstSeenUtc='Event UTC'; ClientIP='Client IP'
        AttemptedIdentity='Attempted identity'; BindingType='Bind type'; RecordId='Event record'
    }
    if ($dnsRequested) { $bindColumns['ClientDnsNames'] = 'Reverse DNS (PTR)' }
    $bindsHtml = Table $bindShown $bindColumns
    $bindMessage = if ($bindEvents.Count) {
        "$($bindEvents.Count) insecure bind event(s) were collected. They identify attempted accounts, not necessarily successful authentications."
    } else {
        'No insecure bind events (2889) were collected. This does not prove that all binds were secure: check logging and retention.'
    }
    $traceShown = @($traceEvents | Sort-Object FirstSeenUtc -Descending | Select-Object -First 25)
    $traceColumns = [ordered]@{
        DC='DC'; Source='Trace'; FirstSeenUtc='Event UTC'; ClientIP='Client IP'; ClientPort='Client port'
        ContextIdentity='Context identity'; ContextSID='Context SID'; IdentityResolutionStatus='SID resolution'
        Operation='Function'; OperationId='Operation identifier'; ElapsedMilliseconds='Elapsed ms (1139)'
    }
    if ($dnsRequested) { $traceColumns['ClientDnsNames'] = 'Reverse DNS (PTR)' }
    $tracesHtml = Table $traceShown $traceColumns

    $coverageHtml = Table $coverage ([ordered]@{ DC='DC'; Source='Source'; Status='Status'; Records='Rows'; Errors='Errors'; Details='Coverage / diagnostics' })
    $issueClass = if ($issues.Count) { 'metric issue' } else { 'metric' }
    $dcPanels = for ($index = 0; $index -lt $Controllers.Count; $index++) {
        $dc = $Controllers[$index]
        $evidence = @($observations | Where-Object DC -eq $dc | Sort-Object FirstSeenUtc -Descending)
        $shown = @($evidence | Select-Object -First 500)
        $evidenceColumns = [ordered]@{
            Source='Evidence'; FirstSeenUtc='First / event UTC'; LastSeenUtc='Last / event UTC'
            ClientIP='Client IP'; ClientPort='Client port'; DCIP='DC IP'; DCPort='DC port'
            AttemptedIdentity='Attempted identity (2889 only)'; BindingType='Bind type'; RecordId='Event record'
            ContextIdentity='Context identity (1138/1139)'; ContextSID='Context SID'; EventUserSID='Event metadata user SID'
            IdentityResolutionStatus='SID resolution'; Operation='Function'; OperationId='Operation identifier'
            ElapsedMilliseconds='Elapsed ms (1139)'
        }
        if ($dnsRequested) {
            $evidenceColumns['ClientDnsNames'] = 'Reverse DNS (PTR)'
            $evidenceColumns['DnsResolutionStatus'] = 'DNS status'
            $evidenceColumns['DnsResolutionDetails'] = 'DNS details'
        }
        $table = Table $shown $evidenceColumns
        "<details class='dc-panel'><summary>$(Encode $dc)<span>$($evidence.Count) evidence rows</span></summary><div class='dc-body'><p class='muted'>Showing $($shown.Count) of $($evidence.Count) rows. The CSV contains all collected rows.</p>$table</div></details>"
    }
    $errorRows = @($Rows | Where-Object RecordType -eq 'ParseError')
    $errorsHtml = Table $errorRows ([ordered]@{ DC='DC'; Source='Source'; RecordId='Event record'; Details='Parsing error' })
    $window = "$(Encode $StartUtc.ToString('u')) to $(Encode $EndUtc.ToString('u'))"
    @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LDAP activity on domain controllers</title>
<style>
:root{--ink:#172b43;--muted:#52647a;--line:#dde5ef;--teal:#087f77;--amber:#a75a0a}
*{box-sizing:border-box}body{margin:0;background:#f2f5fa;color:var(--ink);font:14px/1.6 "Segoe UI",Arial,sans-serif}
header{background:linear-gradient(115deg,#11263f,#173b50);color:white;padding:38px max(24px,calc((100vw - 1200px)/2));border-bottom:5px solid #32b7a3}
header small{color:#9bded5;text-transform:uppercase;letter-spacing:2px}h1{font-size:36px;margin:10px 0}header p{color:#d0dfed;margin:6px 0}
main{max-width:1248px;margin:auto;padding:28px 24px}nav{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}a{color:var(--teal)}
.metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:16px}.metric,.card,.dc-panel{background:white;border:1px solid var(--line);border-radius:12px}
.metric{padding:20px;border-top:3px solid var(--teal)}.metric small{display:block;color:var(--muted)}.value{font-size:32px;font-weight:700}
.metric.issue{border-top-color:#af3541}.metric.issue .value{color:#af3541}.badge{display:inline-block;padding:2px 8px;border-radius:5px;font-weight:600}.bad{background:#ffe5e8;color:#9e2433}.warn{background:#fff0d6;color:#82500c}.neutral{background:#e8f2f1;color:#17625b}
.notice{background:#fffaf0;border-left:4px solid var(--amber);padding:16px 20px;margin:24px 0;border-radius:6px}
section{margin:28px 0}h2{font-size:23px;margin-bottom:12px}.card{padding:22px}.card p:first-child{margin-top:0}.card p:last-child{margin-bottom:0}
.table-wrap{overflow:auto;max-height:620px;border:1px solid var(--line);border-radius:8px}table{width:100%;border-collapse:collapse;font-size:12px}
th{position:sticky;top:0;background:#edf2f8;text-align:left;color:var(--muted)}th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
td{white-space:pre-line;overflow-wrap:anywhere;min-width:85px}tr:nth-child(even){background:#fafcfe}
.dc-panel{margin:16px 0;overflow:hidden}.dc-panel summary{cursor:pointer;padding:18px 22px;background:#f9fbfe;font-weight:700}
summary span{float:right;color:var(--muted);font-weight:400}.dc-body{padding:0 20px 20px}.muted,.empty,footer{color:var(--muted)}
.empty{padding:18px;background:#f5f8fc;border:1px dashed var(--line);border-radius:8px}footer{font-size:12px;padding:20px 0}
.explanations{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.explanations .card{padding:18px}.explanations h3{margin:0 0 8px;font-size:16px}
:focus-visible{outline:3px solid #3566c5;outline-offset:3px}
@media(max-width:750px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.explanations{grid-template-columns:1fr}table{min-width:720px}h1{font-size:28px}main{padding:18px 12px}summary span{float:none;display:block}}
@media print{body{background:white}header{background:white;color:var(--ink);padding:0}header p{color:var(--muted)}main{max-width:none;padding:12px 0}nav{display:none}.table-wrap{max-height:none;overflow:visible}th{position:static}.metrics{gap:8px}.dc-panel{break-inside:auto}}
</style></head><body>
<header><small>Active Directory / DC-side evidence</small><h1>LDAP activity on domain controllers</h1>
<p>Requested event window: $window</p><p>Report generated: $([datetime]::UtcNow.ToString('u')) / TCP samples were taken during collection; see their timestamps below</p></header>
<main><nav><a href="#overview">Overview</a><a href="#attention">What to check</a><a href="#ports">Ports</a><a href="#clients">IP addresses</a><a href="#traces">LDAP contexts</a><a href="#binds">Insecure binds</a><a href="#coverage">Coverage details</a><a href="#controllers">Raw evidence</a></nav>
<div class="metrics">
<div class="metric"><small>Allowed network events (5156)</small><div class="value">$($networkEvents.Count)</div></div>
<div class="metric"><small>Insecure bind events (2889)</small><div class="value">$($bindEvents.Count)</div></div>
<div class="metric"><small>LDAP function traces (1138/1139)</small><div class="value">$($traceEvents.Count)</div></div>
<div class="metric"><small>Observed IP values, including loopback</small><div class="value">$($clientGroups.Count)</div></div>
<div class="$issueClass"><small>Collection issues</small><div class="value">$($issues.Count)</div></div>
</div>
<div class="notice"><strong>Read this as evidence, not a complete inventory.</strong> A network event does not prove that LDAP authentication succeeded or show whether a connection was signed or encrypted. 1138/1139 trace function entry/exit, not unique connections or successful binds. Counts from different sources must not be added as unique connections.</div>
<section id="overview"><h2>What did the audit find?</h2><div class="card">
<p>Across $($Controllers.Count) requested DC(s), the report contains $($networkEvents.Count) network event(s), $($tcpSamples.Count) sampled TCP endpoint(s), $($bindEvents.Count) insecure bind event(s) and $($traceEvents.Count) LDAP function trace(s). A sampled endpoint may also appear in the network events.</p>
<p><strong>Identities:</strong> 2889 reports attempted bind identities. 1138/1139 report operation-context SIDs and, when resolvable, account names. A context can be SYSTEM or anonymous; it is not necessarily the LDAP bind account. Network events and TCP samples do not identify the LDAP account or client application.</p>
<p><strong>Coverage:</strong> $($issues.Count) collection issue(s) were reported. Review the findings below, including current diagnostic settings, before drawing conclusions.</p>
</div>
<h3>Results by domain controller</h3>$dcSummaryHtml
<p class="muted">A zero is the number of records collected, not proof that no activity occurred. Unavailable or partial sources are marked in the table; retention gaps are listed below.</p></section>
<section><h2>What each source tells you</h2><div class="explanations">
<div class="card"><h3>5156: network history</h3><p>WFP allowed a TCP connection to an LDAP port. It can appear after the connection closes, but does not prove an LDAP bind, account, TLS or signing.</p></div>
<div class="card"><h3>2889: insecure binds</h3><p>An insecure bind attempt was logged with a client endpoint and attempted identity. Secure binds are not inventoried by this event.</p></div>
<div class="card"><h3>1138/1139: LDAP context</h3><p>Function entry/exit traces include a context SID, source endpoint and operation identifier. Level 5 is required when the trace occurs. Context identity is not proof of a successful bind or of TLS/signing.</p></div>
<div class="card"><h3>TCP samples: open endpoints</h3><p>Connections seen during sampling, including ones opened before the event window. Short connections can be missed; repeated endpoints are collapsed.</p></div>
</div></section>
<section id="attention"><h2>What needs attention?</h2><p>These findings include collection failures, retention gaps, DNS lookup failures and current LDAP diagnostic settings that need review.</p>$attentionHtml</section>
<section id="ports"><h2>Which ports were observed?</h2>$portsHtml<p class="muted">The port suggests a typical service; it does not prove LDAP, TLS or signing. Port 389 can use StartTLS. A zero means no matching observations, not proof that the port is unused. 2889 and 1138/1139 events do not provide the destination port.</p></section>
<section id="clients"><h2>Which IP addresses appeared?</h2><p>$(Encode $dnsMessage)</p>$clientsHtml<p class="muted">Showing $($clientRows.Count) of $($clientGroups.Count) observed IP values, ranked by evidence rows. Each source is counted separately; grouping by IP does not link events to one session. Loopback addresses such as 127.0.0.1 are local to each DC, not an external client. NAT and proxies can hide the original client.</p></section>
<section id="traces"><h2>Identity contexts in LDAP operations</h2><p>1138 records function entry; 1139 records function exit and elapsed time. The context SID comes from the trace payload. EventUserSID preserves the separate event-metadata user SID in the raw evidence and CSV; the two are not silently substituted.</p>$tracesHtml<p class="muted">Showing $($traceShown.Count) of $($traceEvents.Count) traces. Names are resolved on the DC, cached per SID, and reflect current mappings. Unresolved SIDs remain visible and lookup failures are reported in coverage. These are not unique connections or proof that authentication succeeded. No traces can mean level 5 was not enabled or events were not retained.</p></section>
<section id="binds"><h2>Accounts in insecure bind events</h2><p>$(Encode $bindMessage) Only identities present in 2889 are shown; no account is inferred from network events.</p>$bindsHtml<p class="muted">Showing $($bindShown.Count) of $($bindEvents.Count) events. Bind type 0 means unsigned SASL; type 1 means simple bind without TLS. The CSV contains all collected events.</p></section>
<section id="coverage"><h2>Collection coverage and settings</h2><p><strong>Important:</strong> for WFP policy, <em>Checked</em> means the policy was read, not that Success auditing is enabled. Inspect the policy text for each DC. Current settings and the oldest retained event do not prove continuous historical coverage.</p>$coverageHtml</section>
<section id="controllers"><h2>Raw observations by domain controller</h2><p>Expand a DC for individual records. These are evidence rows, not counts of LDAP requests or unique connections.</p>$($dcPanels -join '')</section>
<section><h2>Parsing diagnostics</h2>$errorsHtml</section>
<section id="limits" class="card"><h2>How to interpret</h2><ul>
<li>5156 records WFP-permitted inbound TCP on standard LDAP ports, even if subsequently closed. It does not confirm LDAP, TLS, signing or authentication success.</li>
<li>2889 identifies attempted accounts for insecure binds only. Bind type 0 = unsigned SASL; 1 = simple bind without TLS. A user and a service account are not automatically distinguishable.</li>
<li>1138/1139 identify operation context, which may be SYSTEM or anonymous rather than the bind account. Entry and exit are separate evidence rows; operation identifiers are not treated as globally unique connection IDs. Unknown field layouts are reported as parsing errors.</li>
<li>5156 has no reliable LDAP account. The application/process reported on a DC would be local, not the client application. No identities are inferred by matching IPs.</li>
<li>TCP sampling misses short connections; first/last samples do not imply continuous activity. UDP and nonstandard ports are excluded.</li>
<li>Logging must already have been enabled and events retained. Current policy and oldest retained records do not prove continuous historical coverage. Long-lived connections may predate the event window.</li>
<li>NAT, proxies, port reuse and clock differences limit correlation. Port 389 can use StartTLS. Protect both reports as sensitive operational data.</li>
</ul></section><footer>Standalone report / no external resources. Complete evidence and collection status are in LDAP_Audit.csv.</footer>
</main></body></html>
"@
}

function Invoke-LdapDcAudit {
    [CmdletBinding()]
    param(
        [string[]]$Controllers, [int]$Hours, [int]$MaxEventsPerSource,
        [int]$Samples, [int]$IntervalSeconds, [string]$OutDir, [switch]$ResolveClientNames
    )
    $Controllers = @($Controllers | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $Controllers.Count) { throw 'Specify at least one DC in the embedded list.' }
    if (Test-Path -LiteralPath $OutDir) { throw "Output directory already exists: $OutDir" }
    $end = [datetime]::UtcNow
    $start = $end.AddHours(-$Hours)
    $all = New-Object 'System.Collections.Generic.List[object]'
    $parser = ${function:ConvertFrom-LdapAuditEvent}.ToString()
    $sidResolver = ${function:Resolve-LdapAuditIdentity}.ToString()
    foreach ($dc in $Controllers) {
        Write-Host "Collecting $dc..." -ForegroundColor Cyan
        try {
            $result = @(Invoke-Command -ComputerName $dc -ScriptBlock ${function:Get-LdapDcData} `
                -ArgumentList $dc, $start, $end, $MaxEventsPerSource, $Samples, $IntervalSeconds, $parser, $sidResolver -ErrorAction Stop)
            if (-not @($result | Where-Object RecordType -eq 'Coverage').Count) {
                throw 'Remote collector returned no coverage records.'
            }
            foreach ($row in $result) { $all.Add($row) }
        } catch {
            $all.Add([pscustomobject]@{
                RecordType = 'Coverage'; DC = $dc; Source = 'WinRM'; Status = 'Failed'
                Errors = 1; Details = $_.Exception.Message
            })
        }
    }
    if ($ResolveClientNames) {
        Write-Host 'Resolving client IPs through DNS PTR lookups...' -ForegroundColor Cyan
        $dnsCoverage = @(Add-LdapClientDnsData -Rows $all.ToArray() -Controllers $Controllers)
        foreach ($row in $dnsCoverage) { $all.Add($row) }
    }
    $columns = @('RecordType', 'DC', 'Source', 'Status', 'FirstSeenUtc', 'LastSeenUtc',
        'ClientIP', 'ClientPort', 'DCIP', 'DCPort', 'AttemptedIdentity', 'BindingType',
        'RecordId', 'Records', 'Errors', 'Details',
        'ContextSID', 'ContextIdentity', 'IdentityResolutionStatus', 'EventUserSID', 'Operation', 'OperationId', 'ElapsedMilliseconds',
        'ClientDnsNames', 'DnsResolutionStatus', 'DnsResolutionDetails')
    $rows = @($all | Select-Object -Property $columns)
    $issues = @($rows | Where-Object {
        $_.RecordType -eq 'Coverage' -and $_.Status -in @('Failed', 'Partial', 'Truncated', 'RetentionGap', 'NotEnabled')
    })
    foreach ($issue in $issues) {
        Write-Warning "$($issue.DC) / $($issue.Source): $($issue.Status). $($issue.Details)"
    }
    New-Item -ItemType Directory -Path $OutDir -ErrorAction Stop | Out-Null
    $csv = Join-Path $OutDir 'LDAP_Audit.csv'
    $html = Join-Path $OutDir 'LDAP_Audit.html'
    $rows | ForEach-Object {
        if ($_.ClientDnsNames -match '^[=+\-@\t\r\n]') {
            $copy = $_.PSObject.Copy()
            $copy.ClientDnsNames = "'" + $copy.ClientDnsNames
            $copy
        } else { $_ }
    } | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    ConvertTo-LdapHtmlReport -Rows $rows -Controllers $Controllers -StartUtc $start -EndUtc $end |
        Set-Content -LiteralPath $html -Encoding UTF8 -ErrorAction Stop
    [pscustomobject]@{ CsvPath = $csv; HtmlPath = $html; Observations = @($rows | Where-Object RecordType -eq 'Observation').Count; Issues = $issues.Count }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result = Invoke-LdapDcAudit -Controllers $DCs -Hours $Hours -MaxEventsPerSource $MaxEventsPerSource `
        -Samples $Samples -IntervalSeconds $IntervalSeconds -OutDir $OutDir -ResolveClientNames:$ResolveClientNames
    $result
    if ($result.Issues -gt 0) { exit 1 }
}
