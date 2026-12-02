#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 8760)][int]$Hours = 24,
    [ValidateRange(1, 1000000)][int]$MaxEventsPerSource = 10000,
    [ValidateRange(1, 10000)][int]$Samples = 12,
    [ValidateRange(1, 3600)][int]$IntervalSeconds = 5,
    [ValidateNotNullOrEmpty()][string]$OutDir = (Join-Path $PWD ('LDAP_Audit_{0}_{1}' -f
        (Get-Date -Format 'yyyyMMdd_HHmmss'), [guid]::NewGuid().ToString('N').Substring(0, 8)))
)

$DCs = @(
    'dc01.example.test'
    'dc02.example.test'
)

function ConvertFrom-LdapAuditEvent {
    param([xml]$Xml, [string]$DC)

    $id = [int]$Xml.Event.System.EventID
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
        RecordId = [string]$Xml.Event.System.EventRecordID; Details = ''
    }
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
        $separator = $endpoint.LastIndexOf(':')
        $address = [System.Net.IPAddress]::None
        [uint16]$port = 0
        if ($separator -lt 1 -or
            -not [System.Net.IPAddress]::TryParse(
                $endpoint.Substring(0, $separator).TrimStart('[').TrimEnd(']'), [ref]$address) -or
            -not [uint16]::TryParse($endpoint.Substring($separator + 1), [ref]$port)) {
            throw "Cannot parse 2889 client endpoint: $endpoint"
        }
        $row.Source = 'Directory Service/2889'
        $row.ClientIP = $address.ToString()
        $row.ClientPort = $port
        $row.AttemptedIdentity = [string]$data[1].InnerText
        if ($data.Count -gt 2) { $row.BindingType = [string]$data[2].InnerText }
        $row.Details = "Attempted identity only; DC destination IP/port not reported. Endpoint: $endpoint"
    } else {
        throw "Unsupported event ID: $id"
    }
    [pscustomobject]$row
}

function Get-LdapDcData {
    param($DC, $StartUtc, $EndUtc, $MaxEvents, $SampleCount, $DelaySeconds, $Parser)

    Set-Item -Path Function:\ConvertFrom-LdapAuditEvent -Value ([scriptblock]::Create($Parser))
    $rows = New-Object 'System.Collections.Generic.List[object]'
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
    } catch {
        Add-Coverage 'LDAP diagnostics (current)' 'Failed' $null 1 $_.Exception.Message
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
                            $row = ConvertFrom-LdapAuditEvent -Xml ([xml]$_.ToXml()) -DC $DC
                            if ($null -eq $row) { throw 'Event did not match the requested LDAP evidence filter.' }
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
    $observations = @($Rows | Where-Object RecordType -eq 'Observation')
    $coverage = @($Rows | Where-Object RecordType -eq 'Coverage')
    $issues = @($coverage | Where-Object Status -in @('Failed', 'Partial', 'Truncated', 'RetentionGap'))
    $clients = @($observations | Where-Object ClientIP | Select-Object -ExpandProperty ClientIP -Unique)
    $coverageHtml = Table $coverage ([ordered]@{ DC='DC'; Source='Source'; Status='Status'; Records='Rows'; Errors='Errors'; Details='Coverage / diagnostics' })
    $issueClass = if ($issues.Count) { 'metric issue' } else { 'metric' }
    $sourcePanels = foreach ($source in 'Security/5156', 'Directory Service/2889', 'TCP snapshot') {
        $count = @($observations | Where-Object Source -eq $source).Count
        $percent = if ($observations.Count) { 100.0 * $count / $observations.Count } else { 0 }
        $width = $percent.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
        "<div class='source'><div><strong>$(Encode $source)</strong><span>$count rows</span></div><div class='track'><div style='width:$width%'></div></div></div>"
    }
    $dcPanels = for ($index = 0; $index -lt $Controllers.Count; $index++) {
        $dc = $Controllers[$index]
        $evidence = @($observations | Where-Object DC -eq $dc | Sort-Object FirstSeenUtc -Descending)
        $shown = @($evidence | Select-Object -First 500)
        $table = Table $shown ([ordered]@{
            Source='Evidence'; FirstSeenUtc='First / event UTC'; LastSeenUtc='Last / event UTC'
            ClientIP='Client IP'; ClientPort='Client port'; DCIP='DC IP'; DCPort='DC port'
            AttemptedIdentity='Attempted identity (2889 only)'; BindingType='Bind type'; RecordId='Event record'
        })
        "<details class='dc-panel' open><summary>$(Encode $dc)<span>$($evidence.Count) evidence rows</span></summary><div class='dc-body'><p class='muted'>Showing $($shown.Count) of $($evidence.Count) rows. The CSV contains all collected rows.</p>$table</div></details>"
    }
    $errorRows = @($Rows | Where-Object RecordType -eq 'ParseError')
    $errorsHtml = Table $errorRows ([ordered]@{ DC='DC'; Source='Source'; Details='Parsing error' })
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
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}.metric,.card,.dc-panel{background:white;border:1px solid var(--line);border-radius:12px}
.metric{padding:20px;border-top:3px solid var(--teal)}.metric small{display:block;color:var(--muted)}.value{font-size:32px;font-weight:700}
.metric.issue{border-top-color:#af3541}.metric.issue .value{color:#af3541}.badge{display:inline-block;padding:2px 8px;border-radius:5px;font-weight:600}.bad{background:#ffe5e8;color:#9e2433}.warn{background:#fff0d6;color:#82500c}.neutral{background:#e8f2f1;color:#17625b}
.notice{background:#fffaf0;border-left:4px solid var(--amber);padding:16px 20px;margin:24px 0;border-radius:6px}
section{margin:28px 0}h2{font-size:23px;margin-bottom:12px}.card{padding:22px}.source{margin:12px 0 20px}.source>div:first-child{display:flex;justify-content:space-between}
.track{background:#edf1f7;height:9px;border-radius:6px;margin-top:8px;overflow:hidden}.track div{height:100%;background:var(--teal)}
.table-wrap{overflow:auto;max-height:620px;border:1px solid var(--line);border-radius:8px}table{width:100%;border-collapse:collapse;font-size:12px}
th{position:sticky;top:0;background:#edf2f8;text-align:left;color:var(--muted)}th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
td{white-space:pre-line;overflow-wrap:anywhere;min-width:85px}tr:nth-child(even){background:#fafcfe}
.dc-panel{margin:16px 0;overflow:hidden}.dc-panel summary{cursor:pointer;padding:18px 22px;background:#f9fbfe;font-weight:700}
summary span{float:right;color:var(--muted);font-weight:400}.dc-body{padding:0 20px 20px}.muted,.empty,footer{color:var(--muted)}
.empty{padding:18px;background:#f5f8fc;border:1px dashed var(--line);border-radius:8px}footer{font-size:12px;padding:20px 0}
:focus-visible{outline:3px solid #3566c5;outline-offset:3px}
@media(max-width:750px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}h1{font-size:28px}main{padding:18px 12px}summary span{float:none;display:block}}
@media print{body{background:white}header{background:white;color:var(--ink);padding:0}header p{color:var(--muted)}main{max-width:none;padding:12px 0}nav{display:none}.table-wrap{max-height:none;overflow:visible}th{position:static}.metrics{gap:8px}.dc-panel{break-inside:auto}}
</style></head><body>
<header><small>Active Directory / DC-side evidence</small><h1>LDAP activity on domain controllers</h1>
<p>Requested event window: $window</p><p>Generated: $([datetime]::UtcNow.ToString('u')) / TCP samples occur during collection</p></header>
<main><nav><a href="#coverage">Collection coverage</a><a href="#sources">Evidence sources</a><a href="#controllers">Domain controllers</a><a href="#limits">Interpretation</a></nav>
<div class="metrics">
<div class="metric"><small>DCs requested</small><div class="value">$($Controllers.Count)</div></div>
<div class="metric"><small>Observed client IPs</small><div class="value">$($clients.Count)</div></div>
<div class="metric"><small>Evidence rows</small><div class="value">$($observations.Count)</div></div>
<div class="$issueClass"><small>Collection issues</small><div class="value">$($issues.Count)</div></div>
</div>
<div class="notice"><strong>Evidence, not an exhaustive bind inventory.</strong> Rows from different sources are not merged or counted as unique connections. No data is not a clean bill of health. Review errors, truncation, logging and retention below.</div>
<section id="coverage"><h2>Collection coverage</h2>$coverageHtml</section>
<section id="sources"><h2>Evidence sources</h2><div class="card">$($sourcePanels -join '')<p class="muted">Counts describe evidence rows, not LDAP requests or unique connections.</p></div></section>
<section id="controllers"><h2>Domain controllers</h2>$($dcPanels -join '')</section>
<section><h2>Parsing diagnostics</h2>$errorsHtml</section>
<section id="limits" class="card"><h2>How to interpret</h2><ul>
<li>5156 records WFP-permitted inbound TCP on standard LDAP ports, even if subsequently closed. It does not confirm LDAP, TLS, signing or authentication success.</li>
<li>2889 identifies attempted accounts for insecure binds only. Bind type 0 = unsigned SASL; 1 = simple bind without TLS. A user and a service account are not automatically distinguishable.</li>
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
        [int]$Samples, [int]$IntervalSeconds, [string]$OutDir
    )
    $Controllers = @($Controllers | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $Controllers.Count) { throw 'Specify at least one DC in the embedded list.' }
    if (Test-Path -LiteralPath $OutDir) { throw "Output directory already exists: $OutDir" }
    $end = [datetime]::UtcNow
    $start = $end.AddHours(-$Hours)
    $all = New-Object 'System.Collections.Generic.List[object]'
    $parser = ${function:ConvertFrom-LdapAuditEvent}.ToString()
    foreach ($dc in $Controllers) {
        Write-Host "Collecting $dc..." -ForegroundColor Cyan
        try {
            $result = @(Invoke-Command -ComputerName $dc -ScriptBlock ${function:Get-LdapDcData} `
                -ArgumentList $dc, $start, $end, $MaxEventsPerSource, $Samples, $IntervalSeconds, $parser -ErrorAction Stop)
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
    $columns = @('RecordType', 'DC', 'Source', 'Status', 'FirstSeenUtc', 'LastSeenUtc',
        'ClientIP', 'ClientPort', 'DCIP', 'DCPort', 'AttemptedIdentity', 'BindingType',
        'RecordId', 'Records', 'Errors', 'Details')
    $rows = @($all | Select-Object -Property $columns)
    $issues = @($rows | Where-Object {
        $_.RecordType -eq 'Coverage' -and $_.Status -in @('Failed', 'Partial', 'Truncated', 'RetentionGap')
    })
    foreach ($issue in $issues) {
        Write-Warning "$($issue.DC) / $($issue.Source): $($issue.Status). $($issue.Details)"
    }
    New-Item -ItemType Directory -Path $OutDir -ErrorAction Stop | Out-Null
    $csv = Join-Path $OutDir 'LDAP_Audit.csv'
    $html = Join-Path $OutDir 'LDAP_Audit.html'
    $rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    ConvertTo-LdapHtmlReport -Rows $rows -Controllers $Controllers -StartUtc $start -EndUtc $end |
        Set-Content -LiteralPath $html -Encoding UTF8 -ErrorAction Stop
    [pscustomobject]@{ CsvPath = $csv; HtmlPath = $html; Observations = @($rows | Where-Object RecordType -eq 'Observation').Count; Issues = $issues.Count }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result = Invoke-LdapDcAudit -Controllers $DCs -Hours $Hours -MaxEventsPerSource $MaxEventsPerSource `
        -Samples $Samples -IntervalSeconds $IntervalSeconds -OutDir $OutDir
    $result
    if ($result.Issues -gt 0) { exit 1 }
}
