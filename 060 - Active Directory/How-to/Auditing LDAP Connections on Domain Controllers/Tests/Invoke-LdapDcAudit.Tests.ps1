$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-LdapDcAudit.ps1'
. $scriptPath

function New-TestLdapXml {
    param([int]$Id = 5156, [System.Collections.IDictionary]$Data, [long]$RecordId = 1)
    if ($null -eq $Data) {
        $Data = [ordered]@{
            Direction = '%%14592'; Protocol = '6'
            SourceAddress = '192.0.2.10'; SourcePort = '54000'
            DestAddress = '192.0.2.1'; DestPort = '636'
        }
    }
    $provider = if ($Id -eq 5156) { 'Microsoft-Windows-Security-Auditing' } else { 'Microsoft-Windows-ActiveDirectory_DomainService' }
    $fields = foreach ($key in $Data.Keys) {
        $value = [Net.WebUtility]::HtmlEncode([string]$Data[$key])
        if ($Id -eq 2889) { "<Data>$value</Data>" }
        else { '<Data Name="{0}">{1}</Data>' -f $key, $value }
    }
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{0}"/><EventID>{1}</EventID><TimeCreated SystemTime="2026-12-02T09:00:00Z"/><EventRecordID>{2}</EventRecordID></System><EventData>{3}</EventData></Event>' -f
        $provider, $Id, $RecordId, ($fields -join '')
}

function New-TestLdapRecord {
    param([string]$Xml, [long]$RecordId = 1)
    $record = [pscustomobject]@{ Xml = $Xml; RecordId = $RecordId }
    Add-Member -InputObject $record -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $record
}

Describe 'LDAP evidence interpretation' {
    It 'reads named 5156 fields independently of order and never infers an account' {
        $xml = New-TestLdapXml -Data ([ordered]@{
            DestPort = '3269'; SourcePort = '54000'; SourceAddress = '2001:db8::10'
            Protocol = '6'; DestAddress = '2001:db8::1'; Direction = '%%14592'
        })
        $row = ConvertFrom-LdapAuditEvent -Xml $xml -DC 'dc01'
        $row.ClientIP | Should Be '2001:db8::10'
        $row.DCPort | Should Be 3269
        $row.AttemptedIdentity | Should BeNullOrEmpty
        $row.FirstSeenUtc | Should Match '^2026-12-02T09:00:00'
    }

    It 'rejects outbound, UDP and unrelated destination ports' {
        foreach ($variant in @(@{ Direction='%%14593'; Protocol='6'; DestPort='389' },
            @{ Direction='%%14592'; Protocol='17'; DestPort='389' },
            @{ Direction='%%14592'; Protocol='6'; DestPort='443' })) {
            $data = @{ SourceAddress='192.0.2.10'; SourcePort='54000'; DestAddress='192.0.2.1' }
            foreach ($key in $variant.Keys) { $data[$key] = $variant[$key] }
            ConvertFrom-LdapAuditEvent -Xml (New-TestLdapXml -Data $data) -DC 'dc01' | Should BeNullOrEmpty
        }
    }

    It 'reads unnamed IPv6 2889 data and preserves the attempted identity without inventing a DC endpoint' {
        $xml = New-TestLdapXml -Id 2889 -Data ([ordered]@{
            Client = '[2001:db8::10]:54001'; Identity = 'EXAMPLE\svc<&>'; Type = '0'
        })
        $row = ConvertFrom-LdapAuditEvent -Xml $xml -DC 'dc01'
        $row.ClientIP | Should Be '2001:db8::10'
        $row.ClientPort | Should Be 54001
        $row.AttemptedIdentity | Should Be 'EXAMPLE\svc<&>'
        $row.DCPort | Should BeNullOrEmpty
    }

    It 'does not silently accept a malformed bind endpoint' {
        $xml = New-TestLdapXml -Id 2889 -Data ([ordered]@{ Client='invalid'; Identity='user'; Type='1' })
        { ConvertFrom-LdapAuditEvent -Xml $xml -DC 'dc01' } | Should Throw
    }
}

Describe 'DC collection coverage' {
    BeforeEach {
        Mock auditpol.exe { $global:LASTEXITCODE = 0; 'Current WFP policy: Success' }
        Mock Get-ItemProperty { [pscustomobject]@{ '16 LDAP Interface Events' = 2 } }
        Mock Get-CimInstance { }
        Mock Start-Sleep { }
        Mock Get-WinEvent {
            if ($Oldest) { [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-3) } }
        }
        $script:collectorArgs = @{
            DC='dc01'; StartUtc=[datetime]::UtcNow.AddDays(-1); EndUtc=[datetime]::UtcNow
            MaxEvents=1; SampleCount=1; DelaySeconds=1
            Parser=${function:ConvertFrom-LdapAuditEvent}.ToString()
        }
    }

    It 'reports truncated historical data and keeps the remaining sources' {
        Mock Get-WinEvent {
            if ($Oldest) { [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-3) } }
            elseif ($LogName -eq 'Security') {
                New-TestLdapRecord -Xml (New-TestLdapXml -RecordId 2) -RecordId 2
                New-TestLdapRecord -Xml (New-TestLdapXml -RecordId 1)
            }
        }
        $rows = @(Get-LdapDcData @collectorArgs)
        @($rows | Where-Object { $_.Source -eq 'Security/5156' -and $_.Status -eq 'Truncated' }).Count | Should Be 1
        @($rows | Where-Object RecordType -eq 'Observation').Count | Should Be 1
        @($rows | Where-Object { $_.Source -eq 'Directory Service/2889' -and $_.Status -eq 'NoData' }).Count | Should Be 1
        @($rows | Where-Object { $_.Source -eq 'TCP snapshot' -and $_.Status -eq 'NoData' }).Count | Should Be 1
    }

    It 'surfaces an event access failure separately from an empty query' {
        Mock Get-WinEvent {
            if ($Oldest) { [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-3) } }
            elseif ($LogName -eq 'Security') { throw 'Access denied to Security' }
        }
        $rows = @(Get-LdapDcData @collectorArgs)
        $failure = @($rows | Where-Object { $_.Source -eq 'Security/5156' -and $_.Status -eq 'Failed' })
        $failure.Count | Should Be 1
        $failure[0].Details | Should Match 'Access denied'
        @($rows | Where-Object { $_.Source -eq 'Directory Service/2889' -and $_.Status -eq 'NoData' }).Count | Should Be 1
    }

    It 'retains record IDs for rejected events and marks parsing coverage partial' {
        Mock Get-WinEvent {
            if ($Oldest) { [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-3) } }
            elseif ($LogName -eq 'Directory Service') {
                New-TestLdapRecord -RecordId 42 -Xml (New-TestLdapXml -Id 2889 -RecordId 42 -Data ([ordered]@{
                    Client='invalid'; Identity='user'; Type='1'
                }))
            }
        }
        $rows = @(Get-LdapDcData @collectorArgs)
        @($rows | Where-Object { $_.RecordType -eq 'ParseError' -and $_.RecordId -eq 42 }).Count | Should Be 1
        @($rows | Where-Object { $_.Source -eq 'Directory Service/2889' -and $_.Status -eq 'Partial' }).Count | Should Be 1
    }

    It 'exposes a retained log window shorter than requested' {
        Mock Get-WinEvent {
            if ($Oldest) { [pscustomobject]@{ TimeCreated = (Get-Date).AddHours(-1) } }
        }
        $rows = @(Get-LdapDcData @collectorArgs)
        @($rows | Where-Object Status -eq 'RetentionGap').Count | Should Be 2
    }

    It 'keeps partially sampled TCP evidence when a later sample fails' {
        $script:tcpCalls = 0
        Mock Get-CimInstance {
            $script:tcpCalls++
            if ($script:tcpCalls -gt 1) { throw 'TCP provider failed' }
            [pscustomobject]@{ RemoteAddress='192.0.2.10'; RemotePort=54000; LocalAddress='192.0.2.1'; LocalPort=636 }
        }
        $collectorArgs.SampleCount = 2
        $rows = @(Get-LdapDcData @collectorArgs)
        @($rows | Where-Object { $_.Source -eq 'TCP snapshot' -and $_.RecordType -eq 'Observation' }).Count | Should Be 1
        @($rows | Where-Object { $_.Source -eq 'TCP snapshot' -and $_.Status -eq 'Failed' }).Count | Should Be 1
    }
}

Describe 'Consolidated LDAP reporting' {
    It 'generates exactly one CSV and one HTML, including failed DC coverage' {
        Mock Invoke-Command {
            if ($ComputerName -eq 'dc02') { throw 'WinRM unavailable' }
            [pscustomobject]@{ RecordType='Coverage'; DC='dc01'; Source='Security/5156'; Status='Collected'; Records=1 }
            ConvertFrom-LdapAuditEvent -Xml (New-TestLdapXml) -DC 'dc01'
        }
        $out = Join-Path $TestDrive 'report'
        $result = Invoke-LdapDcAudit -Controllers @('dc01','dc02') -Hours 24 -Samples 1 -IntervalSeconds 1 `
            -MaxEventsPerSource 10 -OutDir $out -WarningAction SilentlyContinue
        @(Get-ChildItem -LiteralPath $out -Filter '*.csv').Count | Should Be 1
        @(Get-ChildItem -LiteralPath $out -Filter '*.html').Count | Should Be 1
        $rows = @(Import-Csv -LiteralPath $result.CsvPath)
        @($rows | Where-Object { $_.DC -eq 'dc02' -and $_.Status -eq 'Failed' }).Count | Should Be 1
        $rows[0].PSObject.Properties.Name -contains 'AttemptedIdentity' | Should Be $true
        $result.Issues | Should Be 1
    }

    It 'escapes untrusted identities and handles an entirely empty observation set' {
        $row = ConvertFrom-LdapAuditEvent -Xml (New-TestLdapXml -Id 2889 -Data ([ordered]@{
            Client='192.0.2.10:54000'; Identity='<img src=x onerror=alert(1)>'; Type='1'
        })) -DC 'dc01'
        $html = ConvertTo-LdapHtmlReport -Rows @($row) -Controllers @('dc01') -StartUtc (Get-Date).AddDays(-1) -EndUtc (Get-Date)
        $html | Should Not Match '<img src=x'
        $html | Should Match '&lt;img src=x'
        $empty = ConvertTo-LdapHtmlReport -Rows @() -Controllers @('dc01') -StartUtc (Get-Date).AddDays(-1) -EndUtc (Get-Date)
        $empty | Should Match 'No observations available'
        $empty | Should Not Match 'NaN|Infinity'
    }

    It 'states the HTML display limit while retaining the total evidence count' {
        $rows = @(1..501 | ForEach-Object {
            [pscustomobject]@{ RecordType='Observation'; DC='dc01'; Source='TCP snapshot'; ClientIP='192.0.2.10' }
        })
        $html = ConvertTo-LdapHtmlReport -Rows $rows -Controllers @('dc01') -StartUtc (Get-Date).AddDays(-1) -EndUtc (Get-Date)
        $html | Should Match 'Showing 500 of 501 rows'
    }
}
