---
title: "Auditing and Reducing NTLM: A Practical Guide"
date: 2026-09-24
---

# Auditing and Reducing NTLM: A Practical Guide

> **Update 04/11/2026**
>
> Includes enhanced NTLM auditing (**402x/403x**) and the read-only [Invoke-NtlmAudit.ps1](./Invoke-NtlmAudit.ps1) collector: **HTML, CSV and JSON**.

**NTLM cleanup is an application quest, not a GPO speedrun.**

The practical path: [enable auditing](#2-turn-on-auditing-not-blocking), [collect a report](#3-collect-a-first-report), [read the results](#4-read-the-report-in-the-right-order), then fix dependencies before restricting NTLM. Detailed event tables and manual queries are optional references at the end.

## 1. Understand the goal

NTLM is a legacy authentication protocol. The job is to find **which application uses it, with which account, against which service**, then move that application to a supported replacement.

Scope: **Windows Server 2019/2022/2025 and Windows clients**. Server 2025 removes **NTLMv1**; **NTLMv2 is deprecated, not automatically disabled**. Refusing LM/NTLMv1 does not block NTLMv2.

Collect from all three roles:

| Where | What you learn |
|---|---|
| Client: the machine starting the connection | Application/process, account, target and sometimes the reason for NTLM |
| Resource server: the destination | Incoming authentication and its local result |
| Domain controller (DC) | Domain-account credential validation, not the whole application connection |

One machine can play several roles. **DC-only collection misses dependencies**, especially local-account paths.

## 2. Turn on auditing, not blocking

### A. Configure classic NTLM auditing

In a computer GPO, go to **Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options**:

| Policy | Audit setting | Where to apply it |
|---|---|---|
| Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers | Audit all | Any Windows NTLM initiator, including DCs |
| Network security: Restrict NTLM: Audit Incoming NTLM Traffic | Enable auditing for all accounts | Any Windows NTLM receiver: servers, workstations and DCs |
| Network security: Restrict NTLM: Audit NTLM authentication in this domain | Enable all | All DCs in each relevant domain; not workstations/member servers |

Apply by role: servers also initiate connections, workstations can receive them, and DCs can do both. The domain-wide setting belongs on **all relevant DCs**, not member servers/workstations.

**These values audit; they do not block.** Incoming audit and enforcement are separate policies. The outgoing policy also offers **Deny**: check the value before linking the GPO.

### B. Enable enhanced logging where supported

Enhanced events add version/protection details and client-side usage reasons. Availability per [Microsoft KB5064479](https://support.microsoft.com/en-au/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025):

| Operating system | Requirement |
|---|---|
| Windows 11 | Version 24H2 and later |
| Windows Server 2025 | Supported |
| Windows Server 2019/2022 | Updates released on or after **October 13, 2026** |
| Other releases/unverified builds | Verify support; keep classic collection |

Use the following settings independently of classic auditing:

| Policy | Full GPO path | Scope |
|---|---|---|
| NTLM Enhanced Logging | Computer Configuration > Policies > Administrative Templates > System > NTLM > NTLM Enhanced Logging | Client-side and server-side enhanced logging |
| Log Enhanced Domain-wide NTLM Logs | Computer Configuration > Policies > Administrative Templates > System > Netlogon > Log Enhanced Domain-wide NTLM Logs | Domain-wide enhanced logging on DCs |

Set the applicable policies to **Enabled** and verify their effective values. On supported, updated systems, Enabled/Not Configured allow logging; Disabled suppresses it. These controls **do not deny NTLM** or replace classic auditing.

Client/resource events: **4020-4023**. DC events: **4032/4033**, plus **4030/4031** for applicable cross-domain validation. Enable the DC setting on **all relevant DCs in each domain**, not just the PDC emulator.

<details>
<summary>Policy screenshots</summary>

**NTLM Enhanced Logging** controls client/server enhanced logging:

![NTLM Enhanced Logging policy and its client/server logging help text](<./assets/Auditing and Reducing NTLM/2026-11-04-10-10-08.png>)

**Log Enhanced Domain-wide NTLM Logs** controls DC enhanced logging independently:

![Log Enhanced Domain-wide NTLM Logs policy and its domain-controller logging help text](<./assets/Auditing and Reducing NTLM/2026-11-04-10-10-09.png>)

Both captures show **Not Configured**. Explicit Enabled avoids relying on defaults. Check OS/build support above, not just the template's "Supported on" label.

</details>

<details>
<summary>If the settings are missing: check ADMX/ADML</summary>

Expand **System**, not Windows Components. Then check GPMC's Administrative Templates header:

- **Central Store:** GPMC reads SYSVOL; patching the editor or installing templates locally does not update it.
- **Local definitions:** check the editor computer's templates.

Required definitions:

| Policy | ADMX file | Internal policy name |
|---|---|---|
| NTLM Enhanced Logging | `Ntlm.admx` | `LogEnhancedNtlmAudits` |
| Log Enhanced Domain-wide NTLM Logs | `Netlogon.admx` | `Netlogon_EnhancedDomainNtlmLogs` |

Use matching ADML resources (`en-US\Ntlm.adml`, `en-US\Netlogon.adml`, or the editor's language) and consistent shared dependencies. **File present != definition present.**

Read-only check; replace `example.test`:

```powershell
$centralStore = '\\example.test\SYSVOL\example.test\Policies\PolicyDefinitions'

Select-String -LiteralPath (Join-Path $centralStore 'Ntlm.admx') `
    -SimpleMatch 'name="LogEnhancedNtlmAudits"' -ErrorAction Stop

Select-String -LiteralPath (Join-Path $centralStore 'Netlogon.admx') `
    -SimpleMatch 'name="Netlogon_EnhancedDomainNtlmLogs"' -ErrorAction Stop
```

No match: definition absent. File-read error: investigate access/path. Definition present but invisible: check ADML, editor filters and the selected DC's SYSVOL copy; reopen after updating.

Follow Microsoft's [Central Store guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/group-policy/create-and-manage-central-store): obtain current ADMX/ADML, back up, test a consistent set, preserve vendor templates and verify SYSVOL replication. No blind replacement of `%windir%\PolicyDefinitions`; the collector never updates templates.

**Templates expose settings; OS updates supply telemetry. Neither proves the other.** GPMC's template source, not the DC OS alone, determines policy visibility.

</details>

### C. Add Security-log evidence and verify logging

Separately configure **Advanced Audit Policy**: **Audit Logon** for Security **4624/4625** on resource systems; **Audit Credential Validation** for **4776** on credential authorities. Neither enables NTLM Operational auditing.

Check the effective settings and **Applications and Services Logs > Microsoft > Windows > NTLM > Operational**. Size/forward the logs for your observation period and test an existing NTLM business flow **without weakening authentication**.

**An empty or unreadable log does not prove zero NTLM.** Check OS/build, updates, installed events, channel state and retained history. The collector enables neither policies nor channels.

<details>
<summary>Detailed policy, channel and event-definition checks</summary>

On representative machines:

```powershell
Get-CimInstance -ClassName Win32_OperatingSystem |
    Select-Object Caption, Version, BuildNumber

gpresult.exe /scope computer /r
auditpol.exe /get /subcategory:"Logon"
auditpol.exe /get /subcategory:"Credential Validation"
```

English subcategory names above: use `auditpol /list /subcategory:* /v` for localized names/GUIDs. `gpresult /r` lists GPOs; use detailed results to confirm values. Coordinate with Defender for Identity/management tooling to avoid competing policies.

Check the channel and installed provider definitions:

```powershell
$logName = 'Microsoft-Windows-NTLM/Operational'

Get-WinEvent -ListLog $logName -ErrorAction Stop |
    Select-Object LogName, IsEnabled, RecordCount, FileSize, MaximumSizeInBytes, LogMode

foreach ($provider in 'Microsoft-Windows-NTLM', 'Microsoft-Windows-Security-Netlogon') {
    Get-WinEvent -ListProvider $provider -ErrorAction Stop |
        Select-Object -ExpandProperty Events |
        Select-Object @{Name = 'Provider'; Expression = { $provider }}, Id, Version, Level, Template
}
```

Read the installed manifest and XML, not an assumed universal schema. Installed definitions alone do not prove the workload was observed. Record channel state, retention, forwarding and build.

</details>

## 3. Collect a first report

Use [Invoke-NtlmAudit.ps1](./Invoke-NtlmAudit.ps1). **Read-only collection:** it writes local reports, not audit/channel, restriction, SPN or account changes.

- Run from this directory in **PowerShell 7.2+**, on Windows for live collection. Remote code supports Windows PowerShell **5.1**.
- For remote targets, use existing **WinRM (TCP 5985)** and an identity allowed to use its endpoint, read OS/role CIM data and read event logs including Security. Event Log Readers alone does not grant WinRM access; Domain Admin is not required.
- **ActiveDirectory/RSAT is needed only for `-AllDomainControllers`**; discovery also uses ADWS **TCP 9389**. The reporting computer need not be a DC.
- No Internet access is needed for collection. Download the script's **Raw** content on a connected computer and transfer it through an approved method if necessary.

Choose **one scope** below and an **explicit live period**: `-LastHours 1`, or both `-StartTime` and `-EndTime`. Do not combine them. `LastHours` is a numeric hour count ending at a single fixed launch time; every target/DC uses the same bounds, even if collection takes longer.

```powershell
# One local machine, last hour; no WinRM required
.\Invoke-NtlmAudit.ps1 -ComputerName localhost -LastHours 1 -OpenReport

# Explicit client/resource-server/DC scope, last hour
.\Invoke-NtlmAudit.ps1 `
    -ComputerName 'workstation01.example.test','app01.example.test','dc01.example.test' `
    -LastHours 1 `
    -OpenReport

# All DCs in the default domain, last FOUR hours; requires RSAT
.\Invoke-NtlmAudit.ps1 `
    -AllDomainControllers `
    -LastHours 4 `
    -OpenReport
```

`-AllDomainControllers` finds **DCs/RODCs in one domain only**, not the whole forest, clients or member servers. Include those explicitly with `-ComputerName`. `localhost` uses the current identity and ignores `-Credential`.

One target unavailable? Collection continues on the others, keeps the failure visible and opens the partial HTML with `-OpenReport`. Error/exit-code details are below.

## 4. Read the report in the right order

Start with **`NtlmAudit.html`**, then:

The opening summary shows the requested UTC period, responding/expected computers (or imported-evidence scope), a visible warning for incomplete/unverified collection and four version counters. Counts are observations, not unique connections. Technical totals and scope explanations are under the collapsed **Understanding the results** guide, together with reading steps, general interpretation warnings, grouped event notes and ANONYMOUS LOGON explanations. Collection errors and limitations remain separate in the summary and coverage table.

**Collection coverage** combines the machine roster and source checks: one row per computer, collection state, actual exported Security/Netlogon spans (`hh:mm:ss`) and visible limitations. Spans measure first-to-last selected exported events, not continuous logging or the requested period. A single record is marked explicitly; missing evidence is not shown as zero activity. Provider/build details, exact UTC bounds, retained history and full errors are collapsed below the table.

**Authentication results** groups observations by stage (client attempt, credential validation, NTLM processing or Windows logon) and outcome, without repeating version counters. Client reasons appear only when recorded; otherwise an explicit unavailable-evidence message replaces the empty table. Role counts and outcome definitions remain collapsed. Counts at different stages may describe the same authentication and must not be added as unique connections.

The two investigation tables answer different questions: **Accounts** identifies which account needs follow-up and why; **Dependencies** preserves its observed usage combinations. For example, a qualified account seen from CLIENT01 towards FILE01 and from CLIENT02 towards FILE02 has one account-summary row but separate usage groups. A dependency row groups similar events, not a single account, event or connection: 100 records with identical grouping fields produce one row with a count of 100. Changing the origin, destination, log computer, process or another grouping field creates another group; versions can differ within a group. Individual Windows records remain in the separate collapsed event block. Each table has a short introduction and links between sections; detailed explanations and examples are collapsed by default under **Reading details and example**. Counts, limits and complete export links remain visible.

**Accounts to investigate** is an action list computed from all collected events, before the detailed dependency groups. It shows version evidence counts, recorded origins/destinations, the reason for review and a suggested next check. Explicit LM/NTLMv1 evidence comes first, then version gaps, then NTLMv2 migration; this is investigation order, not a risk score or proof of successful authentication. Anonymous contexts and missing account names are counted separately, not listed as ordinary AD accounts. Known domain/name pairs are combined across evidence types; missing-domain names remain separate per log computer and are never automatically matched to qualified accounts. A trailing `$` does not identify the AD object type. Names/IPs are distinct recorded labels, not resolved computer counts. HTML lists up to three labels per endpoint cell and 50 account/scope rows per page; **Accounts.csv** contains every row, all recorded endpoint labels, version counts and missing-field counts. Existing evidence CSV/JSON schemas are unchanged.

**NTLM dependencies to investigate** uses one table: report-local group number, caller name/IP, domain-qualified account when available, target server/service, versions, observation count, evidence type and **Event recorded on**. The latter identifies the validator for 4776 and the receiver for incoming NTLM evidence, not necessarily the requested resource. Groups remain separate and are sorted by volume, not risk. Missing caller evidence never falls back to the log computer. Each row has native expandable **Details** for processes, UTC time bounds, owner, investigation and evidence-reference counts instead of a separate technical table or long evidence-ID lists. CSV/JSON retain every original group and field. HTML shows 50 groups per page; search covers all groups, including their collapsed detail text.

Evidence labels distinguish **Credential validation - Security 4776** from **Domain validation - NTLM/Operational** (8004/4030-4033). The same DC can supply both; these are not necessarily separate validators or authentications. A 4776 can also describe a member computer validating a local account. Original `CredentialAuthority` / `DomainController` export codes are unchanged.

The account table uses review badges: red for explicit LM/NTLMv1, amber for version gaps and blue for NTLMv2 migration, not a green safety claim. HTML next checks are compact; **Accounts.csv** retains the full reasons and next checks. In the dependency table, **Event recorded on** follows **Group**, keeping the recording computer near the beginning without horizontal scrolling through the other fields.

**Individual events - technical investigation** is collapsed by default. It supports checking specific evidence rather than adding another summary. Its purpose, 500-record table limit and links to the complete Events CSV and evidence JSON remain visible. Expanding it reveals the event table and a separate nested panel for full technical fields. Filters search only the displayed records, not the complete collection.

1. **Coverage:** did every expected machine respond? Were logs enabled, supported and retained for the requested period?
2. **Versions:** look for explicit version evidence. Missing fields mean **unknown**, not NTLMv1 or safe.
3. **Dependencies:** identify caller, account and destination. The log computer/local server process is not necessarily the initiating application.
4. **Reasons:** use client Usage Id/Reason as an investigation lead, then assign an owner and retest.

| File | Use it for |
|---|---|
| `NtlmAudit.html` | Offline dashboard: coverage, versions, reasons, results and searchable evidence |
| `Events.csv` | All normalized observations and their source/account/process/target/version/protection fields |
| `Accounts.csv` | Complete account/scope action list: version counts, origins/destinations, attribution gaps, investigation order and next checks |
| `Dependencies.csv` | Groups by observation point/source; counts, first/last seen, evidence IDs, investigation and `Unassigned` owners |
| `Coverage.csv` | Source state, supported IDs, requested/retained history, truncation and errors |
| `NtlmAudit.json` | Full scope/domain/targets, templates, coverage, dependencies, issues, raw fields/XML and rejected events |

**Accounts and Dependencies use 50-row pagination, with search and sorting across all their rows.** Click a column heading for ascending/descending order; **Initial order** restores account investigation order or dependency volume order. Origins/destinations sort numerically by distinct recorded label count, event counts numerically, and account search includes labels omitted from the three-label cell preview. Group numbers remain unchanged. Version sorting uses LM, NTLMv1, anonymous NTLMv1 labels, NTLMv2, then unknown; mixed-version rows use their first matching category, not a risk score.

Only the current page is rendered. The self-contained HTML embeds compact table fields and search labels, not raw events/XML or full evidence-ID lists for these tables. Without JavaScript, the first 50 account/group rows remain visible with an explicit export notice. **Other HTML tables remain capped at 500 rows and search displayed rows only.** Caps are flagged. CSV/JSON exports remain complete; keep them beside the HTML.

### Where are these events?

Two journals. Events stay on their source machine unless forwarded:

| Channel | Provider and selected events |
|---|---|
| `Microsoft-Windows-NTLM/Operational` | `Microsoft-Windows-NTLM`: **4020-4023, 8001-8003**; `Microsoft-Windows-Security-Netlogon`: **4030-4033, 8004** |
| `Security` | `Microsoft-Windows-Security-Auditing`: **4776**, and **4624/4625** explicitly identifying NTLM |

`Security-Netlogon` is a provider, not a third journal. Keep classic **8001-8004** too: enhanced logging does not replace them.

### Avoid the usual traps

- **Warning does not mean NTLMv1.** Information does not mean safe. Read version, protections and status separately.
- **`Negotiate` lets Windows choose the method; it does not prove Kerberos.** "Not Kerberos" does not prove NTLM.
- **Anonymous/null-session + "NTLM V1" does not prove a password-bearing NTLMv1 exchange.**
- **NTLMv1 label - anonymous context:** explicit NTLMv1 labels with anonymous/null-session evidence have their own dashboard count and version category (`NTLMv1Anonymous` in CSV/JSON and dependency groups). They are excluded from both ordinary NTLMv1 and unknown-version counts; the raw version and interpretation warning are preserved. Anonymous activity without an explicit NTLMv1 label remains unknown. Refusing NTLMv1 does not by itself prohibit anonymous access; the documented 4624 label caveat is not a guarantee about enhanced 4023 behavior.
- The collapsed **Understanding the results** guide includes **Understanding ANONYMOUS LOGON and NTLMv1 labels**: identity/SID, possible sources, the documented 4624 audit caveat, interpretation limits and source-side investigation steps. Its explanation is available offline; only opening the Microsoft reference requires Internet access.
- **4624/4625** concern logons; **4776** concerns credential validation, not application access.
- One connection can generate client/server/DC records. **Event counts are not unique-authentication counts.**

<details>
<summary>Partial results, warnings and dashboard limits</summary>

- **History:** affected logs show the requested start/end and oldest entry in UTC. Earlier history is **unverified**, not proof of overwriting or authentication failure.
- **Live collection:** no default event-count cap. `-LastHours 1` collects all selected events still retained in that hour, including more than 10000, into one report. Reads use pages of at most 1000 records with a strict record-ID cursor, not timestamp boundaries (events with identical timestamps are not skipped). `-MaxEventsPerSource` is an optional intentional cap per computer/provider/channel; only then are newest records kept and truncation flagged using a lookahead event.
- **Resources:** bounded retrieval does not make the entire report streaming. XML, normalized events and report data are still held in memory; allow sufficient memory/time for busy DCs and large windows. Logs can roll over or be cleared during collection; unavailable history cannot be recovered. Page failures retain completed pages, mark the source as an error and allow other sources/targets to continue.
- **Results:** attempts, NTLM processing, logon and unknown outcomes stay separate. A 4776 authority need not be a DC.
- **Review required:** failures and interpretation notes are separate. Grouped notes count affected records, not authentications; one record may have several notes. Raw warnings/IDs/statuses stay intact; friendly labels retain searchable export codes.
- **Computers checked:** every live target remains visible, including failed/empty reads, OS, counts and limitations. Provider counts precede deduplication/parsing; they are not caller/authentication counts. Offline **Computers in imported logs** counts normalized event machines, not files/contacted hosts.
- **Browser:** self-contained, offline and UTC; guides start collapsed, errors/retention stay visible, technical tables build on opening. Metrics/exports use all collected data. Without JavaScript, summaries/native details remain; use CSV/JSON for technical tables.

**Coverage is not compliance:** `AuditPolicyCoverage = NotVerified`; reads do not prove continuous logging. Collection is non-atomic: reconcile clocks, duration and workload/failover cycles. `Collected` means no recorded gaps, not NTLM-free; `Partial` includes every offline assessment. Missing version/protection fields stay unknown.

| Outcome | Behavior |
|---|---|
| Unreachable/unauthorized target, XML import or event-normalization error | Continue remaining inputs; save partial outputs and warnings; **`-OpenReport` still opens HTML**; exit **1** |
| Retention/truncation, disabled/unsupported source or interpretation caution without errors | Warnings/`Partial`; exit **0** when `ErrorCount = 0`, not a clean bill of health |
| Invalid input, discovery failure, report-write or report-open failure | Terminating error; no fake-success fallback |

Direct invocation returns the result object and sets `$LASTEXITCODE`; `pwsh -File` uses the same process exit code. Dot-sourced `Invoke-NtlmAuditRun` callers must inspect **`ErrorCount` and `Status`**.

</details>

**Protect the reports:** identities, process paths, machine names, IPs and raw XML belong in controlled storage, not public posts.

## 5. Fix one application at a time

For each dependency, record **caller/process, account, target service, owner, action and retest**. If it cannot move yet, give the exception an **exact target, owner and expiry**.

Start with the client **4020/4021 Usage Id/Reason**, when available. It explains why NTLM was selected, not necessarily the whole root cause.

An **SPN (Service Principal Name)** maps a Kerberos service name to its owning account. Common leads:

| Lead | First check |
|---|---|
| Target is an IP address | Use a supported DNS/service name and its correct SPN |
| Target missing, unresolved or duplicated | Check the application's target name, DNS and SPN ownership |
| Application explicitly requests NTLM | Review supported authentication settings/APIs with its owner |
| No reachable DC | Check DNS, routing, firewall rules and DC access |
| Local/cloud account, loopback or null session | Qualify the identity/flow; do not assume a simple domain-Kerberos migration |

<details>
<summary>Full client Usage Id/Reason table</summary>

Keep the **numeric ID and original text**. Other observation points may not supply them.

| ID | Documented reason | First investigation |
|---|---|---|
| 0 | Unknown reason | Correlate process, target and authentication evidence; do not invent a cause |
| 1 | Application called NTLM directly | Review the supported authentication API/configuration with the application owner |
| 2 | Authenticating a local account | Confirm the identity design; local accounts are not automatically migratable to domain Kerberos |
| 3 | Reserved, currently unused | Preserve as reserved; do not classify it as a failure cause |
| 4 | Authenticating a cloud account | Identify the identity and application flow before choosing a supported replacement |
| 5 | Target name missing or empty | Inspect the target name supplied by the calling application |
| 6 | Target name could not be resolved by Kerberos or other protocols | Investigate service naming, DNS, SPNs and the authentication path |
| 7 | Target name contains an IP address | Test a supported DNS/service name and its correct SPN instead of assuming IP-based Kerberos |
| 8 | Target name duplicated in Active Directory | Identify the duplicate name/SPN and its legitimate owner before correcting it |
| 9 | No line of sight to a DC | Verify DNS, routing, firewall rules and domain-controller reachability |
| 10 | NTLM called through a loopback interface | Qualify the local application flow; do not treat it automatically as remote lateral movement |
| 11 | NTLM called with a null session | Separate anonymous/null-session activity from credential-bearing authentication |

Missing fields mean **unknown**, not unprotected. Parse named XML fields/version, not localized Message text or positional indexes; retain extras and raw XML.

</details>

<details>
<summary>Fields to keep in the application backlog</summary>

| Field | Purpose |
|---|---|
| Caller and destination | Client/process; target name as used; actual resource/service identity, aliases/load balancers/back ends |
| Identity path | Local/domain account and trust path |
| Authentication evidence | Protocol/version, event location, raw Usage Id/Reason, processing status vs severity |
| Protections | Reported channel binding, MIC and session-key state; missing/unsupported stays unknown |
| Provenance | Source computer, channel, event ID/version, Record ID, timestamp and raw XML |
| Coverage and workload | Unreachable/disabled/unsupported sources, retention/truncation, frequency and business cycle |
| Delivery | Owner, remediation, retest, exact exception scope and expiry |

</details>

Prefer Negotiate over hard-coded NTLM, but prove names/SPN ownership, service identity and connectivity with [Troubleshooting Kerberos Authentication](../../Troubleshoot/Troubleshooting%20Kerberos%20Authentication%20-%20SPNs,%20Tickets,%20Error%20Codes%20and%20NTLM%20Fallback.md). Some Kerberos failures stop authentication rather than falling back.

Multi-hop? Use [Kerberos Delegation Explained](../../Concepts/Kerberos%20Delegation%20Explained%20-%20KCD,%20Protocol%20Transition%20and%20RBCD.md). **Unconstrained delegation is not your migration cheat code.** Some applications need a supported replacement other than Kerberos.

## 6. Restrict a small pilot

Only after remediation and retesting, restrict **one boundary on a limited pilot**. Do not start by denying NTLM across the domain.

```mermaid
flowchart TD
    Audit[Audit each relevant role] --> Inventory[Map dependencies and owners]
    Inventory --> Repair[Correct supported authentication paths]
    Repair --> Pilot[Pilot one restriction boundary]
    Pilot --> Validate[Test business flows and fresh authentication]
    Validate --> Expand[Expand coverage and expire exceptions]
    Validate --> Refine[Investigate residual failures]
    Refine --> Repair
```

Pick one boundary for the pilot:

| Restriction | What it controls | Exception model |
|---|---|---|
| Outgoing NTLM on a client/server | Initiated authentication | Remote-server exceptions with documented server-name matching rules |
| Incoming NTLM on a resource server | Accepted authentication; domain/all-account choices | Scope the policy; outgoing exceptions do not bypass incoming deny |
| NTLM authentication in a domain | DC credential validation | Domain server-exception policy where applicable |

**An exception does not override another boundary's deny.** Server 2025 SMB-specific NTLM controls do not govern HTTP/SQL or every application.

Test **fresh authentication**, alternate names, service restarts and failover: existing sessions can hide new-logon failures. Keep a pilot-scoped rollback to the previous policy.

No "fix" by disabling signing/Extended Protection, sharing privileged accounts or embedding passwords. That is a security downgrade wearing a compatibility hat.

## 7. Confirm and expand

- Coverage includes intended systems and business cycles.
- Migrated apps demonstrably use the replacement; restrictions pass fresh-authentication tests.
- Exceptions have owners, scope and expiry.
- Unreachable hosts, local-account paths, non-Windows systems and unsupported telemetry remain explicit unknowns.
- Version reports use evidence, preserve unknowns and do not count multi-point observations as unique authentications.

Observe a full business cycle: scheduled jobs, admin tasks, failover and rarely used applications. Expand only after the pilot passes; investigate new authentication failures before continuing.

**Empty query != NTLM-free. Audit != enforcement.**

## Reference: collection and event details

<details>
<summary>Collector parameters, network flows and additional examples</summary>

These supplement the first-report examples in section 3. Configure auditing first using section 2.

### Prerequisites and scope

- **Host:** PowerShell **7.2+**; Windows for live collection. Remote payload: Windows PowerShell **5.1-compatible**, using the existing default WinRM endpoint/authentication.
- **Permissions:** WinRM endpoint access, OS/role CIM reads and event-log reads including Security. Event Log Readers alone does not grant WinRM access; Domain Admin is not required.
- **Explicit/local:** `ComputerName` needs no RSAT. `localhost` bypasses WinRM and uses the current identity, ignoring `Credential`.
- **Discovery:** **ActiveDirectory/RSAT** only for `AllDomainControllers`; `Get-ADDomainController -Filter *` finds all DCs/RODCs in one domain. Default domain context or explicit `Domain`; **no forest, member-server or client discovery**.
- **Offline:** bounded XML with an `<Event>` or `<Events>` root; **no EVTX**. Each file loads fully into memory, without the live-source cap.

Collection covers the three provider/channel sources in section 4, preserving templates, OS/build/role, channel state, retention and errors. Missing AD module, failed directory query, empty discovery or missing DC hostname stops before reports; no fallback scope. Individual target failures remain in partial reports.

### Network flows for remote collection

The **reporting host** launches the script and initiates these connections; it need not be a DC:

| From | To | Protocol / destination port | Purpose and scope |
|---|---|---|---|
| Reporting host | Each queried computer | **TCP 5985** | Default WinRM HTTP collection |
| Reporting host | Domain DC providing ADWS | **TCP 9389** | AD discovery only with `AllDomainControllers` |
| Reporting host | DNS resolvers | **UDP/TCP 53** | Name resolution/domain-service location |
| Reporting host | Domain controllers / KDCs | **UDP/TCP 88** | Domain Kerberos authentication |

Allow destination inbound and return traffic; **no reverse WinRM**. DNS/Kerberos are normal domain prerequisites, not an exhaustive AD/trust firewall matrix. Prefer FQDNs.

The script runs event/CIM reads **inside WinRM**: no direct SMB **445**, RPC **135**, dynamic Event Log RPC or CIM/DCOM connection. The manual `Get-WinEvent -ComputerName` examples in the reference below instead use Event Log RPC.

**HTTPS-only is not supported by this interface:** no `UseSSL`/custom `Port`; opening **5986** alone will not work. It needs explicit script support and a valid listener/certificate.

Normal Kerberos/NTLM WinRM provides message-level encryption over HTTP. No `AllowUnencrypted`, `TrustedHosts` or certificate-validation shortcuts. Local/XML modes make no remote connections; outputs stay on the reporting host, not target admin shares.

### Parameters

| Parameter | Meaning |
|---|---|
| `ComputerName` | Explicit live targets |
| `AllDomainControllers` | All DCs/RODCs in one domain; requires ActiveDirectory |
| `Domain` | Discovery domain DNS name; otherwise the module's default context |
| `EventXmlPath` | Literal XML input paths |
| `StartTime`, `EndTime` | Inclusive bounds with offsets; supply **both** for live collection, without `LastHours`. Offline defaults remain rolling 24 hours, ending at launch |
| `LastHours` | Live-only integer hours (**1-876000**) preceding the fixed launch endpoint, shared by every target; cannot combine with either explicit bound |
| `MaxEventsPerSource` | Optional intentional live cap per computer/provider/channel, range **1-1000000**; default **unlimited** (`null` in run metadata); one extra record detects truncation |
| `Credential` | Optional identity for both AD discovery and remote collection; ignored locally |
| `OutputDir` | **New** local directory; default: unique timestamp/GUID under the script's `Outputs` |
| `OpenReport` | Open HTML after saving all outputs, **including partial reports** |

Choose **one** scope: `ComputerName`, `AllDomainControllers` or `EventXmlPath`. `Domain` requires discovery. Start must precede end; end cannot exceed now + five minutes; existing output directories are rejected.

Optional cap reached? The newest matching records are retained and truncation is flagged. Omit the cap to collect the full retained window, or increase it; rerun into a new directory. Neither recovers overwritten history. Missing/partial live time choices terminate before discovery or collection.

### Live collection examples

From this directory, in PowerShell 7.2+:

```powershell
# Local evidence, without WinRM
.\Invoke-NtlmAudit.ps1 -ComputerName localhost -LastHours 1 -OpenReport

# All DCs in the default domain context, last 24 hours (requires RSAT)
.\Invoke-NtlmAudit.ps1 -AllDomainControllers -LastHours 24 -OpenReport

# All DCs in a specified domain, last seven days (DC-only scope)
.\Invoke-NtlmAudit.ps1 `
    -AllDomainControllers `
    -Domain 'example.test' `
    -LastHours 168 `
    -OutputDir '.\Outputs\Ntlm-DCs-Week1'

# Explicit client/resource-server/DC scope, explicit seven-day window (no count cap)
$end = [datetimeoffset]::Now
.\Invoke-NtlmAudit.ps1 `
    -ComputerName 'workstation01.example.test','app01.example.test','dc01.example.test' `
    -StartTime ($end.AddDays(-7)) `
    -EndTime $end `
    -OutputDir '.\Outputs\Ntlm-Week1'

# Optional remote identity; do not put a password in the command or source
$credential = Get-Credential
.\Invoke-NtlmAudit.ps1 -ComputerName 'dc01.example.test' -LastHours 1 -Credential $credential

# The same credential is used for AD discovery and WinRM collection
.\Invoke-NtlmAudit.ps1 -AllDomainControllers -Domain 'example.test' -LastHours 1 -Credential $credential
```

### Offline XML example

Use the export's actual window: the default last 24 hours can exclude older evidence.

```powershell
.\Invoke-NtlmAudit.ps1 `
    -EventXmlPath '.\client-events.xml','.\server-events.xml','.\dc-events.xml' `
    -StartTime '2026-11-01T00:00:00Z' `
    -EndTime '2026-11-04T00:00:00Z' `
    -OutputDir '.\Outputs\Ntlm-Offline'
```

**ImportedEvidenceOnly**: no proof of source reachability, logging policy, retention or export completeness.

</details>

<details>
<summary>Authentication flow, terminology and enhanced event map</summary>

### Terms worth keeping separate

| Term | Meaning |
|---|---|
| LM | Obsolete authentication/credential technology, not an acceptable compatibility target |
| NTLMv1 | Legacy challenge-response authentication; removed from Windows Server 2025 |
| NTLMv2 | Stronger challenge-response construction, still a legacy dependency to reduce |
| LAN Manager authentication level | Response/version compatibility; refusing LM/NTLMv1 does not block NTLMv2 |
| Restrict NTLM policies | Audit/restrict outgoing, incoming or domain-validation boundaries |
| Negotiate / SPNEGO | Selects a supported mechanism, normally preferring Kerberos when prerequisites are met |
| Signing, channel binding and Extended Protection | Protocol/application protections, not substitutes for replacing NTLM |

NTLMv2 is not "NTLM with TLS": authentication, signing/sealing and transport encryption are separate. Relay risks remain; Credential Guard does not erase every dependency. **Password hash != captured challenge-response; SMB version != NTLM version.**

### Where validation happens

Domain account: the resource server normally asks a DC through Netlogon. Local account: the resource computer is the credential authority.

```mermaid
sequenceDiagram
    participant Client as Client application
    participant Server as Resource server
    participant DC as Account-domain DC
    Client->>Server: NTLM NEGOTIATE_MESSAGE
    Server-->>Client: NTLM CHALLENGE_MESSAGE
    Client->>Server: NTLM AUTHENTICATE_MESSAGE with identity and response
    Server->>DC: Netlogon pass-through validation for a domain account
    DC-->>Server: Credential-validation result
    Server-->>Client: Authentication result and application access decision
```

**Credential validation != application authorization.** The server creates the logon context and decides resource access.

| Observation point | Evidence | Blind spot |
|---|---|---|
| Client | 4020/4021: process, target, reason; classic outgoing events | Attempt does not prove success |
| Resource server | 4022/4023: incoming details/status; classic incoming events; Security 4624/4625 | Local server process != initiating client application |
| Domain controller | 4032/4033 or 4030/4031; classic domain audit including 8004; Security 4776 | Local-account validation may never reach a DC |

Trusts do not imply NTLM: Kerberos supports cross-realm authentication with appropriate trusts and name routing.

### Enhanced events

Keep **provider + ID** in filters/evidence. All pairs below use **Microsoft-Windows-NTLM/Operational**. Each pair shares its observation point/fields but differs in Information/Warning severity:

| Information | Warning | Observation point | What it tells you |
|---|---|---|---|
| 4020 | 4021 | Client, outgoing authentication | Initiating process/PID, account, target, NTLM version/protections and usage reason |
| 4022 | 4023 | Resource server, incoming authentication | Local process, remote client, NTLM version/protections and authentication status |
| 4032 | 4033 | DC processing same-domain validation, or the resource-server domain side of a cross-domain path | Client and server context, NTLM version/protections and validation status |
| 4030 | 4031 | Account-domain DC in a cross-domain validation path | Client/server context, forwarding DC/domain information and validation status |

Warnings can concern Extended Protection/channel binding or MIC. Read explicit version/protection fields. Client records describe attempts; server/DC statuses describe processing, not application access. Preserve status codes/namespaces: severity is not the result.

</details>

<details>
<summary>Manual PowerShell queries without the collector</summary>

These are optional, not prerequisites for running the collector. **Remote `Get-WinEvent -ComputerName` uses Event Log RPC**, unlike the collector's WinRM transport. Appropriate event-log permissions and network access are required.

### Read Operational events for a bounded window

This keeps classic and enhanced Operational events:

```powershell
$computer = 'app01.corp.example'
$startTime = (Get-Date).AddHours(-24)
$endTime = Get-Date

Get-WinEvent -ComputerName $computer -FilterHashtable @{
    LogName = 'Microsoft-Windows-NTLM/Operational'
    StartTime = $startTime
    EndTime = $endTime
} -ErrorAction Stop |
    Select-Object TimeCreated, Id, Version, MachineName, RecordId, Message,
        @{Name = 'EventXml'; Expression = { $_.ToXml() }}
```

### Identify explicit NTLM logons in Security

This helper selects **4624 + `AuthenticationPackageName = NTLM`**, preserving unknown subpackages:

```powershell
function Convert-NtlmLogonEvent {
    [CmdletBinding()]
    param([Parameter(Mandatory)][xml]$EventXml)

    if ([int]$EventXml.Event.System.EventID -ne 4624 -or
        $EventXml.Event.System.Provider.GetAttribute('Name') -ne 'Microsoft-Windows-Security-Auditing') {
        return
    }

    $data = @{}
    foreach ($item in $EventXml.Event.EventData.Data) {
        $data[$item.GetAttribute('Name')] = $item.InnerText
    }
    if ($data['AuthenticationPackageName'] -ne 'NTLM') { return }

    $subpackage = $data['LmPackageName']
    $versionEvidence = 'Not established'
    if ($subpackage -in 'NTLM V1', 'NTLM V2', 'LM') {
        $versionEvidence = $subpackage
    }

    [pscustomobject]@{
        TimeUtc = ([datetimeoffset]$EventXml.Event.System.TimeCreated.SystemTime).UtcDateTime
        Computer = [string]$EventXml.Event.System.Computer
        RecordId = [long]$EventXml.Event.System.EventRecordID
        Account = '{0}\{1}' -f $data['TargetDomainName'], $data['TargetUserName']
        AccountSid = $data['TargetUserSid']
        LogonType = $data['LogonType']
        LogonId = $data['TargetLogonId']
        AuthenticationPackage = $data['AuthenticationPackageName']
        RawSubpackage = $subpackage
        VersionEvidence = $versionEvidence
        SourceAddress = $data['IpAddress']
        Workstation = $data['WorkstationName']
        ProcessName = $data['ProcessName']
    }
}
```

Then filter named fields on the resource server:

```powershell
$resourceServer = 'app01.corp.example'
$ntlmQuery = @'
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]
      and *[EventData[Data[@Name='AuthenticationPackageName']='NTLM']]
    </Select>
  </Query>
</QueryList>
'@

$ntlmLogons = @(Get-WinEvent -ComputerName $resourceServer -FilterXml $ntlmQuery -ErrorAction Stop |
    ForEach-Object { Convert-NtlmLogonEvent -EventXml ([xml]$_.ToXml()) })

$ntlmLogons | Group-Object Computer, Account, SourceAddress, VersionEvidence |
    Sort-Object Count -Descending | Select-Object Count, Name
```

Positive evidence, not an exhaustive detector. Other sources are needed for `Negotiate`, missing fields or flows without this event:

- `!= Kerberos` also matches unrelated/unspecified packages.
- Missing `LmPackageName` does **not** establish NTLMv1.
- Anonymous/null-session + "NTLM V1" does **not** prove a password-bearing NTLMv1 exchange.
- `LogonType = 3` means network logon, not NTLM.
- Local process != initiating client application.

Retain raw XML/context. Correlation limits: [Windows Logon Types Decoded](../../Concepts/Windows%20Logon%20Types%20Decoded%20-%20Events%204624%20and%204625.md).

### Add credential-authority evidence

Domain-account validation: query relevant DCs or their central collection:

```powershell
$domainController = 'dc01.corp.example'

Get-WinEvent -ComputerName $domainController -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4776
    StartTime = (Get-Date).AddHours(-24)
} -ErrorAction Stop |
    Select-Object TimeCreated, Id, MachineName, RecordId, Message
```

**4776 = credential validation**, result and source workstation when supplied; not a process-to-resource map. `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0` **does not mean NTLMv1**.

Correlate with resource 4624/4625 and Operational records. Local accounts may be validated locally; success does not prove application access. Add supported DC 4032/4033 and account-domain cross-domain 4030/4031. **Logon IDs are not globally unique across machines.**

</details>

<details>
<summary>Collector internals and tests</summary>

**Parser/safety:** named XML; manifest-verified enhanced v0 (`Mic Status`, client `AvlFlags`). Retain extras/raw XML; warn on unverified event versions. Deduplicate identical provenance/payload; conflicts go to `RejectedEvents`; never merge observation points heuristically. Escape HTML, prefix formula-like CSV values with an apostrophe; preserve JSON originals.

### Validation

[Tests/Invoke-NtlmAudit.Tests.ps1](./Tests/Invoke-NtlmAudit.Tests.ps1): synthetic XML, mocked discovery/collection and child-process exit-code checks. Pester 3.4 on PowerShell 7; no production data/domain queries.

```powershell
Import-Module Pester -RequiredVersion 3.4.0
Invoke-Pester -Script '.\Tests\Invoke-NtlmAudit.Tests.ps1'
```

Coverage: discovery/credentials/scopes, normalization/providers/filters, caps, partial failures, exit codes, dashboard metrics/labels/escaping and complete exports. **Not a live WinRM or migration certification.** Pilot supported builds and real XML/status values before enforcement.

</details>

## References

- [Enhanced NTLM auditing - OS availability, policies, event pairs and usage reasons (KB5064479)](https://support.microsoft.com/en-au/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025)
- [Create and manage the Group Policy Central Store and Windows ADMX/ADML packages](https://learn.microsoft.com/en-us/troubleshoot/windows-client/group-policy/create-and-manage-central-store)
- [NTLM overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview)
- [Windows Server removed and deprecated features](https://learn.microsoft.com/en-us/windows-server/get-started/removed-deprecated-features-windows-server)
- [Audit NTLM authentication in this domain](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-ntlm-authentication-in-this-domain)
- [Audit incoming NTLM traffic](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-incoming-ntlm-traffic)
- [Outgoing NTLM traffic policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers)
- [Windows event auditing and NTLM collection for Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection)
- [Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Event 4776](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776)