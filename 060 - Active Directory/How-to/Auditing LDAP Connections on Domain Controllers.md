---
title: "Auditing LDAP Connections on Domain Controllers"
date: 2026-12-02
---

# Auditing LDAP Connections on Domain Controllers

Collect DC-side LDAP evidence from an administration machine, without changing DC configuration.

| Source | What it provides |
|---|---|
| Security **5156** | Historical WFP-permitted inbound TCP connections to ports 389, 636, 3268 and 3269, including connections already closed |
| Directory Service **2889** | Client endpoint and attempted identity for insecure binds only |
| TCP samples | Currently established connections on the same ports, including connections opened before the event window |

5156 covers network connections regardless of LDAP signing or TLS, but does **not** prove that an LDAP bind succeeded or that traffic was secure. It does not identify the LDAP account or client application.

## Run

Download [Invoke-LdapDcAudit.ps1](./Auditing%20LDAP%20Connections%20on%20Domain%20Controllers/Invoke-LdapDcAudit.ps1) and edit its embedded **`$DCs`** list.

Run from a **Tier 0 administration machine**, with PowerShell 5.1 or later, WinRM access to the named DCs, and permission to read their Security/Directory Service logs, diagnostics registry and TCP connection table. No AD module or access to client machines is required.

```powershell
.\Invoke-LdapDcAudit.ps1
.\Invoke-LdapDcAudit.ps1 -Hours 48 -Samples 12 -IntervalSeconds 5 -OutDir 'C:\Audits\LDAP-Run01'
```

DCs are queried sequentially using the current administration identity. The default is 24 hours of events and approximately one minute of TCP sampling per DC. The output directory must not already exist.

## Logging prerequisites

- **5156:** `Audit Filtering Platform Connection` must have **Success** auditing enabled when the connection occurs, and the Security log must retain the event.
- **2889:** `16 LDAP Interface Events` under `HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics` must be at least **2** when the bind occurs.
- The script reads current settings and reports failures, missing observations, parsing errors, and truncated queries. It never enables auditing, changes policy or restarts services.

**Pilot logging changes first:** WFP Success auditing can generate very high volume across **all** network connections, not just LDAP. Filtering the report does not reduce event generation. Review Security log sizing/forwarding and restore prior settings after a temporary audit.

## Outputs

- **`LDAP_Audit.csv`**: one consolidated file for all DCs and sources. Filter `RecordType`: `Observation` for evidence, `Coverage` for collection status, `ParseError` for rejected events. Unavailable fields stay empty.
- **`LDAP_Audit.html`**: standalone dashboard with summary cards, source distributions, per-DC coverage, expandable evidence tables and diagnostics. No external resources.

Sources remain separate rows in the **same CSV**: the script does not copy an account from 2889 onto unrelated 5156/TCP observations sharing an IP. `AttemptedIdentity` can be a service account or a user; it is not proof of successful authentication. Bind type `0` = unsigned SASL; `1` = simple bind without TLS.

By default, the newest **10,000 matching events per source/DC** are processed. An extra event detects truncation; use `-MaxEventsPerSource 50000` or a shorter window if needed. The HTML shows up to 500 evidence rows per DC; the CSV contains all collected evidence and status rows. Collection failures, parsing errors, truncation or retention gaps produce warnings and exit code 1, **after** reports are generated.

**Limits:** no data is not proof of no LDAP use. Logging history and complete retention cannot be guaranteed; sampling misses short connections. Long-lived connections may predate the event window. Counts are evidence rows, not LDAP requests or unique connections. NAT/proxies can hide the original client, and port 389 can use StartTLS. Times are UTC. Protect both reports.

## References

- [Microsoft: Security event 5156](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156)
- [Microsoft: Audit Filtering Platform Connection](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection)
- [Microsoft: LDAP signing events 2887-2889](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server)
- [Microsoft: MSFT_NetTCPConnection](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/nettcpipprov/msft-nettcpconnection)
