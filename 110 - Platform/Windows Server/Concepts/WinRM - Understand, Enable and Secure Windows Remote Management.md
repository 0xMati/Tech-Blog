---
title: "WinRM - Understand, Enable and Secure Windows Remote Management"
date: 2026-12-03
---

# WinRM - Understand, Enable and Secure Windows Remote Management

Check a service on ten servers. Collect their configuration. Run a command without opening a Remote Desktop session on each one.

**Windows Remote Management (WinRM)** gives you a management channel for these tasks.

Enabling it is usually easy. The important questions are **who can connect**, **how the exchange is protected**, and **what the user can do**.

> [!TIP]
> **Three ideas to keep in mind**
> - WinRM provides a channel, not unrestricted administrator rights.
> - PowerShell over **HTTP + Kerberos is not clear text**. HTTPS adds TLS protection.
> - Test both the operations that must work and the connections that must fail.

**Choose your path:** [Understand the basics](#1-what-does-winrm-actually-do) | [Try a pilot](#4-enable-and-test-a-small-domain-pilot) | [Prepare for production](#6-manage-a-fleet-with-group-policy)

**About the examples**

- **Environment:** Windows-to-Windows, mainly in an Active Directory domain. This guide covers WinRM/WS-Management, not SSH.
- **Server setup:** elevated **Windows PowerShell 5.1**. PowerShell 7 differences are noted.
- **Example values:** replace `srv01.example.com` and the documentation-only IP addresses with your approved pilot values.
- **Execution:** follow the steps you need. Do not run every block as one deployment script.

---

## 1. What does WinRM actually do?

WinRM implements **WS-Management**, a standard protocol for management requests.

It comes with Windows. A standard WinRM listener does **not** require IIS.

Here is the path of a remote PowerShell command:

```mermaid
flowchart LR
    Client["Management<br/>workstation"]
    subgraph Server["Target server"]
        Listener["WinRM<br/>listener"] --> Endpoint["PowerShell<br/>endpoint"]
        Endpoint --> Task["Allowed<br/>command"]
    end
    Client -->|"HTTP 5985<br/>or HTTPS 5986"| Listener
    Task -.->|"Result"| Client
```

Each component has a different job:

| Term | Simple explanation |
|---|---|
| **WinRM service** | Receives and processes management requests. |
| **Listener** | The network entrance: a local address, transport and port. |
| **PowerShell Remoting** | Runs PowerShell commands through that channel. |
| **PowerShell endpoint / session configuration** | Defines the shell and who can use it. It may expose all commands or only selected tasks. |
| **CIM/WMI or monitoring application** | May request data through WinRM. Its permissions are separate. |

Common uses include inventory, service checks, configuration deployment, troubleshooting and automation.

**Before opening a port, check the actual protocol:**

- **Windows Event Forwarding** uses WinRM, but not a normal interactive PowerShell endpoint.
- **`Get-WinEvent -ComputerName`** uses the remote Event Log/RPC path, not WinRM.
- **Agent-based monitoring** may not need inbound WinRM at all.

---

## 2. Think in four independent controls

Think of a badge-controlled building. Reaching the entrance does not authorize you to open every door.

| Control | Question | WinRM example |
|---|---|---|
| **Network access** | Can this source reach the server? | Routing, firewalls and TCP 5985/5986. |
| **Exchange protection** | How is the traffic protected? | TLS and/or PowerShell message encryption. |
| **Authentication** | Who is connecting? Is this the right server? | Kerberos mutual authentication; HTTPS server-certificate validation. |
| **Authorization** | What may this identity do? | Endpoint permissions, JEA roles, WMI namespace permissions and resource ACLs. |

> [!IMPORTANT]
> These controls do not replace each other:
> - An open port does not grant administrator rights.
> - A valid certificate does not grant endpoint access.
> - Successful authentication does not grant access to every resource.

---

## 3. HTTP, HTTPS and authentication: what should you choose?

### HTTP is not automatically clear-text PowerShell

**Default ports:** HTTP uses **TCP 5985**. HTTPS uses **TCP 5986**.

There are two ways to protect the exchange:

- **HTTP + Kerberos:** PowerShell commands and results are encrypted after authentication. This protects the messages, not the entire HTTP connection through TLS.
- **HTTPS:** TLS protects the connection and validates the server certificate. Authentication and permissions are still required.

The Kerberos encryption algorithm depends on what the environment negotiates. Do not assume one fixed algorithm everywhere.

> [!IMPORTANT]
> Keep `AllowUnencrypted = false` on **both** ends.
>
> This does **not** mean "HTTPS only." Encrypted Kerberos messages over HTTP work with this setting.

### A simple transport decision

**Kerberos authenticates. HTTPS adds TLS. You can use both together.**

```mermaid
flowchart TD
    Kerberos{"Kerberos available?"}
    Kerberos -->|Yes| TLS{"TLS required by policy?"}
    TLS -->|No| HTTP["HTTP + Kerberos<br/>if policy permits"]
    TLS -->|Yes| HTTPS["HTTPS + Kerberos"]
    Kerberos -->|No| Other["Prefer HTTPS<br/>with approved authentication"]
```

Whichever path you choose, restrict the sources and grant only the required permissions.

**Checks to add for each scenario:**

- **Domain:** DNS names, trust, time, SPNs and actual Kerberos use.
- **HTTPS:** certificate trust, name, lifetime, revocation and renewal.
- **Workgroup / no Kerberos trust:** explicit credentials or supported client-certificate mapping, local-account restrictions and endpoint/resource permissions. The client must trust the HTTPS certificate.

### The main authentication options

| Option | What it means | Guidance |
|---|---|---|
| **Kerberos** | Domain tickets and mutual authentication. No reusable password is sent to the target. | Preferred here. Use the server's DNS name. |
| **Negotiate** | Selects a mechanism, commonly Kerberos or NTLM. | Not proof of Kerberos. Our examples request Kerberos explicitly and fail if unavailable. |
| **NTLM** | Challenge-response authentication without Kerberos's server-identity guarantee. | Avoid fallback. If required, use validated TLS and an approved design. |

<details>
<summary>Other options: client certificates, Basic and CredSSP</summary>

| Option | What to know |
|---|---|
| **Client certificate** | WinRM maps it to a local account. This is separate from the HTTPS server certificate, and is not a direct replacement for AD smartcard logon. |
| **Basic** | Sends a reusable username/password and provides no encryption itself. Not used here. TLS does not remove password exposure on the receiving server. |
| **CredSSP** | Delegates credentials to the remote computer. Keep disabled unless a reviewed scenario requires it. See section 8. |

</details>

**`-UseSSL` only selects HTTPS.** It does not select client-certificate authentication, add an MFA prompt, or solve the second hop.

### Block NTLM without relying on the operator

`-Authentication Kerberos` protects the individual connection: Kerberos succeeds, or the connection fails without NTLM fallback.

But what if an administrator leaves that parameter out?

**Choose the scope of the rule first:**

| Your requirement | Control |
|---|---|
| Selected AD administrator accounts must not authenticate with NTLM. | **Protected Users**, with its prerequisites met. Negotiate can remain enabled. |
| This server's WinRM service must accept only Kerberos, regardless of the account. | **Kerberos-only service configuration**, with the other authentication methods disabled. |

#### Option A: protect selected AD accounts with Protected Users

Keep Kerberos and Negotiate enabled in WinRM. Use a compatible AD administrator account that belongs to **Protected Users**.

- **Kerberos is available:** authentication can succeed without the operator adding `-Authentication Kerberos`.
- **NTLM is attempted:** the domain controller refuses authentication for that protected account.

**This blocks successful NTLM authentication. It does not guarantee that the client never attempts NTLM.**

> [!IMPORTANT]
> Protected Users protects **accounts**, not the WinRM service.
>
> It does not change WinRM's authentication settings. Other authorized accounts outside the group, including local accounts, may still use NTLM if the service allows it.

Protected Users is for compatible human AD accounts. **Do not add service or computer accounts.**

<details>
<summary>Protected Users: prerequisites and rollout checks</summary>

- Use a **domain functional level of Windows Server 2012 R2 or later** and compatible, patched Windows hosts.
- The account must have usable **Kerberos AES keys**. RC4-only accounts can be locked out.
- Start with one pilot account, not every privileged administrator. Keep a tested recovery access path.
- Use a **new sign-in** to apply client protections. Test fresh connections, not an already-open PowerShell session.
- Check the other restrictions: no offline sign-in, CredSSP/delegation limitations, and TGTs limited to four hours without renewal beyond that lifetime.

For evidence of an NTLM refusal caused by Protected Users, the DC can record event **100** in `ProtectedUserFailures-DomainController`. This log is disabled by default; enable it through the approved logging process before testing.

See the [Protected Users documentation](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) before rollout.

</details>

#### Option B: allow only Kerberos in the WinRM service

Configure the **receiving server's** `WSMan:\localhost\Service\Auth`, not just the PAW's client settings.

The intended authentication settings are:

```text
Kerberos    = true
Negotiate   = false
Basic       = false
Certificate = false
CredSSP     = false
```

These are authentication methods, not listener settings. `Certificate` here means **client-certificate authentication**.

NTLM has no separate WinRM authentication switch: it is available through Negotiate. The server-side GPO **WinRM Service > Disallow Negotiate authentication = Enabled** rejects that negotiation mode.

> [!WARNING]
> **Negotiate is not another name for NTLM.**
>
> Disabling it rejects Negotiate itself, even when a client would otherwise negotiate Kerberos. Tools that require Negotiate can fail in a working domain.
>
> Inventory consumers and test a pilot before enforcement. Keep console access for rollback.

Check that every consumer can authenticate with Kerberos without depending on Negotiate. This policy restricts **WinRM on this server**, not NTLM use by every other Windows service.

#### Verify the rule, not just a successful connection

Use fresh authentications after the policy or account change:

1. Confirm that the expected Kerberos connection and real task succeed. A successful call without `-Authentication` is not, by itself, proof of Kerberos.
2. For Protected Users, confirm that a controlled NTLM test is refused **because of account protection**.
3. For a Kerberos-only service, confirm that other authentication methods are rejected **by WinRM**.

A firewall block or an endpoint permission error does not prove that NTLM authentication was refused.

### Two shortcuts to avoid

- **Replacing DNS with an IP address.** Use DNS names for the normal Kerberos setup here. Fix DNS, trust or SPN problems instead.
- **Adding `TrustedHosts = *`.** TrustedHosts is a client-side exception list, not a server-side client allowlist. It suppresses errors when server identity cannot be verified; it does not prove that the destination is trustworthy.

---

## 4. Enable and test a small domain pilot

### 4.1. Prepare before changing anything

Use one pilot server and one approved management workstation:

- Keep console or out-of-band access available.
- Use an account authorized to administer this server. **Domain Admin is not required.**
- Connect from a **Privileged Access Workstation (PAW)** or approved management host of the correct tier.
- Check DNS, domain connectivity and time synchronization.
- Define the permitted sources and tasks. Apply upstream network restrictions first, or isolate the pilot.
- Record the current service, listeners, endpoints and firewall rules for rollback.

**Run on:** the target server, in elevated Windows PowerShell 5.1.

```powershell
Get-Service -Name WinRM
Get-WSManInstance -ResourceURI 'winrm/config/Listener' -Enumerate -ErrorAction Stop
Get-PSSessionConfiguration | Select-Object Name, PSVersion, Permission
```

If WinRM is stopped or unconfigured, these checks can fail. Record the error; a failed check is not a healthy, empty configuration.

Modern Windows Server normally has PowerShell Remoting enabled. Images, hardening and GPO can change this. **Inspect the server rather than assuming defaults.**

### 4.2. Enable the receiving server

**Run on:** the target server, elevated.

```powershell
Enable-PSRemoting -Force -ErrorAction Stop
```

This command configures:

- The WinRM service.
- An HTTP listener.
- Firewall exceptions.
- PowerShell session configurations.

It can restart WinRM. Review which endpoints it enables.

> [!WARNING]
> Quick setup can create **broad firewall allowances**. Restrict the pilot before enabling it.
>
> `-Force` skips confirmation prompts. It does not harden the configuration.

**Only receiving computers need inbound remoting.** A workstation does not need it just to send commands.

For products that only need WS-Management, `winrm quickconfig` is the lower-level tool.

It does not replace PowerShell endpoint setup. Check the product's needs before enabling a full shell.

<details>
<summary>Using PowerShell 7? Select the right endpoint</summary>

- Run `Enable-PSRemoting` in PowerShell 7 to prepare its endpoints. This does not prepare Windows PowerShell 5.1 endpoints.
- Inspect `Get-PSSessionConfiguration`.
- Select the endpoint with `-ConfigurationName`, for example `PowerShell.7` when present.

Installing PowerShell 7 does not make `Microsoft.PowerShell` run PowerShell 7.

</details>

### 4.3. Restrict the firewall, not just the listener

**Run on:** the target server, elevated.

For a **locally managed domain pilot**, limit the matching predefined HTTP rules to:

- The **Domain** profile.
- The **approved source IPs**.

```powershell
$approvedSources = @('192.0.2.10', '192.0.2.11')

Get-NetFirewallRule -PolicyStore PersistentStore -Name 'WINRM-HTTP-In-TCP*' -ErrorAction Stop |
    Set-NetFirewallRule -Profile Domain -RemoteAddress $approvedSources -ErrorAction Stop
```

- Replace the example addresses **before** running the command.
- Rule names vary. If none match, identify the installed rules; do not broaden access to `Any`.
- For GPO-managed servers, change the owning policy. Do not rely on a local override.

Inspect the effective rules and address filters:

```powershell
Get-NetFirewallRule -PolicyStore ActiveStore -Name 'WINRM*' |
    Select-Object Name, Enabled, Profile, Direction, Action

Get-NetFirewallRule -PolicyStore ActiveStore -Name 'WINRM*' |
    Get-NetFirewallAddressFilter |
    Select-Object InstanceID, RemoteAddress
```

> [!WARNING]
> **A narrow allow rule does not cancel another broad allow rule.**
>
> The name-based view above is not a complete audit. Check custom and GPO rules that allow the port or service too.
>
> Include IPv6 and the source addresses the server actually sees.

### 4.4. Test three different things

**Run on:** the management workstation, using the intended domain identity.

```powershell
$server = 'srv01.example.com'

Test-NetConnection -ComputerName $server -Port 5985
Test-WSMan -ComputerName $server -Authentication Kerberos -ErrorAction Stop

Invoke-Command -ComputerName $server -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell' -ScriptBlock {
    hostname.exe
    whoami.exe
    Get-Service -Name WinRM
} -ErrorAction Stop
```

| Check | How to read the result |
|---|---|
| **1. TCP** - `Test-NetConnection` | The port is reachable. Authentication and permissions are still untested. |
| **2. WinRM** - authenticated `Test-WSMan` | The requested authentication works for WS-Management. Endpoint and resource access are still untested. |
| **3. Task** - `Invoke-Command` | This identity can use this endpoint and run these commands. Other tasks and denied connections remain untested. |

**Expected output:** the target hostname, the intended account and the target's WinRM service information.

Before expanding the pilot:

1. Run the **real** monitoring or administration task with its actual identity.
2. Confirm that a **non-approved source** is blocked.
3. Confirm that a **non-authorized account** is denied.

An administrator's successful connection is not enough.

---

## 5. Add HTTPS when required

Continue here if the pilot needs TLS. A server certificate alone does not configure PowerShell endpoints.

### 5.1. Prepare the certificate

Use a certificate in the target's **Local Computer > Personal** store (`Cert:\LocalMachine\My`) with:

- A private key usable by the service.
- **Server Authentication** EKU (`1.3.6.1.5.5.7.3.1`).
- A matching DNS name in the SAN, meeting the listener requirements.
- A valid lifetime and a chain trusted by clients.
- Working revocation checks according to policy.

Use an **approved CA-issued certificate** for managed production clients.

Do not trust an unverified certificate as a root. Do not bypass CA, name or revocation checks.

### 5.2. Create the listener and scoped firewall rule

**Run on:** the target server, elevated. First validate and select the exact certificate.

```powershell
$thumbprint = 'REPLACE_WITH_APPROVED_THUMBPRINT'
$certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint" -ErrorAction Stop

$httpsListener = @{
    ResourceURI = 'winrm/config/Listener'
    SelectorSet = @{ Address = '*'; Transport = 'HTTPS' }
    ValueSet = @{
        Hostname = 'srv01.example.com'
        CertificateThumbprint = $certificate.Thumbprint
    }
}
New-WSManInstance @httpsListener -ErrorAction Stop
```

This creates an HTTPS listener on **5986**.

- `Address = '*'` means the server's **local listening addresses**, not allowed remote clients.
- If an HTTPS listener already exists, inspect and manage its binding. Do not create a duplicate.

For a locally managed pilot, add the corresponding scoped rule:

```powershell
$httpsRule = @{
    Name = 'WinRM-HTTPS-From-PAW'
    DisplayName = 'WinRM HTTPS from approved PAWs'
    Direction = 'Inbound'
    Action = 'Allow'
    Protocol = 'TCP'
    LocalPort = 5986
    Profile = 'Domain'
    RemoteAddress = @('192.0.2.10', '192.0.2.11')
}
New-NetFirewallRule @httpsRule -ErrorAction Stop
```

Replace the source addresses first. Use the owning GPO for centrally managed rules.

As with HTTP, check that no other rule allows broader access.

### 5.3. Test HTTPS explicitly

**Run on:** the management workstation.

```powershell
$server = 'srv01.example.com'

Test-WSMan -ComputerName $server -UseSSL -Authentication Kerberos -ErrorAction Stop

Invoke-Command -ComputerName $server -UseSSL -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell' -ScriptBlock {
    hostname.exe
    whoami.exe
} -ErrorAction Stop
```

This uses **TLS + Kerberos**. Keep normal certificate validation enabled.

> [!IMPORTANT]
> **Adding HTTPS does not disable HTTP.**
>
> For HTTPS-only access:
> 1. Migrate and test every consumer.
> 2. Remove unused HTTP listeners and firewall allowances through their configuration owner.
> 3. Check that provisioning or HTTP autoconfiguration policy will not recreate them.

### 5.4. Manage renewal, not just initial enrollment

Monitor expiry. Record the bound `CertificateThumbprint` with `Get-WSManInstance`.

When replacing a certificate:

1. Validate its name, EKU, private key, lifetime and trust path.
2. Update the matching listener's `CertificateThumbprint` with `Set-WSManInstance`, under change control.
3. Open a new HTTPS connection from a real client. Verify the binding.
4. Retire the old certificate only after validation and the rollback window.

**A renewed certificate in the store is not proof that the listener uses it.**

---

## 6. Manage a fleet with Group Policy

Use local commands to learn and pilot. Use an owned, repeatable process for production.

The main WinRM policy location is:

```text
Computer Configuration
  Policies
    Administrative Templates
      Windows Components
        Windows Remote Management (WinRM)
          WinRM Client
          WinRM Service
```

| Area | Configuration to own |
|---|---|
| **Service** | Define WinRM's startup state through service policy or configuration management. |
| **HTTP listener** | **Allow remote server management through WinRM**, under WinRM Service, enables automatic HTTP listening. It does not deploy HTTPS. |
| **Host firewall** | Own the transport, profile and remote source scope in Windows Defender Firewall with Advanced Security. |
| **Authentication and encryption** | Disable **Allow unencrypted traffic** on client and service. Disable unused Basic and CredSSP. |
| **Endpoints and resource rights** | Deploy endpoint ACLs/JEA and resource permissions separately. The listener policy does not grant them. |
| **HTTPS lifecycle** | Own certificate enrollment, binding, renewal and validation. |

> [!IMPORTANT]
> **GPO address filters are not a client allowlist.**
>
> In **Allow remote server management through WinRM**, the IPv4/IPv6 filters select addresses **on the receiving computer**:
> - `*` = all local addresses of that family.
> - Blank = none.
>
> Restrict **remote sources in the firewall**.

The [ADMX-backed policy help](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement#allowremoteservermanagement) describes these filters. Its client MDM applicability table is not a Windows Server support matrix.

Inspect the effective policy on the pilot:

```powershell
gpresult.exe /scope computer /r
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the effective computer Group Policy.' }
```

Repeat the connection and denial tests after policy refresh. A change that disappears at the next refresh is not a managed solution.

---

## 7. Grant the right permissions, especially for monitoring

### Endpoint access is only the first step

The Windows PowerShell 5.1 `Microsoft.PowerShell` endpoint allows Administrators by default. Custom endpoints and PowerShell 7 configurations can differ.

**Remote Management Users membership is not a universal fix.** Check both endpoint permissions and access to the actual resource.

Separate three needs:

- **Administration:** a full administrative shell remains powerful, even over an encrypted connection.
- **Monitoring:** reading selected counters, logs or WMI data should not automatically require local administrator or Domain Admin.
- **Delegated tasks:** **Just Enough Administration (JEA)** can expose approved commands and parameters. Review its roles and execution identity, then test them.

Match permissions to the monitoring product's actual path: PowerShell, WS-Management/WMI, or another protocol.

An open WinRM port is not a reason to enable a full administrative shell.

### Keep the tier boundaries

- Use the PAW, accounts and management tools of the target tier.
- Restrict sources within a tier as well as between tiers.
- A platform that can control Tier 0 is a **Tier 0 dependency**.

HTTPS does not make a Tier 1/2 console safe to administer Tier 0.

WinRM authenticates access; it does not make a compromised source or target trustworthy.

---

## 8. Understand credentials and the second hop

```mermaid
flowchart LR
    PAW["PAW"] -->|"1. WinRM session<br/>works"| A["Server A"]
    A -.->|"2. Access as you<br/>not automatic"| B["File share<br/>on Server B"]
```

The WinRM session works. Access to the file share fails.

Why? By default, the first session does not forward reusable credentials that let Server A act freely as you on Server B.

This is the **second-hop problem**, not broken encryption.

Work through it in this order:

1. **Avoid the hop if possible.** The workstation could fetch the file and transfer it with `Copy-Item -ToSession`.
2. **If required, design it.** Define the execution identity and permitted destinations. Review privileges and identity lifecycle for options such as JEA/RunAs.
3. **Check the downstream protocol.** Kerberos constrained delegation and resource-based constrained delegation are not universal fixes for a second WinRM hop. Microsoft explicitly documents that limitation.

> [!WARNING]
> Do not enable CredSSP or unconstrained delegation as a quick fix.
>
> CredSSP exposes delegated credentials to the receiving server. It is also incompatible with Protected Users.

Use the [second-hop guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ps-remoting-second-hop) to check the exact protocol and identity requirements.

---

## 9. Operate, troubleshoot and retire the configuration

### Use interactive or reusable sessions when appropriate

**Run on:** the management workstation.

```powershell
Enter-PSSession -ComputerName 'srv01.example.com' -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell'
```

Commands now run **on the server**.

- Return to the local prompt with `Exit-PSSession`.
- Add `-UseSSL` to the connection command when using HTTPS.

<details>
<summary>Running several scripted operations? Reuse a session</summary>

Close the session reliably, even if a command fails:

```powershell
$session = New-PSSession -ComputerName 'srv01.example.com' -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell' -ErrorAction Stop
try {
    Invoke-Command -Session $session -ScriptBlock { Get-Service -Name WinRM } -ErrorAction Stop
} finally {
    Remove-PSSession -Session $session -ErrorAction Stop
}
```

</details>

If a job hits a quota, check cleanup, workload and product requirements first.

Do not blindly raise shell, concurrency, timeout or message-size limits.

### Inspect security settings

**Run on:** the target server, in elevated Windows PowerShell.

```powershell
Get-Item -Path WSMan:\localhost\Service\AllowUnencrypted, WSMan:\localhost\Client\AllowUnencrypted
Get-ChildItem -Path WSMan:\localhost\Service\Auth
Get-ChildItem -Path WSMan:\localhost\Client\Auth
Get-Item -Path WSMan:\localhost\Client\TrustedHosts
```

- Expect `AllowUnencrypted = false` on both ends.
- Match enabled authentication methods to actual consumers. Client and service defaults differ.
- To reduce NTLM, audit dependencies and choose the right [account or service control](#block-ntlm-without-relying-on-the-operator). Do not disable Negotiate without testing its consumers.

### Collect useful evidence

| Evidence | Purpose and limit |
|---|---|
| `Microsoft-Windows-WinRM/Operational` | WinRM activity and transport/service errors. |
| `Microsoft-Windows-PowerShell/Operational` | Windows PowerShell activity. Configure Script Block/Module Logging for the required detail. |
| `PowerShellCore/Operational` | PowerShell 7 activity, if its provider/channel is registered and logging is configured. |
| Security log | Logon and authentication evidence according to audit policy. Not a complete command history. |

**Complete command logging is not enabled by default.**

- Forward the required events to a protected collector and size retention.
- Test both **generation on the source** and **receipt at the collector**.
- Protect transcripts and script logs: they may contain sensitive data. Do not embed secrets in commands.

See [Windows Security Auditing](../How-to/Windows%20Security%20Auditing%20-%20Advanced%20Audit%20Policy,%20SACLs%20and%20Event%20Log%20Delegation.md) for event generation, permissions and collection.

### Troubleshoot the failed layer

<details>
<summary>Troubleshooting quick reference</summary>

| Symptom | Check and next step |
|---|---|
| **TCP fails** | Check DNS, route, listener, effective firewall and network profile. Keep the firewall enabled; do not open every source. |
| **Kerberos fails** | Check the name, trust, time, SPNs and account state. Do not switch to an IP address, Basic or `TrustedHosts = *`. |
| **WinRM works; PowerShell session denied** | Check the selected endpoint, its ACL and account restrictions. Granting Domain Admin is not the fix. |
| **Session works; task denied** | Check the execution identity and resource permissions. Do not grant full administration for a read-only task. |
| **HTTPS certificate error** | Check DNS name, chain, lifetime, revocation, EKU and binding. Keep certificate validation enabled. |
| **Unexpected remote PowerShell version** | Check the session configuration. The client version does not select the server's endpoint version. |
| **Cannot reach another server** | Check second-hop design and downstream permissions. Do not enable CredSSP or broad delegation without review. |
| **Configuration reverts** | Find the owning GPO or provisioning process. Change it there instead of fighting it with local edits. |

</details>

### Disable deliberately, with a rollback plan

**Run on:** the target server, locally, under change control.

```powershell
Disable-PSRemoting -Force -ErrorAction Stop
```

> [!WARNING]
> **`Disable-PSRemoting` is not a complete WinRM rollback.**
>
> It does not automatically remove listeners, stop the service or remove firewall allowances.

The affected endpoints depend on the PowerShell version used. Inspect all installed editions.

Before removing listeners or disabling the service:

1. Inventory consumers: monitoring, CIM management and Windows Event Forwarding.
2. Undo only your changes, through their owning policy. Preserve required paths.
3. Keep console access. Verify from a separate computer, not just localhost.

---

## 10. A practical production checklist

- [ ] Consumers, commands, identities and configuration owners are documented.
- [ ] Only approved sources can reach the listeners, including over IPv6.
- [ ] Kerberos is verified where required. HTTPS certificate validation stays enabled.
- [ ] NTLM prevention has an explicit scope: protected AD accounts or the WinRM service. Fresh success and refusal tests confirm the rule.
- [ ] `AllowUnencrypted` is false. Basic, CredSSP and TrustedHosts exceptions are explicitly justified or absent.
- [ ] Endpoint and resource permissions match the task. Monitoring is not automatically full administration.
- [ ] Tier boundaries are preserved. Any second hop has a reviewed identity design.
- [ ] Real tasks succeed. Unauthorized sources and identities are refused.
- [ ] Logging, certificate renewal where applicable, policy refresh and rollback are tested.

> **The goal:** known sources, verified identities, protected exchanges, limited actions and evidence that the controls work.

---

## References

<details>
<summary>Microsoft documentation</summary>

- [PowerShell Remoting security considerations](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [WinRM installation and configuration](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management)
- [Enable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting?view=powershell-5.1) and [remote requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements?view=powershell-5.1)
- [Configure WinRM for HTTPS](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/configure-winrm-for-https) and [New-WSManInstance](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/new-wsmaninstance?view=powershell-5.1)
- [Set-WSManInstance](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/set-wsmaninstance?view=powershell-5.1)
- [WinRM ADMX-backed policy descriptions](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement)
- [WinRM authentication methods](https://learn.microsoft.com/en-us/windows/win32/winrm/authentication-for-remote-connections)
- [Protected Users prerequisites and restrictions](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [Just Enough Administration](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/overview)
- [Making the second hop](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ps-remoting-second-hop)
- [Disable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/disable-psremoting?view=powershell-5.1)

</details>
