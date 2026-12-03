---
title: "WinRM - Understand, Enable and Secure Windows Remote Management"
date: 2026-12-03
---

# WinRM - Understand, Enable and Secure Windows Remote Management

You need to check a service on ten servers, collect configuration information, or run an administrative command without opening ten Remote Desktop sessions. **Windows Remote Management (WinRM)** provides a standard management channel for these operations.

The difficult part is usually not enabling WinRM. It is understanding what you have enabled, who can connect, and what they can do once connected.

> **TL;DR**
> - WinRM is a management service, not a remote desktop and not a permission to administer everything.
> - For PowerShell Remoting, **HTTP + Kerberos already encrypts the messages after authentication**. HTTPS adds TLS; Kerberos can also be used over HTTPS.
> - Enable only the required receiving computers, restrict the allowed sources, and grant the minimum endpoint and resource permissions.
> - Keep `AllowUnencrypted = false`. Do not solve connection problems with Basic, `TrustedHosts = *`, certificate-validation bypasses, or automatic credential delegation.
> - A successful TCP connection is not enough: test authentication, the actual operation, and the connections that must be refused.

**Scope:** Windows-to-Windows management, primarily in an Active Directory domain. Server configuration examples use **elevated Windows PowerShell 5.1**; PowerShell 7 differences are called out separately. This is WinRM/WS-Management remoting, not PowerShell remoting over SSH.

Start with sections 1-4 for a first controlled connection. The remaining sections cover production deployment and operation. Examples use `srv01.example.com` and documentation-only IP addresses: replace them with your approved pilot values. Do not execute every block as one deployment script.

## 1. What does WinRM actually do?

WinRM is Microsoft's implementation of **WS-Management**, a protocol for exchanging management requests. It is included with Windows; a standard WinRM listener does not require the IIS role.

Keep these terms separate:

| Term | Simple explanation |
|---|---|
| **WinRM service** | Receives and processes management requests on the destination. |
| **Listener** | The network entrance: an address, transport and port on which WinRM accepts requests. |
| **PowerShell Remoting** | Uses that channel to run PowerShell on another computer. |
| **PowerShell endpoint / session configuration** | Defines the PowerShell environment and who may use it. It can expose a full shell or a constrained set of tasks. |
| **CIM/WMI or monitoring application** | May use WinRM to request management data, with its own authorization requirements. |

For a PowerShell command, the simplified path is:

```text
Management workstation
  -> HTTP or HTTPS connection
  -> WinRM listener on the target
  -> Authorized PowerShell endpoint
  -> Command running on the target
  -> Result returned to the workstation
```

Typical uses include inventory, service checks, configuration deployment, remote troubleshooting and automation. Windows Event Forwarding also depends on WinRM, but it does not use a normal interactive PowerShell endpoint.

**Not every remote Windows operation uses WinRM.** For example, `Get-WinEvent -ComputerName` uses the remote Event Log/RPC path. An agent-based monitoring product might not need inbound WinRM at all. Check the product's actual protocol before opening ports.

## 2. Think in four independent controls

Imagine an office building: the entrance must be reachable, visitors must prove their identity, and their badge must authorize the room and the work they want to perform.

| Control | Question | WinRM example |
|---|---|---|
| **Network access** | Can this source reach the entrance? | Routing and host/network firewalls allow a PAW to reach TCP 5985 or 5986. |
| **Transport and message protection** | How is the exchange protected? | TLS with HTTPS, or Kerberos-negotiated message encryption for PowerShell over HTTP. |
| **Authentication** | Who is connecting, and how is the server identified? | Kerberos authenticates the domain identity and the service; TLS validates the server certificate. |
| **Authorization** | May this identity perform this operation? | Endpoint permissions, a JEA role, WMI namespace permissions, or a file/service ACL. |

**An open port does not grant administrator rights. A valid certificate does not grant endpoint access. Successful authentication does not grant access to every resource.**

## 3. HTTP, HTTPS and authentication: what should you choose?

### HTTP is not automatically clear-text PowerShell

The default WinRM ports are:

- **TCP 5985:** HTTP.
- **TCP 5986:** HTTPS.

For PowerShell Remoting using Kerberos, the command and result messages are encrypted after authentication, including over HTTP. This is **message-level protection**, not TLS protection of the entire HTTP connection. The negotiated Kerberos encryption depends on the environment; do not assume one fixed algorithm everywhere.

Keep `AllowUnencrypted = false` on both ends. **That setting does not mean "HTTPS only"**: encrypted Kerberos messages over HTTP are compatible with it.

HTTPS adds TLS and server-certificate validation. It does not replace authentication or authorization.

| Scenario | Sensible starting point | What to verify |
|---|---|---|
| Domain-joined Windows computers with working Kerberos | HTTP + Kerberos can be appropriate when permitted by the security requirements. | DNS names, domain trust, time, SPNs, actual Kerberos use, firewall scope and permissions. |
| Domain environment with a TLS requirement | HTTPS + Kerberos. | All the preceding controls, plus certificate trust, name, validity, revocation and renewal. |
| Workgroup or no usable Kerberos trust | Prefer HTTPS with a certificate trusted by the client, then choose a supported authentication method. | Explicit credentials or supported client-certificate mapping, local-account restrictions and endpoint permissions. |

**Kerberos and HTTPS are not competing choices.** One is an authentication mechanism; the other is a TLS-protected transport.

### The main authentication options

| Option | What it means | Guidance |
|---|---|---|
| **Kerberos** | Ticket-based domain authentication, including mutual authentication, without sending a reusable password to the target. | Preferred for the domain scenario below. Use the server's DNS name and verify its prerequisites. |
| **Negotiate** | Selects an available mechanism, commonly Kerberos or NTLM. | Do not assume it proves Kerberos was used. The examples explicitly request Kerberos and fail if it is unavailable. |
| **NTLM** | Challenge-response authentication without Kerberos's server-identity guarantee. | Avoid unnecessary fallback; where required, use validated TLS and an approved exception/design. |
| **Client certificate** | WinRM authenticates a client certificate mapped to a local account. | Separate from the server's HTTPS certificate; not a direct replacement for AD smartcard logon. |
| **Basic** | Sends a reusable username/password; Basic itself provides no encryption. | Not used in this guide. TLS protection does not remove the password-exposure concern on the receiving server. |
| **CredSSP** | Delegates credentials to the remote computer for further access. | Keep disabled unless a specific, reviewed scenario requires it. See section 8. |

`-UseSSL` selects HTTPS. It does **not** automatically select client-certificate authentication, add an MFA prompt, or solve the second hop.

Avoid IP-address connections in the normal Kerberos configuration described here. Fix DNS, trust or SPN problems rather than replacing the server name with an IP address.

`TrustedHosts` is a **client-side exception list**, not a list of clients allowed into the server. It suppresses server-identity checks that cannot otherwise be satisfied; it does not establish that the destination is trustworthy. Do not use `TrustedHosts = *` as a standard configuration.

## 4. Enable and test a small domain pilot

### 4.1. Prepare before changing anything

Use one pilot server and one approved management workstation:

- Keep console or out-of-band access available.
- Use an administrative account authorized for this server, from a **Privileged Access Workstation (PAW)** or approved management host of the correct tier. Domain Admin is not a prerequisite.
- Confirm DNS, domain connectivity and time synchronization.
- Agree on the permitted sources and tasks. Put the upstream network restrictions in place first, or use an isolated pilot: quick configuration can create broad local firewall allowances.
- Record the existing service, listeners, endpoints and firewall configuration for rollback.

On the **target server**, in elevated Windows PowerShell 5.1:

```powershell
Get-Service -Name WinRM
Get-WSManInstance -ResourceURI 'winrm/config/Listener' -Enumerate -ErrorAction Stop
Get-PSSessionConfiguration | Select-Object Name, PSVersion, Permission
```

If WinRM is stopped or not configured, the WS-Management checks can fail; record the error rather than interpreting it as an empty, healthy configuration.

PowerShell Remoting is normally enabled on modern Windows Server installations, but images, hardening and Group Policy can change that. **Inspect first; do not infer effective configuration from the OS version.**

### 4.2. Enable the receiving server

Still **locally on the target**, elevated:

```powershell
Enable-PSRemoting -Force -ErrorAction Stop
```

This is more than starting a service. It configures the WinRM service, an HTTP listener, firewall exceptions and PowerShell session configurations, and can restart WinRM. Review which endpoints it enables. `-Force` suppresses confirmation prompts; it is not a hardening option.

You do not need to enable **inbound** PowerShell Remoting on a workstation merely to send commands to a server.

For a product that only needs WS-Management, `winrm quickconfig` is the lower-level configuration tool. It is not a substitute for checking PowerShell endpoint configuration, and enabling a full PowerShell administration path might be unnecessary for that product.

> **PowerShell 7:** running `Enable-PSRemoting` from PowerShell 7 prepares its endpoints, not the Windows PowerShell 5.1 endpoints. Inspect `Get-PSSessionConfiguration` and select the intended endpoint with `-ConfigurationName`, for example `PowerShell.7` when present. Installing PowerShell 7 does not make `Microsoft.PowerShell` run PowerShell 7.

### 4.3. Restrict the firewall, not just the listener

For a **locally managed domain pilot**, this example limits matching predefined local HTTP rules to the Domain profile and the approved source IPs:

```powershell
$approvedSources = @('192.0.2.10', '192.0.2.11')

Get-NetFirewallRule -PolicyStore PersistentStore -Name 'WINRM-HTTP-In-TCP*' -ErrorAction Stop |
    Set-NetFirewallRule -Profile Domain -RemoteAddress $approvedSources -ErrorAction Stop
```

Replace the example addresses **before** running it. Rule names can differ: if the selection fails, identify the installed rules rather than broadening access to `Any`. For GPO-managed servers, make the equivalent change in the owning policy instead of relying on a local override.

Inspect the effective rules and address filters:

```powershell
Get-NetFirewallRule -PolicyStore ActiveStore -Name 'WINRM*' |
    Select-Object Name, Enabled, Profile, Direction, Action

Get-NetFirewallRule -PolicyStore ActiveStore -Name 'WINRM*' |
    Get-NetFirewallAddressFilter |
    Select-Object InstanceID, RemoteAddress
```

This name-based inspection is a starting point, not a complete firewall audit. Check other effective rules that can allow the port or service, including custom and GPO rules.

**Adding one restrictive allow rule does not cancel another broad allow rule.** Review the whole effective path, including IPv6 and the source addresses the server actually sees.

### 4.4. Test three different things

On the **management workstation**, using the intended domain identity:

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

| Test | What success proves | What it does not prove |
|---|---|---|
| `Test-NetConnection` | The TCP port is reachable. | WinRM authentication, endpoint access or task permissions. |
| Authenticated `Test-WSMan` | A WS-Management exchange succeeds using the requested authentication. | Access to a PowerShell endpoint or the intended management resource. |
| `Invoke-Command` | This identity can use this endpoint and perform these specific commands. | That unrelated tasks are allowed, or that unauthorized sources are blocked. |

Expect the target hostname, the intended account and the target's WinRM service information. Then test the **real** monitoring or administration operation with its actual identity.

Finally, confirm that a non-approved source is blocked and a non-authorized account is denied. Do not accept a rollout based only on the administrator's successful test.

## 5. Add HTTPS when required

This optional branch continues from the working pilot. A server certificate alone does not configure PowerShell endpoints.

### 5.1. Prepare the certificate

Use a certificate in the target's **Local Computer > Personal** store (`Cert:\LocalMachine\My`) with:

- The corresponding private key, usable by the service.
- **Server Authentication** EKU (`1.3.6.1.5.5.7.3.1`).
- A DNS name matching the name clients will use, covered by the certificate's SAN and the listener requirements.
- A valid lifetime and an issuing chain trusted by the clients.
- Working revocation checking according to policy.

For managed production clients, use an approved CA-issued certificate. Do not distribute an unverified certificate as a trusted root or bypass CA, name or revocation checks to make the test pass.

### 5.2. Create the listener and scoped firewall rule

On the **target**, elevated, after validating and selecting the exact certificate:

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

This creates an HTTPS listener on the default port 5986. `Address = '*'` selects the server's local listening addresses, not the permitted remote clients. If an HTTPS listener already exists, inspect and manage that binding rather than creating a duplicate.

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

Replace the source addresses and use the owning GPO for centrally managed rules. As with HTTP, ensure another rule does not allow broader access.

### 5.3. Test HTTPS explicitly

From the management workstation:

```powershell
$server = 'srv01.example.com'

Test-WSMan -ComputerName $server -UseSSL -Authentication Kerberos -ErrorAction Stop

Invoke-Command -ComputerName $server -UseSSL -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell' -ScriptBlock {
    hostname.exe
    whoami.exe
} -ErrorAction Stop
```

These commands use TLS **and** Kerberos. Keep normal certificate validation enabled.

Adding HTTPS does not remove an existing HTTP listener. For an **HTTPS-only** design, migrate and test every consumer first, then remove unused HTTP listeners and firewall allowances through the configuration owner. Check that provisioning or HTTP autoconfiguration policy will not recreate them.

### 5.4. Manage renewal, not just initial enrollment

Monitor expiry and record the bound `CertificateThumbprint` using `Get-WSManInstance`. After enrolling a replacement:

1. Validate its name, EKU, private key, lifetime and trust path.
2. Update the matching listener's `CertificateThumbprint` with `Set-WSManInstance` through the approved change process.
3. Open a new HTTPS connection from a real client and verify the binding.
4. Retire the old certificate only after validation and the rollback window.

**A renewed certificate in the store is not proof that the listener uses it.**

## 6. Manage a fleet with Group Policy

Manual commands are useful for understanding and a pilot. Production should have a defined configuration owner and a repeatable deployment process.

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
| **Service** | Required WinRM startup state, through the approved service policy or configuration-management mechanism. |
| **HTTP listener** | **Allow remote server management through WinRM**, under WinRM Service, controls automatic HTTP listening. It does not deploy an HTTPS certificate/listener. |
| **Host firewall** | Inbound rules under Windows Defender Firewall with Advanced Security: required transport, profile and approved remote source addresses. |
| **Authentication and encryption** | Keep **Allow unencrypted traffic** disabled on both client and service. Disable Basic where unused and keep CredSSP disabled unless explicitly required. |
| **Endpoints and resource rights** | Deploy the intended endpoint ACLs/JEA configuration and required resource permissions separately. The listener policy does not grant them. |
| **HTTPS lifecycle** | Certificate enrollment, listener binding, renewal and validation need an explicit workflow. |

**Important GPO trap:** the IPv4/IPv6 filters in **Allow remote server management through WinRM** select addresses **on the receiving computer**. They are not an allowlist of management clients. A `*` means all local addresses of that family; a blank filter means none. Restrict remote sources in the firewall.

The [ADMX-backed policy help](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement#allowremoteservermanagement) documents these filter semantics. Its Windows client MDM applicability table is not a Windows Server support matrix.

Inspect the effective policy on the pilot:

```powershell
gpresult.exe /scope computer /r
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the effective computer Group Policy.' }
```

Repeat the connection and denial tests after policy refresh. A local change that works until the next refresh is not a managed solution.

## 7. Grant the right permissions, especially for monitoring

The default Windows PowerShell 5.1 `Microsoft.PowerShell` endpoint is administrator-oriented: its default security descriptor allows Administrators. Custom endpoints and PowerShell 7 configurations can have different permissions.

Do not treat membership in **Remote Management Users** as a universal fix. Check the actual endpoint permissions and the resources the account must access.

Distinguish:

- **Full administration:** an unrestricted administrative shell is powerful, even when the network traffic is encrypted.
- **Monitoring:** reading selected counters, event logs or WMI data should not automatically require local administrator or Domain Admin.
- **Delegated operations:** **Just Enough Administration (JEA)** can expose approved commands and parameters rather than a general administrative shell. Its role and execution-identity design still need review and testing.

A monitoring tool may use a PowerShell endpoint, a WS-Management/WMI provider, or no WinRM at all. Grant the permissions for the actual product path; do not enable a full administrative endpoint merely because the port is already open.

For a tiered environment:

- Use the PAW, accounts and management tools of the target tier.
- Restrict sources within a tier as well as between tiers.
- Treat a management platform that can control Tier 0 as a Tier 0 dependency. HTTPS does not make a Tier 1/2 console safe to administer Tier 0.

WinRM authenticates access; it does not make a compromised source or target trustworthy.

## 8. Understand credentials and the second hop

Consider this path:

```text
PAW -> Server A through WinRM -> File share on Server B
```

The first connection can work while access to the share fails. By default, the first session does not forward reusable credentials that let Server A act freely as the user on Server B. This is the **second-hop problem**, not evidence that WinRM encryption is broken.

Start by asking whether the second hop is necessary. For example, the management workstation can sometimes fetch a file itself and transfer it with `Copy-Item -ToSession`.

If a second hop is genuinely required, design the execution identity and permitted destinations. Options such as a carefully scoped JEA/RunAs endpoint have their own privilege and lifecycle requirements.

Do not enable CredSSP or unconstrained delegation as a troubleshooting shortcut. CredSSP exposes delegated credentials to the receiving server, and it is incompatible with Protected Users. Kerberos constrained delegation and resource-based constrained delegation are **not universal fixes for a second WinRM hop**; Microsoft's guidance explicitly lists that limitation.

Use the [second-hop guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ps-remoting-second-hop) for the exact downstream protocol and identity requirements.

## 9. Operate, troubleshoot and retire the configuration

### Use interactive or reusable sessions when appropriate

For an interactive shell, from the management workstation:

```powershell
Enter-PSSession -ComputerName 'srv01.example.com' -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell'
```

Commands now run on the server. Use `Exit-PSSession` to return to the local prompt. Add `-UseSSL` when using the HTTPS listener.

For several scripted operations, reuse a session and close it reliably:

```powershell
$session = New-PSSession -ComputerName 'srv01.example.com' -Authentication Kerberos -ConfigurationName 'Microsoft.PowerShell' -ErrorAction Stop
try {
    Invoke-Command -Session $session -ScriptBlock { Get-Service -Name WinRM } -ErrorAction Stop
} finally {
    Remove-PSSession -Session $session -ErrorAction Stop
}
```

Do not raise shell, concurrency, timeout or message-size quotas indiscriminately when a job fails. Check session cleanup, workload and the product's documented requirements first.

### Inspect security settings

On the target, elevated Windows PowerShell:

```powershell
Get-Item -Path WSMan:\localhost\Service\AllowUnencrypted, WSMan:\localhost\Client\AllowUnencrypted
Get-ChildItem -Path WSMan:\localhost\Service\Auth
Get-ChildItem -Path WSMan:\localhost\Client\Auth
Get-Item -Path WSMan:\localhost\Client\TrustedHosts
```

Expect `AllowUnencrypted = false` on both ends. Review enabled authentication methods against actual consumers; client and service defaults are not identical. To reduce NTLM, audit dependencies and use the supported authentication policies rather than randomly disabling WinRM's Negotiate setting.

### Collect useful evidence

| Evidence | Purpose and limit |
|---|---|
| `Microsoft-Windows-WinRM/Operational` | WinRM activity and transport/service troubleshooting. |
| `Microsoft-Windows-PowerShell/Operational` | Windows PowerShell activity. Script Block Logging/Module Logging require the corresponding configuration; do not assume complete command logging by default. |
| `PowerShellCore/Operational` | PowerShell 7 activity where its event provider/channel is registered and the relevant logging is configured. |
| Security log | Logon success/failure and authentication evidence according to effective audit policy; not a complete command history. |

Forward the required evidence to a protected collector, size retention, and test that events are both generated and received. Transcripts and script logs can contain sensitive data: restrict access and avoid embedding secrets in commands.

See [Windows Security Auditing](../How-to/Windows%20Security%20Auditing%20-%20Advanced%20Audit%20Policy,%20SACLs%20and%20Event%20Log%20Delegation.md) for the distinction between event generation, permissions and collection.

### Troubleshoot the failed layer

| Symptom | Check first | Do not "fix" it by |
|---|---|---|
| TCP test fails | DNS, route, listener, effective firewall and network profile. | Disabling the firewall or opening every source. |
| Kerberos authentication fails | Name used, domain trust, time, SPNs and account state. | Switching to an IP address, Basic or `TrustedHosts = *`. |
| `Test-WSMan` works but the PowerShell session is denied | Selected endpoint, its ACL and account restrictions. | Granting Domain Admin. |
| Session opens but the operation is denied | The execution identity and that resource's permissions. | Granting full administration for a read-only task. |
| HTTPS certificate error | Exact DNS name, trust chain, lifetime, revocation, EKU and listener binding. | Skipping certificate validation. |
| Remote PowerShell version is unexpected | Selected session configuration. | Assuming the client's version controls the server's endpoint. |
| A command cannot reach another server | Second-hop design and downstream permissions. | Enabling CredSSP or broad delegation without review. |
| Configuration reverts | GPO, provisioning or another configuration owner. | Repeated local edits that fight the policy. |

### Disable deliberately, with a rollback plan

To block remote PowerShell endpoint access, run locally under change control:

```powershell
Disable-PSRemoting -Force -ErrorAction Stop
```

This is **not a complete WinRM uninstall or rollback**. It does not automatically remove listeners, stop the service or remove firewall allowances. Its endpoint scope also depends on the PowerShell version used; inspect all installed editions rather than assuming only one endpoint was affected.

Before removing a listener or disabling the service, identify consumers such as monitoring, CIM management and Windows Event Forwarding. Undo only the changes you own, through their owning policy, and preserve the required paths. Keep console access and verify the result from a separate computer, not just localhost.

## 10. A practical production checklist

- [ ] Required consumers, commands, identities and configuration owners are documented.
- [ ] Only approved management sources can reach the required listeners, including over IPv6.
- [ ] Kerberos is verified where required; HTTPS clients validate the server certificate normally.
- [ ] `AllowUnencrypted` remains false; Basic, CredSSP and TrustedHosts exceptions are absent or explicitly justified.
- [ ] Endpoint and resource permissions match the task; monitoring is not automatically full administration.
- [ ] Administration respects tier boundaries, and any second hop has a reviewed identity design.
- [ ] Real permitted operations succeed; unauthorized sources and identities are demonstrably refused.
- [ ] Logging, certificate renewal where applicable, policy refresh and rollback have been tested.

**The goal is not "port 5985 is open" or "everything uses HTTPS." It is a management path with known sources, verified identities, protected exchanges, limited actions and evidence that the controls work.**

## References

- [PowerShell Remoting security considerations](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [WinRM installation and configuration](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management)
- [Enable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting?view=powershell-5.1) and [remote requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements?view=powershell-5.1)
- [Configure WinRM for HTTPS](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/configure-winrm-for-https) and [New-WSManInstance](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/new-wsmaninstance?view=powershell-5.1)
- [Set-WSManInstance](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/set-wsmaninstance?view=powershell-5.1)
- [WinRM ADMX-backed policy descriptions](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement)
- [Just Enough Administration](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/overview)
- [Making the second hop](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ps-remoting-second-hop)
- [Disable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/disable-psremoting?view=powershell-5.1)
