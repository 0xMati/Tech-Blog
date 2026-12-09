# Global Secure Access, From the Ground Up

Think of this series as one tutorial, split into manageable steps. We start with the problem GSA solves, connect a pilot device, choose the traffic to capture, add protections, and check what actually happened.

The goal isn't to explore every setting. It's to understand the main features well enough to choose the right ones and try them safely.

## Follow the Path

| Part | Article | What you'll get out of it |
|---|---|---|
| 1 | [Overview of Global Secure Access](<./1. GSA - Overview of Global Secure Access.md>) | The why, SASE/SSE, the two services, and the overall architecture |
| 2 | [Capturing Traffic](<./2. GSA - Capturing traffic.md>) | Clients, remote networks, the explicit web proxy alternative, and first device checks |
| 3 | [Traffic Forwarding Profiles & Conditional Access](<./3. GSA - Traffic Forwarding Profiles & Conditional Access Integration.md>) | The difference between acquiring traffic, authorizing access, and applying security policies |
| 4 | [Securing Access to Microsoft Services](<./4. GSA - Securing Access to Microsoft Services.md>) | Compliant network, tenant restrictions, source IP restoration, and Microsoft 365 visibility |
| 5 | [Context-Aware Web Filtering](<./5. GSA - Context-Aware Web Filtering.md>) | A first web filtering policy, security profiles, and a visible allow/block result |
| 6 | [TLS Inspection and Threat Protection](<./6. GSA - TLS Inspection and Threat Protection.md>) | HTTPS inspection, certificate trust, threat intelligence, cloud firewall, and optional partner inspection |
| 7 | [From Quick Access to Per-App Access](<./7. GSA - From Quick Access to Per-App Access.md>) | Connectors, private DNS, application segments, discovery, and a first private app |
| 8 | [Private Access: MFA, SSO and Local Access](<./8. GSA - Private Access MFA SSO and Local Access.md>) | The difference between network authorization, application authentication, and local access |
| 9 | [Visibility and Monitoring](<./9. GSA - Visibility and Monitoring.md>) | Choosing between client diagnostics, traffic/configuration logs, alerts, health views, and workbooks |
| 10 | [AI and Data Protection](<./10. GSA - AI and Data Protection.md>) | AI apps, agents, MCP, prompt/tool controls, content protection, and event-level visibility |

Parts 1-3 are the common foundation. Parts 4-6 explore public destinations, parts 7-8 explore private applications, and part 9 ties the checks together. Part 10 is a complementary track with its own prerequisites.

## Our Small Pilot

We'll follow **Alice**, a user at the fictional company **Contoso**. She needs Microsoft 365, public websites, and an internal application. An administrator configures the service; Alice tests from a separate, non-admin account.

| Item | Example used throughout the series |
|---|---|
| Pilot group | `GSA-Pilot`, with Alice as a direct member |
| Device | A supported, Entra joined or hybrid-joined Windows 11 device |
| Microsoft services | A SharePoint Online site in your own tenant |
| Public filtering test | `https://example.com` |
| Allowed comparison site | `https://www.iana.org`, unless another applicable policy blocks it |
| Connector group | `Lab-Connectors` |
| Private web app | `intra.corp.contoso.com`, TCP 443 |
| Optional private resources | `rdp01.corp.contoso.com`, TCP 3389; `files01.corp.contoso.com`, TCP 445 |
| Optional content-policy test | A controlled public upload endpoint and a harmless PDF |

**These are example names, not services supplied with the tutorial.** Replace them with resources you control. The private application must already work from the connector's network, including DNS and normal server-certificate trust.

You don't need an Active Directory lab, an IPsec-capable router, or Purview just to start. Those are optional branches, clearly identified in the relevant articles.

## Before You Touch the Switches

- Prefer a dedicated lab tenant. In a shared tenant, agree the pilot scope and review existing policies with their owners first.
- Assign the licenses needed by the pilot users: Entra ID P1/P2 for Microsoft services, plus Internet Access and/or Private Access for the corresponding features. Entra Suite includes those two products; it doesn't remove the P1/P2 prerequisite.
- Use the administrative roles required for each task. GSA settings, application publishing, Conditional Access, tenant restrictions, and log export don't all use the same permissions.
- Prepare an emergency access account and exclude it from the pilot Conditional Access policies. Don't test with your only administrator account.
- Keep user/device and platform assignments narrow. A client assignment is not the same thing as an enterprise application's user assignment.
- Start Conditional Access policies in **Report-only**, review their effect, then enable them only for the pilot. Report-only does not enforce the controls or prove that a block works.
- Don't put a pilot-only block rule in the tenant-wide baseline security profile.

### Make the Traffic Testable

For the first Internet Access exercises, use the documented Windows client network requirements: supported IPv4 acquisition and DNS configuration, including disabling DNS over HTTPS where required for FQDN acquisition.

The default Internet acquisition policy covers **TCP 80/443**, not every port or protocol. A browser can also use QUIC over UDP. The current client documentation describes acquiring and blocking QUIC with cloud firewall so an application can fall back to TCP; don't assume that enabling the Internet profile captures everything.

For a small, explicit TCP test, the series also uses:

```powershell
curl.exe --http1.1 --head https://example.com
```

Run this on the pilot device and verify the corresponding flow. An HTTP response alone doesn't prove that GSA handled it.

See the current [Windows client requirements](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-install-windows-client) and [cloud firewall client guidance](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-cloud-firewall-clients). Detailed endpoint deployment belongs in a dedicated How-to, not in every part of this introduction.

## How to Read the Examples

Each article explains the need, shows a simple diagram, gives a small guided exercise or comparison, and finishes with a checkpoint. **The essential configuration steps stay in the series:** enough clicks and settings to understand and try one clear result, without listing every advanced option.

Allow time for policy propagation and token refresh. A saved portal setting is not necessarily active on the client immediately. Use the checkpoints instead of assuming a fixed five-minute delay.

Captures are illustrations, not evidence that your tenant has passed a test:

- **Portal captures** were taken in Entra on **9 December 2026**, without saving configuration changes or creating resources. Account/tenant headers and individual activity records are excluded. Existing settings aren't the fictional lab; use the values in the text.
- **Unsaved forms** are labelled explicitly, including the private segment filled with our Contoso example. No application, policy, certificate, or trial was created or activated for these captures.
- **PPT captures** come from the shared technical training deck. Selected crops remove irrelevant chrome or account details. Older labels are called out where needed.
- **Microsoft Learn captures** illustrate documented controls and link back to their source. They complement the live views without requiring tenant changes just to obtain a picture.
- NDA slides, roadmap promises, and obsolete mockups aren't used as deployment instructions.

The public documentation was reviewed on **9 December 2026**. Availability, preview eligibility, and client support can change; the linked documentation remains the reference.

## What We Leave for Later

| How-to | Troubleshoot |
|---|---|
| Intune packaging and staged client deployment | No policy, missing acquisition, or a disconnected channel |
| IPsec/BGP configuration for a particular router | Remote network tunnel and routing failures |
| Enterprise PKI, certificate rotation, and exception design | TLS trust, pinning, and application compatibility |
| Full Kerberos/Windows Hello for Business and DC sensor deployment | Private DNS, SSO, or unexpected MFA behavior |
| KQL workbooks, retention, and SIEM automation | Investigating one blocked connection end to end |

## Find a Portal Feature

This is a navigation map, **not a list of 32 things to configure**.

- **Guided**: a small setup or viewing exercise you can follow with the stated prerequisites.
- **Overview**: what the feature does, when it helps, and the basic path; no complete rollout.
- **Signpost**: the entry is identified, but our checks don't depend on a particular view in it.

Some entries need branch equipment, an eligible preview, an agent environment, or a partner offer. They are optional branches, not extra prerequisites for Alice's first connection.

| Portal entry | Where to read about it | Level |
|---|---|---|
| Dashboard | [9 - Overall usage](<./9. GSA - Visibility and Monitoring.md#4-use-dashboards-for-the-bigger-picture>) | Guided |
| Agents > Discovered agents | [10 - Agent discovery](<./10. GSA - AI and Data Protection.md#discovered-agents-which-agents-are-active>) | Overview |
| Agents > Discovered MCPs | [10 - Remote MCP servers](<./10. GSA - AI and Data Protection.md#discovered-mcps-which-tools-can-be-reached>) | Overview |
| Applications > Quick Access | [7 - A first private scope](<./7. GSA - From Quick Access to Per-App Access.md#3-start-with-a-narrow-quick-access-definition>) | Guided |
| Applications > Application discovery | [7 - Observe, then segment](<./7. GSA - From Quick Access to Per-App Access.md#5-discover-then-segment>) | Guided |
| Applications > Enterprise applications | [7 - Per-app access](<./7. GSA - From Quick Access to Per-App Access.md#5-discover-then-segment>) | Guided |
| Applications > Insights & Analytics | [9 - Application usage](<./9. GSA - Visibility and Monitoring.md#4-use-dashboards-for-the-bigger-picture>) and [10 - Shadow AI](<./10. GSA - AI and Data Protection.md#2-discover-before-you-protect>) | Guided |
| Connect > Traffic forwarding | [3 - Profiles and assignments](<./3. GSA - Traffic Forwarding Profiles & Conditional Access Integration.md#3-give-alice-a-profile>) | Guided |
| Connect > Explicit forward proxy | [2 - Browser-based alternative](<./2. GSA - Capturing traffic.md#6-another-option-explicit-forward-proxy>) and [3 - Its CA target](<./3. GSA - Traffic Forwarding Profiles & Conditional Access Integration.md#4-add-a-first-conditional-access-policy>) | Overview |
| Connect > Client download | [2 - Install and sign in](<./2. GSA - Capturing traffic.md#install-and-sign-in>) | Guided |
| Connect > Remote networks | [2 - Branch connections](<./2. GSA - Capturing traffic.md#5-the-branch-alternative>) | Overview |
| Connect > Private networks | [8 - Intelligent Local Access](<./8. GSA - Private Access MFA SSO and Local Access.md#6-avoid-an-unnecessary-cloud-detour-with-intelligent-local-access>) | Overview |
| Connect > Connectors and sensors | [7 - Connectors](<./7. GSA - From Quick Access to Per-App Access.md#2-prepare-the-application-side>) and [8 - DC sensors](<./8. GSA - Private Access MFA SSO and Local Access.md#5-local-users-and-mfa-on-ad-resources>) | Guided / overview |
| Secure > Security profiles | [3 - The objects](<./3. GSA - Traffic Forwarding Profiles & Conditional Access Integration.md#5-security-profiles-come-next>) and [5 - The first profile](<./5. GSA - Context-Aware Web Filtering.md#3-create-the-pilot-filter>) | Guided |
| Secure > Cloud firewall policies | [6 - Connections, ports, and QUIC](<./6. GSA - TLS Inspection and Threat Protection.md#7-a-word-about-ports-quic-and-cloud-firewall>) | Overview |
| Secure > Web content filtering policies | [5 - One simple block](<./5. GSA - Context-Aware Web Filtering.md#3-create-the-pilot-filter>) | Guided |
| Secure > Content policies | [10 - Content types and Purview](<./10. GSA - AI and Data Protection.md#5-data-protection-has-two-levels>) | Guided |
| Secure > Prompt policies | [10 - Prompt protection](<./10. GSA - AI and Data Protection.md#3-add-prompt-injection-protection>) | Guided |
| Secure > TLS inspection policies | [6 - Trust and inspection](<./6. GSA - TLS Inspection and Threat Protection.md#3-prepare-trust-before-inspection>) | Guided |
| Secure > Threat intelligence policies | [6 - Known threat indicators](<./6. GSA - TLS Inspection and Threat Protection.md#5-add-threat-intelligence>) | Guided |
| Secure > MCP policies (Preview) | [10 - Control a tool call](<./10. GSA - AI and Data Protection.md#4-control-tool-calls-with-mcp-policies>) | Overview |
| Monitor > Traffic logs | [9 - A connection's outcome](<./9. GSA - Visibility and Monitoring.md#3-follow-the-request-into-traffic-logs>) | Guided |
| Monitor > Gen AI Insights logs | [10 - Prompt and MCP events](<./10. GSA - AI and Data Protection.md#7-see-the-events-in-gen-ai-insights-logs>) | Guided |
| Monitor > Audit logs | [9 - Who changed the configuration](<./9. GSA - Visibility and Monitoring.md#follow-a-configuration-change>) | Guided |
| Monitor > Alerts | [9 - Native detections](<./9. GSA - Visibility and Monitoring.md#native-alerts-what-deserves-attention>) | Guided |
| Monitor > Client Insights | [9 - A separate portal entry](<./9. GSA - Visibility and Monitoring.md#and-the-client-insights-entry>) | Signpost |
| Monitor > Deployment logs | [9 - Configuration deployment](<./9. GSA - Visibility and Monitoring.md#follow-a-configuration-change>) | Guided |
| Monitor > Enriched Microsoft 365 logs | [4 - Workload context](<./4. GSA - Securing Access to Microsoft Services.md#5-add-the-microsoft-365-activity-context>) and [9 - Correlation](<./9. GSA - Visibility and Monitoring.md#then-add-the-workload-activity>) | Overview |
| Monitor > Remote network health logs | [9 - IPsec and BGP health](<./9. GSA - Visibility and Monitoring.md#if-you-use-a-branch>) | Guided |
| Monitor > Workbooks | [9 - Predefined reports](<./9. GSA - Visibility and Monitoring.md#read-a-workbook-without-writing-kql>) | Guided |
| Settings > Session management | [4 - Signaling and tenant restrictions](<./4. GSA - Securing Access to Microsoft Services.md#first-check-the-signaling>) and [6 - Block page](<./6. GSA - TLS Inspection and Threat Protection.md#6-make-blocks-understandable>) | Guided |
| Third Party Security Solutions | [6 - Integration versus coexistence](<./6. GSA - TLS Inspection and Threat Protection.md#what-is-third-party-security-solutions-for>) | Overview |

**Client Insights** showed a feature-in-development placeholder in the captured session, so it remains a signpost rather than an invented viewing exercise. The pilot uses local diagnostics and documented workbooks instead. Advanced settings behind these entries remain outside the first walkthrough.

Let's start with [why GSA exists](<./1. GSA - Overview of Global Secure Access.md>), or continue directly with [connecting the pilot device](<./2. GSA - Capturing traffic.md>).
