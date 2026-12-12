# Microsoft Entra ID OAuth Phishing & PRT Abuse — Condensed KQL Detections

Condensed **Kusto Query Language (KQL)** translations (Microsoft Sentinel / Defender XDR) for the real-world Microsoft Entra ID OAuth phishing and Primary Refresh Token (PRT) abuse techniques documented by **Elastic Security Labs** (*"Microsoft Entra ID OAuth Phishing and Detections"*, inspired by Volexity's UTA0352 research).

- **Source Blog:** [Elastic Security Labs — Microsoft Entra ID OAuth Phishing and Detections](https://www.elastic.co/security-labs/blog/entra-id-oauth-phishing-detection)
- **HTML Email Dashboard:** [`dashboard/email_dashboard.html`](dashboard/email_dashboard.html)

---

## Threat Summary

Adversaries abuse trusted first-party Microsoft OAuth client IDs (`Visual Studio Code` and `Microsoft Authentication Broker`) to trick targets into sharing authorization codes, then exchange them for access/refresh tokens or silently register rogue devices via **ROADtools / ROADtx** to mint persistent **Primary Refresh Tokens (PRTs)** that bypass MFA and Conditional Access Policies.

| Scenario | First-Party Client ID | Target Resource | Objective |
| :--- | :--- | :--- | :--- |
| **1. VSCode OAuth Phishing** | `aebc6443-996d-45c2-90f0-388ff96faa56` (Visual Studio Code) | `00000003-0000-0000-c000-000000000000` (Microsoft Graph) | Harvest `.default` access token to exfiltrate Outlook emails via Graph API |
| **2. Auth Broker Device Registration & PRT** | `29d9ed98-a469-4536-ade2-f981bc1d605e` (Microsoft Authentication Broker) | `01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9` (Device Registration Service) | Obtain `adrs_access` refresh token, register rogue device (`10.0.19041.928`), mint PRT for M365 persistence |

---

## Condensed KQL Detection Catalog

### Scenario 1: OAuth Phishing as VSCode Client ([`queries/scenario1_vscode_phishing.kql`](queries/scenario1_vscode_phishing.kql))
1. **VSCode OAuth Phishing to Microsoft Graph** — Non-interactive successful OAuth sign-in by a `Member` using VSCode targeting Microsoft Graph.
2. **Session Reuse with Suspicious Graph Access** — Correlates `SigninLogs` + `MicrosoftGraphActivityLogs` on `SessionId` across multiple non-Microsoft IPs within 5 minutes.
3. **Concurrent Sign-Ins with Suspicious Properties** — Flags users signing in from 2+ distinct IPs within 1 hour using Device Code flow without MFA or the VSCode client.

### Scenario 2: OAuth Phishing for Device Registration & PRT ([`queries/scenario2_device_registration_prt.kql`](queries/scenario2_device_registration_prt.kql))
4. **Auth Broker OAuth Phishing to DRS** — Single `SessionId` reused across 2+ IPs within 30 minutes with browser activity targeting Microsoft Authentication Broker + Device Registration Service.
5. **Suspicious ADRS Token Request by Auth Broker** — Refresh token sign-in to DRS with `adrs_access` scope via Microsoft Authentication Broker.
6. **Unusual Device Registration (ROADtx Pattern)** — `AuditLogs` sequence within 1 minute sharing a `CorrelationId`: `Add device` (`10.0.19041.928`, `CloudAccountEnabled=[true]`) → `Add registered users to device` → `Add registered owner to device`.
7. **RT-to-PRT Transition (Same User & Device)** — Non-interactive Auth Broker `refreshToken` sign-in on an unbound Azure AD joined device followed within 24h by `primaryRefreshToken` usage to non-DRS resources.
8. **Unusual PRT Usage & Newly Registered Device** — First-seen `DeviceId` for a `UserPrincipalName` over a 7-day lookback with an `unbound` sign-in session.

---

## Repository Structure

```text
.
├── README.md
├── queries/
│   ├── scenario1_vscode_phishing.kql
│   └── scenario2_device_registration_prt.kql
└── dashboard/
    └── email_dashboard.html
```
