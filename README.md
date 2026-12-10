# IntuneComplianceMaintainer

Keeps Microsoft Intune Compliance and App Protection minimum-OS-version requirements current for Apple platforms (iOS, iPadOS, macOS), and reports/notifies on device-level non-compliance.

Maintained by FP-IT-Solutions GmbH. Originally based on [SkipToTheEndpoint/IntuneComplianceMaintainer](https://github.com/SkipToTheEndpoint/IntuneComplianceMaintainer); substantially rewritten (see [Changelog](#changelog-vs-upstream) below) — Android and Windows support removed, Warn-field support added, device-level compliance reporting and per-user email notification added, split cadence for Warn vs. Block, and several reliability fixes.

## Overview

The script is organized into three independently switchable blocks:

1. **Policy Maintenance** (`$RunPolicyMaintenance`) — reads the current minimum OS version from your Compliance and App Protection policies, checks the latest publicly available OS version via [endoflife.date](https://endoflife.date/docs/api/v1/), and — once the configured cadence period has elapsed — updates the policy. The only block that writes to Intune, and only when `$DryRun` is `$false`.
2. **Device Compliance Report** (`$CheckDeviceCompliance`) — read-only. Lists every device evaluated against the configured policies, compares installed vs. required version, and saves a CSV **and** a self-contained, sortable/filterable HTML report to `$DeviceComplianceReportPath`.
3. **User Notification Email** (`$SendUserNotificationEmail`) — sends one individual email per non-compliant device to its owner. Requires Block 2's data. Never sends a real email while `$DryRun` is `$true` — it only logs what it would send.

`$DryRun = $true` disables **all** side effects at once: no policy writes (Block 1) and no emails sent (Block 3). Block 2 is always read-only regardless of `$DryRun`.

## Supported platforms

- **iOS** — Compliance and App Protection
- **iPadOS** — Compliance and App Protection
- **macOS** — Compliance only (Intune has no App Protection support for macOS)

Android and Windows are intentionally not supported by this fork.

## Prerequisites

- PowerShell 5.1 or later (Windows PowerShell or PowerShell 7)
- An Entra ID App Registration (or an Azure Automation Managed Identity) with the following **Application permissions** (admin-consented) on Microsoft Graph:

| Permission | Needed for |
|---|---|
| `DeviceManagementConfiguration.ReadWrite.All` | Reading/writing Compliance policies |
| `DeviceManagementApps.ReadWrite.All` | Reading/writing App Protection policies |
| `DeviceManagementManagedDevices.Read.All` | Reading installed OS version per device (Block 2) |
| `Mail.Send` | Sending notification emails (Block 3 only) |
| `User.Read.All` | Resolving the real primary SMTP address for the device owner (Block 3 only) |

If you use `Mail.Send`, restrict the App Registration to a single sending mailbox with an Exchange Online **Application Access Policy** — otherwise the app can send as *any* mailbox in the tenant:

```powershell
New-ApplicationAccessPolicy -AppId "<client-id>" `
    -PolicyScopeGroupId "intune-automation@yourtenant.com" `
    -AccessRight RestrictAccess `
    -Description "Restrict to the automation mailbox"
```

For certificate authentication, the certificate must be installed with its private key in `Cert:\CurrentUser\My` of the account that runs the script, or in `Cert:\LocalMachine\My` (the script looks in both, in this order). The machine store is the easiest option when the script runs as SYSTEM; the running account needs read access to the private key.

For an Azure Automation managed identity, `Grant-ManagedIdentityGraphPermissions.ps1` assigns these permissions. It grants `Mail.Send` and `User.Read.All` only with `-IncludeMailPermissions`.

## Configuration

### Authentication

```powershell
# ManagedIdentity | AppRegCert | AppRegSecret
$AuthMode              = "AppRegCert"
$TenantId              = "<tenant-id>"
$ClientId              = "<client-id>"
$CertThumbprint        = "<thumbprint>"          # AppRegCert only
$ClientSecret          = "<secret>"              # AppRegSecret only
$UserAssignedClientId  = ""                      # ManagedIdentity, optional
$KeyVaultName          = ""                      # AppRegSecret, optional
$KeyVaultSecretName    = ""                       # AppRegSecret, optional
```

### Policies and cadence

```powershell
# Compliance + App Protection "Block" cadence
$CadenceDays        = 30
# App Protection "Warn" cadence — typically shorter, so users get warned well before
# the stricter Block deadline. Not used for Compliance policies (no separate Warn field there).
$CadenceDaysWarning = 14

$CompliancePolicies = @{ iOS = @(); iPadOS = @(); macOS = @() }
$AppProtectionPolicies = @{ iOS = @(); iPadOS = @() }

$AllowDowngrade = $false
$DryRun         = $true
$ForceApply     = $false   # bypasses cadence, applies to both Warn and Block deadlines

# Remembers per platform every OS version seen, with its release date
# (see "How it works"). Written on every run, even with $DryRun = $true.
$VersionStateFilePath = "C:\Skripte\IntuneComplianceMaintainer-VersionState.json"
```

### Block switches

```powershell
$RunPolicyMaintenance = $true

$CheckDeviceCompliance             = $true
$CompareAgainstLatestPublicVersion = $false   # fallback to latest public OS version if a policy has no minimum configured
$ShowDeviceComplianceList          = $true    # also print the device table to console
$DeviceComplianceReportPath        = "C:\Reports"

$SendUserNotificationEmail = $false           # requires $CheckDeviceCompliance = $true
$EmailSenderAddress        = "<sender-mailbox@yourtenant.onmicrosoft.com>"
$EmailContactAddress       = ""                 # contact named in the email ("Bei Fragen ..."), empty = no line
$NotificationStateFilePath = "C:\Skripte\IntuneComplianceMaintainer-NotificationState.json"  # who was emailed about what
$NotificationReminderDays  = 7                # same finding: reminder email after this many days
$MaxNotificationsPerRun    = 50               # throttle: at most this many emails per run, the rest follow on the next runs
$MaxNonCompliantShare      = 0.9              # safety stop: above this share of non-compliant devices, no email at all
```

### Logging and exit code

`$VerboseLogging = $true` shows all `INFO` lines. `WARN` and `ERROR` lines are always shown, also with `$VerboseLogging = $false`.

At the end the script prints a `[SUMMARY]` line (policies, device rows, emails, errors). If anything failed — a policy row with `Action = Error`, a device row with `Compliant = Error: ...`, a failed email or a logged `ERROR` — it ends with **exit code 1**, so a scheduled task or runbook job shows the run as failed.

## How it works

### Block 1 — Policy Maintenance

For each configured platform, the script fetches the latest OS version and release date from endoflife.date. endoflife.date only reports the single newest version, so the script keeps its own history in a small state file (`$VersionStateFilePath`): every version it has seen, with its release date. Because it runs daily, it sees every release. From that list:

- **Warn target** = the newest known version released at least `$CadenceDaysWarning` days ago
- **Block target** = the newest known version released at least `$CadenceDays` days ago

Every version keeps its own deadline. A new release is only added to the list; it never restarts a countdown and never moves Warn ahead of its own deadline. (Earlier versions of the script restarted the Block countdown with every release — with Apple shipping an update every few weeks, a 90-day Block deadline was never reached.) Versions older than the current Block target are removed from the list. If the script did not run for a while, it only knows the versions it saw, so it may skip intermediate versions — it never raises a field sooner than the rule allows.

The state file is plain bookkeeping and is written on every run, including `$DryRun = $true`; only the actual policy writes respect `$DryRun`. Deleting the file simply restarts tracking from the current latest version (nothing is due until that version reaches its deadlines). A state file in the old format of earlier script versions is treated the same way, with a `WARN` line in the log. When testing a copy of the script, point `$VersionStateFilePath` to a separate file so test runs don't change the state of the real one.

Each App Protection policy's `minimumWarningOsVersion` (Warn) and `minimumRequiredOsVersion` (Block) fields are then evaluated **independently** against their own deadline. A policy can end up with only the Warn field updated in a given run while Block is not yet due — this is expected, and shows up as `Updated (nur Warn - Block noch nicht faellig)` (or the reverse) rather than a plain `Updated`. Only fields that are already configured on the policy are ever touched — the script never turns on Block where only Warn existed, or vice versa.

Compliance policies only have the single `osMinimumVersion` field and use `$CadenceDays` only.

**Safeguards in Block 1:**

- The data from endoflife.date is validated before use: the version must look like a version number (e.g. `26.1` or `26.1.2`), and the release date must not lie in the future. A jump of more than one major version compared to the highest known version is refused, and a version older than one already known is ignored. If the check fails, no policy of that platform is changed and the policies get an `Error` row. If a new major version really is correct, delete the platform's entry in the state file.
- Before writing a Compliance policy, its type is checked (`iosCompliancePolicy` for iOS/iPadOS, `macOSCompliancePolicy` for macOS). A policy of another platform, e.g. a Windows policy ID entered by mistake, is never written to.
- Every policy is processed on its own: a deleted policy, a wrong ID or a missing permission gives an `Error` row for that policy, and the run continues with the next policy, platform and Blocks 2/3.
- Version numbers are compared after normalization (see Block 2), so values like `17` or `26.1.0` don't break the comparison. An equal value is always `Skipped`, also with `$AllowDowngrade = $true`.
- Graph calls are retried only on transient errors (network, 408, 429, 5xx), honouring `Retry-After`. Other errors such as 404 fail immediately. The Graph token is renewed automatically after 45 minutes.

### Block 2 — Device Compliance Report

- **Compliance policies**: uses the documented Graph endpoint `/deviceManagement/deviceCompliancePolicies/{id}/deviceStatuses` for the device list (all pages, following `@odata.nextLink`), then correlates each entry by ID to `/deviceManagement/managedDevices/{id}` for the installed OS version, device model, and last sync time. This ID correlation is a widely used community pattern, not explicitly documented by Microsoft — verify in Graph Explorer if results look off for your tenant. If the lookup fails for a device, it is shown as `Unknown (device lookup failed)` and a `WARN` line gives the count.
- **App Protection policies**: the simple per-policy device-status endpoint is not reliably available across tenants. Instead, this uses the asynchronous **Intune Reports export API** (`/deviceManagement/reports/exportJobs`, report `MAMAppProtectionStatus`): create the export job, poll until complete, download the ZIP, extract, and parse. Despite Microsoft's own documentation stating this report has "no filters," it does include a `Policy` column with the policy's display name, which the script uses to attribute rows to the correct policy. If a policy has both Block and Warn configured, **both** are checked per device: a device below Block is reported against Block, a device that passes Block but is below Warn is reported against Warn (`RuleType = AppProtection-Warn`).
- **Version comparison**: the first dot-separated number in a version string is used and padded to four parts, so `14.1 (23B74)` (macOS with build) is read as 14.1, `26.5.2.a` (Rapid Security Response) as 26.5.2, and `18.5` equals `18.5.0`.
- Output: `IntuneDeviceComplianceReport_<timestamp>.csv` and a matching `.html` file with click-to-sort columns (version numbers and dates sort correctly), a per-column text filter row, and non-compliant rows highlighted in red — fully self-contained (no external JS/CSS, works offline). In the CSV, values starting with `=`, `+`, `-` or `@` get a leading `'`, so Excel does not run them as formulas.

### Block 3 — User Notification Email

Reuses Block 2's device list, filters to `Compliant = "No"` rows with a resolvable user, looks up each user's real primary SMTP address via `/users/{upn}` (falls back to the UPN if the lookup fails — UPN and primary email are not always the same, e.g. with an on-prem `.local` UPN suffix), and sends one individual email per device via `/users/{sender}/sendMail`.

- **One email per device:** rows are grouped by user and device first (the App Protection report has one row per app, and a device can also appear under a Compliance policy). The most serious finding is sent: Block/Compliance before Warn, then the highest required version.
- **Content:** subject and update path match the platform (iPhone/iPad or Mac). Because devices are compared against the version that is *currently* configured, the email describes the current state (access blocked / warning shown / device non-compliant). The policy name is not mentioned ("Die Geräterichtlinie verlangt ..."). A Warn email names the date from which access will be blocked: the earliest Block deadline (release date + `$CadenceDays`) of a known version higher than the installed one, and only if the policy has a Block value configured — otherwise it says "zu einem späteren Zeitpunkt". If `$EmailContactAddress` is set, the email ends with a line naming it. With `$DryRun = $true` and `$VerboseLogging = $true`, the full text of each email is written to the log.
- **No daily repeats:** the file `$NotificationStateFilePath` records who was emailed about which finding. A device gets another email only if its finding changes (Warn → Block, or a higher required version) or as a reminder after `$NotificationReminderDays` days. Devices that are compliant again are removed from the file. The file is only written when emails are really sent — a `$DryRun` run never suppresses a real email later.
- **Throttle:** at most `$MaxNotificationsPerRun` emails per run, Block findings first. The rest are sent on the next runs and logged as `WARN` (not an error), so a large legitimate step (e.g. Warn raised for many devices at once) no longer stops all emails.
- **Safety stop:** if more than `$MaxNonCompliantShare` of all devices in the report (from 20 devices upward) are non-compliant, no email is sent at all and an `ERROR` is logged — that points to a wrong target version rather than to real outdated devices.
- `sendMail` is only retried on 429/503, so a timeout cannot lead to the same email being sent twice. The email is sent as UTF-8, so umlauts arrive correctly also under Windows PowerShell 5.1.

## Running unattended (Scheduled Task)

Two helper scripts are included for running the main script daily on a Windows server:

- **`Setup-IntuneComplianceMaintainerTask.ps1`** — creates (or replaces) a daily Scheduled Task. By default the task runs under a specific account (you're prompted for its credentials); with `-RunAsSystem` it runs as `SYSTEM`. Run it from an elevated PowerShell:
  ```powershell
  .\Setup-IntuneComplianceMaintainerTask.ps1 -ScriptPath "C:\Skripte\IntuneComplianceMaintainer.ps1" -RunAsSystem -TriggerTime "05:00"
  ```
- **`Invoke-IntuneComplianceMaintainerWithLogging.ps1`** — the wrapper the task actually calls. It runs the main script, writes all of its output to `IntuneComplianceMaintainer_<timestamp>.log` in `-LogDirectory`, deletes logs older than `-RetentionDays` (default 30), and exits with code 1 if the main script threw.

The wrapper writes the log as UTF-8 and reports a run as `Failed` (exit code 1) both when the main script throws and when it ends with exit code 1 (see "Logging and exit code").

**Running as SYSTEM:** `SYSTEM` has its own certificate store. A certificate you imported under your own account is not visible to it. Use `AppRegCert` with the certificate in `Cert:\LocalMachine\My`, or `AppRegSecret` (preferably from Key Vault). If the secret is entered directly in the script, restrict the script file's permissions to Administrators and SYSTEM — by default, files under `C:\` are readable by all local users.

## Known limitations

- The `MAMAppProtectionStatus` report schema was determined empirically (Microsoft's public documentation doesn't list exact column names) — if your tenant returns different column names, the script's keyword-based lookup (`Get-PropertyValueLike`) may not find the expected field. Check the `[INFO]` diagnostic log lines (report row count, column names, and any "no match" warnings) if device data comes back empty.
- Apple device model values (e.g. `iPhone12,1`) are Apple's internal identifiers, not human-readable names — there's no official API mapping these to marketing names (e.g. "iPhone 11").
- Windows PowerShell 5.1's `Invoke-RestMethod`/`Invoke-WebRequest` mis-decode UTF-8 as ISO-8859-1 for JSON responses without an explicit charset (mangling German umlauts/ß). Worked around via a raw `HttpWebRequest`-based `Invoke-GraphGet` wrapper for GET calls. If a display name still looks wrong even under PowerShell 7 (which doesn't have this bug), the value is very likely genuinely corrupted in the stored Intune object itself (e.g. from an earlier tool with the same bug) — check directly in the Intune portal.

## Troubleshooting

**"Unable to find type [System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler]"** — this only affects the *original* upstream script; this fork builds the JWT client assertion manually with built-in .NET crypto (`System.Security.Cryptography`), no external assembly needed.

**"AADSTS7000215: Invalid client secret provided"** — you've entered the Secret **ID** (a plain GUID) instead of the Secret **Value** from Entra ID → Certificates & secrets. The value is only shown once, right after creating the secret.

**Certificate not found** — must be in `Cert:\CurrentUser\My` of the account actually running the script or in `Cert:\LocalMachine\My`, with its private key, and the running account must be allowed to read that private key.

**Run shows `Failed` / exit code 1** — check the `[SUMMARY]` line and the `ERROR`/`WARN` lines in the log; every failed policy, device lookup or email is listed there.

## Changelog vs. upstream

- Removed Android and Windows support entirely (iOS/iPadOS/macOS only)
- Added support for the App Protection "Warn" field (`minimumWarningOsVersion`), independent from "Block" (`minimumRequiredOsVersion`) — previously only Block was read/written
- Split cadence: separate, shorter cadence for Warn vs. Block
- Renamed `Current` → `CurrentRequired` for clarity now that `CurrentWarning` exists
- Fixed `AppRegCert` authentication: rebuilt without the `System.IdentityModel.Tokens.Jwt` dependency
- Fixed a redundant duplicate API call to endoflife.date for App Protection cadence checks (reuses the Compliance check's result)
- Fixed Windows PowerShell 5.1 UTF-8 mangling via a custom `Invoke-GraphGet` wrapper
- Added device-level compliance reporting (Block 2), including CSV and filterable/sortable HTML output, device model, and last-sync timestamp
- Added per-user individual email notification for non-compliant devices (Block 3), fully `$DryRun`-safe
- Fixed a property-lookup priority bug that could pick a display name instead of an email address when building notification recipients
- Added persistent version tracking (`$VersionStateFilePath`): a superseded target version is promoted to the Warn target instead of being skipped, so Warn keeps advancing during periods of frequent releases
- Cadence rule reworked (2026-12): the state file keeps a history of all versions seen; Warn and Block each use the newest version that is old enough. A new release no longer restarts the Block countdown (which previously meant Block was practically never raised) and Warn no longer jumps to a version younger than `$CadenceDaysWarning`. Old state files start fresh
- Notification emails (2026-12): no policy name in the text, Warn emails name the block date, optional contact line (`$EmailContactAddress`); a notification state file prevents daily repeats (reminder after `$NotificationReminderDays`); `$MaxNotificationsPerRun` now throttles instead of stopping all emails, with a separate safety stop on the share of non-compliant devices (`$MaxNonCompliantShare`)
- Added `Setup-IntuneComplianceMaintainerTask.ps1` and the logging wrapper `Invoke-IntuneComplianceMaintainerWithLogging.ps1` for unattended daily runs
- Hardening after code review (2026-11): endoflife.date data validated; Compliance policy type checked before writing; errors per policy instead of aborting the run; robust version comparison (macOS build suffix, `18.5` = `18.5.0`, single-number versions); paging for device statuses; Block and Warn both evaluated per device; one email per device with a safety limit and a text that matches the current state; UTF-8 email body; retries only on transient errors; token renewal; exit code 1 on errors; certificate also from `LocalMachine\My`; temp files of the report export always removed; CSV formula protection; least-privilege defaults in the grant script

## Disclaimer

This script modifies production Intune policies and can send email on your organization's behalf. Always test with `$DryRun = $true` first, in a non-production environment if possible. Neither the original upstream author nor FP-IT-Solutions GmbH assumes any liability for unintended changes or impacts to your environment.
