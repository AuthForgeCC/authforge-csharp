# AuthForge SDK: AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates online: it sends a license key + hardware ID to `POST /auth/validate`, and the server checks revocation, expiry, HWID, and credits, then returns a cryptographically signed session. By default the app then runs through the grace period: it keeps running on that signed session (default 24h, server clamps to 1h through 7d), and with `AutoRenew` (on by default) the SDK refreshes the session with one check-in near its end and renews a lapsed one (`POST /auth/renew`, 1 credit), so a long-running app keeps its license without a new `Login()`. Optionally, enable online check-ins (periodic `POST /auth/heartbeat`) so a revocation, an expiry or a device reset ends the session within one interval (check-ins do not detect two copies on one device ID). When a check fails (revoked, expired, a renewal refused), the SDK ends the session and you handle it; it never exits the process unless `ExitOnFailure = true`.

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `LoginFromFile()` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (pass `""`). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `Login()` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `CreateActivationRequest`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

A third mode, also **separate** from air-gapped files, is **self-serve offline activation** for one-time-purchase apps: `ActivateOffline(licenseKey, path)` makes one online call (`POST /auth/offline/activate`) that returns a lifetime `.authforge` file bound to this machine's HWID, verifies it locally, saves it and starts an offline session; later launches use `LoginFromFile(path)` with no network. Unlike air-gapped files it is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). The app must have self-serve offline activation enabled, and the license must be perpetual and seat-limited. Only use it when the user asks for "activate once, then run offline" licensing.

## Installation

Prefer **`dotnet add package AuthForge`** from [NuGet](https://www.nuget.org/packages/AuthForge/). Targets `netstandard2.0` (.NET Framework 4.6.2+, Unity) and `net6.0` (see the `.csproj` for package references such as `BouncyCastle.Cryptography`). Trimming and NativeAOT are not supported (reflection-based JSON). You can instead copy `AuthForgeClient.cs`, `AuthForgeClient.Offline.cs`, `AuthForgeClient.OfflineActivation.cs` and `AuthForgeException.cs` if you truly need a source-only integration and mirror its dependencies yourself.

## Minimal working integration

```csharp
using System;
using System.Threading;
using AuthForge;

// Cancelled when the license is lost; the main loop watches it, saves work, then exits.
using var licenseLost = new CancellationTokenSource();

void OnFailure(string reason, Exception? exception)
{
    if (reason == "heartbeat_failed" && exception is AuthForgeException { IsTransient: true })
        return; // network blip / rate_limited: the SDK checks in again next interval
    Console.Error.WriteLine($"AuthForge: {reason}");
    if (exception != null)
        Console.Error.WriteLine(exception);
    licenseLost.Cancel(); // runs on the heartbeat thread: signal, do not Environment.Exit here
}

var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: null, // or the app secret, if the app requires it
    publicKey: "YOUR_PUBLIC_KEY", // required: base64 Ed25519 key from the dashboard
    onFailure: OnFailure
);

Console.Write("Enter license key: ");
var licenseKey = Console.ReadLine() ?? string.Empty;

if (!client.Login(licenseKey))
{
    // LastFailure.Code: invalid_key, expired, hwid_mismatch, network_error, ...
    Console.Error.WriteLine($"Login failed: {client.LastFailure?.Code}");
    Environment.Exit(1); // the app's own exit: the SDK never exits by default
}

// --- Your application code starts here ---
Console.WriteLine("Running with a valid license.");
while (!licenseLost.IsCancellationRequested)
{
    licenseLost.Token.WaitHandle.WaitOne(1000); // replace with short units of work
}
// --- Your application code ends here ---

// Save the user's work here, then stop.
client.Logout();
return 1;
```

This activates once online and then runs through the grace period; with `AutoRenew` (default) the SDK refreshes the session with one check-in near its end and renews it if it lapses. To enable online check-ins for fast revocation, add `onlineHeartbeat: true` (and optionally tune `heartbeatInterval`).

## Constructor parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `appId` | `string` | yes | n/a | Application ID |
| `appSecret` | `string?` | no (pass `null`) | n/a | Application secret (2nd positional arg; it has no default, so pass `null` or `""` for none). Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Pass `null` or `""` for an app that does not require it: the client then sends no secret on `Login` / `ValidateLicense` / renewal / `SelfBan` / `ActivateOffline`, and the build contains nothing secret. Also pass `null` or `""` for `LoginFromFile`-only builds. |
| `publicKey` | `string` / `IEnumerable<string>` | yes | n/a | Base64 Ed25519 public key from the dashboard (3rd positional arg; no default, so it must be supplied or the call won't compile). The string overload accepts a comma-separated trust list; an `IEnumerable<string>` overload takes a rotation set. The SDK trusts a signature matching **any** key |
| `onlineHeartbeat` | `bool` | no | `false` | `false`: after activation, run through the grace period locally (no network until the session nears its end, see `AutoRenew`). `true`: periodic online check-ins via `/auth/heartbeat`: a revocation, expiry or device reset ends the session at the next check-in (they do not detect two copies on one device ID) |
| `heartbeatInterval` | `int` | no | `900` | Seconds between background checks (minimum `10`; with online check-ins, revocations apply on the next check-in). Half the session TTL or more prints a warning at construction |
| `apiBaseUrl` | `string` | no | `https://auth.authforge.cc` | API base URL. `http://` is refused (`ArgumentException`) unless the host is `127.0.0.1`, `::1` or `localhost` |
| `onFailure` | `Action<string, Exception?>?` | no | `null` | Called on login/heartbeat/offline-login failure (not used by `ValidateLicense`, `SelfBan` or `ActivateOffline`). If null: a failed `Login` returns `false` silently, a transient background failure prints a one-line stderr warning, a session-ending one prints `AuthForge: session ended (<code>)`. Never `Environment.Exit` unless `ExitOnFailure = true` |
| `requestTimeout` | `int` | no | `15` | HTTP timeout (seconds) |
| `ttlSeconds` | `int?` | no | `null` (server default: 86400, 24h) | Requested grace period duration in seconds (the session token lifetime). Server clamps to `[3600, 604800]` (1h to 7d); preserved across online check-in refreshes. |
| `hwidOverride` | `string?` | no | `null` | Optional custom HWID/subject string. When set to a non-empty value (for example `tg:123456789`), the SDK sends it instead of deriving the HWID from the OS machine id. |

Properties: `AutoRenew` (get/set, default `true`; `false` = 2.0.1: no request after login in the default mode, the session ends with its TTL), `ExitOnFailure` (get/set, default `false`; `true` = 2.0.1's `Environment.Exit(1)` without a callback or when it throws), `AppVersion` (get/set, default `null`; the version of your own app, for example `2.4.1`, sent with `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` and recorded in the auth log; AuthForge decides nothing from it; up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit, and the server ignores a value of another form; set it before `Login`), `OnMessage` (`Action<AppMessage>?`, get/set) and `MessageStatePath` (`string?`, get/set; both before `Login`, see [Remote messages](#remote-messages-and-the-minimum-version-only-when-asked)), `LastFailure` (`AuthForgeFailure?`: `Reason`, `Code`, `Exception`; recorded before `onFailure`, cleared by a successful `Login`/`LoginFromFile`/`ActivateOffline`, not by `Logout`), `HwidSource` (`machine-id`, `legacy` or `override`; `unavailable` on a machine without a usable device ID, see [HWID v2](#hwid-v2)).

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

## Migrating from heartbeatMode

Earlier versions required a `string heartbeatMode` ("LOCAL" or "SERVER") as the 4th constructor parameter. Migration:

- `heartbeatMode: "LOCAL"` maps to the default grace period behavior: remove the argument.
- `heartbeatMode: "SERVER"` maps to `onlineHeartbeat: true`.

The old string constructors still work and behave identically, but emit an obsolete warning (CS0618). The `HeartbeatMode` property ("SERVER"/"LOCAL") is also obsolete; read `bool OnlineHeartbeat` instead.

```csharp
// Before
new AuthForgeClient(appId, appSecret, publicKey, "SERVER");
// After
new AuthForgeClient(appId, appSecret, publicKey, onlineHeartbeat: true);
```

## Billing model

- Each `Login()` or `ValidateLicense()` calls `/auth/validate` and costs **1 credit**.
- Online check-ins cost **1 credit per 10 successful calls** (billed on every 10th heartbeat). In the default mode, a process that outlives its session refreshes it with one check-in per session lifetime (`AutoRenew = false`: no request after activation).
- **1 renewal (`/auth/renew`) = 1 credit**, only for a session that lapsed (a check-in answered `session_expired`, or the lifetime ran out during a sleep or outage). A renewal never takes a seat.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `LoginFromFile()` / `VerifyLicenseFile()` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free.** Charged to the app owner when `ActivateOffline()` succeeds for a new machine; a refused activation costs nothing.
- Keep `heartbeatInterval` at or above 10 seconds. `/auth/heartbeat` is limited to 6 requests/minute per license key; cost still scales with how many check-ins you send.
- With online check-ins, revocations take effect on the **next** check-in regardless of interval. With the default grace period behavior, a revocation is noticed at the next refresh check-in, renewal or `Login()`.

## Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `Login(string licenseKey)` | `bool` | Activates online, verifies the signature, the nonce and that the signed `hwid` / `licenseKey` are the ones sent (otherwise `signature_mismatch`), starts the background thread. `false` on failure; `LastFailure` says why |
| `ValidateLicense(string licenseKey)` | `ValidateLicenseResult` | Same validate + signatures as `Login`; no session persistence or background thread; **never** calls `onFailure` or `Environment.Exit`. On failure `ErrorCode` is the bare code to compare (`revoked`, `network_error`, `timeout`, ...), `Error.Message` the text to log |
| `SelfBan(...)` | `Dictionary<string, object?>` | Requests `/auth/selfban` to blacklist the HWID (the IP only with `blacklistIp: true`; default `false`, as on the server) and optionally revoke. Failures throw (server rejection -> `ArgumentException(<server error code>)`; network -> `AuthForgeException` `network_error` / `timeout`); **never** calls `onFailure` or `Environment.Exit` |
| `LoginFromFile(string pathOrText)` | `bool` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts the background thread. Failures -> `onFailure("offline_login_failed", ex)` + `false`; never `Environment.Exit` |
| `ActivateOffline(string licenseKey, string? path = null)` | `bool` | Self-serve offline activation: one online call returns a lifetime HWID-bound `.authforge` file; verified locally before anything is written, saved atomically to `path` (optional, parent dirs created), then an offline session exactly as after `LoginFromFile`. Failures throw `AuthForgeException`; never calls `onFailure` or `Environment.Exit`; a failure authenticates nothing and leaves an existing session as it was |
| `VerifyLicenseFile(string pathOrText, DateTimeOffset? now = null)` | `VerifyLicenseFileResult` | Same offline checks without changing client state |
| `GetOfflineLicense()` | `OfflineLicense?` | `Jti`, `ExpiresAt`, `HwidPolicy`, … of the offline file in use |
| `GetSessionKind()` | `SessionKind?` | `SessionKind.Online`, `SessionKind.Offline`, or `null` when logged out |
| `GetHwid()` | `string` | HWID this client sends; the customer reports it so the operator can mint a bound file. Empty when `HwidSource` is `unavailable` |
| `CreateActivationRequest(ActivationRequestOptions? options = null)` | `string` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `Login()`. Hostname omitted unless `IncludeMachineName` |
| `Logout()` | `void` | Stops the background thread and clears session state |
| `IsAuthenticated()` | `bool` | Whether the session is valid now: an online session within its lifetime (wall and monotonic clocks), an offline file before its `expiresAt`. Pure query |
| `GetSessionData()` | `Dictionary<string, object?>?` | Decoded payload map |
| `GetAppVariables()` | `Dictionary<string, object?>?` | App-scoped variables from `Login()`; kept across online check-ins |
| `GetLicenseVariables()` | `Dictionary<string, object?>?` | License-scoped variables from `Login()`; kept across online check-ins |
| `GetUpdatesUntil()` | `string?` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `null` when the license has none. The SDK decides nothing from it |
| `GetAppMessages()` | `IReadOnlyList<AppMessage>` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `GetMinAppVersion()`, `GetLatestAppVersion()` | `string?` | The oldest version of the app still supported and the newest one, as its owner set them |
| `IsUpdateRequired()`, `IsUpdateAvailable()` | `bool?` | Whether `AppVersion` is older than the minimum and than the newest version; `null` when the SDK cannot tell. Only reported |

## Error codes the server can return

Full set: invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, demo_quota_exceeded, server_error, system_error. `/auth/offline/activate` (`ActivateOffline`) adds offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached. Unknown lowercase snake_case codes are passed through unchanged (e.g. in `ValidateLicenseResult.ErrorCode`).

Notes:
- `ActivateOffline` codes (all fatal): `offline_activation_disabled` (app has not opted in), `offline_activation_requires_perpetual` (license has an expiry), `offline_activation_requires_seats` (shared / unlimited-seat key), `offline_activation_limit_reached` (every machine slot used; HWID resets do not free them, so tell the buyer to contact the vendor). From this endpoint `hwid_mismatch` means "no free seat". SDK codes: `offline_file_rejected` (fatal; the returned file failed local verification, the verifier's reason is in `ex.Message`, nothing was written), `file_write_failed` (transient; could not save to `path`, the machine is activated and calling again is free), `unexpected_response` (transient; e.g. a success body without `file`).
- `hwid_override_required` is a code of the SDK, never of the server (definitive, in `DefinitiveErrorCodes`): the machine has no usable device ID and the client has no `hwidOverride`. No request is sent. `Login()` returns `false` with `LastFailure.Code == "hwid_override_required"`; `ValidateLicense()` returns it in `ErrorCode`; `ActivateOffline()`, `SelfBan()` and `CreateActivationRequest()` throw an `AuthForgeException` with it; `LoginFromFile()` with a file bound to devices fails with it (a file for any device still works). Do not retry: pass `hwidOverride`. One case is not final: when the message says that the disk command did not answer in time, the next call that needs the HWID reads again (and `VerifyLicenseFile()`, which reports a bound file as `hwid_mismatch` in that state, may accept the same file then). See [HWID v2](#hwid-v2).
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (a renewal runs validate's checks), never from `/auth/heartbeat`. `rate_limited` can be returned by `/auth/validate`, `/auth/renew` (validate's limits) and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `app_burn_cap_reached` means the app's configured credit burn cap is hit; `revoke_requires_session` means a pre-session self-ban tried to revoke a license (only session-authenticated self-ban can revoke).
- `session_expired` from the background thread means the session's lifetime is over and (with `AutoRenew`) a renewal could not be made; call `Login` again to re-activate.
- `kill_switch` (the app's owner switched the app off for its users) and `signed_out` ("sign out everywhere" on the license; a new `Login()` works) are reported only from a refusal the server signed for this very request. Both are definitive. They are always an `AuthForgeException`, also from `Login()`; `ex.KillSwitchMessage` is the owner's text for the app's users, or `null`. A check-in or a renewal that gets one clears the session before `onFailure`; a `Login()` refused with one starts no session and leaves a session the client already holds, which ends at its next check-in or renewal. An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session.
- Retries: only `rate_limited` (or HTTP 429 with no error code) is retried, after 2s then 5s. `no_credits`, `app_burn_cap_reached` and `demo_quota_exceeded` (also HTTP 429) fail immediately. A request that got no HTTP response (refused, reset, closed, timeout) is retried once after 2s; any other HTTP response is final. Every attempt carries a fresh nonce.
- `rate_limited` messages: when the server explains the limit, the exception's message is, for example, `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds` (an older server: the bare `rate_limited`). The code stays exactly `rate_limited` in `AuthForgeException.Code`, `LastFailure.Code` and `ValidateLicenseResult.ErrorCode`: branch on the code, never on `ex.Message`, and show the message. For the `ArgumentException` from `Login()` / `SelfBan()` the code is the part of the message before the first `:`. The text comes from the server's unsigned answer and is for display only: the SDK does not wait on it (the retries stay 2s then 5s), and an app should not either.
- `app_secret_required` (HTTP 401): the app requires its app secret and the request carried none. It is definitive and never retried, and a renewal answered with it ends the session. The exception's message is `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code stays exactly `app_secret_required` in `AuthForgeException.Code`, `LastFailure.Code` and `ValidateLicenseResult.ErrorCode`: branch on the code, never on `ex.Message`. For the `ArgumentException` from `Login()` / `SelfBan()` the code is the part of the message before the first `:`.

## Failure Handling

Background check failures call `onFailure("heartbeat_failed", ex)` with `ex` an `AuthForgeException` (`Code`, `IsTransient`, `IsFatal`). For server codes `ex.Message == ex.Code`, except that a `rate_limited` message can add the server's explanation (`rate_limited: ...`), an `app_secret_required` message adds what to change (`app_secret_required: ...`) and a `kill_switch` message adds the owner's text (`kill_switch: ...`, the text alone in `ex.KillSwitchMessage`); network failures keep the `url_error: ...` message. `AuthForgeClient.IsTransientError(code)` and `AuthForgeClient.DefinitiveErrorCodes` expose the same classification.

| Kind | Codes | SDK behavior |
|---|---|---|
| Fatal | `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, `signature_mismatch`, `kill_switch`, `signed_out` | Clears the session (as `Logout()`) and stops background checks before `onFailure`; `IsAuthenticated()` is `false`. With `AutoRenew` a `session_expired` check-in answer is renewed first |
| Transient | everything else: `network_error`, `timeout`, `rate_limited`, `system_error`, `server_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `http_error_<status>`, `unexpected_response`, unknown codes | Keeps the session and checks in again next interval; once the session's lifetime is over it renews (`AutoRenew`), and becomes fatal `session_expired` only if that fails |

- `hwid_mismatch` on a check-in: this HWID is no longer bound to the license (for example after an HWID reset in the dashboard).
- `blocked` on a check-in: the HWID or IP is blacklisted, or not on the app's whitelist.
- `unexpected_response`: the failed body was not a well-formed verdict (`{"status":"failed","error":"<code>"}`), e.g. a proxy answered; the message carries the raw `status` / `error`.
- Login and heartbeat network failures are reported once (`login_failed` / `heartbeat_failed` with `network_error` / `timeout`), not also as `network_error`. `network_error` is never an `onFailure` reason.
- `SelfBan()` failures, including network failures, only throw; it never calls `onFailure` or `Environment.Exit`.
- Without a callback, a transient failure prints a one-line stderr warning and check-ins continue; a session-ending one prints `AuthForge: session ended (<code>)`. A throwing `onFailure` is ignored. Only `ExitOnFailure = true` makes the SDK call `Environment.Exit(1)` (2.0.1 behaviour).
- Thread safety: `onFailure` for `heartbeat_failed` runs on the heartbeat thread with no SDK lock held. Calling `Logout()` / `IsAuthenticated()` (or `Login()`) from it is safe; `Logout()` never waits for the thread. A late check-in response after `Logout()` / `Login()` is discarded.

```csharp
onFailure: (reason, ex) =>
{
    if (ex is AuthForgeException { IsTransient: true })
        return; // outage or overload: keep running, the SDK checks in again
    Console.Error.WriteLine($"AuthForge: {reason} ({(ex as AuthForgeException)?.Code ?? ex?.Message})");
    licenseLost.Cancel(); // the main loop saves work and exits
}
```

`Environment.Exit(1)` inside `onFailure` is a last resort: `finally` blocks on other threads do not run, so save the user's work first. In WinForms/WPF, marshal to the UI thread (`BeginInvoke`) and close the main window instead.

## Common patterns

### Reading license variables (feature gating)

```csharp
var vars = client.GetLicenseVariables();
var tier = vars != null && vars.TryGetValue("tier", out var v) ? v : null;
```

### Graceful shutdown

```csharp
client.Logout();
```

### Offline license file (air-gapped machine, only when asked)

```csharp
// Step 1 (customer machine): print the HWID so the operator can bind the file to it.
Console.WriteLine(client.GetHwid());

// Step 2 (operator): mint the .authforge file in the dashboard or via
// POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

// Step 3 (customer machine): authorize with the file. No network, no check-ins.
if (!client.LoginFromFile("license.authforge"))
{
    // onFailure already received ("offline_login_failed", ArgumentException(code)) where code is one of
    // bad_armor | bad_signature | unsupported_version | malformed_payload | wrong_app | expired | hwid_mismatch
    Environment.Exit(1);
}
```

Offline file error codes (in check order): `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`.

### Self-serve offline activation (activate once, then offline; only when asked)

Not the air-gapped flow above: this build makes one online call per machine (and ships the App Secret only if the app requires it). Try the file first; activate only when there is no file or it does not verify (new or changed hardware).

```csharp
var licensePath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MyApp", "license.authforge");
// appSecret: null, or the app secret, if the app requires it
var client = new AuthForgeClient(appId: "YOUR_APP_ID", appSecret: null, publicKey: "YOUR_PUBLIC_KEY");

if (!(File.Exists(licensePath) && client.LoginFromFile(licensePath)))
{
    var key = PromptForLicenseKey(); // app UI
    try
    {
        client.ActivateOffline(key, licensePath); // verifies, writes atomically, starts an offline session
    }
    catch (AuthForgeException ex) when (ex.Code == "offline_activation_limit_reached")
    {
        ShowError("This license is activated on its maximum number of machines. Please contact the vendor.");
        return;
    }
    catch (AuthForgeException ex)
    {
        ShowError(ex.IsTransient
            ? $"Activation failed ({ex.Code}). Check your connection and try again."
            : $"This license cannot be activated ({ex.Code}).");
        return;
    }
}
```

- Billing: 1 new offline activation = 2 credits, charged to the app owner; re-activating the same machine (reinstall, deleted file) is free and returns the identical file.
- Each license can produce files for at most `maxHwidSlots` distinct machines, ever; HWID resets do not free them.
- A refund or chargeback revokes the license online but cannot reach files already issued: the buyer keeps a lifetime file.
- With `onFailure` set, `LoginFromFile()` reports a failed file as `onFailure("offline_login_failed", ex)`; do not exit the app for that reason when falling back to `ActivateOffline()`.

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```csharp
// buildDate: a DateTimeOffset your build writes into the app
var updatesUntil = client.GetUpdatesUntil(); // after Login(), LoginFromFile() or ActivateOffline()
if (updatesUntil != null
    && DateTimeOffset.TryParse(updatesUntil, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var windowEnd)
    && buildDate > windowEnd)
{
    // this build is outside the customer's update window
}
```

`null` means the license has no window (do not treat it as ended). `ValidateLicense()` returns the same value as `UpdatesUntil` on a successful result.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```csharp
// Set both before Login().
client.AppVersion = appVersion;
client.OnMessage = message => dispatcher.BeginInvoke(() => ShowNotice(message.Title, message.Body)); // plain text
if (client.Login(licenseKey) && client.IsUpdateRequired() == true)
{
    ShowNotice("Update needed", $"Version {client.GetMinAppVersion()} or newer is supported.");
}
```

`OnMessage` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `MessageStatePath` names another one, and `MessageStatePath = ""` writes none. `GetAppMessages()` lists all current ones. `IsUpdateRequired()` is `null` when the SDK cannot tell (no session, or `AppVersion` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```csharp
onFailure: (reason, ex) =>
{
    if (ex is AuthForgeException { Code: "kill_switch" } killed)
    {
        ShowNotice(killed.KillSwitchMessage ?? "This app is not available at the moment."); // plain text
        RequestShutdown(); // the SDK never ends the process for this
    }
}
```

It arrives at the next `Login()`, refresh or renewal in the default mode (at most one session lifetime later), and within one `heartbeatInterval` with `onlineHeartbeat: true`. An offline file never learns of it.

### Custom error handling

Reasons passed to `onFailure` include `login_failed` and `heartbeat_failed`. For `login_failed`, a server rejection surfaces as `ArgumentException` whose message is the server error code (e.g. `invalid_key`); network and HTTP errors are `AuthForgeException` (`network_error`, `timeout`, `http_error_<status>`), and so is the kill switch (`kill_switch`). A network failure is reported once, as `login_failed`, not also as `network_error`. For `heartbeat_failed` it is always an `AuthForgeException` (see [Failure Handling](#failure-handling)).

```csharp
onFailure: (reason, ex) =>
{
    if (reason == "heartbeat_failed" && ex is AuthForgeException { IsTransient: true })
        return;
    var code = ex is AuthForgeException afe ? afe.Code : ex?.Message;
    if (code is "invalid_key" or "expired" or "revoked")
        Console.Error.WriteLine($"License: {code}");
    licenseLost.Cancel();
}
```

## Do NOT

- Do not render `ex.KillSwitchMessage` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `Title` or `Body` as HTML or Markdown: they are plain text
- Do not end the app because of `IsUpdateRequired()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it: pass `null` as `appSecret`; the app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it: use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it: it is definitive: the app requires its app secret and the client has none; pass `appSecret`, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `LoginFromFile()` builds: pass `""`; verification only needs app id + public key
- Do not call `ActivateOffline()` on every launch: call `LoginFromFile(path)` first and activate only when there is no file or it fails
- Do not treat `ActivateOffline()`'s `hwid_mismatch` as a bad file: from that endpoint it means "no free seat"; a file that fails local checks is `offline_file_rejected`
- Do not assume the SDK exits the process when the license is lost: it does not (unless `ExitOnFailure = true`). Check `Login()`'s result and `IsAuthenticated()`, or react in `onFailure`
- Do not call `Environment.Exit` from `onFailure` as the normal shutdown path: signal the main thread (a `CancellationTokenSource`, or `BeginInvoke` in a UI app) so it can save work and exit cleanly
- Do not call `Login` on every app action: call once at startup; the grace period or online check-ins handle the rest
- Do not pass the legacy `heartbeatMode` string in new code: the default already gives you the grace period, and `onlineHeartbeat: true` replaces `"SERVER"`
- Do not treat the grace period as persistent offline licensing: it is session continuation after one successful online activation, and revocations are only picked up at the next check-in, renewal or validate
- Do not point `apiBaseUrl` at a plain `http://` host other than `127.0.0.1`, `::1` or `localhost`: the constructor refuses it
- Do not reach for `LoginFromFile()` unless the user explicitly needs air-gapped / offline-file licensing: the default is online `Login()` + grace period
- Do not expect an online revoke to disable an offline file that is already on a customer machine: the file stays valid until its own `ExpiresAt`; prefer short expiries and HWID-bound files
- Do not mint or accept `hwid.mode: "any"` files casually: anyone who copies an unbound file has a working license
- Do not call `LoginFromFile()` with another app's public key or app id: the file is rejected with `bad_signature` / `wrong_app` by design
- Do not try to build `.authforge` files client-side: only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `SelfBan()` or any other online method after `LoginFromFile()`: an offline session has no server session (`GetSessionKind()` is `SessionKind.Offline`), so `SelfBan()` throws `ArgumentException("offline_session")` without contacting the server and online check-ins never start; machines that can reach AuthForge should use online `Login()`
- Do not bind an offline file to an HWID collected before upgrading to 2.0: HWID v2 replaced the old fingerprint, so pre-2.0 HWIDs no longer match; collect it again with `CreateActivationRequest()` (since 2.0 any AuthForge SDK gives the same HWID for the same app id and machine)

## HWID v2

The HWID is `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` (lowercase hex), where `machineId` is the trimmed, lowercased OS machine id: macOS `IOPlatformUUID`, Linux `/etc/machine-id` (then `/var/lib/dbus/machine-id`), Windows `MachineGuid` (64-bit registry view, read with `RegGetValueW`). A client that could not read the OS id at construction decides nothing then: the first call that needs the HWID (`Login()`, `ValidateLicense()`, `GetHwid()`, `HwidSource`, `CreateActivationRequest()`, a file check, `ActivateOffline()`, `SelfBan()`) reads it once more (macOS: one run of `ioreg` with 5 s) and uses it when that works. Only when that fails too does the SDK fall back to `legacy:<pre-2.0 fingerprint of MAC, CPU and disk serial>`; it then prints one stderr line with the reason (after the HWID is stored, so a stderr writer may ask the client for it), and `HwidSource` is `legacy`. That first call can block: the second read takes no time on Windows (a registry call) and on Linux (a file) and up to 5 s on macOS (`ioreg`); only when it fails too does the fingerprint's disk command run, for up to 2 s on Windows (`wmic`) and up to 10 s on Linux (`lsblk`) and on macOS (the storage report). A computer on which 3.2.0 could not read the machine id at construction, but on which the read at the first use works, changes HWID once with 3.3.0, from its fallback HWID to the machine id: on a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset. On macOS the disk part of that fingerprint is the data volume's UUID (until 3.2.0 it held the free disk space, so a Mac on the fallback had a new HWID on nearly every start; with 3.3.0 it gets one new HWID and keeps it). Once decided, the HWID stays the same for the life of the client. When the SDK reads no network address it can use and no disk serial for that fingerprint, it would be the same on every machine with the same processor count, so the SDK does not use it: `HwidSource` is `unavailable`, `GetHwid()` is empty, and every call that needs the HWID fails with `hwid_override_required` before any request (see the notes on error codes). On Linux, treat every machine or container whose machine id cannot be read as refused, also an ordinary app in a container from Microsoft's .NET image with a normal network: the SDK takes the first interface .NET lists, which on Linux is the loopback with an address of zeros, and a disk serial counts only where `lsblk` is installed and prints one and .NET's description of the system contains "linux" (tested with .NET 8 on December 22, 2026: the description is the distribution's name there, which holds the word in Microsoft's Debian-based .NET image and does not on Ubuntu). For containers, always pass `hwidOverride` with an identifier you assign per instance: containers on one Linux host that see the host's disk serial and have no machine id share one HWID (one host counts as one machine). The override is a new HWID: the seat stays with the old fallback HWID, so on a license with no free seat the first start with the override is refused with `hwid_mismatch` until the license's HWIDs are reset, and instances that shared one fallback HWID each take a seat of their own from then on. `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Do not branch on them and do not send your own. Cloned images share the machine id (and so the HWID): regenerate it per clone (sysprep; `systemd-machine-id-setup` after removing `/etc/machine-id`) or pass a per-instance `hwidOverride`.

`session_scenario_vectors.json` is generated by `authforge-node/generate_session_scenario_vectors.mjs` and copied unmodified into all six SDK repos; `SessionScenarioTests` runs it.

`hwid_vectors.json` (version 3; its `report` section pins the words above and what each state sends) is generated by `authforge-node/generate_hwid_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos in the same change.

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.
