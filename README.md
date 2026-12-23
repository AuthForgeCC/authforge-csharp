# AuthForge C# SDK

Official C# SDK for [AuthForge](https://authforge.cc): software licensing with license keys, HWID locking and Ed25519-verified responses.

Dependencies: `BouncyCastle.Cryptography` for Ed25519 verification. Targets `netstandard2.0` (.NET Framework 4.6.2 and later, Unity) and `net6.0` (.NET 6 and later); see [Requirements](#requirements).

## How licensing works

1. **Activate**: `Login()` calls `POST /auth/validate` once. The server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session.
2. **Grace period (default)**: the app keeps running on that signed session without contacting AuthForge. The grace period equals the session TTL: default 24h, and the server clamps requests to between 1h and 7d. A background thread re-verifies the signed session locally. Near the end of the session it refreshes it with one check-in, and it renews a session that has lapsed (a long sleep, an outage), so an app that runs for days keeps its license without a new `Login()` (see [Session renewal](#session-renewal)). With `AutoRenew = false` the session ends with `session_expired` when the grace period does, as in 2.0.1.
3. **Online check-ins (opt-in)**: pass `onlineHeartbeat: true` and the SDK instead calls `POST /auth/heartbeat` every `heartbeatInterval` seconds. Use this when a revocation, an expiry or a device reset should end the session within one interval instead of at the end of the grace period. Check-ins do not detect two copies of the app running with the same device ID (see [Cloned machines](#cloned-machines-and-images)).

## Features

Everything in this list ships in `AuthForgeClient.cs` today:

- **License validation** via `POST /auth/validate`, returning a signed session.
- **Ed25519 signature verification** on every `/auth/validate` and `/auth/heartbeat` response; tampered or unsigned responses are rejected.
- **Key rotation**: a single-key constructor (also accepts a comma-separated string) and an `IEnumerable<string>` rotation-set constructor. The SDK trusts a signature that matches **any** key, so you can roll the server-side signing key without breaking deployed clients.
- **Nonce anti-replay**: a fresh 128-bit nonce is sent on every request and the echoed nonce in the signed payload is checked before the response is accepted.
- **Response binding**: a login, check-in or renewal response is accepted only when the `hwid` and `licenseKey` in its signed payload are this device's and this session's, so a response signed for one device or license cannot be passed to another.
- **Session renewal** (`AutoRenew`, on by default): a long-running app keeps its session past the session TTL, a sleep or an outage without a new `Login()`; see [Session renewal](#session-renewal).
- **No process exit by default**: a failed `Login()` returns `false` and `LastFailure` says why; a session that ends makes `IsAuthenticated()` false. `ExitOnFailure = true` restores the 2.0.1 exit.
- **HWID**: derived from the OS machine id (macOS `IOPlatformUUID`, Linux `/etc/machine-id`, Windows `MachineGuid`), identical across all AuthForge SDKs for the same app and machine.
- **`hwidOverride`**: bind to any identity instead of the machine (for example `tg:<id>`, `discord:<id>`).
- **Seat enforcement**: the server binds each HWID into a license's free slots up to `maxHwidSlots`; `HwidCount` / `MaxHwidSlots` are surfaced on the validate result. A shared (unlimited-seat) key skips per-device binding.
- **Grace period by default, online check-ins on demand** (see [Grace period and online check-ins](#grace-period-and-online-check-ins)).
- **Offline license files (`.authforge`)**: `LoginFromFile()` / `VerifyLicenseFile()` verify a cloud-minted, Ed25519-signed file with zero network access for air-gapped machines.
- **Self-serve offline activation**: `ActivateOffline()` turns a license key into a lifetime, HWID-bound `.authforge` file with one online call, so a one-time-purchase app runs offline from then on.
- **Update windows**: `GetUpdatesUntil()` reports the signed end of the license's update window, for apps that charge for major upgrades or sell a year of updates (see [Update windows](#update-windows)).
- **Remote messages and the minimum version**: `OnMessage` and `GetAppMessages()` hand your app the messages you write in the dashboard, and `IsUpdateRequired()` says when a copy is older than the oldest version you support (see [Remote messages](#remote-messages-and-the-minimum-version)).
- **Self-ban** (`SelfBan(...)`) for anti-tamper response, both pre-session and post-session.
- **Grace period duration** (`ttlSeconds`) with server-side clamping to `[3600, 604800]` (1h to 7d).
- **App variables / license variables** for feature flags and tiered licensing.
- **Automatic retries**: a rate-limited request after 2 s and 5 s, and a request that got no HTTP response (refused, reset, closed, timed out) once after 2 s. Every attempt carries a fresh nonce; any other HTTP response is final.

## Installation

The package is **`AuthForge`** on [NuGet](https://www.nuget.org/packages/AuthForge/).

```bash
dotnet add package AuthForge
```

**Alternative:** copy `AuthForgeClient.cs`, `AuthForgeClient.Offline.cs`, `AuthForgeClient.OfflineActivation.cs` and `AuthForgeException.cs` into your solution if you need a source-only vendored layout (you still need the same NuGet dependencies declared in your project).

## Quick Start

```csharp
using AuthForge;

var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",          // from your AuthForge dashboard
    appSecret: null,               // or your app secret, if your app requires it
    publicKey: "YOUR_PUBLIC_KEY"   // base64 Ed25519 public key from dashboard
);

Console.Write("Enter license key: ");
var key = Console.ReadLine() ?? "";

if (client.Login(key))
{
    Console.WriteLine("Authenticated!");
    // Your app logic here. The app activated online and runs on the signed
    // session; the SDK refreshes or renews it in the background (AutoRenew).
}
else
{
    // LastFailure says why: invalid_key, expired, hwid_mismatch, network_error, ...
    var failure = client.LastFailure;
    Console.WriteLine($"License check failed: {failure?.Code}");
    // The message, when it says more than the code: which rate limit was hit, why the request failed.
    var detail = failure?.Exception?.Message;
    if (!string.IsNullOrEmpty(detail) && detail != failure?.Code) Console.WriteLine(detail);
    Environment.Exit(1); // your app's choice: the SDK itself does not exit
}
```

To enable online check-ins for fast revocation:

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: "YOUR_APP_SECRET",
    publicKey: "YOUR_PUBLIC_KEY",
    onlineHeartbeat: true,      // periodic /auth/heartbeat calls
    heartbeatInterval: 900      // seconds between check-ins
);
```

## Configuration

| Parameter | Type | Default | Description |
|---|---|---|---|
| `appId` | string | required | Your application ID from the AuthForge dashboard |
| `appSecret` | string? | no default; `null` or `""` for none | Optional. Needed only while your app requires its app secret; see [Without the app secret](#without-the-app-secret). Pass `null` (or `""`) for an app that does not require it, and for `LoginFromFile`-only builds. |
| `publicKey` | `string` / `IEnumerable<string>` | required | App Ed25519 public key(s) (base64) from dashboard. The single-string overload accepts a comma-separated trust list; the `IEnumerable<string>` overload takes a rotation set. The SDK trusts a signature matching **any** key (see [Key rotation](#key-rotation)). |
| `onlineHeartbeat` | bool | `false` | `false`: run through the grace period after activation, no network until the session nears its end (see `AutoRenew`). `true`: enable online check-ins via `/auth/heartbeat` (see below) |
| `heartbeatInterval` | int | `900` | Seconds between background checks (minimum `10`; default 15 min). Applies to both the local grace period re-verification and online check-ins. Half the session TTL or more writes `AuthForge: heartbeatInterval <n>s is at least half the session TTL <ttl>s; sessions may lapse between background checks` to stderr at construction |
| `apiBaseUrl` | string | `https://auth.authforge.cc` | API endpoint. Must be `https://`; plain `http://` is refused at construction (`ArgumentException`) unless the host is `127.0.0.1`, `::1` or `localhost`, since the app secret and license key travel in request bodies |
| `onFailure` | Action\<string, Exception?\> | `null` | Callback for every reported failure (`login_failed`, `heartbeat_failed`, `offline_login_failed`); see [Failure Handling](#failure-handling). Optional: without it the SDK does not exit unless `ExitOnFailure` is set |
| `requestTimeout` | int | `15` | HTTP request timeout in seconds |
| `ttlSeconds` | int? | `null` (server default: 86400, 24h) | Requested grace period duration in seconds (the session token lifetime). Server clamps to `[3600, 604800]` (1h to 7d); preserved across online check-in refreshes and sent on renewals. |
| `hwidOverride` | string? | `null` | Optional custom hardware/subject identifier. When set to a non-empty value, the SDK uses it instead of the machine-derived HWID. |

Properties:

| Property | Type | Default | Description |
|---|---|---|---|
| `AutoRenew` | bool (get/set) | `true` | Keep the session going past its lifetime: in the default mode one check-in near the end of the session, and `/auth/renew` for a session that has lapsed; with online check-ins a `session_expired` answer renews. Set it before `Login()`. `false` behaves as 2.0.1. See [Session renewal](#session-renewal). |
| `ExitOnFailure` | bool (get/set) | `false` | `true` restores 2.0.1: `Environment.Exit(1)` when a failure has no `onFailure` or `onFailure` throws. With `false` the SDK never exits the process. |
| `AppVersion` | string? (get/set) | `null` | The version of your own app, for example `2.4.1`. Sent with `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Set it before `Login()`; `null`, nothing is sent. |
| `OnMessage` | `Action<AppMessage>?` (get/set) | `null` | Receives each new message you wrote to your users in the dashboard. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `MessageStatePath` | string? (get/set) | `null` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `MessageStatePath = ""` writes no file, and such a message then comes once per start. |
| `LastFailure` | `AuthForgeFailure?` (get) | `null` | The last reported failure: `Reason` (`login_failed`, `heartbeat_failed`, `offline_login_failed`), `Code` (`invalid_key`, `network_error`, `session_expired`, ...) and `Exception`. Recorded before `onFailure` runs, with or without one; a successful `Login()`, `LoginFromFile()` or `ActivateOffline()` clears it, `Logout()` does not. |
| `HwidSource` | string (get) | | Where the HWID came from: `machine-id`, `legacy` (the fallback fingerprint, see [Hardware ID](#hardware-id)) or `override` (`hwidOverride`). `unavailable` on a machine without a usable device ID: every call that needs the HWID then fails with `hwid_override_required` (see [Hardware ID](#hardware-id)). |

### Identity-based binding example (Telegram/Discord)

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: "YOUR_APP_SECRET",
    publicKey: "YOUR_PUBLIC_KEY",
    onlineHeartbeat: true,
    hwidOverride: $"tg:{telegramUserId}" // or $"discord:{discordUserId}"
);
```

### Key rotation

To rotate the server-side signing key without a flag-day, pass the **new** and
**previous** keys via the `IEnumerable<string>` constructor; the SDK accepts a
signature matching any entry:

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: "YOUR_APP_SECRET",
    publicKeys: new[] { "NEW_PUBLIC_KEY", "PREVIOUS_PUBLIC_KEY" },
    onlineHeartbeat: true
);
```

`client.PublicKeys` exposes the full trust list; `client.PublicKey` is the first
(primary) entry. A comma-separated single string (`"NEW,PREVIOUS"`) works too.

## Grace period and online check-ins

**Grace period (default)**: after one successful online activation, the SDK keeps the app running on the Ed25519-signed session. A background thread re-verifies the stored signature every `heartbeatInterval` seconds and, with `AutoRenew` (the default), refreshes the session with one check-in once it nears its end and renews it once it is over (see [Session renewal](#session-renewal)). With `AutoRenew = false` it makes no request after activation and the session ends with `session_expired` at the end of the session TTL (default 24h, clamped by the server to 1h through 7d). The grace period is session continuation, not persistent offline licensing: a mid-session revocation is picked up at the next check-in, renewal or `Login()`.

**Online check-ins (`onlineHeartbeat: true`)**: the SDK calls `/auth/heartbeat` every `heartbeatInterval` seconds with a fresh nonce, verifies the signature, the nonce and the signed `hwid` / `licenseKey`, and reports a failure on an invalid session. Each successful check-in refreshes the session, so a revocation, an expiry or a device reset takes effect at the next check-in instead of at the end of the grace period. Check-ins do not detect two copies of the app running with the same device ID. App and license variables are delivered by `Login()` and kept across check-ins (a check-in response carries none), so a variable edited in the dashboard reaches the app at its next `Login()` or renewal.

### Session renewal

With `AutoRenew` (on by default), a running app keeps its session without a new `Login()`:

| Situation | Request | Price |
|---|---|---|
| Default mode, a fifth of the session left (or two `heartbeatInterval`s, if that is more) | one `POST /auth/heartbeat` | a check-in: 10 check-ins = 1 credit |
| A check-in answered `session_expired` (a token past its end, or signed with a rotated secret), or the session's lifetime ran out (a long sleep, an outage) | `POST /auth/renew` | 1 credit, like a login |

A renewal sends the license key, the HWID, a fresh nonce and the session token it renews (and the app secret when the client has one, and `ttlSeconds` and `AppVersion` when set). It is checked like a login response and replaces the session and both variable maps. It never takes a seat: a device whose seat was reset loses its session at renewal, and only a deliberate `Login()` takes a free seat again. A definitive answer (`revoked`, `expired`, `hwid_mismatch`, ...) ends the session. A transient failure keeps the session while its lifetime lasts (online check-ins report it; the default mode retries silently at the next tick) and ends it with `session_expired` once the lifetime is over. Against a server without the route (404) a session ends at the end of its lifetime, as before.

**Clocks**: a session's lifetime is its signed expiry (the license's expiry, if earlier) minus its signed issue time, counted from when the client received it on both the wall clock and the monotonic clock, whichever has moved further. So a clock that is off by a constant (a wrong time zone, a dual-boot offset) does not shorten a session, setting the clock back does not stretch one, and sleep still counts. `IsAuthenticated()` is false once the lifetime is over, even before the next background check; a response with no lifetime left is refused as `session_expired`.

## Offline license files (`.authforge`)

For machines that never connect to the internet, the operator mints a **signed offline license file** in the AuthForge dashboard (License page -> *Mint .authforge file*) or via `POST /v1/licenses/{licenseKey}/offline-files`. The file is a standalone Ed25519-signed document; the SDK verifies it with **only** your app public key and the machine HWID. It never contacts AuthForge and never starts the background thread. Pass an empty `appSecret` so the air-gapped binary does not contain the App Secret.

| | Grace period (default) | Offline license file |
| --- | --- | --- |
| Needs network | Once, at `Login()` | Never on the end machine |
| What is verified | Signed *session* from `/auth/validate` | Signed *document* minted in the cloud |
| Lifetime | Session TTL: 1h to 7d | Operator-chosen expiry or lifetime (perpetual licenses only) |
| Revocation | Picked up at the next online validate / check-in | **Not** reachable: the file stays valid until its own expiry |
| Cost | 1 credit per `Login()` | 1 credit per mint; verifying is free |

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: "", // loginFromFile does not use the App Secret; do not ship it in air-gapped builds
    publicKey: "YOUR_PUBLIC_KEY",
    onFailure: (reason, ex) => Console.Error.WriteLine($"{reason}: {ex?.Message}"));

// 1. Write an activation request the operator drops into the mint dialog:
File.WriteAllText("machine.authforge-request", client.CreateActivationRequest());

// 2. Later, authorize from the minted file (path or armored text). No network.
if (client.LoginFromFile("license.authforge"))
{
    var info = client.GetOfflineLicense()!;
    Console.WriteLine($"Offline license OK until {info.ExpiresAt ?? "forever"}");
}
```

Since 2.0 every AuthForge SDK derives the same HWID for the same app and machine, so the HWID can come from any SDK build of the same app (the exception is the legacy fallback on machines without an OS machine id; see [Hardware ID](#hardware-id)). HWIDs collected before 2.0 no longer match. After `LoginFromFile()`, `GetSessionKind()` returns `SessionKind.Offline` (`SessionKind.Online` after `Login()`, `null` when logged out).

`AuthForgeClient.VerifyLicenseFile(text, appId, publicKeys, hwid)` (static) and `client.VerifyLicenseFile(pathOrText)` perform the same checks without touching client state and return a `VerifyLicenseFileResult` (`Ok`, `Error`, `License`). Failure codes, in check order: `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`. `LoginFromFile()` reports them through `onFailure("offline_login_failed", ex)` and returns `false`; it never calls `Environment.Exit`.

File format (version 1): PEM-style armor with informational headers, a base64 JSON payload (`v`, `appId`, `licenseKey`, `jti`, `kid`, `issuedAt`, `expiresAt`, `hwid` policy, optional label/variable snapshots) and a detached Ed25519 signature over the UTF-8 bytes of the base64 payload string - the same contract as `/auth/validate`. See `offline_license_vectors.json` for conformance vectors.

### Migrating from heartbeatMode

Earlier versions required a `string heartbeatMode` ("LOCAL" or "SERVER") as the 4th constructor parameter. The mapping:

- `heartbeatMode: "LOCAL"` maps to the default grace period behavior: just remove the argument.
- `heartbeatMode: "SERVER"` maps to `onlineHeartbeat: true`.

The old constructors still compile and behave exactly as before, but produce an obsolete warning (CS0618). The `HeartbeatMode` property is likewise obsolete; read `OnlineHeartbeat` instead.

```csharp
// Before
new AuthForgeClient(appId, appSecret, publicKey, "LOCAL");
new AuthForgeClient(appId, appSecret, publicKey, "SERVER");

// After
new AuthForgeClient(appId, appSecret, publicKey);
new AuthForgeClient(appId, appSecret, publicKey, onlineHeartbeat: true);
```

## Without the app secret

Each app has a setting in the AuthForge dashboard, under the app's Settings, General, "App secret requirement":

- **The app requires its app secret** (an app created while new apps still required it, until its owner changes the setting; or an app whose owner chose to require it): pass `appSecret`. A request without it is answered `app_secret_required`.
- **The app does not require it** (every new app): pass `null` (or `""`) as `appSecret`. The client then sends no secret on `Login()`, `ValidateLicense()`, a renewal, `SelfBan()` and `ActivateOffline()`, and the build contains nothing secret: the app ID and the public key are not secrets. The server admits a request once its license key is found to be one of the app's, and the SDK checks every answer with the public key as before.

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: null,
    publicKey: "YOUR_PUBLIC_KEY"
);
```

A client that has an app secret sends it exactly as before, whatever the app's setting, so existing code needs no change.

`app_secret_required` is a definitive failure: retrying cannot help until the client is given the secret or the setting is changed. Its message says so: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code (`LastFailure.Code`, `AuthForgeException.Code`, `ValidateLicenseResult.ErrorCode`) is exactly `app_secret_required`; for the `ArgumentException` that `Login()` reports and `SelfBan()` throws, the code is the part of the message before the first `:`. An AuthForge backend from before this setting answers a request without the secret `bad_request`.

## Self-serve offline activation

For apps sold as a one-time purchase that should run offline after one online step. The end user enters their license key once; `ActivateOffline(licenseKey, path)` calls `POST /auth/offline/activate`, gets back a **lifetime `.authforge` file bound to this machine's HWID**, checks it locally, saves it to `path` and starts an offline session. Every later launch loads the file with `LoginFromFile()` and makes no network calls.

This is a separate mode from [air-gapped offline files](#offline-license-files-authforge):

| | Air-gapped offline file | Self-serve offline activation |
| --- | --- | --- |
| Who mints the file | The operator (dashboard / Developer API) | The app, from the end user's license key |
| App Secret in the build | No: pass `""` | Only if the app requires its app secret (it is an online call) |
| Network on the end machine | Never | Once per machine |
| Cost | 1 credit per mint | **2 credits per new machine**, charged to the app owner; re-activating the same machine is free |

The server only issues a file when the app has enabled self-serve offline activation, the license is perpetual (no expiry) and the license is seat-limited (not a shared key).

The app pattern: try the file first, activate only when there is no file or it does not verify (for example new hardware).

```csharp
var licensePath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MyApp", "license.authforge");

var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: null, // or your app secret, if your app requires it
    publicKey: "YOUR_PUBLIC_KEY");

if (!(File.Exists(licensePath) && client.LoginFromFile(licensePath)))
{
    var key = PromptForLicenseKey(); // your UI
    try
    {
        client.ActivateOffline(key, licensePath); // throws AuthForgeException on refusal
    }
    catch (AuthForgeException ex)
    {
        var message = ex.Code switch
        {
            "offline_activation_limit_reached" => "This license is already activated on its maximum number of machines. Please contact the vendor.",
            "hwid_mismatch" => "All seats on this license are in use.",
            "invalid_key" => "That license key is not valid.",
            "revoked" or "expired" => "This license is no longer active.",
            "offline_activation_disabled" or "offline_activation_requires_perpetual" or "offline_activation_requires_seats"
                => "This license cannot be activated offline. Please contact the vendor.",
            _ when ex.IsTransient => "Could not complete activation. Check your connection and try again.",
            _ => $"Activation failed ({ex.Code}).",
        };
        ShowError(message);
        return;
    }
}
// Authenticated: GetSessionKind() == SessionKind.Offline, GetLicenseVariables(), GetOfflineLicense() ...
```

If you set `onFailure`, `LoginFromFile()` still reports a file that does not verify as `onFailure("offline_login_failed", ex)`, so do not exit the app for that reason when you fall back to activation. `ActivateOffline()` itself never calls `onFailure` or `Environment.Exit`.

What `ActivateOffline(string licenseKey, string? path = null)` does:

- **It is an online call.** It sends `appSecret` when the client has one; an app that requires its app secret refuses the call without it (`app_secret_required`, see [Without the app secret](#without-the-app-secret)). Air-gapped builds never need the secret.
- Sends `appId`, `licenseKey`, the same `hwid` that `Login()` sends (including `hwidOverride`) and a fresh `nonce` (and `appSecret` and `appVersion` when the client has them, and where the HWID came from, see [Hardware ID](#hardware-id)), with the same retry policy as `Login()`.
- **Verifies the returned file before writing anything**: signature against your public key(s), app id, and this machine's HWID. A file that fails is refused with `offline_file_rejected`; the verifier's reason (`bad_signature`, `wrong_app`, `hwid_mismatch`, ...) is in `ex.Message`.
- When `path` is set, writes the file byte-for-byte and atomically (temp file in the same directory, then rename), creating parent directories. On any failure an existing file at `path` is left untouched. With `path` omitted, nothing is written and only the session starts.
- On success, returns `true` and leaves the client exactly as `LoginFromFile()` would: offline session, variables, `GetOfflineLicense()`, no background thread.
- On failure, throws `AuthForgeException` and authenticates nothing: an existing session is left as it was. On success it replaces any current session, as `LoginFromFile()` does.

Errors (`ex.Code`):

| Code | Fatal | Meaning |
| --- | --- | --- |
| `offline_activation_disabled` | yes | The app has not enabled self-serve offline activation |
| `offline_activation_requires_perpetual` | yes | The license has an expiry; only perpetual licenses can self-serve |
| `offline_activation_requires_seats` | yes | Shared (unlimited-seat) licenses cannot self-serve |
| `offline_activation_limit_reached` | yes | Every machine slot on the license is used. HWID resets do not free them: tell the buyer to contact the vendor |
| `hwid_mismatch` | yes | No free seat for this machine |
| `offline_file_rejected` | yes | The returned file failed local verification; nothing was written |
| `revoked`, `expired`, `blocked`, `invalid_app`, `app_secret_required`, `app_disabled`, `kill_switch` | yes | As for `Login()`; for `kill_switch` see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere) |
| `invalid_key`, `no_credits`, `rate_limited`, `system_error`, `network_error`, `timeout`, `unexpected_response`, `http_error_<status>` | no | As for `Login()`; `unexpected_response` also covers a success response with no file |
| `file_write_failed` | no | The file could not be saved to `path`. The machine is activated, so calling again returns the same file for free |

Billing and limits:

- **1 new offline activation = 2 credits**, charged to the app owner. A refused activation costs nothing.
- **Re-activating the same machine is free**: a reinstall or a deleted file gets the identical file back.
- A license can produce files for at most `maxHwidSlots` distinct machines, ever. HWID resets do not give machine slots back; the vendor can release a machine or raise the seat count.
- **A refund or chargeback revokes the license online but cannot reach files already issued.** For a lifetime file, the buyer keeps the app.

## Update windows

A license can carry `updatesUntil`: the date up to which the customer is entitled to new versions. You set it when you create the license, or a commerce mapping sets it from the purchase and moves it forward on each renewal. The SDK reports the date and decides nothing from it. A license whose window has ended logs in like any other, so what an out-of-window build does is your app's choice: compare the date with the build's own date.

```csharp
// Written into the app by your build.
var buildDate = DateTimeOffset.Parse("2027-02-10T00:00:00Z", CultureInfo.InvariantCulture);

if (client.Login(licenseKey))
{
    var updatesUntil = client.GetUpdatesUntil(); // ISO 8601 string, or null: the license has no window
    if (updatesUntil != null
        && DateTimeOffset.TryParse(updatesUntil, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var windowEnd)
        && buildDate > windowEnd)
    {
        // This build is newer than the customer's update window:
        // point them at the renewal, or at the last version they are entitled to.
    }
}
```

- `GetUpdatesUntil()` reads the latest signed payload: the login, a renewal, and every check-in. With `onlineHeartbeat: true` a renewed subscription reaches a running app at its next check-in.
- `ValidateLicense()` returns it as `UpdatesUntil` on a successful result; it is `null` when the license has no window.
- In an offline file it is the value at the time the file was made (`GetOfflineLicense()!.UpdatesUntil`, also `GetUpdatesUntil()`). A later renewal reaches that machine only with a new file.
- `null` means the license has no window, not that it has ended. The usual reading is "no limit".

## Remote messages and the minimum version

Write a message to everyone who runs your app, and set the oldest version you still support, in the dashboard (the app's Settings, Messages) or with the Developer API. The app gets both in the signed answer, so nobody on the way can change them. The SDK only reports them: it shows nothing, blocks nothing and never opens a link. More on [Remote messages](https://docs.authforge.cc/features/remote-messages) and [Minimum version](https://docs.authforge.cc/features/minimum-version).

```csharp
client.AppVersion = "2.4.1";
client.OnMessage = message =>
{
    // Called from a background thread too: in WPF or WinForms, use the dispatcher or Invoke.
    Console.WriteLine($"{message.Severity}: {message.Title}\n{message.Body}\n{message.Link}");
};

if (client.Login(licenseKey) && client.IsUpdateRequired() == true)
{
    Console.WriteLine($"Please update to {client.GetLatestAppVersion() ?? client.GetMinAppVersion()} or newer.");
}
```

- **Show the text as plain text.** `Title` and `Body` are text, whatever they look like. Never render them as HTML or Markdown.
- `OnMessage` receives each message once per client: during `Login()`, `LoginFromFile()` and `ActivateOffline()`, before they return, and from the background check that brings a new one. With `onlineHeartbeat: true` that is within one check-in interval. Editing a message does not deliver it again. If the callback throws, the SDK writes one line to stderr and goes on; a show-once message is then delivered again at the next start.
- **Show once.** A message marked **Show once** is delivered once on each computer (for each user of it). The SDK remembers its id in a file, which it creates when it delivers the first such message: `%LOCALAPPDATA%\AuthForge\messages` on Windows, `~/Library/Application Support/AuthForge/messages` on macOS, otherwise `$XDG_STATE_HOME/authforge/messages` or `~/.local/state/authforge/messages`, one file per app with nothing but ids in it. You can [choose another file or have none](#the-show-once-file). The SDK never overwrites a file it did not write. Copies of your app that start at the same moment can each receive the message.
- `GetAppMessages()` lists the current messages, the delivered ones included, for example for a news page in your app. A message is left out once its end has passed.
- `IsUpdateRequired()` compares `AppVersion` with `GetMinAppVersion()`, and `IsUpdateAvailable()` with `GetLatestAppVersion()`: `true` when your app is older, `false` when it is not, or when you set no such version. The answer is `null` without a session, or when you set one but the version your app gives is missing or is not one to four whole numbers joined by dots (`2.4.1` can be compared, `2.4.1-beta` cannot).
- `ValidateLicense()` delivers no message. An offline file holds the messages and versions from when it was made.

### The show-once file

You do not have to set anything up. To keep the file in your app's own folder, or to leave nothing on the computer, use one setting:

```csharp
// Your own file (set it before Login()):
client.MessageStatePath = Path.Combine(dataDir, "messages.json");

// No file at all:
client.MessageStatePath = "";
```

With your own file the SDK writes nothing in the default folder; it creates the file, and its folder if it is missing. Without a file, a show-once message is delivered once per start.

## Kill switch and sign out everywhere

Two things you do in the dashboard reach a running copy of your app as a refusal that AuthForge signs:

- **The kill switch** (the app's Settings, Danger zone; also the Developer API and the CLI) switches the app off for everyone who runs it, with an optional message of up to 200 characters for them. While it is on, every `Login()`, `ValidateLicense()`, renewal, check-in and `ActivateOffline()` fails with the code `kill_switch`.
- **Sign out everywhere** on a license ends the sessions that were issued before it. Their next check-in or renewal fails with `signed_out`. The license stays active, and a new `Login()` works.

```csharp
var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: null,
    publicKey: "YOUR_PUBLIC_KEY",
    onFailure: (reason, ex) =>
    {
        if (ex is AuthForgeException { Code: "kill_switch" } killed)
        {
            // Your text from the dashboard, or null when you wrote none. Plain text.
            ShowNotice(killed.KillSwitchMessage ?? "This app is not available at the moment.");
            ShutDown(); // your decision: the SDK does not end the process
            return;
        }
        if (ex is AuthForgeException { Code: "signed_out" })
        {
            ShowLogin(); // the license is still active
            return;
        }
        // every other failure, as before
    });
```

Both codes are definitive (`ex.IsFatal`): a check-in or a renewal that gets one clears the session before `onFailure` runs, and `IsAuthenticated()` is `false`. A `Login()` that is refused with one starts no session and ends none: if the same client still holds an earlier session, that session stays, `IsAuthenticated()` is still `true`, and it ends at its next check-in or renewal. **The SDK does not close your app**, as with every other failure; only `ExitOnFailure = true` ends the process, and only where it did before: when there is no callback, or the callback throws. The failure is an `AuthForgeException` everywhere, also in the `onFailure` of a failed `Login()`, whose other server refusals are an `ArgumentException`. `ValidateLicense()` returns the code in `ErrorCode` and the exception, with `KillSwitchMessage`, in `Error`; `ActivateOffline()` throws it; `LastFailure.Exception` holds it after a failed `Login()` or background check. `ex.Message` is `kill_switch`, followed by a colon and your text when there is one. `KillSwitchMessage` is `null` when you wrote no text, and for every other code. For a check-in or a renewal the callback runs on the background thread, like every `heartbeat_failed`: in WPF or WinForms, use the dispatcher or `Invoke` to show the text.

**When it arrives:**

| Mode | The app learns of it |
|---|---|
| Default (grace period) | At the next `Login()`, or when the session is refreshed or renewed: at most one session lifetime later (24 hours by default, 1 hour to 7 days with `ttlSeconds`) |
| Online check-ins (`onlineHeartbeat: true`) | At the next check-in: within one `heartbeatInterval` (15 minutes by default) |
| Offline license file (`LoginFromFile()`) | Never: the app makes no request |

**What the SDK checks.** It reports `kill_switch` and `signed_out` only from a refusal whose Ed25519 signature verifies with your public key and whose signed content names this app, this license, this device and the nonce of this very request. An answer that looks like one but does not pass (changed on the way, recorded from an earlier request or another device, or the bare code with no signature) is `unexpected_response`, a transient code: it is treated like a failed connection and ends no session. Other refusals (`revoked`, `app_disabled` for a paused app, ...) are not signed by the server yet and are taken as before.

A renewal sends the session token it renews, so that a device that logged in after a sign-out keeps renewing. SDKs before 3.2.0 see the two refusals as `app_disabled` and `session_expired`.

## Billing

- **One `Login()` or `ValidateLicense()` call = 1 credit** (one `/auth/validate` debit each).
- **10 online check-ins on the same license = 1 credit** (debited on every 10th successful heartbeat for that license). In the default mode a process that runs past its session refreshes it with one check-in per session lifetime; with `AutoRenew = false` it makes no request after activation and costs nothing more.
- **1 renewal (`/auth/renew`) = 1 credit**, the price of a login. Only a session that has lapsed is renewed: a check-in answered `session_expired`, or a session whose lifetime ran out during a sleep or an outage.
- **1 new offline activation (`ActivateOffline()`) = 2 credits**; re-activating the same machine is free. `LoginFromFile()` costs nothing.

A desktop app running 6h/day with online check-ins at a 15-minute interval burns ~3-4 credits/day. `/auth/heartbeat` is limited to 6 requests/minute per license key, so keep intervals at 10 seconds or higher and choose cadence based on revocation speed needs (they always land on the **next** check-in).

## Methods

| Method | Returns | Description |
|---|---|---|
| `Login(string licenseKey)` | `bool` | Activates online and stores the signed session (`sessionToken`, `expiresIn`, `appVariables`, `licenseVariables`). Returns `false` on failure; `LastFailure` says why |
| `ValidateLicense(string licenseKey)` | `ValidateLicenseResult` | Same `/auth/validate` + signatures as `Login`; does not update client session or start the background thread; **never** calls `onFailure` or `Environment.Exit` |
| `SelfBan(...)` | `Dictionary<string, object?>` | Requests `/auth/selfban` to blacklist the HWID (and the IP only with `blacklistIp: true`) and optionally revoke (session-authenticated only); throws on failure, including network failures; never calls `onFailure` or `Environment.Exit` |
| `LoginFromFile(string pathOrText)` | `bool` | Authorizes from an offline `.authforge` file with no network; never starts the background thread; failures go to `onFailure("offline_login_failed", …)` |
| `ActivateOffline(string licenseKey, string? path = null)` | `bool` | Self-serve offline activation: one online call returns a lifetime HWID-bound `.authforge` file, verified locally, saved atomically to `path` (optional), then an offline session as after `LoginFromFile`. Throws `AuthForgeException` on failure; never calls `onFailure` or `Environment.Exit` |
| `VerifyLicenseFile(string pathOrText, DateTimeOffset? now = null)` | `VerifyLicenseFileResult` | Verifies a `.authforge` file with this client's app id / keys / HWID without changing state |
| `GetOfflineLicense()` | `OfflineLicense?` | Metadata of the offline file in use (`Jti`, `ExpiresAt`, `HwidPolicy`, …) |
| `GetSessionKind()` | `SessionKind?` | `SessionKind.Online`, `SessionKind.Offline`, or `null` when logged out |
| `GetHwid()` | `string` | The HWID this client sends (or `hwidOverride`); customers share it to receive a bound file. Empty on a machine without a usable device ID (`HwidSource` is `unavailable`) |
| `CreateActivationRequest(ActivationRequestOptions? options = null)` | `string` | Unsigned `.authforge-request` for this machine. No network, no secret. Hostname omitted unless `IncludeMachineName` |
| `Logout()` | `void` | Stops the background thread and clears all session/auth state |
| `IsAuthenticated()` | `bool` | True while the session is valid: an online session within its lifetime (see [Session renewal](#session-renewal)) or an offline file before its `expiresAt`. A pure query: it never ends the session or sends a request |
| `GetSessionData()` | `Dictionary<string, object?>?` | Full decoded payload map of the latest signed response (after an online check-in, the check-in payload) |
| `GetAppVariables()` | `Dictionary<string, object?>?` | App-scoped variables map from `Login()`; kept across online check-ins |
| `GetLicenseVariables()` | `Dictionary<string, object?>?` | License-scoped variables map from `Login()`; kept across online check-ins |
| `GetUpdatesUntil()` | `string?` | End of the license's update window (ISO 8601) from the latest signed payload or the offline file; `null` when the license has none. Informational: see [Update windows](#update-windows) |
| `GetAppMessages()` | `IReadOnlyList<AppMessage>` | The current messages of the app's owner, in the dashboard's order, delivered ones included. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `GetMinAppVersion()`, `GetLatestAppVersion()` | `string?` | The oldest version of the app still supported and the newest one, as its owner set them |
| `IsUpdateRequired()`, `IsUpdateAvailable()` | `bool?` | Whether `AppVersion` is older than the minimum and than the newest version; `null` when the SDK cannot tell. Only reported |

## Failure Handling

If authentication fails, the SDK records the failure in `LastFailure` and calls your `onFailure` callback if one is provided. **It does not exit the process** (2.0.1 called `Environment.Exit(1)` when there was no callback): a failed `Login()` returns `false` and writes nothing; a background check that ends the session makes `IsAuthenticated()` false and, without a callback, writes `AuthForge: session ended (<code>)` to stderr; a transient background failure without a callback writes `AuthForge: background check failed (<code>); retrying next interval` and checking continues. Check `IsAuthenticated()` where your app needs a license. An `onFailure` that throws is ignored. `ExitOnFailure = true` restores 2.0.1 exactly: `Environment.Exit(1)` when a failure has no callback or the callback throws.

A failed `Login()` calls `onFailure("login_failed", ex)` once and returns `false`; `LastFailure.Code` holds the code either way. A server rejection arrives as an `ArgumentException` whose message is the server error code (e.g. `invalid_key`; for an explained `rate_limited` the code followed by the explanation, see below; for `app_secret_required` the code followed by what to change, see [Without the app secret](#without-the-app-secret)); a response that fails verification arrives the same way with the message `signature_mismatch` (a bad signature, or a response signed for a different device or license, in which case `ex.InnerException.Message` says so); a network failure (after the retry) arrives as an `AuthForgeException` with `Code` `network_error` or `timeout`. A refusal that the server signed (the kill switch) arrives as an `AuthForgeException` too, with `Code` `kill_switch` and your text in `KillSwitchMessage`; see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere).

**`ValidateLicense()`** returns a result object instead; it does not invoke `onFailure` or exit for validate/network failures. `ErrorCode` is the server's error code or an SDK code; a request that got no complete answer is `network_error`, or `timeout` when the time ran out, and `Error.Message` says what the connection reported (`url_error: ...`). Up to 3.1.0 that text was in `ErrorCode` as well.

**`SelfBan()`** throws instead: a server rejection as an `ArgumentException` whose message is the server error code (never `kill_switch` or `signed_out`: the server signs no answer to a self-ban, so an answer that carries one of them has the message `unexpected_response: <code> without a signed refusal`), a network failure (after the retry) as an `AuthForgeException` with `Code` `network_error` or `timeout`. It never calls `onFailure` or `Environment.Exit`.

Recognized server errors:
`invalid_app`, `app_secret_required`, `invalid_key`, `expired`, `revoked`, `hwid_mismatch`, `no_credits`, `app_burn_cap_reached`, `blocked`, `rate_limited`, `replay_detected`, `app_disabled`, `session_expired`, `revoke_requires_session`, `bad_request`, `malformed_request`, `demo_quota_exceeded`, `server_error`, `system_error`, `kill_switch` and `signed_out` (only from a signed refusal: see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)), and for `ActivateOffline()` `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`. Codes added to the server later are passed through unchanged.

Request retries are automatic inside the internal HTTP layer:
- `rate_limited`, or HTTP 429 with no error code: retry after 2s, then 5s (max 3 attempts total). HTTP 429 with `no_credits`, `app_burn_cap_reached` or `demo_quota_exceeded` is not retried.
- no HTTP response (connection refused, reset or closed before the response, timeout): retry once after 2s. Any other HTTP response, a 5xx included, is final.
- every attempt, each retry included, carries a fresh nonce, and the response is checked against the nonce of the attempt that produced it

A `rate_limited` failure says which limit was hit when the server explains its answer. The exception's message is then, for example, `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`; the limit can also be this device's, the license's across all its devices, or this IP address's. The code is still exactly `rate_limited` in `LastFailure.Code`, `ValidateLicenseResult.ErrorCode` and `AuthForgeException.Code`, and the failure is still transient. Only the message is longer, so compare the code and show the message: for the `ArgumentException` that `Login()` reports and `SelfBan()` throws, the code is the part of the message before the first `:` (after a failed `Login()`, `LastFailure.Code` has it). The text comes from the server's unsigned answer and is for display only: the SDK builds it from its own sentences and two checked numbers, decides nothing from it and does not wait on it, and the retries stay 2s, then 5s. An older server gives the bare `rate_limited`.

### Background check failures

Background check failures reach `onFailure("heartbeat_failed", ex)`, where `ex` is an `AuthForgeException`:

- `ex.Code`: the server's error code from the response body, whatever the HTTP status, or an SDK code: `network_error`, `timeout`, `http_error_<status>` (non-JSON error body), `invalid_json_response`, `unexpected_response`, `signature_mismatch`, `nonce_mismatch`, .... For server codes `ex.Message` equals the code, except that a `rate_limited` message can add the explanation described above, an `app_secret_required` message adds what to change (see [Without the app secret](#without-the-app-secret)) and a `kill_switch` message adds the text you wrote, which is also in `ex.KillSwitchMessage`; network failures keep the `url_error: ...` message.
- `ex.IsTransient` / `ex.IsFatal`: the classification. `AuthForgeClient.IsTransientError(code)` is the same check, and `AuthForgeClient.DefinitiveErrorCodes` lists the fatal codes.

| Kind | Codes | What the SDK does |
|---|---|---|
| Fatal | `revoked`, `expired`, `hwid_mismatch` (the HWID is no longer bound, for example after an HWID reset), `blocked` (HWID/IP blacklisted or not whitelisted), `session_expired` (with `AutoRenew` only once a renewal could not be made; without it also the grace period ending), `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required` (the app requires its app secret and the client has none), `signature_mismatch`, `kill_switch` and `signed_out` (see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)) | Clears the stored session (as `Logout()` does) and stops background checks **before** calling `onFailure`, so `IsAuthenticated()` is `false`. `onFailure` may call `Login()` again. |
| Transient | Everything else: `network_error`, `timeout`, `rate_limited`, `system_error`, `server_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `http_error_<status>`, `unexpected_response`, unknown codes | Keeps the session and checks in again on the next `heartbeatInterval`. Once the session's lifetime is over, a transient failure renews the session (`AutoRenew`) and becomes a fatal `session_expired` only when that renewal fails too. |

`DefinitiveErrorCodes` also contains the [self-serve offline activation](#self-serve-offline-activation) codes (`offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, `offline_file_rejected`). Only `ActivateOffline()` produces them, never a check-in.

`DefinitiveErrorCodes` also contains `hwid_override_required`, a code of the SDK itself: this machine has no usable device ID and the client has no `hwidOverride` (see [Hardware ID](#hardware-id)). No request is sent, so the server never answers it and a check-in never reports it.

`unexpected_response` means a failed check-in body was not a well-formed AuthForge verdict (`{"status":"failed","error":"<code>"}`), for example a proxy or captive portal answering instead of AuthForge; the message includes the raw `status` and `error` values.

Without a callback, a transient failure prints `AuthForge: background check failed (<code>); retrying next interval` to stderr and check-ins continue; a fatal one, including the `session_expired` a transient failure becomes once the session's lifetime is over, ends the session and prints `AuthForge: session ended (<code>)` (with `ExitOnFailure = true`: `Environment.Exit(1)`, as in 2.0.1). Network failures are reported once, as `login_failed` (from `Login()`) or `heartbeat_failed` with code `network_error` or `timeout`, not as a separate `network_error` reason.

To tolerate short outages but shut down on a definitive answer, have the callback signal your main thread and let the main thread save and exit:

```csharp
using var licenseLost = new CancellationTokenSource();

var client = new AuthForgeClient(
    appId: "YOUR_APP_ID",
    appSecret: "YOUR_APP_SECRET",
    publicKey: "YOUR_PUBLIC_KEY",
    onlineHeartbeat: true,
    ttlSeconds: 3600, // retry window for transient check-in failures
    onFailure: (reason, ex) =>
    {
        if (ex is AuthForgeException { IsTransient: true } transient)
        {
            // Connectivity problem or AuthForge overloaded: keep running. The SDK
            // checks in again every heartbeatInterval, renews the session once its
            // lifetime is over, and reports session_expired (fatal) only if it cannot.
            Console.Error.WriteLine($"AuthForge check-in failed ({transient.Code}), retrying");
            return;
        }
        Console.Error.WriteLine($"License check failed: {reason} ({(ex as AuthForgeException)?.Code ?? ex?.Message})");
        // This can run on the heartbeat thread: signal the main thread instead of exiting here.
        licenseLost.Cancel();
    }
);

if (!client.Login(licenseKey))
{
    return 1;
}

while (!licenseLost.IsCancellationRequested)
{
    DoOneUnitOfWork(licenseLost.Token); // keep units short, or pass the token to async work
}

SaveUserWork();
client.Logout();
return 1;
```

In a WinForms or WPF app, marshal to the UI thread instead (`form.BeginInvoke(...)` or `Dispatcher.InvokeAsync(...)`) and close the main window normally. Calling `Environment.Exit(1)` inside `onFailure` is a last resort: `finally` blocks on other threads do not run and unsaved state is lost, so save the user's work first.

**Thread safety**: `onFailure` for `heartbeat_failed` runs on the background thread with no SDK lock held. Calling `Logout()`, `IsAuthenticated()` or `Login()` from it is safe; `Logout()` signals the thread to stop and never waits for it. A check-in response that arrives after `Logout()` or a new `Login()` is discarded, so it cannot restore the old session.

## Self-ban (tamper response)

Use `SelfBan(...)` when anti-tamper checks trigger:

```csharp
// Post-session (authenticated): defaults to revoke + HWID blacklist.
client.SelfBan();

// Pre-session: pass licenseKey, SDK automatically disables revokeLicense.
client.SelfBan(licenseKey: "AF-XXXX-XXXX-XXXX");

// Custom flags:
client.SelfBan(
    blacklistHwid: true,
    blacklistIp: true,
    revokeLicense: false
);
```

`blacklistIp` defaults to `false`, as on the server: one IP address is often a whole office, school or carrier NAT, so blocking it can lock out other customers. Pass `blacklistIp: true` to block it too.

`SelfBan(...)` auto-selects request mode:
- Uses post-session mode when a session token is available (`sessionToken` argument or current SDK session).
- Falls back to pre-session mode with `licenseKey` + nonce (and the app secret when the client has one).
- In pre-session mode, revoke is forced off client-side to avoid unsafe key revocations.
- Not available after `LoginFromFile()`: offline sessions have no server session, so `SelfBan()` with no explicit `licenseKey` / `sessionToken` throws `ArgumentException("offline_session")` without contacting the server.
- Failures throw: a server rejection as `ArgumentException(<server error code>)`, a network failure as `AuthForgeException` (`network_error` / `timeout`). `SelfBan()` never calls `onFailure` or `Environment.Exit`, even without a callback.

## How It Works

1. **Activate**: `Login` uses `hwidOverride` if provided; otherwise it derives the HWID from the OS machine id (see [Hardware ID](#hardware-id)). It then generates a random nonce and sends everything to the AuthForge API. The server validates the license key, binds the HWID, deducts a credit, and returns a signed payload. The SDK verifies the Ed25519 signature and nonce to prevent replay attacks, and checks that the signed `hwid` and `licenseKey` are the ones it sent. Every request carries an `X-AuthForge-SDK: authforge-csharp/<version>` header identifying the SDK version.

2. **Background thread**: a background thread wakes at the configured interval. With online check-ins enabled it sends a fresh nonce to `/auth/heartbeat` and verifies the response. Otherwise it re-verifies the stored signature without network calls, and with `AutoRenew` refreshes the session near its end and renews it once it is over (`/auth/renew`).

3. **Crypto**: `/validate`, `/heartbeat` and `/renew` responses are signed by AuthForge with your app's Ed25519 private key. The SDK verifies every signed `payload` using your configured `publicKey` and rejects tampered responses.

## Hardware ID

The HWID (v2, since 2.0) is

`SHA256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex,

where `machineId` is the operating system's own machine id, trimmed and lowercased:

| OS | Source |
| -- | ------ |
| macOS | `IOPlatformUUID` (`/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`, 2 s, tried once more with 5 s) |
| Linux | `/etc/machine-id`, then `/var/lib/dbus/machine-id` |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view, read with `RegGetValueW`; no child process) |

These ids survive network changes, renames, disk usage and USB devices. Including the app id means two different apps on the same machine get unrelated HWIDs. Every AuthForge SDK computes the same value for the same app id and machine; `hwid_vectors.json` pins this.

**When the OS id cannot be read.** A client that could not read it at construction decides nothing then. The first call that needs the HWID (`Login()`, `ValidateLicense()`, `GetHwid()`, `HwidSource`, `CreateActivationRequest()`, `VerifyLicenseFile()`, `LoginFromFile()`, `ActivateOffline()`, `SelfBan()`) reads it once more (on macOS one more run of `ioreg` with 5 s) and uses the OS id when that read works: a slow start at logon no longer gives a computer a second HWID. Only when that read fails too does the SDK fall back to `legacy:<the pre-2.0 fingerprint of MAC, CPU and disk serial>` as the machine id. It then writes `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID` to stderr once, and `HwidSource` is `legacy`. The line is written by the call that decided, after the HWID is stored, so a stderr writer of your own may ask the client for its HWID. Once decided, the HWID stays the same for the life of the client. That fingerprint changes with network adapters and disks, so a device on it can lose its seat; prefer `hwidOverride` with an identifier you control where the OS id is missing. On macOS its disk part is the UUID of the data volume (the volume mounted at `/System/Volumes/Data` in the report of `/usr/sbin/system_profiler SPStorageDataType`, or the root volume where there is none). Until 3.2.0 it was the start of that report, which holds the free disk space, so a Mac on the fallback had a new HWID on nearly every start; with 3.3.0 such a Mac gets one new HWID and then keeps it.

**How long the first call can block.** Not at all when the OS id was read at construction. Otherwise the second read takes no time on Windows (a registry call) and on Linux (a file) and up to 5 s on macOS (`ioreg`); only when it fails too does the fingerprint's disk command run, for up to 2 s on Windows (`wmic`) and up to 10 s on Linux (`lsblk`) and on macOS (the storage report).

**Upgrading from 3.2.0: one kind of computer changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0: it changes HWID once. On a license with a free seat it takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. A machine on which the machine id cannot be read at the first use either keeps its HWID, with three exceptions: a Mac on the fallback (one new HWID, see above), a Linux machine on which `lsblk` always took more than 2 s and answers within 10 s (one new HWID: `lsblk` has 10 s from 3.3.0, so the fingerprint now holds the disk serial, and with 2 s that machine would be refused), and the machines that are refused (below).

**A machine without a usable device ID: `hwid_override_required`.** When the OS id cannot be read, and the SDK reads no network address it can use and no disk serial, all that is left of the fallback fingerprint is the processor count and the architecture: the same HWID on every such machine. Every such machine with the same number of cores used to send one HWID and so shared one seat. The SDK no longer sends that HWID. `HwidSource` is `unavailable`, `GetHwid()` is empty, one line on stderr says why, and no request is sent:

| Call | On such a machine |
|---|---|
| `Login()` | Returns `false`; `LastFailure.Code` is `hwid_override_required`, and `onFailure("login_failed", ex)` gets an `AuthForgeException` with that code |
| `ValidateLicense()` | `Valid` is `false`, `ErrorCode` is `hwid_override_required` |
| `ActivateOffline()`, `SelfBan()`, `CreateActivationRequest()` | Throw an `AuthForgeException` with the code `hwid_override_required` |
| `VerifyLicenseFile()` | A file for any device verifies as before; a file bound to devices is `hwid_mismatch` |
| `LoginFromFile()` | A file for any device logs in as before; a file bound to devices fails with `offline_login_failed` and the code `hwid_override_required` |

**Who is refused.** On Linux, treat every machine or container whose machine id cannot be read as affected, and set `hwidOverride`:

- A network address does not count there. The SDK takes the first interface .NET lists, which on Linux is the loopback with an address of zeros.
- A disk serial counts only where the SDK reads one: `lsblk` is installed and prints a serial, and .NET's description of the system contains "linux" (tested with .NET 8 on December 22, 2026: the description is the distribution's name there, which holds the word in Microsoft's Debian-based .NET image and does not on Ubuntu).

That includes an ordinary app in a container from Microsoft's .NET image with a normal network. On Windows a machine with a network adapter is not refused, also where `wmic` is missing. A machine whose OS id can be read is never refused. Containers on one Linux host that see the host's disk serial and have no machine id share one HWID (one host counts as one machine); `hwidOverride` is the way to tell them apart.

**What to do.** Pass `hwidOverride` with an identifier you control for each instance (a container or pod name you assign, a customer or seat id), or give the machine an id (do not bake one into an image). The override is a new HWID. The seat stays with the old fallback HWID, so on a license with no free seat the first start with the override is refused with `hwid_mismatch`: reset the license's HWIDs when you roll the override out. Instances that shared one fallback HWID each take a seat of their own from then on, so give the license as many seats as it has instances.

The code is definitive (`IsFatal`): a retry cannot help. One case is not final. When the refusal would rest only on a disk command that did not answer in time (`lsblk`, `wmic` or the macOS storage report), nothing is decided: that call fails with `hwid_override_required`, its message says that the command did not answer in time, `GetHwid()` is empty and `HwidSource` is `unavailable` for that call, and the next call that needs the HWID reads again. While this goes on, every call that needs the HWID can wait for the disk command again (up to 10 s on Linux and macOS, 2 s on Windows). Calls that arrive while one call is reading wait for it and take its answer: they start no command of their own. `VerifyLicenseFile()` reports a file bound to devices as `hwid_mismatch` in this state, and the next call may accept the same file.

**What the SDK reports about the HWID.** `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` send, next to the HWID, where it came from: `hwidSource` (`machine-id`, `legacy` or `override`), and with it `hwidRead` (`first`, `retry` or `late`: which read gave the OS id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list such as `timeout` or `no-file`, and whether the fingerprint has a network address: `found` or `none`). No text, path or address is sent. AuthForge records these words in the app's auth log, where the dashboard shows a device on a fallback ID, and decides nothing from them. A check-in and `SelfBan()` do not send them.

### Cloned machines and images

A Windows image that was not generalized with sysprep, or a Linux image or container with a baked-in `/etc/machine-id`, gives every clone the same machine id and so the same HWID: the clones share one seat, and the server cannot tell them apart (check-ins do not detect two copies on one device ID). Regenerate the id per clone (`sysprep /generalize` on Windows; on Linux remove `/etc/machine-id` and run `systemd-machine-id-setup` on first boot; do not bake a machine id into container images or mount the host's), or pass a per-instance `hwidOverride`.

For non-device identities (for example Telegram users), pass `hwidOverride` such as `tg:<user_id>`.

## Test Vectors

The `test_vectors.json` file is shared across all SDKs and validates cross-language Ed25519 verification behavior. `offline_license_vectors.json` (generated from a fixed test seed in the Node SDK repo) is the cross-SDK conformance suite for `.authforge` offline license files: good files plus the `bad_signature`, wrong key, `wrong_app`, `expired`, `hwid_mismatch`, `unsupported_version` and `bad_armor` rejects. `self_serve_activation_vectors.json` is the cross-SDK conformance suite for `ActivateOffline()`: mocked `/auth/offline/activate` responses with the expected outcome, written file, error code and classification. `hwid_vectors.json` (generated by `authforge-node/generate_hwid_vectors.mjs`) is the cross-SDK conformance suite for HWID v2: the derivation, machine id normalization, and the `ioreg` / `reg.exe` output parsers (the SDK reads the registry directly; the `reg.exe` parser stays for the shared vectors). `session_scenario_vectors.json` (generated by `authforge-node/generate_session_scenario_vectors.mjs`) holds the cross-SDK session scenarios: login, background checks, lost responses, the clocks, renewal and the signed refusals of the kill switch and of sign out everywhere, which `SessionScenarioTests` runs against a local socket server. `signed_failure_vectors.json` (from the AuthForge server's tests, copied unmodified into every SDK) holds signed refusals and the changed, replayed and unsigned answers that must not be taken for one. `app_messages_vectors.json` (from the AuthForge server's tests, copied unmodified into every SDK) holds signed answers and an offline file with messages and versions, and how versions compare.

## Requirements

- **Targets**: `netstandard2.0`, for .NET Framework 4.6.2 and later and for Unity, and `net6.0`, for .NET 6 and later. On `netstandard2.0` the package also brings `System.Text.Json` and `System.Text.Encodings.Web`.
- **NuGet dependency**: `BouncyCastle.Cryptography`.
- **Trimming and NativeAOT are not supported**: the SDK serializes and parses JSON with reflection-based `System.Text.Json`, which trimming can break. Publish without `PublishTrimmed` and `PublishAot`.
- **Tests** run on net6.0 (`dotnet test AuthForge.Tests`, which rolls forward to a newer installed runtime). CI runs them on Linux, Windows and macOS and also builds the `netstandard2.0` target; the suite itself does not run under .NET Framework.

## License

MIT
