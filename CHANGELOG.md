# Changelog

## Unreleased

### Changed: check this when upgrading

- **A machine without a usable device ID no longer sends a shared HWID: `hwid_override_required`.** When the OS machine id cannot be read, the SDK falls back to a fingerprint of a network address, the processor count and architecture, and a disk serial. Where the SDK reads no network address it can use and no disk serial, only the processor count and architecture were left: every such machine with the same number of cores sent the same HWID. All of them shared one seat, a license with one seat let every one of them in, and a reset or a blacklist entry for that HWID hit all of them. From this release the SDK does not use such a fingerprint. On such a machine `HwidSource` is `unavailable`, `GetHwid()` is empty, one line on stderr says why, and no request is sent: `Login()` returns `false` with `LastFailure.Code` `hwid_override_required`, `ValidateLicense()` returns that code, `ActivateOffline()`, `SelfBan()` and `CreateActivationRequest()` throw an `AuthForgeException` with it, and `LoginFromFile()` refuses a file bound to devices with it (a file for any device works as before, and `VerifyLicenseFile()` reports a bound file as `hwid_mismatch`). The code is definitive and is in `DefinitiveErrorCodes`. One case is not final: when the refusal would rest only on a disk command that did not answer in time, that call fails with the code, its message says so, and the next call that needs the HWID reads again.
- **Who is refused.** On Linux, treat every machine or container whose machine id cannot be read as affected, and set `hwidOverride`. The SDK takes the first interface .NET lists, which on Linux is the loopback with an address of zeros, so a network address does not count there. A disk serial counts only where the SDK reads one: `lsblk` is installed and prints a serial, and .NET's description of the system contains "linux" (tested with .NET 8 on December 22, 2026: the description is the distribution's name there, which holds the word in Microsoft's Debian-based .NET image and does not on Ubuntu). That includes an ordinary app in a container from Microsoft's .NET image with a normal network. On Windows a machine with a network adapter is not refused, also where `wmic` is missing. A machine whose OS machine id can be read is not refused.
- **What to do.** Such an app worked before, on the shared HWID, also with a license for unlimited devices, and stops with 3.3.0. Pass `hwidOverride` with an identifier you assign to each instance, or give the machine an id of its own. The override is a new HWID. The seat stays with the old fallback HWID, so on a license with no free seat the first start with the override is refused with `hwid_mismatch`: reset the license's HWIDs when you roll the override out. Instances that shared one fallback HWID each take a seat of their own from then on, so give the license as many seats as it has instances.
- **A computer whose machine id is read at the first use changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0: it changes HWID once. On a license with a free seat it takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal. After that it stays on the machine id. In this SDK that is, for example, a Mac on which `ioreg` did not answer while the app started.

### Fixes

- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read at construction (on macOS `ioreg` did not answer in time, for example at logon), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing at construction in that case. The first call that needs the HWID (`Login()`, `ValidateLicense()`, `GetHwid()`, `HwidSource`, `CreateActivationRequest()`, `VerifyLicenseFile()`, `LoginFromFile()`, `ActivateOffline()`, `SelfBan()`) reads the machine id once more, on macOS with one run of `ioreg` with 5 s, and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not at construction: by the call that decided, after the HWID is stored, so a stderr writer that asks the client for its HWID gets the decided value. That first call can block: the second read takes no time on Windows (a registry call) and on Linux (a file) and up to 5 s on macOS (`ioreg`); only when it fails too does the fingerprint's disk command run, for up to 2 s on Windows (`wmic`) and up to 10 s on Linux (`lsblk`) and on macOS (the storage report). A client whose first read works behaves as before, and a client never sends two HWIDs.
- **A Mac on the fallback fingerprint keeps its HWID.** When the OS machine id cannot be read on macOS, the disk part of the fallback fingerprint was the first 256 characters of what `system_profiler SPStorageDataType` prints. Those characters hold the free space of the first volume in bytes, and which volume comes first depends on what is mounted, so the HWID of such a Mac was new on nearly every start: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat each time. From this release the disk part is the UUID of the data volume (the volume mounted at `/System/Volumes/Data`; the root volume where the report shows no data volume), in lower case, read by the mount point and the shape of the UUID, so the language of the report does not matter. The report has 10 s (2 s before): a report cut short by the deadline gave another HWID on that start. A Mac that is on the fallback gets one new HWID with 3.3.0 and keeps it from then on. A Mac whose `IOPlatformUUID` can be read never used the fingerprint and is not affected.
- `lsblk` has 10 s (2 s before), as in the C++ SDK: a run that took longer gave the fingerprint without the serial, and so another HWID, on that start. A machine on the fallback on which `lsblk` always took longer than 2 s and answers within 10 s gets the fingerprint with its serial, and so a new HWID, once.
- On Windows and Linux the legacy fingerprint itself is unchanged: a machine on which the machine id cannot be read at the first use either keeps its HWID, unless it is one of the refused machines above. Containers on one Linux host that see the host's disk serial and have no machine id share one HWID, as before (one host counts as one machine); `hwidOverride` is the way to tell them apart.

### Added

- **The SDK reports where the HWID came from.** `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `SelfBan()` do not send them. An older AuthForge backend ignores the fields.
- `HwidSource` can be `unavailable` (see above).
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`.

## 3.2.0

### Added

- **`AppVersion`**: a new property for the version of your own app, for example `2.4.1`. Set it before `Login()`. It is sent as `appVersion` with `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `OnMessage` receives each message you write to your users in the dashboard, and `GetAppMessages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `MessageStatePath` names another file, and `MessageStatePath = ""` writes none.
- **The minimum version**: `GetMinAppVersion()` and `GetLatestAppVersion()` return the versions you set in the dashboard, and `IsUpdateRequired()` and `IsUpdateAvailable()` compare them with `AppVersion`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `Login()`, `ValidateLicense()`, a renewal, a check-in and `ActivateOffline()` fail with the new code `kill_switch`, and the new `AuthForgeException.KillSwitchMessage` holds the text you wrote for your users. "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out`; a new `Login()` works. Both codes are definitive (`IsFatal`) and are in `DefinitiveErrorCodes`. They are reported as an `AuthForgeException` everywhere, also by a failed `Login()`. The SDK still never ends your process for a failure unless `ExitOnFailure` asks for it. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. A failed answer that carries a signed part (`payload` or `signature`) which does not pass the check is `unexpected_response` whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. The server sends a signed part only with the two signed refusals, so an app sees this only when an answer was changed on the way or the client cannot verify it, for example a build that does not hold the public key the server signs with. `SelfBan()`, whose answers the server does not sign, does not pass the two codes on: an answer that carries one throws the `ArgumentException` it always threw, with the message `unexpected_response: <code> without a signed refusal`.
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **`ValidateLicense()` returns the documented code on a network failure.** When the request got no complete answer from the server, `ValidateLicenseResult.ErrorCode` is now `network_error`, or `timeout` when the time ran out. Until now it held the exception's message (`url_error: <what the connection reported>`), so an app that compared the code with `network_error` or `timeout` never matched. The text is still in `Error.Message`. **Check this when upgrading** if your app looks for `url_error` in `ErrorCode`: compare with `network_error` and `timeout`, or read `Error.Message`. `Login()`, check-ins, renewals, `ActivateOffline()` and `SelfBan()` already reported these codes and are unchanged.
- `ErrorCode` is never a sentence: a failure without a code of its own is `unknown_error`, as `LastFailure.Code` is after `Login()`. Every other code is the same as before.
- **A refusal that the server signed is never a session.** A refusal such as the kill switch's says `"status":"failed"` inside its signed payload. `Login()`, `ValidateLicense()`, a renewal and a check-in now refuse such a payload with `unexpected_response` when the unsigned `status` beside it says success: that one can be changed on the way. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. Such an answer was already refused, with `missing_sessionToken`, because it holds no session token; the refusal no longer rests on that. `unexpected_response` is a transient code, so a check-in or a renewal that gets such an answer keeps the session it has.

## 3.1.0

### Added

- `GetUpdatesUntil()`: the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `null` when the license has none. `ValidateLicense()` returns it as `UpdatesUntil` on a successful result, and `VerifyLicenseFile()` and `GetOfflineLicense()` report it as `OfflineLicense.UpdatesUntil` for an offline file. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client created without an app secret (`appSecret` `null` or `""`) now makes its online calls and sends no `appSecret` field: `Login()`, `ValidateLicense()`, a renewal, `SelfBan()` before a session and `ActivateOffline()`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now these calls threw an `ArgumentException` (`app_secret is required for online APIs; omit it only when using LoginFromFile`) before any request; code that relied on that exception for a missing secret now gets the server's answer instead. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. No constructor changes: `appSecret` is still the second argument, and `null` or `""` means none. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code (in `DefinitiveErrorCodes` and the known-code list): the app requires its app secret and the client sent none. It is not retried and ends a session when a renewal gets it. Its message says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code itself (`AuthForgeException.Code`, `LastFailure.Code`, `ValidateLicenseResult.ErrorCode`) is exactly `app_secret_required`; the `ArgumentException` that `Login()` reports and `SelfBan()` throws has a message that starts with the code.
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Package

- The NuGet package includes `AGENTS.md`, the reference for AI coding agents, at its root next to the README.

### Fixes

- **A `rate_limited` failure says which limit was hit and when its window ends.** When the server explains a `rate_limited` answer (`limit`, `limitPerMinute` and `retryAfter` in the body, from `/auth/validate`, `/auth/renew`, `/auth/heartbeat`, `/auth/offline/activate` and `/auth/selfban`), the failure's message is, for example, `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. It is the message of the exception `Login()` reports as `login_failed`, of `ValidateLicenseResult.Error`, of a check-in's or renewal's `heartbeat_failed` exception, and of the exceptions `ActivateOffline()` and `SelfBan()` throw. The code is unchanged: `AuthForgeException.Code`, `LastFailure.Code` and `ValidateLicenseResult.ErrorCode` are still exactly `rate_limited`, the failure is still transient, and the stderr warning still prints the code. Code that compared the message of the `ArgumentException` from `Login()` or `SelfBan()` with `"rate_limited"` must compare the code, or the part of the message before the first `:`. The text comes from the server's unsigned answer and is for display only: the SDK builds it from its own sentences and two checked numbers, copies no text from the server, decides nothing from it and waits on nothing because of it; the retries are still after 2s, then 5s. An older server, or an answer without usable fields, gives the bare `rate_limited` as before.

## 3.0.1

### Package

- The package description, tags and README tagline describe the SDK as software licensing with license keys, HWID locking and Ed25519-verified responses, instead of license key authentication.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-csharp/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

### Behaviour changes

- **The SDK no longer exits the process by default.** Without an `onFailure` callback, a failed `Login()` returns `false` and writes nothing, and a background check that ends the session makes `IsAuthenticated()` false and writes `AuthForge: session ended (<code>)` to stderr. Up to 2.0.1 both called `Environment.Exit(1)`. An `onFailure` that throws is now ignored (2.0.1 exited). `ExitOnFailure = true` restores 2.0.1 exactly. Apps that relied on the exit must check `Login()`'s result and `IsAuthenticated()`, or set `ExitOnFailure`.
- **Sessions renew themselves (`AutoRenew`, on by default).** In the default mode the SDK now sends one check-in (`/auth/heartbeat`, billed as a check-in: 10 = 1 credit) when a fifth of the session is left, or two `heartbeatInterval`s if that is more, and renews a session that has lapsed with `POST /auth/renew` (1 credit, like a login; it never takes a seat). With online check-ins, a check-in answered `session_expired` (a token past its end, or signed with a rotated secret), or a transient failure once the session's lifetime is over, renews instead of ending the session. A renewal replaces the session and both variable maps. `AutoRenew = false` keeps 2.0.1's behaviour: no request after login in the default mode, and the session ends with its TTL. Needs the `/auth/renew` route on the server; against a server without it, a session ends at the end of its lifetime as before.
- **`SelfBan()` no longer blocks the IP address by default.** `blacklistIp` defaults to `false`, as on the server; pass `blacklistIp: true` to block it. One address is often a whole office, school or carrier NAT.
- **A plain `http://` `apiBaseUrl` is refused** at construction (`ArgumentException`) unless the host is `127.0.0.1`, `::1` or `localhost`: the app secret and license key travel in request bodies.
- **A session's lifetime is judged on the wall and the monotonic clock.** The lifetime is the signed expiry (the license's expiry, if earlier) minus the signed issue time, counted from receipt on both clocks, whichever has moved further: a clock that is off by a constant no longer shortens a session, and setting the clock back no longer stretches one. `IsAuthenticated()` is false once an online session's lifetime is over, or an offline file's `expiresAt` has passed, without waiting for the next background check. A signed response with no lifetime left is refused as `session_expired` (also in `ValidateLicense()`'s `ErrorCode`).

### Added

- `LastFailure`: the last failure reported (`AuthForgeFailure` with `Reason`, `Code` and `Exception`), recorded before `onFailure` runs, with or without a callback. A successful `Login()`, `LoginFromFile()` or `ActivateOffline()` clears it; `Logout()` does not.
- `HwidSource`: `machine-id`, `legacy` or `override`. When the OS machine id cannot be read, the client writes `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID` once at construction.
- A `heartbeatInterval` of half the session TTL or more writes `AuthForge: heartbeatInterval <n>s is at least half the session TTL <ttl>s; sessions may lapse between background checks` at construction.
- Tests run the shared cross-SDK session scenarios (`session_scenario_vectors.json`) against a local socket server, and check the HWID against the registry on Windows and `/etc/machine-id` on Linux. CI runs on Linux, Windows and macOS, builds the `netstandard2.0` target on its own and fails on a known vulnerable package.

### Fixes

- **The retry after a lost response sends a fresh nonce.** The single retry when no HTTP response arrived resent the nonce of the lost attempt, which the server refuses as `replay_detected` when it had recorded it; every attempt now carries a new nonce, and the response is checked against the nonce of the attempt that produced it.
- **Check-in responses must be signed for this device and license.** A check-in response whose signed `hwid` or `licenseKey` differs from the session's is refused as `signature_mismatch`, as login responses already were.
- **Windows reads `MachineGuid` without starting `reg.exe`.** The SDK calls `RegGetValueW` (advapi32) on the 64-bit registry view instead of running `reg.exe` found through `%SystemRoot%`, which a launcher could point elsewhere. The HWID value is unchanged.
- On macOS, a failed or slow `ioreg` is tried once more with a 5 s deadline before the legacy fallback.

### Docs

- The README states the targets (`netstandard2.0` for .NET Framework 4.6.2+ and Unity, `net6.0`), that trimming and NativeAOT are not supported, and that the tests run on net6.0; it no longer says online check-ins detect concurrent use (they pick up a revocation, an expiry or a device reset, not two copies on one device ID), and it explains cloned machines and images.

## 2.0.1

### Fixes

- **App and license variables no longer disappear after the first online check-in.** With `onlineHeartbeat: true`, `GetAppVariables()` and `GetLicenseVariables()` returned `null` from the first successful check-in (15 minutes after `Login()` by default) until the next `Login()`. The check-in response carries no variables and the SDK replaced the stored ones with nothing, so an app that reads a plan, tier or feature flag from a variable silently dropped the user to its default. Affected: apps that enable online check-ins and read variables through the client. The default grace period mode and offline sessions were not affected. Variables from `Login()` are now kept across check-ins; a new `Login()` still replaces them, and clears them when the server sends none. `GetSessionData()` is unchanged: after a check-in it holds the check-in payload, so read variables through `GetAppVariables()` / `GetLicenseVariables()`.
- **A signed response is only accepted for the device and license that asked for it.** `Login()` and `ValidateLicense()` checked the Ed25519 signature and the nonce, but not that the response was issued for this client's HWID and license key. A response the server had signed for one license and device could therefore be passed to other machines by a proxy sitting between the app and AuthForge, letting one purchased license unlock many machines. The SDK now compares the signed `hwid` and `licenseKey` with the values it sent (including `hwidOverride`) and refuses a response for a different device or license as `signature_mismatch`, exactly as it reports a bad signature: `Login()` returns `false` after `onFailure("login_failed", ex)` with `ex.Message == "signature_mismatch"`, and `ValidateLicense()` returns `ErrorCode == "signature_mismatch"`; `ex.InnerException.Message` says the response was for a different device or license. Affected: every app using online activation. Genuine users see no change: the server echoes both values exactly as sent, and responses without these fields are accepted as before.

### Added

- Every request to the AuthForge API carries `X-AuthForge-SDK: authforge-csharp/<version>`, so AuthForge can tell which SDK versions are in use. Request bodies are unchanged.

## 2.0.0

### Breaking

- **HWID v2: the HWID is derived from the OS machine id.** `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex, where `machineId` is the trimmed, lowercased OS id: macOS `IOPlatformUUID` (from `/usr/sbin/ioreg`), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit view, via `reg.exe /reg:64`). The previous MAC + CPU + disk serial fingerprint changed whenever the first network interface changed (macOS rotates private Wi-Fi addresses per network); it is kept only as a fallback, as `legacy:<old fingerprint>`, when no valid OS id can be read.
- **Every bound HWID changes once on upgrade.** Online, a device rebinds into a free HWID slot, or the license needs an HWID reset. Offline `.authforge` files bound to a pre-2.0 HWID fail with `hwid_mismatch` and must be re-issued (collect the new HWID with `CreateActivationRequest()`).
- HWIDs are now identical across all AuthForge SDKs for the same app id and machine, and different between apps on the same machine. Containers without a unique `/etc/machine-id` should pass `hwidOverride`.
- `hwidOverride` behaves as before.
- **`Login()` fires `onFailure` once on a network failure.** When `/auth/validate` is still unreachable after the network retry, `Login()` now calls `onFailure("login_failed", ex)` once, where `ex` is an `AuthForgeException` with `Code` `network_error` or `timeout`, and returns `false`. Previously it called `onFailure("network_error", ex)` and then `onFailure("login_failed", ex)`. Without an `onFailure` callback the process now exits on `login_failed` instead of `network_error`. This matches check-ins (1.4.0) and the C++ SDK. Callers that reacted to the `network_error` reason should check `reason == "login_failed"` and `ex.Code` instead.
- **`SelfBan()` reports a network failure once, by throwing.** When `/auth/selfban` is still unreachable after the network retry, `SelfBan()` throws an `AuthForgeException` with `Code` `network_error` or `timeout` and nothing else. Previously it also called `onFailure("network_error", ex)` first, or `Environment.Exit(1)` without a callback, so an anti-tamper self-ban during an outage could kill the process. `SelfBan()` now never calls `onFailure` or `Environment.Exit`, matching `ActivateOffline()`; server rejections still throw `ArgumentException` as before. With this, `network_error` is no longer passed to `onFailure` as a reason by any API.

### Added

- Tests against the shared cross-SDK conformance vectors `hwid_vectors.json` (derivation, normalization, `ioreg` and `reg.exe` parsers), plus a live check on macOS.

### Fixes

- The NuGet package description showed a mangled em dash (`â€”`).

## 1.5.0

### Features

- **Self-serve offline activation: `ActivateOffline(string licenseKey, string? path = null)`.** One online call to `POST /auth/offline/activate` turns a license key into a lifetime, HWID-bound `.authforge` file. The SDK verifies the file locally (signature against the configured public key(s), app id, this machine's HWID) before writing anything, writes it byte-for-byte and atomically to `path` (temp file + rename, parent directories created) when `path` is set, and starts an offline session exactly as `LoginFromFile()` does (no background thread). Later launches use `LoginFromFile(path)` with no network.
  - Needs the App Secret (it is an online call); without it, throws the same `ArgumentException` as `Login()` before any request. Air-gapped offline files still ship with no App Secret.
  - Uses the same HWID, nonce generator, base URL, timeout and retry policy as `Login()`.
  - Failures throw `AuthForgeException`. It never calls `onFailure` or `Environment.Exit`, never writes a file that failed verification, never modifies an existing file at `path` on failure, and does not authenticate the client (an existing session is left as it was).
  - Billing: 1 new offline activation = 2 credits, charged to the app owner; re-activating the same machine is free and returns the identical file.
- New fatal codes (in `DefinitiveErrorCodes` and the known-code list): `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` (server) and `offline_file_rejected` (SDK: the returned file failed local verification; the verifier's reason, e.g. `bad_signature`, is in the message). New transient SDK code `file_write_failed` (the file could not be saved; activating again is free). A success response without `file` is `unexpected_response`.
- New source file `AuthForgeClient.OfflineActivation.cs` (add it if you vendor the sources).
- Tests against the shared `self_serve_activation_vectors.json`.

## 1.4.1

### Fixes

- **No more exit on transient failures without a callback.** Without `onFailure`, a transient background check failure (network outage, timeout, `rate_limited`, `system_error`, `no_credits`, ...) no longer calls `Environment.Exit(1)`. The SDK writes one line to stderr, `AuthForge: background check failed (<code>); retrying next interval`, keeps the session and checks in again on the next interval. Previously a brief outage killed any app that enabled online check-ins without setting a callback.
- Unchanged: without a callback, definitive failures (including the `session_expired` a transient failure becomes once the session TTL has passed) and failed `Login` calls still call `Environment.Exit(1)`.

### Docs

- The README and `AGENTS.md` examples no longer call `Environment.Exit(1)` from `onFailure`. They cancel a `CancellationTokenSource` that the main loop watches, so it can save work and exit; `Environment.Exit` is kept as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- **New `AuthForgeException`** (`Code`, `IsTransient`, `IsFatal`) is the exception passed to `onFailure("heartbeat_failed", ex)`. For server codes `ex.Message` still equals the code. `AuthForgeClient.IsTransientError(code)` and `AuthForgeClient.DefinitiveErrorCodes` expose the same classification.
- **Classification**: only `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app` and `signature_mismatch` are definitive. Everything else is transient, including `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `rate_limited`, `http_error_N`, network errors, timeouts and unknown codes.
- **Transient heartbeat failures keep checking in.** Previously the background thread stopped after any failure. A transient failure after the session TTL has passed is reported as a definitive `session_expired`.
- **Definitive heartbeat failures clear the session** (as `Logout()` does) before `onFailure` runs, so `IsAuthenticated()` is `false` inside and after the callback. Previously it stayed `true`.
- **`unexpected_response`** (transient): a failed check-in body that is not `{"status":"failed","error":"<code>"}` is no longer treated as a verdict.
- **Retry change (also affects `Login` / `ValidateLicense`)**: only `rate_limited`, or HTTP 429 with no error code, is retried (after 2s, then 5s). HTTP 429 with `no_credits`, `app_burn_cap_reached` or `demo_quota_exceeded` now fails immediately.
- **Heartbeat network failures fire `onFailure` once**, as `heartbeat_failed` with code `network_error` or `timeout`, instead of also firing `onFailure("network_error")`. `Login()` still fires both `network_error` and `login_failed`; that change is deferred to the next major (see `NEXT_MAJOR.md`).
- **Unknown server codes are passed through** (lowercase snake_case) instead of becoming `unknown_error`. This affects `ValidateLicenseResult.ErrorCode`.
- **Network and HTTP errors are `AuthForgeException`** (`network_error`, `timeout`, `http_error_N`) instead of `InvalidOperationException`. Their `Message` is unchanged (`url_error: ...`, `http_error_N`).
- `Logout()` now stops the background thread promptly and is safe to call from `onFailure` on the heartbeat thread.
