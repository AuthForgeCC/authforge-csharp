# Changelog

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
