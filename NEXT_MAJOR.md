# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- `Login()`, `ValidateLicense()` and `SelfBan()` report a server rejection as an `ArgumentException` whose message carries the code (alone, or as `rate_limited: <explanation>` or `app_secret_required: <what to change>`), and `ValidateLicenseResult.ErrorCode` is the message of other failures (`url_error: ...`). Reporting every failure as an `AuthForgeException`, as check-ins and `ActivateOffline()` do, gives each one a `Code` that never depends on its message.
