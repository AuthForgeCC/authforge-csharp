using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace AuthForge.Tests;

/// <summary>
/// Tests against a fake API that signs its responses like the real one: the
/// validate payload echoes the request's <c>nonce</c>, <c>hwid</c> and
/// <c>licenseKey</c>; the heartbeat payload echoes only the nonce. Payloads are
/// signed with a test-only key, so the shared vector files are not involved.
/// </summary>
[Collection(TestNonceCollection.Name)]
public partial class SignedResponseTests
{
    private const string LicenseKey = "AF-TEST-1111-2222";
    private static readonly Ed25519PrivateKeyParameters SigningKey =
        new(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray(), 0);
    private static readonly string PublicKey = Convert.ToBase64String(SigningKey.GeneratePublicKey().GetEncoded());

    [Fact]
    public void Heartbeat_WithVariables_ReplacesOnlyTheOnesItSends()
    {
        using var api = new FakeApi(request => request.Path == "/auth/heartbeat"
            ? Signed(HeartbeatPayload(request, p => p["licenseVariables"] = new Dictionary<string, object?> { ["plan"] = "team" }))
            : Signed(ValidatePayload(request, WithVariables)));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Failures);
        Assert.Equal("team", harness.Client.GetLicenseVariables()!["plan"]!.ToString());
        Assert.Equal("pro", harness.Client.GetAppVariables()!["tier"]!.ToString());
    }

    [Fact]
    public void ValidateLicense_And_Login_Report_UpdatesUntil_When_The_Signed_Payload_Has_One_And_Only_Then()
    {
        object? validateWindow = null;
        var sendValidateWindow = false;
        object? checkInWindow = null;
        var sendCheckInWindow = false;
        using var api = new FakeApi(request => request.Path == "/auth/heartbeat"
            ? Signed(HeartbeatPayload(request, p => { if (sendCheckInWindow) p["updatesUntil"] = checkInWindow; }))
            : Signed(ValidatePayload(request, p => { if (sendValidateWindow) p["updatesUntil"] = validateWindow; })));
        using var harness = new Harness(api.BaseUrl);
        var client = harness.Client;

        // No window on the license.
        var plain = client.ValidateLicense(LicenseKey);
        Assert.True(plain.Valid);
        Assert.Null(plain.UpdatesUntil);

        sendValidateWindow = true;
        validateWindow = "2027-03-01T00:00:00.000Z";
        var withWindow = client.ValidateLicense(LicenseKey);
        Assert.True(withWindow.Valid);
        Assert.Equal("2027-03-01T00:00:00.000Z", withWindow.UpdatesUntil);
        // ValidateLicense starts no session, so the client itself reports nothing.
        Assert.Null(client.GetUpdatesUntil());

        // A window that ended long ago: the license validates and logs in as any other.
        validateWindow = "2020-01-01T00:00:00.000Z";
        var ended = client.ValidateLicense(LicenseKey);
        Assert.True(ended.Valid);
        Assert.Equal("2020-01-01T00:00:00.000Z", ended.UpdatesUntil);
        Assert.True(client.Login(LicenseKey));
        Assert.True(client.IsAuthenticated());
        Assert.Equal("2020-01-01T00:00:00.000Z", client.GetUpdatesUntil());

        // A check-in is the latest signed payload: its date replaces the login's.
        sendCheckInWindow = true;
        checkInWindow = "2028-03-01T00:00:00.000Z";
        Assert.True(client.HeartbeatTick());
        Assert.Equal("2028-03-01T00:00:00.000Z", client.GetUpdatesUntil());
        sendCheckInWindow = false;
        Assert.True(client.HeartbeatTick());
        Assert.Null(client.GetUpdatesUntil());
        Assert.True(client.IsAuthenticated());

        // Anything but a non-empty string is no window.
        foreach (var bad in new object?[] { "", null, 1803340800, new Dictionary<string, object?> { ["date"] = "2027-03-01" } })
        {
            validateWindow = bad;
            var result = client.ValidateLicense(LicenseKey);
            Assert.True(result.Valid);
            Assert.Null(result.UpdatesUntil);
            Assert.True(client.Login(LicenseKey));
            Assert.Null(client.GetUpdatesUntil());
        }
        Assert.Empty(harness.Failures);

        client.Logout();
        Assert.Null(client.GetUpdatesUntil());
    }

    [Fact]
    public void Login_WithoutVariables_ClearsTheOnesFromAnEarlierLogin()
    {
        var sendVariables = true;
        using var api = new FakeApi(request => Signed(ValidatePayload(request, sendVariables ? WithVariables : null)));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.NotNull(harness.Client.GetAppVariables());
        Assert.NotNull(harness.Client.GetLicenseVariables());

        sendVariables = false;
        Assert.True(harness.Client.Login(LicenseKey));

        Assert.Null(harness.Client.GetAppVariables());
        Assert.Null(harness.Client.GetLicenseVariables());
    }

    [Theory]
    [InlineData("test-hwid")]
    [InlineData("tg:123456789")]
    [InlineData(null)]
    public void Validate_AcceptsResponseForItsOwnHwidAndLicenseKey(string? hwidOverride)
    {
        using var api = new FakeApi(request => Signed(ValidatePayload(request)));
        // Without an override the HWID is derived from the OS machine id: a pretend one, so
        // that the test also runs on a machine that has none (a container).
        AuthForgeClient.MachineIdReaderForTests = _ => AuthForgeClient.MachineIdRead.Ok("3f2504e0-4f89-11d3-9a0c-0305e82c3301");
        Harness harness;
        try
        {
            harness = new Harness(api.BaseUrl, hwidOverride);
        }
        finally
        {
            AuthForgeClient.MachineIdReaderForTests = null;
        }
        using var disposeHarness = harness;

        Assert.True(harness.Client.ValidateLicense(LicenseKey).Valid);
        Assert.True(harness.Client.Login(LicenseKey));

        Assert.Empty(harness.Failures);
        Assert.True(harness.Client.IsAuthenticated());
        var session = harness.Client.GetSessionData()!;
        Assert.Equal(harness.Client.GetHwid(), session["hwid"]!.ToString());
        Assert.Equal(LicenseKey, session["licenseKey"]!.ToString());
        if (hwidOverride is not null)
        {
            Assert.Equal(hwidOverride, harness.Client.GetHwid());
        }
    }

    [Theory]
    [InlineData("hwid", "someone-elses-hwid")]
    [InlineData("hwid", "TEST-HWID")]
    [InlineData("hwid", "test-hwid ")]
    [InlineData("hwid", "")]
    [InlineData("licenseKey", "AF-OTHER-3333-4444")]
    [InlineData("licenseKey", "af-test-1111-2222")]
    public void Validate_RejectsResponseSignedForAnotherHwidOrLicenseKey(string field, string signedValue)
    {
        // Correctly signed, correct nonce: only the echoed field differs from the request.
        using var api = new FakeApi(request => Signed(ValidatePayload(request, p => p[field] = signedValue)));
        using var harness = new Harness(api.BaseUrl);

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal("signature_mismatch", result.ErrorCode);
        AssertBindingFailure(result.Error);

        Assert.False(harness.Client.Login(LicenseKey));
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        AssertBindingFailure(error);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.GetSessionKind());
        Assert.Null(harness.Client.GetSessionData());
        Assert.Empty(harness.Exits);
        Assert.Equal(2, api.Requests.Count);
    }

    [Fact]
    public void Validate_RejectedResponse_LeavesAnExistingSessionUntouched()
    {
        var relay = false;
        using var api = new FakeApi(request => Signed(ValidatePayload(request, p =>
        {
            if (relay)
            {
                p["hwid"] = "someone-elses-hwid";
            }
        })));
        using var harness = new Harness(api.BaseUrl);
        Assert.True(harness.Client.Login(LicenseKey));
        var tokenBefore = harness.Client.GetSessionData()!["sessionToken"]!.ToString();

        relay = true;
        Assert.False(harness.Client.Login(LicenseKey));

        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(tokenBefore, harness.Client.GetSessionData()!["sessionToken"]!.ToString());
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Validate_AcceptsPayloadWithoutHwidOrLicenseKey(bool dropHwid, bool dropLicenseKey)
    {
        using var api = new FakeApi(request => Signed(ValidatePayload(request, p =>
        {
            if (dropHwid)
            {
                p.Remove("hwid");
            }
            if (dropLicenseKey)
            {
                p.Remove("licenseKey");
            }
        })));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.ValidateLicense(LicenseKey).Valid);
        Assert.True(harness.Client.Login(LicenseKey));
        Assert.Empty(harness.Failures);
        Assert.True(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void Validate_IgnoresEchoFieldsThatAreNotStrings()
    {
        using var api = new FakeApi(request => Signed(ValidatePayload(request, p =>
        {
            p["hwid"] = null;
            p["licenseKey"] = 42;
        })));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void Heartbeat_WithoutHwidOrLicenseKey_IsAccepted()
    {
        using var api = new FakeApi(request => request.Path == "/auth/heartbeat"
            ? Signed(HeartbeatPayload(request))
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Failures);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal("session.heartbeat.token", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
    }

    [Theory]
    [InlineData("hwid")]
    [InlineData("licenseKey")]
    public void Heartbeat_ForAnotherDeviceOrLicense_IsSignatureMismatch(string field)
    {
        using var api = new FakeApi(request => request.Path == "/auth/heartbeat"
            ? Signed(HeartbeatPayload(request, p => p[field] = "someone-else"))
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.False(harness.Client.HeartbeatTick());

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        Assert.Equal("signature_mismatch", Assert.IsType<AuthForgeException>(error).Code);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void Heartbeat_SignedForThisSession_IsAccepted()
    {
        using var api = new FakeApi(request => request.Path == "/auth/heartbeat"
            ? Signed(HeartbeatPayload(request, p =>
            {
                p["hwid"] = request.Body["hwid"].GetString();
                p["licenseKey"] = LicenseKey;
            }))
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());
        Assert.Empty(harness.Failures);
    }

    // FIX-10 (AuthForge issue #221): a refusal the server signed is never a session, whatever
    // the unsigned status beside it says.
    [Theory]
    [InlineData("status changed")]
    [InlineData("error removed")]
    // The case that logged in with the C++ SDK: the license key is the text sessionToken and
    // the device ID has the form of a session token with an expiry of its own.
    [InlineData("key sessionToken")]
    [InlineData("key expiresIn")]
    public void SignedRefusal_WithItsStatusChangedToSuccess_IsRefusedByValidateLicenseAndLogin(string scenario)
    {
        var tokenShaped = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"exp\":4102444800}")).TrimEnd('=') + ".x";
        var (licenseKey, hwid) = scenario switch
        {
            "key sessionToken" => ("sessionToken", tokenShaped),
            "key expiresIn" => ("expiresIn", "4102444800"),
            _ => (LicenseKey, "test-hwid"),
        };
        using var api = new FakeApi(request => Refusal(request, licenseKey, answer =>
        {
            answer["status"] = "success";
            if (scenario == "error removed")
            {
                answer.Remove("error");
            }
        }));
        using var harness = new Harness(api.BaseUrl, hwid);

        var result = harness.Client.ValidateLicense(licenseKey);
        Assert.False(result.Valid);
        Assert.Equal("unexpected_response", result.ErrorCode);
        Assert.True(Assert.IsType<AuthForgeException>(result.Error).IsTransient);
        Assert.Null(result.SessionToken);

        Assert.False(harness.Client.Login(licenseKey));
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("unexpected_response", failure.Code);
        Assert.True(failure.IsTransient);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.GetSessionKind());
        Assert.Null(harness.Client.GetSessionData());
        Assert.Empty(harness.Exits);
        Assert.Equal(2, api.Requests.Count);
        Assert.All(api.Requests, request =>
        {
            Assert.Equal("/auth/validate", request.Path);
            Assert.Equal(licenseKey, request.Body["licenseKey"].GetString());
            Assert.Equal(hwid, request.Body["hwid"].GetString());
        });
    }

    [Theory]
    [InlineData("/auth/heartbeat")]
    [InlineData("/auth/renew")]
    public void SignedRefusal_AsASuccess_ToACheckInOrARenewal_KeepsTheSessionItHas(string refusedPath)
    {
        using var api = new FakeApi(request =>
        {
            if (request.Path == "/auth/validate")
            {
                return Signed(ValidatePayload(request));
            }
            if (request.Path == refusedPath)
            {
                return Refusal(request, LicenseKey, answer => answer["status"] = "success");
            }
            // The check-in before the renewal.
            return (401, JsonSerializer.Serialize(new Dictionary<string, object?> { ["status"] = "failed", ["error"] = "session_expired" }));
        });
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(refusedPath, api.Requests[^1].Path);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("unexpected_response", failure.Code);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal("session.validate.token", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void SelfBan_BlocksTheIpOnlyWhenAsked()
    {
        using var api = new FakeApi(request => request.Path == "/auth/selfban"
            ? (200, "{\"status\":\"ok\"}")
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);

        harness.Client.SelfBan(licenseKey: LicenseKey);
        harness.Client.SelfBan(licenseKey: LicenseKey, blacklistIp: true);
        Assert.True(harness.Client.Login(LicenseKey));
        harness.Client.SelfBan();

        var bans = api.Requests.Where(r => r.Path == "/auth/selfban").ToList();
        Assert.Equal(3, bans.Count);
        Assert.False(bans[0].Body["blacklistIp"].GetBoolean());
        Assert.True(bans[1].Body["blacklistIp"].GetBoolean());
        Assert.False(bans[2].Body["blacklistIp"].GetBoolean());
        Assert.All(bans, b => Assert.True(b.Body["blacklistHwid"].GetBoolean()));
    }

    [Fact]
    public void SdkHeaderValue_MatchesCsprojVersion()
    {
        string name = AuthForgeClient.SdkHeaderName;
        string value = AuthForgeClient.SdkHeaderValue;
        Assert.Equal("X-AuthForge-SDK", name);
        Assert.Equal("authforge-csharp/" + CsprojVersion(), value);
    }

    [Fact]
    public void EveryRequest_SendsTheSdkHeader()
    {
        var rateLimitValidateOnce = true;
        using var api = new FakeApi(request =>
        {
            switch (request.Path)
            {
                case "/auth/validate":
                    if (rateLimitValidateOnce)
                    {
                        // The retry must carry the header too.
                        rateLimitValidateOnce = false;
                        return (429, "{\"status\":\"failed\",\"error\":\"rate_limited\"}");
                    }
                    return Signed(ValidatePayload(request));
                case "/auth/heartbeat":
                    return Signed(HeartbeatPayload(request));
                case "/auth/selfban":
                    return (200, "{\"status\":\"ok\"}");
                default:
                    return (403, "{\"status\":\"failed\",\"error\":\"offline_activation_disabled\"}");
            }
        });
        using var harness = new Harness(api.BaseUrl);
        var client = harness.Client;

        Assert.True(client.ValidateLicense(LicenseKey).Valid);
        Assert.True(client.Login(LicenseKey));
        Assert.True(client.HeartbeatTick());
        client.SelfBan();
        client.Logout();
        client.SelfBan(licenseKey: LicenseKey);
        Assert.Throws<AuthForgeException>(() => client.ActivateOffline(LicenseKey));

        var requests = api.Requests;
        Assert.Equal(
            new[]
            {
                "/auth/validate", "/auth/validate", "/auth/validate", "/auth/heartbeat",
                "/auth/selfban", "/auth/selfban", "/auth/offline/activate",
            },
            requests.Select(r => r.Path));
        Assert.All(requests, r => Assert.Equal("authforge-csharp/" + CsprojVersion(), r.SdkHeader));
    }

    private static void AssertBindingFailure(Exception? error)
    {
        // Same shape as a failed signature check: ArgumentException whose message is the bare code.
        var failure = Assert.IsType<ArgumentException>(error);
        Assert.Equal("signature_mismatch", failure.Message);
        Assert.False(AuthForgeClient.IsTransientError(failure.Message));
        Assert.NotNull(failure.InnerException);
        Assert.Equal("signed response is for a different device or license", failure.InnerException!.Message);
    }

    private static void WithVariables(Dictionary<string, object?> payload)
    {
        payload["appVariables"] = new Dictionary<string, object?> { ["tier"] = "pro" };
        payload["licenseVariables"] = new Dictionary<string, object?> { ["plan"] = "solo" };
    }

    private static Dictionary<string, object?> ValidatePayload(
        RecordedRequest request,
        Action<Dictionary<string, object?>>? mutate = null)
    {
        var payload = new Dictionary<string, object?>
        {
            ["sessionToken"] = "session.validate.token",
            ["timestamp"] = "2026-12-01T00:00:00.000Z",
            ["expiresIn"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600,
            ["nonce"] = request.Body["nonce"].GetString(),
            ["requestId"] = "req-validate-001",
            ["hwid"] = request.Body["hwid"].GetString(),
            ["licenseKey"] = request.Body["licenseKey"].GetString(),
        };
        mutate?.Invoke(payload);
        return payload;
    }

    private static Dictionary<string, object?> HeartbeatPayload(
        RecordedRequest request,
        Action<Dictionary<string, object?>>? mutate = null)
    {
        var payload = new Dictionary<string, object?>
        {
            ["sessionToken"] = "session.heartbeat.token",
            ["timestamp"] = "2026-12-01T00:15:00.000Z",
            ["expiresIn"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600,
            ["nonce"] = request.Body["nonce"].GetString(),
        };
        mutate?.Invoke(payload);
        return payload;
    }

    private const string KillSwitchText = "This version has been withdrawn.";

    /// <summary>
    /// A refusal the server signed for this request, as the server writes it
    /// (public-auth/signed-failure.ts): the kill switch's unless <paramref name="signedError"/>
    /// names another code. The unsigned code beside it is the one older SDKs know
    /// (<c>session_expired</c> for <c>signed_out</c>, otherwise <c>app_disabled</c>).
    /// <paramref name="unsigned"/> changes the unsigned fields of the answer, as someone
    /// between the app and the server can. <paramref name="edit"/> changes the payload before
    /// it is signed, and <paramref name="key"/> signs it with another key: what only the
    /// server, or someone with another key, can do. A <paramref name="message"/> of
    /// <c>null</c> leaves the member out. The real server answers 403, or 401 for a sign-out;
    /// give that as <paramref name="status"/>.
    /// </summary>
    private static (int Status, string Body) Refusal(
        RecordedRequest request,
        string licenseKey,
        Action<Dictionary<string, object?>>? unsigned = null,
        int status = 200,
        string signedError = "kill_switch",
        string? message = KillSwitchText,
        Action<Dictionary<string, object?>>? edit = null,
        Ed25519PrivateKeyParameters? key = null)
    {
        var payload = new Dictionary<string, object?>
        {
            ["status"] = "failed",
            ["error"] = signedError,
        };
        if (message is not null)
        {
            payload["message"] = message;
        }
        payload["appId"] = request.Body["appId"].GetString();
        payload["licenseKey"] = licenseKey;
        payload["hwid"] = request.Body["hwid"].GetString();
        payload["nonce"] = request.Body["nonce"].GetString();
        payload["timestamp"] = "2026-12-15T12:00:00.000Z";
        payload["requestId"] = "00000000-0000-4000-8000-000000000001";
        edit?.Invoke(payload);
        return Signed(
            payload,
            answer =>
            {
                answer["status"] = "failed";
                answer["error"] = signedError == "signed_out" ? "session_expired" : "app_disabled";
                unsigned?.Invoke(answer);
            },
            status,
            key);
    }

    private static (int Status, string Body) Signed(
        Dictionary<string, object?> payload,
        Action<Dictionary<string, object?>>? unsigned = null,
        int status = 200,
        Ed25519PrivateKeyParameters? key = null)
    {
        return SignedText(Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(payload)), unsigned, status, key);
    }

    /// <summary>An answer whose payload is <paramref name="payloadB64"/> as given, signed.</summary>
    private static (int Status, string Body) SignedText(
        string payloadB64,
        Action<Dictionary<string, object?>>? unsigned = null,
        int status = 200,
        Ed25519PrivateKeyParameters? key = null)
    {
        // The signature covers the UTF-8 bytes of the base64 payload string.
        var message = Encoding.UTF8.GetBytes(payloadB64);
        var signer = new Ed25519Signer();
        signer.Init(forSigning: true, key ?? SigningKey);
        signer.BlockUpdate(message, 0, message.Length);
        var answer = new Dictionary<string, object?>
        {
            ["status"] = "success",
            ["payload"] = payloadB64,
            ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
            ["keyId"] = "signing-key-1",
        };
        unsigned?.Invoke(answer);
        return (status, JsonSerializer.Serialize(answer));
    }

    private static string CsprojVersion()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "AuthForge.csproj");
            if (File.Exists(candidate))
            {
                var match = Regex.Match(File.ReadAllText(candidate), @"<Version>([0-9]+\.[0-9]+\.[0-9]+)</Version>");
                Assert.True(match.Success, "csproj <Version> not found");
                return match.Groups[1].Value;
            }
        }
        throw new FileNotFoundException("AuthForge.csproj not found");
    }

    private sealed class Harness : IDisposable
    {
        private readonly object _gate = new();
        private readonly List<(string Reason, Exception? Error)> _failures = new();
        private readonly List<int> _exits = new();
        private readonly List<string> _warnings = new();
        private double _clockOffset;

        public Harness(
            string baseUrl,
            string? hwidOverride = "test-hwid",
            bool onlineHeartbeat = true,
            bool withOnFailure = true,
            string appId = "app-id",
            string? publicKey = null)
        {
            Client = new AuthForgeClient(
                appId,
                "app-secret",
                publicKey ?? PublicKey,
                onlineHeartbeat: onlineHeartbeat,
                heartbeatInterval: 3600,
                apiBaseUrl: baseUrl,
                onFailure: withOnFailure
                    ? (reason, ex) =>
                    {
                        lock (_gate)
                        {
                            _failures.Add((reason, ex));
                        }
                    }
                    : null,
                requestTimeout: 5,
                hwidOverride: hwidOverride);
            Client.SleepFn = _ => { };
            Client.ExitFn = code =>
            {
                lock (_gate)
                {
                    _exits.Add(code);
                }
            };
            Client.WarnFn = message =>
            {
                lock (_gate)
                {
                    _warnings.Add(message);
                }
            };
            // The real clocks, moved forward by Advance.
            var wallClock = Client.WallClock;
            var monotonicClock = Client.MonotonicClock;
            Client.WallClock = () => wallClock() + Volatile.Read(ref _clockOffset);
            Client.MonotonicClock = () => monotonicClock() + Volatile.Read(ref _clockOffset);
        }

        public AuthForgeClient Client { get; }

        /// <summary>Moves both of the client's clocks forward.</summary>
        public void Advance(double seconds)
        {
            Volatile.Write(ref _clockOffset, Volatile.Read(ref _clockOffset) + seconds);
        }

        public IReadOnlyList<(string Reason, Exception? Error)> Failures
        {
            get { lock (_gate) { return _failures.ToList(); } }
        }

        public IReadOnlyList<int> Exits
        {
            get { lock (_gate) { return _exits.ToList(); } }
        }

        public IReadOnlyList<string> Warnings
        {
            get { lock (_gate) { return _warnings.ToList(); } }
        }

        public void Dispose()
        {
            Client.Logout();
        }
    }

    private sealed record RecordedRequest(string Path, string? SdkHeader, Dictionary<string, JsonElement> Body);

    private sealed class FakeApi : IDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly Func<RecordedRequest, (int Status, string Body)> _respond;
        private readonly List<RecordedRequest> _requests = new();
        private readonly Thread _thread;

        public FakeApi(Func<RecordedRequest, (int Status, string Body)> respond)
        {
            _respond = respond;
            BaseUrl = $"http://127.0.0.1:{GetFreeTcpPort()}";
            _listener.Prefixes.Add(BaseUrl + "/");
            _listener.Start();
            _thread = new Thread(Serve) { IsBackground = true };
            _thread.Start();
        }

        public string BaseUrl { get; }

        public IReadOnlyList<RecordedRequest> Requests
        {
            get { lock (_requests) { return _requests.ToList(); } }
        }

        private void Serve()
        {
            while (true)
            {
                HttpListenerContext context;
                try
                {
                    context = _listener.GetContext();
                }
                catch
                {
                    return;
                }

                string raw;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8))
                {
                    raw = reader.ReadToEnd();
                }
                var body = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                using (var doc = JsonDocument.Parse(raw))
                {
                    foreach (var property in doc.RootElement.EnumerateObject())
                    {
                        body[property.Name] = property.Value.Clone();
                    }
                }

                var request = new RecordedRequest(
                    context.Request.Url!.AbsolutePath,
                    context.Request.Headers[AuthForgeClient.SdkHeaderName],
                    body);
                lock (_requests)
                {
                    _requests.Add(request);
                }

                var (status, responseBody) = _respond(request);
                try
                {
                    var buffer = Encoding.UTF8.GetBytes(responseBody);
                    context.Response.StatusCode = status;
                    context.Response.ContentType = "application/json";
                    context.Response.ContentLength64 = buffer.Length;
                    context.Response.OutputStream.Write(buffer, 0, buffer.Length);
                    context.Response.Close();
                }
                catch (HttpListenerException)
                {
                }
            }
        }

        public void Dispose()
        {
            _listener.Stop();
            _listener.Close();
            _thread.Join(TimeSpan.FromSeconds(2));
        }

        private static int GetFreeTcpPort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }
    }
}
