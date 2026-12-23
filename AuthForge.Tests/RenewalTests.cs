using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace AuthForge.Tests;

/// <summary>
/// Session renewal (<see cref="AuthForgeClient.AutoRenew"/>) and the session clocks, against
/// a fake API that signs its responses with a test key. Both client clocks are fake and the
/// background thread is off: each test runs the ticks itself. Unless a test says otherwise
/// the server's clock is the client's wall clock, and every session lasts an hour.
/// </summary>
[Collection(TestNonceCollection.Name)]
public partial class RenewalTests
{
    private const string AppId = "renewal-app";
    private const string AppSecret = "renewal-app-secret";
    private const string LicenseKey = "AF-RENEW-0000-0001";
    private const string Hwid = "renewal-test-hwid";
    private const double Lifetime = 3600;
    private static readonly Ed25519PrivateKeyParameters SigningKey =
        new(Enumerable.Range(101, 32).Select(i => (byte)i).ToArray(), 0);
    private static readonly string PublicKey = Convert.ToBase64String(SigningKey.GeneratePublicKey().GetEncoded());

    // With a one-hour session and the default 900 s interval, the default mode checks in
    // once max(3600 / 5, 2 * 900) = 1800 s are left.
    private const double RefreshAfter = 1800;

    [Fact]
    public void DefaultMode_ChecksInOnceNearTheEnd_AndKeepsTheVariables()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall, mutate: WithVariables),
            "/auth/heartbeat" => Session(r, clock.Wall),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(60);
        Assert.True(harness.Client.HeartbeatTick());
        clock.Advance(RefreshAfter - 61);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.Equal(new[] { "/auth/validate" }, api.Paths);

        clock.Advance(1);
        Assert.True(harness.Client.HeartbeatTick());

        var checkIn = api.Requests[1];
        Assert.Equal("/auth/heartbeat", checkIn.Path);
        Assert.Equal(AppId, checkIn.Str("appId"));
        Assert.Equal("token-0", checkIn.Str("sessionToken"));
        Assert.Equal(Hwid, checkIn.Str("hwid"));
        Assert.False(checkIn.Body.ContainsKey("appSecret"));
        Assert.Equal("token-1", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        // A check-in without variables keeps the ones from login.
        Assert.Equal("pro", harness.Client.GetAppVariables()!["tier"]!.ToString());
        Assert.Equal("solo", harness.Client.GetLicenseVariables()!["plan"]!.ToString());

        // The refreshed session has its full lifetime again: no check-in until it nears its end.
        clock.Advance(RefreshAfter - 1);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.Equal(2, api.Requests.Count);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Warnings);
    }

    [Fact]
    public void DefaultMode_RenewsAnExpiredSession_AndReplacesTheVariables()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall, mutate: WithVariables),
            "/auth/renew" => Session(r, clock.Wall, mutate: p => p["appVariables"] = new Dictionary<string, object?> { ["tier"] = "team" }),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock, ttlSeconds: 7200);

        Assert.True(harness.Client.Login(LicenseKey));
        // A laptop asleep past the end of the session: no tick ran meanwhile.
        clock.Advance(Lifetime);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Single(api.Requests);

        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/renew" }, api.Paths);
        var renew = api.Requests[1];
        Assert.Equal(AppId, renew.Str("appId"));
        Assert.Equal(AppSecret, renew.Str("appSecret"));
        Assert.Equal(LicenseKey, renew.Str("licenseKey"));
        Assert.Equal(Hwid, renew.Str("hwid"));
        Assert.Equal(7200, renew.Body["ttlSeconds"].GetInt32());
        // The session being renewed, still held after its lifetime ran out.
        Assert.Equal("token-0", renew.Str("sessionToken"));
        Assert.NotEqual(api.Requests[0].Str("nonce"), renew.Str("nonce"));

        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal("token-1", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        // A renewal replaces both maps: the license variables it did not send are gone.
        Assert.Equal("team", harness.Client.GetAppVariables()!["tier"]!.ToString());
        Assert.Null(harness.Client.GetLicenseVariables());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void DefaultMode_CheckInAnsweredSessionExpired_Renews()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            "/auth/renew" => Session(r, clock.Wall),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(RefreshAfter);
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew" }, api.Paths);
        Assert.Equal("token-2", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void DefaultMode_CheckInTransientFailure_IsSilentAndRetriedAtTheNextTick()
    {
        var clock = new FakeClock();
        var checkIns = 0;
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Interlocked.Increment(ref checkIns) == 1 ? Failed(503, "system_error") : Session(r, clock.Wall),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock, withOnFailure: false);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(RefreshAfter);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Warnings);

        clock.Advance(900);
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/heartbeat" }, api.Paths);
        Assert.Equal("token-2", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        Assert.Empty(harness.Warnings);
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void DefaultMode_CheckInDefinitiveFailure_EndsTheSession()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            _ => Failed(403, "revoked"),
        });
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(RefreshAfter);
        Assert.False(harness.Client.HeartbeatTick());

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        Assert.Equal("revoked", Assert.IsType<AuthForgeException>(error).Code);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.GetSessionKind());

        // An ended session makes no further request.
        Assert.False(harness.Client.HeartbeatTick());
        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat" }, api.Paths);
    }

    [Fact]
    public void DefaultMode_RenewalTransientFailure_KeepsTheSessionUntilItsEnd()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            _ => Failed(503, "system_error"),
        });
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(RefreshAfter);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Failures);

        clock.Advance(Lifetime - RefreshAfter);
        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew", "/auth/renew" }, api.Paths);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("session_expired", failure.Code);
        Assert.Equal("system_error", Assert.IsType<AuthForgeException>(failure.InnerException).Code);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void AutoRenewOff_DefaultMode_MakesNoRequest_AndEndsWithTheSession()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path == "/auth/validate" ? Session(r, clock.Wall) : Failed(404, "not_found"));
        using var harness = new Harness(api.BaseUrl, clock, autoRenew: false);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime - 1);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.True(harness.Client.IsAuthenticated());

        clock.Advance(1);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate" }, api.Paths);
        Assert.Equal("session_expired", harness.SingleFailureCode());
    }

    [Fact]
    public void Online_SessionExpiredAnswer_IsRenewed()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            "/auth/renew" => Session(r, clock.Wall),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: true);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew" }, api.Paths);
        Assert.Equal("token-2", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void Online_TransientFailureAfterTheLifetime_Renews()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(503, "system_error"),
            "/auth/renew" => Session(r, clock.Wall),
            _ => Failed(404, "not_found"),
        });
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: true);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime + 100);
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew" }, api.Paths);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void Online_RenewalTransientFailure_IsReportedAndKeepsTheSession()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            _ => Failed(503, "system_error"),
        });
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: true);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal("system_error", harness.SingleFailureCode());
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew" }, api.Paths);
    }

    [Theory]
    [InlineData(403, "hwid_mismatch")]
    [InlineData(403, "revoked")]
    [InlineData(403, "expired")]
    [InlineData(401, "invalid_app")]
    [InlineData(401, "app_secret_required")]
    public void Renewal_DefinitiveAnswer_EndsTheSessionWithItsCode(int status, string code)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path == "/auth/validate" ? Session(r, clock.Wall) : Failed(status, code));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime);
        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/renew" }, api.Paths);
        Assert.Equal(code, harness.SingleFailureCode());
        Assert.Null(harness.Client.GetSessionKind());
    }

    [Theory]
    [InlineData("hwid")]
    [InlineData("licenseKey")]
    public void Renewal_SignedForAnotherDeviceOrLicense_IsRefused(string field)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path == "/auth/validate"
            ? Session(r, clock.Wall)
            : Session(r, clock.Wall, mutate: p => p[field] = "someone-else"));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime);
        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal("signature_mismatch", harness.SingleFailureCode());
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void Renewal_AgainstAServerWithoutTheRoute_IsTransient()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            _ => (404, "<html>Not Found</html>"),
        });
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: true);

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal("http_error_404", harness.SingleFailureCode());
        Assert.True(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void LoginDuringAnInFlightCheck_DiscardsItsResult()
    {
        var clock = new FakeClock();
        Harness? harness = null;
        var relogged = false;
        using var api = new FakeApi(r =>
        {
            if (r.Path == "/auth/validate")
            {
                return Session(r, clock.Wall);
            }
            // While the check-in is in flight, the app logs in again.
            relogged = harness!.Client.Login(LicenseKey);
            return Failed(403, "revoked");
        });
        using (harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: true))
        {
            Assert.True(harness.Client.Login(LicenseKey));
            Assert.True(harness.Client.HeartbeatTick());

            Assert.True(relogged);
            Assert.Empty(harness.Failures);
            Assert.True(harness.Client.IsAuthenticated());
            Assert.Equal("token-2", harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        }
    }

    [Theory]
    [InlineData("/auth/validate")]
    [InlineData("/auth/heartbeat")]
    [InlineData("/auth/renew")]
    public void LostResponse_IsRetriedOnceWithAFreshNonce(string path)
    {
        var clock = new FakeClock();
        var dropped = 0;
        using var api = new FakeApi(r =>
            r.Path == path && Interlocked.Increment(ref dropped) == 1 ? Drop : Session(r, clock.Wall));
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: path == "/auth/heartbeat");

        Assert.True(harness.Client.Login(LicenseKey));
        if (path == "/auth/renew")
        {
            clock.Advance(Lifetime);
        }
        Assert.True(harness.Client.HeartbeatTick());

        var attempts = api.Requests.Where(r => r.Path == path).ToList();
        Assert.Equal(2, attempts.Count);
        // The response to the retry echoes the retry's nonce, and is accepted.
        Assert.NotEqual(attempts[0].Str("nonce"), attempts[1].Str("nonce"));
        Assert.All(api.Requests, r => Assert.Matches("^[0-9a-f]{32}$", r.Str("nonce")!));
        Assert.Equal(api.Requests.Count, api.Requests.Select(r => r.Str("nonce")).Distinct().Count());
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void RateLimitRetries_EachCarryAFreshNonce()
    {
        var clock = new FakeClock();
        var limited = 0;
        using var api = new FakeApi(r =>
            Interlocked.Increment(ref limited) <= 2 ? Failed(429, "rate_limited") : Session(r, clock.Wall));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));

        Assert.Equal(3, api.Requests.Count);
        Assert.Equal(3, api.Requests.Select(r => r.Str("nonce")).Distinct().Count());
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
    }

    [Fact]
    public void ServerErrorResponse_IsNotRetried()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => (502, "Bad Gateway"));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.False(harness.Client.Login(LicenseKey));

        Assert.Single(api.Requests);
        Assert.Empty(harness.Sleeps);
        Assert.Equal("http_error_502", harness.Client.LastFailure!.Code);
    }

    [Fact]
    public void IsAuthenticated_CountsSleep_OnTheWallClock()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall));
        using var harness = new Harness(api.BaseUrl, clock);
        Assert.True(harness.Client.Login(LicenseKey));

        // Asleep: the wall clock moves, the monotonic clock may not.
        clock.Wall += Lifetime - 1;
        Assert.True(harness.Client.IsAuthenticated());
        clock.Wall += 1;
        Assert.False(harness.Client.IsAuthenticated());
        // A pure query: the session is still held and nothing was sent.
        Assert.Equal(SessionKind.Online, harness.Client.GetSessionKind());
        Assert.Single(api.Requests);
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void IsAuthenticated_SettingTheWallClockBack_DoesNotStretchTheSession()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall));
        using var harness = new Harness(api.BaseUrl, clock);
        Assert.True(harness.Client.Login(LicenseKey));

        clock.Wall -= 7200;
        clock.Mono += Lifetime - 1;
        Assert.True(harness.Client.IsAuthenticated());
        clock.Mono += 1;
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void IsAuthenticated_LocalClockOffByAConstant_DoesNotShortenTheSession()
    {
        var clock = new FakeClock();
        // The server's clock is five hours behind this machine's (a wrong time zone, say):
        // the signed expiry is already in this machine's past.
        using var api = new FakeApi(r => Session(r, clock.Wall - 5 * 3600));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime - 1);
        Assert.True(harness.Client.IsAuthenticated());
        clock.Advance(1);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void LicenseExpiry_EndsTheSessionWhenItComesFirst()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall, mutate: p => p["licenseExpiresAt"] = Iso(clock.Wall + 600)));
        using var harness = new Harness(api.BaseUrl, clock, autoRenew: false);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(599);
        Assert.True(harness.Client.IsAuthenticated());
        clock.Advance(1);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void Timestamp_AsUnixSeconds_IsTheIssueTime()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall - 1000, mutate: p => p["timestamp"] = (long)(clock.Wall - 1000)));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime - 1);
        Assert.True(harness.Client.IsAuthenticated());
        clock.Advance(1);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void Timestamp_Missing_UsesTheLocalWallClock()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall - 1000, mutate: p => p.Remove("timestamp")));
        using var harness = new Harness(api.BaseUrl, clock);

        // Issued "now" by the local clock, expiring an hour after the server's clock.
        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(Lifetime - 1000 - 1);
        Assert.True(harness.Client.IsAuthenticated());
        clock.Advance(1);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Theory]
    [InlineData("expiresIn")]
    [InlineData("licenseExpiresAt")]
    public void Login_WithNoLifetimeLeft_FailsAsSessionExpired(string field)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall, mutate: p =>
        {
            if (field == "expiresIn")
            {
                p["expiresIn"] = (long)clock.Wall;
            }
            else
            {
                p["licenseExpiresAt"] = Iso(clock.Wall - 60);
            }
        }));
        using var harness = new Harness(api.BaseUrl, clock);

        Assert.False(harness.Client.Login(LicenseKey));

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        Assert.Equal("session_expired", Assert.IsType<AuthForgeException>(error).Code);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Equal("session_expired", harness.Client.ValidateLicense(LicenseKey).ErrorCode);
    }

    [Theory]
    [InlineData(900, null, null)]
    [InlineData(43199, null, null)]
    [InlineData(43200, null, 86400)]
    [InlineData(1799, 3600, null)]
    [InlineData(1800, 3600, 3600)]
    [InlineData(1800, 60, 3600)]
    [InlineData(302400, 9999999, 604800)]
    public void HeartbeatIntervalOfHalfTheTtlOrMore_Warns(int interval, int? ttlSeconds, int? warnedTtl)
    {
        var warnings = new List<string>();
        AuthForgeClient.ConstructionWarnHookForTests = warnings.Add;
        try
        {
            foreach (var online in new[] { false, true })
            {
                _ = new AuthForgeClient(
                    AppId,
                    AppSecret,
                    PublicKey,
                    onlineHeartbeat: online,
                    heartbeatInterval: interval,
                    apiBaseUrl: "http://127.0.0.1:9",
                    ttlSeconds: ttlSeconds,
                    hwidOverride: Hwid);
            }
        }
        finally
        {
            AuthForgeClient.ConstructionWarnHookForTests = null;
        }

        var expected = warnedTtl is null
            ? Array.Empty<string>()
            : Enumerable.Repeat(
                $"AuthForge: heartbeatInterval {interval}s is at least half the session TTL {warnedTtl}s; sessions may lapse between background checks",
                2).ToArray();
        Assert.Equal(expected, warnings);
    }

    [Fact]
    public void OfflineFile_IsAuthenticatedEndsAtItsExpiresAt()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "offline_license_vectors.json")));
        var good = doc.RootElement.GetProperty("cases").EnumerateArray().First(c => c.GetProperty("name").GetString() == "good_bound");
        var expiresAt = DateTimeOffset.Parse("2027-01-01T00:00:00.000Z", CultureInfo.InvariantCulture).ToUnixTimeMilliseconds() / 1000.0;
        var client = new AuthForgeClient(
            good.GetProperty("appId").GetString()!,
            string.Empty,
            good.GetProperty("publicKey").GetString()!,
            apiBaseUrl: "http://127.0.0.1:9",
            hwidOverride: good.GetProperty("hwid").GetString());
        var wall = expiresAt - 86400;
        client.WallClock = () => wall;

        Assert.True(client.LoginFromFile(good.GetProperty("file").GetString()!));
        wall = expiresAt - 0.001;
        Assert.True(client.IsAuthenticated());
        wall = expiresAt;
        Assert.False(client.IsAuthenticated());
        Assert.Equal(SessionKind.Offline, client.GetSessionKind());
    }

    // The app secret is optional: a client without one sends no appSecret field, one with a
    // secret sends it as before, and app_secret_required is a definitive answer whose message
    // says what to change.

    private const string AppSecretRequiredMessage =
        "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
        + "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

    private static readonly string[] KeyOnlyFields = { "appId", "licenseKey", "hwid", "nonce" };
    private static readonly string[] WithSecretFields = { "appId", "appSecret", "licenseKey", "hwid", "nonce" };
    private static readonly string[] CheckInFields = { "appId", "sessionToken", "nonce", "hwid" };

    /// <summary>
    /// The fields of a call that reports where its HWID came from: the report comes last.
    /// The clients here use the HWID override, so it is <c>hwidSource</c> alone.
    /// </summary>
    private static string[] Reported(IEnumerable<string> fields) => fields.Append("hwidSource").ToArray();

    /// <summary>The fields of a renewal: those of a login, and after the nonce the session token it renews.</summary>
    private static string[] RenewalFields(string[] loginFields, int? ttlSeconds)
    {
        var fields = loginFields.Append("sessionToken");
        return (ttlSeconds is null ? fields : fields.Append("ttlSeconds")).ToArray();
    }

    /// <summary>
    /// The five calls that can carry the app secret, and a check-in, against a server that
    /// admits everything: login, ValidateLicense, a check-in answered session_expired and
    /// the renewal after it, SelfBan before a session, and ActivateOffline (answered
    /// invalid_key; only its request matters here). Returns the six requests in that order.
    /// </summary>
    private static IReadOnlyList<RecordedRequest> RunTheCalls(
        string? appSecret, int? ttlSeconds = null, string? appVersion = null, string? hwidOverride = Hwid)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/heartbeat" => Failed(401, "session_expired"),
            "/auth/selfban" => (200, "{\"status\":\"ok\"}"),
            "/auth/offline/activate" => Failed(401, "invalid_key"),
            _ => Session(r, clock.Wall),
        });
        using var harness = new Harness(
            api.BaseUrl, clock, onlineHeartbeat: true, ttlSeconds: ttlSeconds, appSecret: appSecret, hwidOverride: hwidOverride);
        Assert.Null(harness.Client.AppVersion);
        harness.Client.AppVersion = appVersion;

        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.ValidateLicense(LicenseKey).Valid);
        clock.Advance(60);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.True(harness.Client.IsAuthenticated());
        harness.Client.Logout();
        harness.Client.SelfBan(licenseKey: LicenseKey);
        Assert.Equal("invalid_key", Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey)).Code);

        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Sleeps);
        Assert.Equal(
            new[] { "/auth/validate", "/auth/validate", "/auth/heartbeat", "/auth/renew", "/auth/selfban", "/auth/offline/activate" },
            api.Paths);
        return api.Requests;
    }

    [Theory]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("", 7200)]
    [InlineData(null, 7200)]
    public void WithoutAnAppSecret_NoCallSendsTheField(string? appSecret, int? ttlSeconds)
    {
        var requests = RunTheCalls(appSecret, ttlSeconds);
        var (login, validate, checkIn, renew, selfBan, activate) =
            (requests[0], requests[1], requests[2], requests[3], requests[4], requests[5]);

        // The raw JSON keys: a field sent empty or null would be among them.
        Assert.All(requests, r => Assert.DoesNotContain("appSecret", r.Keys));
        var withTtl = ttlSeconds is null ? KeyOnlyFields : KeyOnlyFields.Append("ttlSeconds").ToArray();
        Assert.Equal(Reported(withTtl), login.Keys);
        Assert.Equal(Reported(withTtl), validate.Keys);
        Assert.Equal(Reported(RenewalFields(KeyOnlyFields, ttlSeconds)), renew.Keys);
        Assert.Equal(checkIn.Str("sessionToken"), renew.Str("sessionToken"));
        Assert.Equal(Reported(KeyOnlyFields), activate.Keys);
        Assert.Equal(KeyOnlyFields.Concat(new[] { "revokeLicense", "blacklistHwid", "blacklistIp" }), selfBan.Keys);
        Assert.Equal(CheckInFields, checkIn.Keys);
        foreach (var request in new[] { login, validate, renew, selfBan, activate })
        {
            Assert.Equal(AppId, request.Str("appId"));
            Assert.Equal(LicenseKey, request.Str("licenseKey"));
            Assert.Equal(Hwid, request.Str("hwid"));
            Assert.False(string.IsNullOrEmpty(request.Str("nonce")));
        }
        foreach (var request in new[] { login, validate, renew, activate })
        {
            Assert.Equal("override", request.Str("hwidSource"));
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(7200)]
    public void WithAnAppSecret_EveryCallSendsIt_WithTheSameKeysAsBefore(int? ttlSeconds)
    {
        var requests = RunTheCalls(AppSecret, ttlSeconds);
        var (login, validate, checkIn, renew, selfBan, activate) =
            (requests[0], requests[1], requests[2], requests[3], requests[4], requests[5]);

        foreach (var request in new[] { login, validate, renew, selfBan, activate })
        {
            Assert.Equal(AppSecret, request.Str("appSecret"));
        }
        var withTtl = ttlSeconds is null ? WithSecretFields : WithSecretFields.Append("ttlSeconds").ToArray();
        Assert.Equal(Reported(withTtl), login.Keys);
        Assert.Equal(Reported(withTtl), validate.Keys);
        Assert.Equal(Reported(RenewalFields(WithSecretFields, ttlSeconds)), renew.Keys);
        // The session being renewed: the one the check-in before it showed.
        Assert.Equal(checkIn.Str("sessionToken"), renew.Str("sessionToken"));
        Assert.False(string.IsNullOrEmpty(renew.Str("sessionToken")));
        Assert.Equal(Reported(WithSecretFields), activate.Keys);
        Assert.Equal(WithSecretFields.Concat(new[] { "revokeLicense", "blacklistHwid", "blacklistIp" }), selfBan.Keys);
        // A check-in never carried the secret.
        Assert.Equal(CheckInFields, checkIn.Keys);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(7200)]
    public void AppVersion_IsTheLastFieldBeforeTheHwidReport_OfTheCallsThatCarryIt(int? ttlSeconds)
    {
        var requests = RunTheCalls(AppSecret, ttlSeconds, "  2.4.1-beta.2+build.7 ");
        var (login, validate, checkIn, renew, selfBan, activate) =
            (requests[0], requests[1], requests[2], requests[3], requests[4], requests[5]);

        var fields = ttlSeconds is null ? WithSecretFields : WithSecretFields.Append("ttlSeconds").ToArray();
        foreach (var request in new[] { login, validate, renew })
        {
            // A renewal also shows the session it renews.
            var own = ReferenceEquals(request, renew) ? RenewalFields(WithSecretFields, ttlSeconds) : fields;
            Assert.Equal(Reported(own.Append("appVersion")), request.Keys);
            Assert.Equal("2.4.1-beta.2+build.7", request.Str("appVersion"));
        }
        Assert.Equal(Reported(WithSecretFields.Append("appVersion")), activate.Keys);
        Assert.Equal("2.4.1-beta.2+build.7", activate.Str("appVersion"));
        // A check-in and a self-ban do not carry it.
        Assert.Equal(CheckInFields, checkIn.Keys);
        Assert.DoesNotContain("appVersion", selfBan.Keys);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ABlankAppVersion_SendsNoField(string appVersion)
    {
        Assert.All(RunTheCalls(AppSecret, appVersion: appVersion), r => Assert.DoesNotContain("appVersion", r.Keys));
    }

    [Fact]
    public void AppSecretRequired_IsAKnownDefinitiveCode()
    {
        Assert.Contains("app_secret_required", AuthForgeClient.DefinitiveErrorCodes);
        Assert.False(AuthForgeClient.IsTransientError("app_secret_required"));
        var bare = new AuthForgeException("app_secret_required");
        Assert.True(bare.IsFatal);
        Assert.False(bare.IsTransient);
        Assert.Equal(AppSecretRequiredMessage, AuthForgeClient.AppSecretRequiredMessage);
        Assert.StartsWith("app_secret_required: ", AppSecretRequiredMessage, StringComparison.Ordinal);
        Assert.EndsWith(
            "AuthForge dashboard: the app's Settings, General, App secret requirement",
            AppSecretRequiredMessage,
            StringComparison.Ordinal);

        // Known: only a known code is read from "status" when the answer has no "error".
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path == "/auth/validate"
            ? (401, "{\"status\":\"app_secret_required\"}")
            : (401, "{\"status\":\"some_new_code\"}"));
        using var harness = new Harness(api.BaseUrl, clock, appSecret: null);
        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.Equal("app_secret_required", result.ErrorCode);
        Assert.Equal(AppSecretRequiredMessage, result.Error!.Message);
        Assert.Equal("unknown_error", Assert.Throws<ArgumentException>(() => harness.Client.SelfBan(licenseKey: LicenseKey)).Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void AppSecretRequired_EveryCallFailsAfterOneRequest_WithTheCodeAndWhatToChange(string? appSecret)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(_ => Failed(401, "app_secret_required"));
        using var harness = new Harness(api.BaseUrl, clock, appSecret: appSecret);

        Assert.False(harness.Client.Login(LicenseKey));

        // A definitive answer is not retried.
        Assert.Equal(new[] { "/auth/validate" }, api.Paths);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        Assert.Equal(AppSecretRequiredMessage, Assert.IsType<ArgumentException>(error).Message);
        var last = harness.Client.LastFailure!;
        Assert.Equal("login_failed", last.Reason);
        Assert.Equal("app_secret_required", last.Code);
        Assert.Equal("login_failed: app_secret_required", last.ToString());
        Assert.Same(error, last.Exception);
        Assert.False(AuthForgeClient.IsTransientError(last.Code));
        Assert.False(harness.Client.IsAuthenticated());

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        // The code stays bare; what to change is in the message.
        Assert.Equal("app_secret_required", result.ErrorCode);
        Assert.Equal(AppSecretRequiredMessage, Assert.IsType<ArgumentException>(result.Error).Message);
        Assert.Equal("app_secret_required", AuthForgeClient.NormalizeHeartbeatError(result.Error!).Code);
        Assert.Equal(2, api.Requests.Count);

        var selfBan = Assert.Throws<ArgumentException>(() => harness.Client.SelfBan(licenseKey: LicenseKey));
        Assert.Equal(AppSecretRequiredMessage, selfBan.Message);
        Assert.Equal("app_secret_required", AuthForgeClient.NormalizeHeartbeatError(selfBan).Code);
        Assert.Equal(3, api.Requests.Count);

        var activate = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey));
        Assert.Equal("app_secret_required", activate.Code);
        Assert.Equal(AppSecretRequiredMessage, activate.Message);
        Assert.True(activate.IsFatal);
        Assert.Equal(
            new[] { "/auth/validate", "/auth/validate", "/auth/selfban", "/auth/offline/activate" },
            api.Paths);

        Assert.All(api.Requests, r => Assert.DoesNotContain("appSecret", r.Keys));
        Assert.False(harness.Client.IsAuthenticated());
        // Only Login() reports to onFailure; nothing waited to retry and nothing exited.
        Assert.Single(harness.Failures);
        Assert.Empty(harness.Sleeps);
        Assert.Empty(harness.Warnings);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    public void Renewal_AnsweredAppSecretRequired_EndsTheSession_AndNothingIsSentAfterwards(bool onlineHeartbeat, bool withOnFailure)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => r.Path switch
        {
            "/auth/validate" => Session(r, clock.Wall),
            "/auth/heartbeat" => Failed(401, "session_expired"),
            _ => Failed(401, "app_secret_required"),
        });
        using var harness = new Harness(api.BaseUrl, clock, onlineHeartbeat: onlineHeartbeat, withOnFailure: withOnFailure, appSecret: null);

        Assert.True(harness.Client.Login(LicenseKey));
        clock.Advance(onlineHeartbeat ? 60 : Lifetime);
        Assert.False(harness.Client.HeartbeatTick());

        var expectedPaths = onlineHeartbeat
            ? new[] { "/auth/validate", "/auth/heartbeat", "/auth/renew" }
            : new[] { "/auth/validate", "/auth/renew" };
        Assert.Equal(expectedPaths, api.Paths);
        Assert.Equal(Reported(RenewalFields(KeyOnlyFields, null)), api.Requests[^1].Keys);

        var last = harness.Client.LastFailure!;
        Assert.Equal("heartbeat_failed", last.Reason);
        Assert.Equal("app_secret_required", last.Code);
        var failure = Assert.IsType<AuthForgeException>(last.Exception);
        Assert.Equal("app_secret_required", failure.Code);
        Assert.Equal(AppSecretRequiredMessage, failure.Message);
        Assert.True(failure.IsFatal);
        if (withOnFailure)
        {
            var (reason, error) = Assert.Single(harness.Failures);
            Assert.Equal("heartbeat_failed", reason);
            Assert.Same(failure, error);
            Assert.Empty(harness.Warnings);
        }
        else
        {
            // The stderr line carries the code only.
            Assert.Equal(new[] { "AuthForge: session ended (app_secret_required)" }, harness.Warnings);
        }
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.GetSessionKind());

        // Nothing is sent after the session ended, and nothing was retried.
        clock.Advance(60);
        Assert.False(harness.Client.HeartbeatTick());
        Assert.Equal(expectedPaths, api.Paths);
        Assert.Empty(harness.Sleeps);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData(AppSecret)]
    [InlineData("")]
    public void Renewal_WithoutALicenseKey_IsStillRefusedLocally(string appSecret)
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall));
        using var harness = new Harness(api.BaseUrl, clock, appSecret: appSecret);

        Assert.True(harness.Client.Login(LicenseKey));
        typeof(AuthForgeClient)
            .GetField("_licenseKey", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(harness.Client, null);
        clock.Advance(Lifetime);
        Assert.False(harness.Client.HeartbeatTick());

        // No renewal was sent: there is nothing to renew the session with.
        Assert.Equal(new[] { "/auth/validate" }, api.Paths);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("session_expired", failure.Code);
        Assert.Equal("missing_license_key", Assert.IsType<AuthForgeException>(failure.InnerException).Code);
        Assert.False(harness.Client.IsAuthenticated());
    }

    private static void WithVariables(Dictionary<string, object?> payload)
    {
        payload["appVariables"] = new Dictionary<string, object?> { ["tier"] = "pro" };
        payload["licenseVariables"] = new Dictionary<string, object?> { ["plan"] = "solo" };
    }

    private static string Iso(double unixSeconds)
    {
        return DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Round(unixSeconds * 1000))
            .UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
    }

    /// <summary>A signed session as the server sends it, issued at <paramref name="serverNow"/>.</summary>
    private static (int Status, string Body) Session(
        RecordedRequest request,
        double serverNow,
        Action<Dictionary<string, object?>>? mutate = null)
    {
        var payload = new Dictionary<string, object?>
        {
            ["sessionToken"] = "token-" + request.Index,
            ["timestamp"] = Iso(serverNow),
            ["expiresIn"] = (long)Math.Round(serverNow + Lifetime),
            ["nonce"] = request.Str("nonce"),
            ["requestId"] = "req-" + request.Index,
            ["hwid"] = request.Str("hwid"),
            ["licenseKey"] = LicenseKey,
        };
        mutate?.Invoke(payload);
        // "half-pair" stands for half a surrogate pair, which the serializer does not write.
        var json = JsonSerializer.Serialize(payload).Replace("half-pair", "\\ud83d");
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        var message = Encoding.UTF8.GetBytes(payloadB64);
        var signer = new Ed25519Signer();
        signer.Init(forSigning: true, SigningKey);
        signer.BlockUpdate(message, 0, message.Length);
        return (200, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["status"] = "success",
            ["payload"] = payloadB64,
            ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
            ["keyId"] = "renewal-key-1",
        }));
    }

    /// <summary>Read the request, then close the connection without answering.</summary>
    private static readonly (int Status, string Body) Drop = (0, string.Empty);

    private static (int Status, string Body) Failed(int status, string code)
    {
        return (status, JsonSerializer.Serialize(new Dictionary<string, object?> { ["status"] = "failed", ["error"] = code }));
    }

    private sealed class FakeClock
    {
        public double Wall { get; set; } = 1_900_000_000;

        public double Mono { get; set; } = 1000;

        public void Advance(double seconds)
        {
            Wall += seconds;
            Mono += seconds;
        }
    }

    private sealed class Harness : IDisposable
    {
        private readonly object _gate = new();
        private readonly List<(string Reason, Exception? Error)> _failures = new();
        private readonly List<string> _warnings = new();
        private readonly List<int> _exits = new();
        private readonly List<TimeSpan> _sleeps = new();

        public Harness(
            string baseUrl,
            FakeClock clock,
            bool onlineHeartbeat = false,
            bool autoRenew = true,
            bool withOnFailure = true,
            int? ttlSeconds = null,
            string? appSecret = AppSecret,
            string? hwidOverride = Hwid)
        {
            Client = new AuthForgeClient(
                AppId,
                appSecret,
                PublicKey,
                onlineHeartbeat: onlineHeartbeat,
                heartbeatInterval: 900,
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
                ttlSeconds: ttlSeconds,
                hwidOverride: hwidOverride);
            Client.AutoRenew = autoRenew;
            Client.HeartbeatThreadEnabled = false;
            Client.WallClock = () => clock.Wall;
            Client.MonotonicClock = () => clock.Mono;
            Client.SleepFn = delay =>
            {
                lock (_gate)
                {
                    _sleeps.Add(delay);
                }
            };
            Client.WarnFn = message =>
            {
                lock (_gate)
                {
                    _warnings.Add(message);
                }
            };
            Client.ExitFn = code =>
            {
                lock (_gate)
                {
                    _exits.Add(code);
                }
            };
        }

        public AuthForgeClient Client { get; }

        public IReadOnlyList<(string Reason, Exception? Error)> Failures
        {
            get { lock (_gate) { return _failures.ToList(); } }
        }

        public IReadOnlyList<string> Warnings
        {
            get { lock (_gate) { return _warnings.ToList(); } }
        }

        public IReadOnlyList<int> Exits
        {
            get { lock (_gate) { return _exits.ToList(); } }
        }

        public IReadOnlyList<TimeSpan> Sleeps
        {
            get { lock (_gate) { return _sleeps.ToList(); } }
        }

        public string SingleFailureCode()
        {
            var (reason, error) = Assert.Single(Failures);
            Assert.Equal("heartbeat_failed", reason);
            return Assert.IsType<AuthForgeException>(error).Code;
        }

        public void Dispose()
        {
            Client.Logout();
        }
    }

    /// <summary>A request as it arrived; <c>Keys</c> are the body's JSON keys in the order sent.</summary>
    private sealed record RecordedRequest(int Index, string Path, Dictionary<string, JsonElement> Body, IReadOnlyList<string> Keys)
    {
        public string? Str(string field) => Body.TryGetValue(field, out var value) ? value.GetString() : null;
    }

    /// <summary>
    /// A local HTTP/1.1 server on a plain TCP socket that answers each request on its own
    /// thread (a handler may make the client send another request) and records them in
    /// arrival order. A status of 0 (<see cref="Drop"/>) closes the connection after the
    /// request arrived without a byte of answer, a lost response on every platform:
    /// HttpListener's Response.Abort() does that only on Windows, while the managed
    /// listener on Linux and macOS writes the response headers as it closes.
    /// </summary>
    private sealed class FakeApi : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<RecordedRequest, (int Status, string Body)> _respond;
        private readonly List<RecordedRequest> _requests = new();
        private readonly Thread _thread;

        public FakeApi(Func<RecordedRequest, (int Status, string Body)> respond)
        {
            _respond = respond;
            _listener.Start();
            BaseUrl = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
            _thread = new Thread(Serve) { IsBackground = true };
            _thread.Start();
        }

        public string BaseUrl { get; }

        public IReadOnlyList<RecordedRequest> Requests
        {
            get { lock (_requests) { return _requests.ToList(); } }
        }

        public IReadOnlyList<string> Paths => Requests.Select(r => r.Path).ToList();

        private void Serve()
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = _listener.AcceptTcpClient();
                }
                catch
                {
                    return;
                }
                ThreadPool.QueueUserWorkItem(_ => Handle(client));
            }
        }

        private void Handle(TcpClient client)
        {
            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    var (path, raw) = ReadRequest(stream);
                    var body = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                    var keys = new List<string>();
                    using (var doc = JsonDocument.Parse(raw))
                    {
                        foreach (var property in doc.RootElement.EnumerateObject())
                        {
                            body[property.Name] = property.Value.Clone();
                            keys.Add(property.Name);
                        }
                    }

                    RecordedRequest request;
                    lock (_requests)
                    {
                        request = new RecordedRequest(_requests.Count, path, body, keys);
                        _requests.Add(request);
                    }

                    var (status, responseBody) = _respond(request);
                    if (status == 0)
                    {
                        // Reset the connection: the client sees it end with no response.
                        client.LingerState = new LingerOption(true, 0);
                        return;
                    }
                    var buffer = Encoding.UTF8.GetBytes(responseBody);
                    // One request per connection, as a fresh connection per attempt: no
                    // keep-alive connection for HttpClient to resend a request on by itself.
                    var head = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status} {(status == 200 ? "OK" : "Error")}\r\n" +
                        "Content-Type: application/json\r\n" +
                        $"Content-Length: {buffer.Length}\r\n" +
                        "Connection: close\r\n\r\n");
                    stream.Write(head, 0, head.Length);
                    stream.Write(buffer, 0, buffer.Length);
                    stream.Flush();
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
            }
        }

        /// <summary>Reads one request: its path (query left off) and its body as text.</summary>
        private static (string Path, string Body) ReadRequest(NetworkStream stream)
        {
            var head = new List<byte>();
            while (head.Count < 4 || head[^4] != '\r' || head[^3] != '\n' || head[^2] != '\r' || head[^1] != '\n')
            {
                var next = stream.ReadByte();
                if (next < 0)
                {
                    throw new IOException("connection closed before the request headers ended");
                }
                head.Add((byte)next);
            }
            var lines = Encoding.ASCII.GetString(head.ToArray()).Split("\r\n");
            var target = lines[0].Split(' ')[1];
            var query = target.IndexOf('?');
            var path = query < 0 ? target : target.Substring(0, query);
            var length = 0;
            foreach (var line in lines.Skip(1))
            {
                var colon = line.IndexOf(':');
                if (colon > 0 && line.Substring(0, colon).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    length = int.Parse(line.Substring(colon + 1).Trim(), CultureInfo.InvariantCulture);
                }
            }
            var body = new byte[length];
            var read = 0;
            while (read < length)
            {
                var n = stream.Read(body, read, length - read);
                if (n == 0)
                {
                    throw new IOException("connection closed before the request body ended");
                }
                read += n;
            }
            return (path, Encoding.UTF8.GetString(body));
        }

        public void Dispose()
        {
            _listener.Stop();
            _thread.Join(TimeSpan.FromSeconds(2));
        }
    }
}
