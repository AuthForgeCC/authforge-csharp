using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AuthForge.Tests;

[Collection(TestNonceCollection.Name)]
public class HeartbeatTests
{
    private const string TestPublicKey = "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=";
    private const string HeartbeatNonce = "nonce-heartbeat-001";
    private static readonly BindingFlags InstanceNonPublic = BindingFlags.Instance | BindingFlags.NonPublic;
    private static readonly TimeSpan DeadlockTimeout = TimeSpan.FromSeconds(10);

    public static IEnumerable<object[]> DefinitiveCases()
    {
        var cases = new (string Code, int Status)[]
        {
            ("revoked", 410),
            ("expired", 410),
            ("hwid_mismatch", 403),
            ("blocked", 403),
            ("app_disabled", 403),
            ("session_expired", 401),
            ("invalid_app", 401),
            ("malformed_request", 400),
        };
        foreach (var (code, status) in cases)
        {
            yield return new object[] { code, status };
            yield return new object[] { code, 200 };
        }
    }

    [Theory]
    [MemberData(nameof(DefinitiveCases))]
    public void DefinitiveServerCode_ClearsSessionAndStops(string code, int httpStatus)
    {
        using var server = ScriptedServer.Respond((httpStatus, FailedBody(code)));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.False(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal(code, failure.Code);
        Assert.Equal(code, failure.Message);
        Assert.True(failure.IsFatal);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.GetSessionKind());
        // With AutoRenew (the default) a session_expired answer is renewed first; here the
        // renewal is answered the same way, which ends the session.
        Assert.Equal(
            code == "session_expired" ? new[] { "/auth/heartbeat", "/auth/renew" } : new[] { "/auth/heartbeat" },
            server.Paths);
        Assert.Empty(harness.Sleeps);
    }

    [Fact]
    public void SessionExpiredAnswer_WithoutAutoRenew_EndsTheSession()
    {
        using var server = ScriptedServer.Respond((401, FailedBody("session_expired")));
        using var harness = new Harness(server.BaseUrl, autoRenew: false);
        harness.SeedOnlineSession();

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal("session_expired", harness.SingleFailure().Code);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Equal(new[] { "/auth/heartbeat" }, server.Paths);
    }

    [Fact]
    public void TamperedSuccessResponse_IsSignatureMismatch()
    {
        var heartbeat = Vectors.Case("heartbeat_success");
        var tampered = Vectors.Case("tampered_payload");
        using var server = ScriptedServer.Respond((200, SuccessBody(heartbeat.Payload, tampered.Signature)));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        AuthForgeClient.TestNonceOverride = HeartbeatNonce;
        try
        {
            Assert.False(harness.Client.HeartbeatTick());
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }

        var failure = harness.SingleFailure();
        Assert.Equal("signature_mismatch", failure.Code);
        Assert.Equal("signature_mismatch", failure.Message);
        Assert.True(failure.IsFatal);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Theory]
    [InlineData("rate_limited", 429, 3)]
    [InlineData("system_error", 500, 1)]
    [InlineData("server_error", 500, 1)]
    [InlineData("no_credits", 429, 1)]
    [InlineData("demo_quota_exceeded", 429, 1)]
    [InlineData("app_burn_cap_reached", 429, 1)]
    [InlineData("bad_request", 400, 1)]
    [InlineData("invalid_key", 400, 1)]
    [InlineData("brand_new_code", 400, 1)]
    public void TransientServerCode_KeepsSessionAndContinues(string code, int httpStatus, int expectedRequests)
    {
        using var server = ScriptedServer.Respond((httpStatus, FailedBody(code)));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal(code, failure.Code);
        Assert.Equal(code, failure.Message);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(expectedRequests, server.RequestCount);
        var expectedSleeps = expectedRequests == 3
            ? new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }
            : Array.Empty<TimeSpan>();
        Assert.Equal(expectedSleeps, harness.Sleeps);
    }

    [Theory]
    [InlineData(403, "Forbidden", "http_error_403")]
    [InlineData(500, "<html>Internal Server Error</html>", "http_error_500")]
    [InlineData(502, "Bad Gateway", "http_error_502")]
    [InlineData(500, "", "http_error_500")]
    [InlineData(200, "", "invalid_json_response")]
    [InlineData(200, "[1,2,3]", "response_not_json_object")]
    [InlineData(200, "\"ok\"", "response_not_json_object")]
    public void UnparseableResponse_IsTransient(int httpStatus, string body, string expectedCode)
    {
        using var server = ScriptedServer.Respond((httpStatus, body));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal(expectedCode, failure.Code);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(1, server.RequestCount);
    }

    [Theory]
    [InlineData(403, "{\"error\":\"revoked\"}", "\"revoked\"")]
    [InlineData(410, "{\"status\":\"revoked\"}", "\"revoked\"")]
    [InlineData(401, "{\"status\":\"failed\"}", "<missing>")]
    [InlineData(200, "{\"status\":\"failed\",\"error\":\"\"}", "\"\"")]
    [InlineData(403, "{\"status\":\"failed\",\"error\":403}", "403")]
    public void MalformedFailureBody_IsUnexpectedResponse(int httpStatus, string body, string expectedFragment)
    {
        using var server = ScriptedServer.Respond((httpStatus, body));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal("unexpected_response", failure.Code);
        Assert.StartsWith("unexpected_response", failure.Message);
        Assert.Contains(expectedFragment, failure.Message);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void WellFormedFailureBody_AcceptsCaseAndWhitespaceInStatus()
    {
        using var server = ScriptedServer.Respond((410, "{\"status\":\" FAILED \",\"error\":\"Revoked\"}"));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.False(harness.Client.HeartbeatTick());
        Assert.Equal("revoked", harness.SingleFailure().Code);
    }

    [Fact]
    public void NetworkError_IsTransientAndReportedOnce()
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}");
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("network_error", failure.Code);
        Assert.StartsWith("url_error:", failure.Message);
        Assert.IsType<HttpRequestException>(failure.InnerException);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
    }

    [Fact]
    public void Timeout_IsTransientAndReportedOnce()
    {
        using var server = ScriptedServer.Hanging();
        using var harness = new Harness(server.BaseUrl, requestTimeout: 1);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("timeout", failure.Code);
        Assert.StartsWith("url_error:", failure.Message);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(2, server.RequestCount);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
    }

    [Fact]
    public void Login_NetworkError_IsReportedOnceAsLoginFailed()
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}");

        Assert.False(harness.Client.Login("license-key"));

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("network_error", failure.Code);
        Assert.StartsWith("url_error:", failure.Message);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Exits);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
    }

    [Fact]
    public void Login_Timeout_IsReportedOnceAsLoginFailed()
    {
        using var server = ScriptedServer.Hanging();
        using var harness = new Harness(server.BaseUrl, requestTimeout: 1);

        Assert.False(harness.Client.Login("license-key"));

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        Assert.Equal("timeout", Assert.IsType<AuthForgeException>(error).Code);
        Assert.Equal(2, server.RequestCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TransientFailureAfterSessionTtl_IsPromotedToSessionExpired(bool autoRenew)
    {
        using var server = ScriptedServer.Respond((500, FailedBody("system_error")));
        using var harness = new Harness(server.BaseUrl, autoRenew: autoRenew);
        harness.SeedOnlineSession(expiresIn: DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60);

        Assert.False(harness.Client.HeartbeatTick());

        // With AutoRenew the lapsed session is renewed first; the renewal failing the
        // same way leaves no lifetime to keep the session on.
        Assert.Equal(
            autoRenew ? new[] { "/auth/heartbeat", "/auth/renew" } : new[] { "/auth/heartbeat" },
            server.Paths);

        var failure = harness.SingleFailure();
        Assert.Equal("session_expired", failure.Code);
        Assert.Equal("session_expired", failure.Message);
        Assert.True(failure.IsFatal);
        var inner = Assert.IsType<AuthForgeException>(failure.InnerException);
        Assert.Equal("system_error", inner.Code);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void WithoutOnFailure_TransientFailure_WarnsAndContinues()
    {
        using var server = ScriptedServer.Respond((503, FailedBody("system_error")));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Exits);
        Assert.Equal(
            new[] { "AuthForge: background check failed (system_error); retrying next interval" },
            harness.Warnings);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal("heartbeat_failed", harness.Client.LastFailure!.Reason);
        Assert.Equal("system_error", harness.Client.LastFailure!.Code);
    }

    [Theory]
    [InlineData(410, "revoked", 3600, "revoked")]
    [InlineData(503, "system_error", -60, "session_expired")]
    public void WithoutOnFailure_DefinitiveFailure_EndsTheSessionWithOneLine(
        int httpStatus,
        string code,
        int expiresInOffset,
        string endedWith)
    {
        using var server = ScriptedServer.Respond((httpStatus, FailedBody(code)));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.SeedOnlineSession(expiresIn: DateTimeOffset.UtcNow.ToUnixTimeSeconds() + expiresInOffset);

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Exits);
        Assert.Equal(new[] { $"AuthForge: session ended ({endedWith})" }, harness.Warnings);
        Assert.False(harness.Client.IsAuthenticated());
        var last = harness.Client.LastFailure!;
        Assert.Equal("heartbeat_failed", last.Reason);
        Assert.Equal(endedWith, last.Code);
        Assert.Equal(endedWith, Assert.IsType<AuthForgeException>(last.Exception).Code);
    }

    [Theory]
    [InlineData(410, "revoked", 3600)]
    [InlineData(503, "system_error", -60)]
    public void WithExitOnFailure_DefinitiveFailureWithoutOnFailure_Exits(int httpStatus, string code, int expiresInOffset)
    {
        using var server = ScriptedServer.Respond((httpStatus, FailedBody(code)));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.Client.ExitOnFailure = true;
        harness.SeedOnlineSession(expiresIn: DateTimeOffset.UtcNow.ToUnixTimeSeconds() + expiresInOffset);

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal(new[] { 1 }, harness.Exits);
        Assert.Empty(harness.Warnings);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WithoutOnFailure_LoginFailure_ReturnsFalse_AndExitsOnlyWithExitOnFailure(bool exitOnFailure)
    {
        using var server = ScriptedServer.Respond((401, FailedBody("invalid_key")));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.Client.ExitOnFailure = exitOnFailure;

        Assert.False(harness.Client.Login("license-key"));

        Assert.Equal(exitOnFailure ? new[] { 1 } : Array.Empty<int>(), harness.Exits);
        Assert.Empty(harness.Warnings);
        Assert.Equal("login_failed", harness.Client.LastFailure!.Reason);
        Assert.Equal("invalid_key", harness.Client.LastFailure!.Code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WithoutOnFailure_LoginNetworkError_IsReportedOnce(bool exitOnFailure)
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}", withOnFailure: false);
        harness.Client.ExitOnFailure = exitOnFailure;

        Assert.False(harness.Client.Login("license-key"));

        Assert.Equal(exitOnFailure ? new[] { 1 } : Array.Empty<int>(), harness.Exits);
        Assert.Empty(harness.Warnings);
        Assert.Equal("network_error", harness.Client.LastFailure!.Code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ThrowingOnFailure_IsIgnored_UnlessExitOnFailure(bool exitOnFailure)
    {
        using var server = ScriptedServer.Respond((410, FailedBody("revoked")));
        using var harness = new Harness(server.BaseUrl, onFailure: (_, _, _) => throw new InvalidOperationException("callback bug"));
        harness.Client.ExitOnFailure = exitOnFailure;
        harness.SeedOnlineSession();

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Single(harness.Failures);
        Assert.Equal(exitOnFailure ? new[] { 1 } : Array.Empty<int>(), harness.Exits);
        Assert.Empty(harness.Warnings);
        Assert.Equal("revoked", harness.Client.LastFailure!.Code);
    }

    [Fact]
    public void LastFailure_IsRecordedBeforeOnFailure_AndClearedByLoginButNotLogout()
    {
        var validate = Vectors.Case("validate_success");
        var failValidate = true;
        AuthForgeFailure? seenInCallback = null;
        using var server = ScriptedServer.Respond((403, FailedBody("revoked")));
        server.Script = _ => failValidate
            ? (403, FailedBody("revoked"))
            : (200, SuccessBody(validate.Payload, validate.Signature));
        using var harness = new Harness(server.BaseUrl, onFailure: (client, _, _) => seenInCallback = client.LastFailure);

        Assert.Null(harness.Client.LastFailure);
        Assert.False(harness.Client.Login("license-key"));
        Assert.Same(harness.Client.LastFailure, seenInCallback);
        Assert.Equal("revoked", harness.Client.LastFailure!.Code);

        harness.Client.Logout();
        Assert.Equal("revoked", harness.Client.LastFailure!.Code);

        failValidate = false;
        AuthForgeClient.TestNonceOverride = "nonce-validate-001";
        try
        {
            Assert.True(harness.Client.Login("license-key"));
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }
        Assert.Null(harness.Client.LastFailure);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SelfBan_NetworkError_Throws_And_Never_Calls_OnFailure(bool withSession)
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}");

        var ex = Assert.Throws<AuthForgeException>(() => withSession
            ? harness.Client.SelfBan(sessionToken: "session-token")
            : harness.Client.SelfBan(licenseKey: "license-key"));

        Assert.Equal("network_error", ex.Code);
        Assert.StartsWith("url_error:", ex.Message);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
    }

    [Fact]
    public void SelfBan_Timeout_Throws_And_Never_Calls_OnFailure()
    {
        using var server = ScriptedServer.Hanging();
        using var harness = new Harness(server.BaseUrl, requestTimeout: 1);

        var ex = Assert.Throws<AuthForgeException>(() => harness.Client.SelfBan(licenseKey: "license-key"));

        Assert.Equal("timeout", ex.Code);
        Assert.Equal(2, server.RequestCount);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WithoutOnFailure_SelfBanNetworkError_ThrowsAndNeverExits(bool withSession)
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}", withOnFailure: false);

        var ex = Assert.Throws<AuthForgeException>(() => withSession
            ? harness.Client.SelfBan(sessionToken: "session-token")
            : harness.Client.SelfBan(licenseKey: "license-key"));

        Assert.Equal("network_error", ex.Code);
        Assert.Empty(harness.Exits);
        Assert.Empty(harness.Warnings);
    }

    [Fact]
    public void SuccessAfterTransientFailure_RefreshesSession()
    {
        var heartbeat = Vectors.Case("heartbeat_success");
        using var server = ScriptedServer.Respond(
            (500, FailedBody("system_error")),
            (200, SuccessBody(heartbeat.Payload, heartbeat.Signature)));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        AuthForgeClient.TestNonceOverride = HeartbeatNonce;
        try
        {
            Assert.True(harness.Client.HeartbeatTick());
            Assert.True(harness.Client.HeartbeatTick());
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }

        Assert.Equal("system_error", harness.SingleFailure().Code);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal("session.heartbeat.token", GetField(harness.Client, "_sessionToken"));
        Assert.Equal(1900000300L, GetField(harness.Client, "_sessionExpiresIn"));
        Assert.Equal(2, server.RequestCount);
    }

    [Fact]
    public void SuccessfulHeartbeat_KeepsVariablesFromLogin()
    {
        // As on the real server: the validate payload carries variables, the heartbeat payload does not.
        var validate = Vectors.Case("validate_success");
        var heartbeat = Vectors.Case("heartbeat_success");
        using var server = ScriptedServer.Respond(
            (200, SuccessBody(validate.Payload, validate.Signature)),
            (200, SuccessBody(heartbeat.Payload, heartbeat.Signature)));
        using var harness = new Harness(server.BaseUrl);

        try
        {
            AuthForgeClient.TestNonceOverride = "nonce-validate-001";
            Assert.True(harness.Client.Login("license-key"));
            Assert.Equal("pro", harness.Client.GetAppVariables()!["tier"]!.ToString());
            Assert.Equal("us-east-1", harness.Client.GetLicenseVariables()!["region"]!.ToString());

            AuthForgeClient.TestNonceOverride = HeartbeatNonce;
            Assert.True(harness.Client.HeartbeatTick());
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }

        Assert.Empty(harness.Failures);
        Assert.Equal(2, server.RequestCount);
        // The heartbeat response was applied...
        Assert.Equal("session.heartbeat.token", GetField(harness.Client, "_sessionToken"));
        // ...and the variables are still readable.
        Assert.Equal("pro", harness.Client.GetAppVariables()!["tier"]!.ToString());
        Assert.Equal("us-east-1", harness.Client.GetLicenseVariables()!["region"]!.ToString());
    }

    // The default mode without AutoRenew, as in 2.0.1: no request after login. The default
    // mode with AutoRenew (refresh and renewal) is in RenewalTests.
    [Fact]
    public void GracePeriodExpiry_IsSessionExpiredAndClearsSession()
    {
        var validate = Vectors.Case("validate_success");
        using var harness = new Harness("http://127.0.0.1", onlineHeartbeat: false, autoRenew: false);
        harness.SeedOnlineSession(
            expiresIn: DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1,
            payload: validate.Payload,
            signature: validate.Signature);

        Assert.False(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal("session_expired", failure.Code);
        Assert.Equal("session_expired", failure.Message);
        Assert.True(failure.IsFatal);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void GracePeriodWithinTtl_KeepsSession()
    {
        var validate = Vectors.Case("validate_success");
        using var harness = new Harness("http://127.0.0.1", onlineHeartbeat: false, autoRenew: false);
        harness.SeedOnlineSession(payload: validate.Payload, signature: validate.Signature);

        Assert.True(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Failures);
        Assert.True(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void GracePeriodWithTamperedSignature_IsSignatureMismatch()
    {
        var validate = Vectors.Case("validate_success");
        var wrongKey = Vectors.Case("wrong_app_key");
        using var harness = new Harness("http://127.0.0.1", onlineHeartbeat: false);
        harness.SeedOnlineSession(payload: validate.Payload, signature: wrongKey.Signature);

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal("signature_mismatch", harness.SingleFailure().Code);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Theory]
    [InlineData("revoked", false)]
    [InlineData("expired", false)]
    [InlineData("hwid_mismatch", false)]
    [InlineData("blocked", false)]
    [InlineData("session_expired", false)]
    [InlineData("malformed_request", false)]
    [InlineData("app_disabled", false)]
    [InlineData("invalid_app", false)]
    [InlineData("app_secret_required", false)]
    [InlineData("signature_mismatch", false)]
    [InlineData("rate_limited", true)]
    [InlineData("system_error", true)]
    [InlineData("server_error", true)]
    [InlineData("no_credits", true)]
    [InlineData("demo_quota_exceeded", true)]
    [InlineData("app_burn_cap_reached", true)]
    [InlineData("bad_request", true)]
    [InlineData("invalid_key", true)]
    [InlineData("replay_detected", true)]
    [InlineData("revoke_requires_session", true)]
    [InlineData("network_error", true)]
    [InlineData("timeout", true)]
    [InlineData("http_error_403", true)]
    [InlineData("http_error_500", true)]
    [InlineData("invalid_json_response", true)]
    [InlineData("response_not_json_object", true)]
    [InlineData("unexpected_response", true)]
    [InlineData("missing_session_token", true)]
    [InlineData("nonce_mismatch", true)]
    [InlineData("unknown_error", true)]
    [InlineData("brand_new_code", true)]
    [InlineData("REVOKED", true)]
    [InlineData(null, true)]
    public void IsTransientError_UsesDefinitiveAllowlist(string? code, bool expected)
    {
        Assert.Equal(expected, AuthForgeClient.IsTransientError(code));
        if (code is not null)
        {
            var exception = new AuthForgeException(code);
            Assert.Equal(expected, exception.IsTransient);
            Assert.Equal(!expected, exception.IsFatal);
            Assert.Equal(code, exception.Message);
        }
    }

    [Fact]
    public void DefinitiveErrorCodes_IsTheAllowlist()
    {
        Assert.Equal(
            new[]
            {
                "app_disabled", "app_secret_required", "blocked", "expired", "hwid_mismatch", "hwid_override_required", "invalid_app",
                "kill_switch",
                "malformed_request",
                "offline_activation_disabled", "offline_activation_limit_reached", "offline_activation_requires_perpetual",
                "offline_activation_requires_seats", "offline_file_rejected",
                "revoked", "session_expired", "signature_mismatch", "signed_out",
            },
            AuthForgeClient.DefinitiveErrorCodes.OrderBy(c => c, StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnFailure_CanCallLogoutAndIsAuthenticated_WithoutDeadlock(bool fatal)
    {
        using var server = fatal
            ? ScriptedServer.Respond((410, FailedBody("revoked")))
            : ScriptedServer.Respond((500, FailedBody("system_error")));
        bool? authenticatedInCallback = null;
        using var harness = new Harness(server.BaseUrl, onFailure: (client, _, _) =>
        {
            authenticatedInCallback = client.IsAuthenticated();
            client.Logout();
            _ = client.IsAuthenticated();
        });
        harness.SeedOnlineSession();

        var tick = Task.Run(() => harness.Client.HeartbeatTick());
        var completed = await Task.WhenAny(tick, Task.Delay(DeadlockTimeout));
        Assert.True(completed == tick, "HeartbeatTick deadlocked");

        Assert.Equal(!fatal, await tick);
        Assert.Equal(!fatal, authenticatedInCallback);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Single(harness.Failures);
    }

    [Fact]
    public void LogoutDuringInFlightHeartbeat_LeavesClientLoggedOut()
    {
        var heartbeat = Vectors.Case("heartbeat_success");
        using var server = ScriptedServer.Respond((200, SuccessBody(heartbeat.Payload, heartbeat.Signature)));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();
        server.BeforeRespond = _ => harness.Client.Logout();

        AuthForgeClient.TestNonceOverride = HeartbeatNonce;
        try
        {
            harness.Client.HeartbeatTick();
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }

        Assert.Equal(1, server.RequestCount);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(GetField(harness.Client, "_sessionToken"));
        Assert.Null(harness.Client.GetSessionData());
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void LogoutDuringInFlightFailure_DoesNotReport()
    {
        using var server = ScriptedServer.Respond((410, FailedBody("revoked")));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();
        server.BeforeRespond = _ => harness.Client.Logout();

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Empty(harness.Failures);
        Assert.False(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void HeartbeatTick_WithoutOnlineSession_DoesNothing()
    {
        using var server = ScriptedServer.Respond((200, "{}"));
        using var harness = new Harness(server.BaseUrl);

        Assert.False(harness.Client.HeartbeatTick());

        Assert.Equal(0, server.RequestCount);
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void Logout_StopsHeartbeatThreadPromptly()
    {
        using var harness = new Harness("http://127.0.0.1");
        harness.SeedOnlineSession();
        typeof(AuthForgeClient).GetMethod("StartHeartbeatOnce", InstanceNonPublic)!.Invoke(harness.Client, null);
        var thread = Assert.IsType<Thread>(GetField(harness.Client, "_heartbeatThread"));

        harness.Client.Logout();

        Assert.True(thread.Join(TimeSpan.FromSeconds(5)), "heartbeat thread did not stop after Logout");
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void ValidateLicense_DoesNotRetryNoCredits429()
    {
        using var server = ScriptedServer.Respond((429, FailedBody("no_credits")));
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal("no_credits", result.ErrorCode);
        Assert.Equal(1, server.RequestCount);
        Assert.Empty(harness.Sleeps);
    }

    [Fact]
    public void ValidateLicense_Retries429WithoutErrorCode()
    {
        using var server = ScriptedServer.Respond((429, "{}"));
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal("unknown_error", result.ErrorCode);
        Assert.Equal(3, server.RequestCount);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
    }

    [Fact]
    public void ValidateLicense_PassesThroughUnknownServerCode()
    {
        using var server = ScriptedServer.Respond((400, FailedBody("brand_new_code")));
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.Equal("brand_new_code", result.ErrorCode);
    }

    [Fact]
    public void ValidateLicense_NetworkError_IsTheCode_AndTheTextIsInTheError()
    {
        using var harness = new Harness($"http://127.0.0.1:{GetFreeTcpPort()}");

        AssertValidateFailure(harness, "network_error");
    }

    [Fact]
    public void ValidateLicense_DnsFailure_IsNetworkError()
    {
        // The name fails in the client's own handler: no lookup leaves the machine.
        using var harness = new Harness("https://auth.authforge.invalid");
        ReplaceHttpHandler(harness.Client, _ => throw new HttpRequestException(
            "No such host is known. (auth.authforge.invalid:443)", new SocketException((int)SocketError.HostNotFound)));

        AssertValidateFailure(harness, "network_error");
    }

    [Fact]
    public void ValidateLicense_Timeout_IsTheCode_AndTheTextIsInTheError()
    {
        using var server = ScriptedServer.Hanging();
        using var harness = new Harness(server.BaseUrl, requestTimeout: 1);

        AssertValidateFailure(harness, "timeout");
    }

    [Theory]
    [InlineData("{\"status\":\"success\"}", "missing_payload")]
    [InlineData("<html>", "invalid_json_response")]
    public void ValidateLicense_KeepsTheSdksOwnCodes(string body, string code)
    {
        using var server = ScriptedServer.Respond((200, body));
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal(code, result.ErrorCode);
    }

    private static void AssertValidateFailure(Harness harness, string code)
    {
        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal(code, result.ErrorCode);
        var error = Assert.IsType<AuthForgeException>(result.Error);
        Assert.Equal(code, error.Code);
        Assert.StartsWith("url_error:", error.Message);
        Assert.Empty(harness.Failures);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2) }, harness.Sleeps);
    }

    private const string LicenseLimitMessage =
        "rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds";

    // limit, limitPerMinute and retryAfter are the raw JSON values of the 429 body (null: field absent).
    [Theory]
    // The five limits.
    [InlineData("\"license\"", "20", "37", LicenseLimitMessage)]
    [InlineData("\"seat\"", "20", "1", "rate_limited: this device checked this license more than 20 times in the last minute; retry in 1 second")]
    [InlineData("\"device\"", "6", "60", "rate_limited: this device checked this license more than 6 times in the last minute; retry in 60 seconds")]
    [InlineData("\"shared_license\"", "300", "12", "rate_limited: this license was checked more than 300 times in the last minute across all its devices; retry in 12 seconds")]
    [InlineData("\"ip\"", "30", "5", "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds")]
    [InlineData("\"license\"", "1", "2", "rate_limited: this license was checked more than 1 times in the last minute; retry in 2 seconds")]
    [InlineData("\"license\"", "100000", "37", "rate_limited: this license was checked more than 100000 times in the last minute; retry in 37 seconds")]
    // No usable retryAfter: the limit part alone.
    [InlineData("\"license\"", "20", null, "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "61", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "0", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "-5", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "3600", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "\"37\"", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "37.5", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "true", "rate_limited: this license was checked more than 20 times in the last minute")]
    [InlineData("\"license\"", "20", "null", "rate_limited: this license was checked more than 20 times in the last minute")]
    // No usable limit or limitPerMinute (the limit part needs both): the retry part alone.
    [InlineData("\"galaxy\"", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"License\"", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\" license\"", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"\"", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("7", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("null", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("[\"license\"]", "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData(null, "20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", null, "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "\"20\"", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "20.5", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "0", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "-20", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "100001", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "99999999999999999999", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "true", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "null", "37", "rate_limited: retry in 37 seconds")]
    [InlineData(null, null, "1", "rate_limited: retry in 1 second")]
    // Only a number written as a whole number counts: 20.0 and 2e1 are not what the server sends.
    [InlineData("\"license\"", "20.0", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "2e1", "37", "rate_limited: retry in 37 seconds")]
    [InlineData("\"license\"", "20", "37.0", "rate_limited: this license was checked more than 20 times in the last minute")]
    // Nothing usable, or an older server's bare answer: the bare code, as before.
    [InlineData("\"galaxy\"", "\"20\"", "61", "rate_limited")]
    [InlineData("\"license\"", null, null, "rate_limited")]
    [InlineData(null, "20", null, "rate_limited")]
    [InlineData(null, null, null, "rate_limited")]
    public void RateLimited_MessageExplainsTheLimit_AndTheCodeStaysRateLimited(
        string? limit,
        string? limitPerMinute,
        string? retryAfter,
        string expectedMessage)
    {
        using var server = ScriptedServer.Respond((429, RateLimitedBody(limit, limitPerMinute, retryAfter)));
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal("rate_limited", result.ErrorCode);
        Assert.True(AuthForgeClient.IsTransientError(result.ErrorCode));
        Assert.Equal(expectedMessage, Assert.IsType<ArgumentException>(result.Error).Message);
        // The code read back from the message, as LastFailure.Code is for a failed Login().
        Assert.Equal("rate_limited", AuthForgeClient.NormalizeHeartbeatError(result.Error!).Code);
        // The retries are the same three attempts whatever retryAfter says.
        Assert.Equal(3, server.RequestCount);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
        Assert.Empty(harness.Failures);
    }

    [Theory]
    [InlineData("<script>alert(1)</script>")]
    [InlineData("license; retry in 9999 seconds")]
    [InlineData("LICENSE")]
    public void RateLimited_UnknownLimitText_NeverReachesTheFailure(string limitText)
    {
        var body = RateLimitedBody(JsonSerializer.Serialize(limitText), "20", "37");
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.SeedOnlineSession();

        var result = harness.Client.ValidateLicense("license-key");
        Assert.False(harness.Client.Login("license-key"));
        var login = harness.Client.LastFailure!;
        harness.SeedOnlineSession();
        Assert.True(harness.Client.HeartbeatTick());
        var checkIn = harness.Client.LastFailure!;

        var shown = new[]
        {
            result.ErrorCode!, result.Error!.Message,
            login.Code, login.ToString(), login.Exception!.Message,
            checkIn.Code, checkIn.ToString(), checkIn.Exception!.Message,
        }.Concat(harness.Warnings).ToList();
        Assert.All(shown, text => Assert.DoesNotContain(limitText, text, StringComparison.Ordinal));
        Assert.Equal("rate_limited: retry in 37 seconds", result.Error!.Message);
        Assert.Equal("rate_limited: retry in 37 seconds", login.Exception!.Message);
        Assert.Equal("rate_limited: retry in 37 seconds", checkIn.Exception!.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RateLimited_Login_ReportsTheExplanation(bool explained)
    {
        var body = explained ? RateLimitedBody("\"license\"", "20", "60") : RateLimitedBody();
        var expectedMessage = explained
            ? "rate_limited: this license was checked more than 20 times in the last minute; retry in 60 seconds"
            : "rate_limited";
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl);

        Assert.False(harness.Client.Login("license-key"));

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        Assert.Equal(expectedMessage, Assert.IsType<ArgumentException>(error).Message);
        var last = harness.Client.LastFailure!;
        Assert.Equal("login_failed", last.Reason);
        Assert.Equal("rate_limited", last.Code);
        Assert.Equal("login_failed: rate_limited", last.ToString());
        Assert.Same(error, last.Exception);
        Assert.True(AuthForgeClient.IsTransientError(last.Code));
        Assert.False(harness.Client.IsAuthenticated());
        // Three attempts, 2 s and 5 s apart: a retryAfter of 60 makes nothing wait 60 s.
        Assert.Equal(new[] { "/auth/validate", "/auth/validate", "/auth/validate" }, server.Paths);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void RateLimited_CheckIn_ReportsTheExplanation_AndKeepsTheSession()
    {
        using var server = ScriptedServer.Respond((429, RateLimitedBody("\"license\"", "6", "60")));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal("rate_limited", failure.Code);
        Assert.Equal(
            "rate_limited: this license was checked more than 6 times in the last minute; retry in 60 seconds",
            failure.Message);
        Assert.True(failure.IsTransient);
        Assert.Equal("rate_limited", harness.Client.LastFailure!.Code);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(new[] { "/auth/heartbeat", "/auth/heartbeat", "/auth/heartbeat" }, server.Paths);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
    }

    [Fact]
    public void RateLimited_CheckInWithoutOnFailure_WarnsWithTheCodeOnly()
    {
        using var server = ScriptedServer.Respond((429, RateLimitedBody("\"license\"", "6", "37")));
        using var harness = new Harness(server.BaseUrl, withOnFailure: false);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(
            new[] { "AuthForge: background check failed (rate_limited); retrying next interval" },
            harness.Warnings);
        var last = harness.Client.LastFailure!;
        Assert.Equal("rate_limited", last.Code);
        Assert.Equal(
            "rate_limited: this license was checked more than 6 times in the last minute; retry in 37 seconds",
            last.Exception!.Message);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void RateLimited_Renewal_ReportsTheExplanation_AndKeepsTheSession()
    {
        using var server = ScriptedServer.Respond((401, FailedBody("session_expired")));
        server.Script = index => index == 0
            ? (401, FailedBody("session_expired"))
            : (429, RateLimitedBody("\"license\"", "20", "37"));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal("rate_limited", failure.Code);
        Assert.Equal(LicenseLimitMessage, failure.Message);
        Assert.True(failure.IsTransient);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(new[] { "/auth/heartbeat", "/auth/renew", "/auth/renew", "/auth/renew" }, server.Paths);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RateLimited_ActivateOffline_ThrowsTheExplanation(bool explained)
    {
        var body = explained ? RateLimitedBody("\"ip\"", "30", "5") : RateLimitedBody();
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl);

        var ex = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline("license-key"));

        Assert.Equal("rate_limited", ex.Code);
        Assert.Equal(
            explained
                ? "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds"
                : "rate_limited",
            ex.Message);
        Assert.True(ex.IsTransient);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Equal(
            new[] { "/auth/offline/activate", "/auth/offline/activate", "/auth/offline/activate" },
            server.Paths);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void RateLimited_SelfBan_ThrowsTheExplanation(bool withSession, bool explained)
    {
        var body = explained ? RateLimitedBody("\"ip\"", "30", "5") : RateLimitedBody();
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl);

        var ex = Assert.Throws<ArgumentException>(() => withSession
            ? harness.Client.SelfBan(sessionToken: "session-token")
            : harness.Client.SelfBan(licenseKey: "license-key"));

        Assert.Equal(
            explained
                ? "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds"
                : "rate_limited",
            ex.Message);
        Assert.Equal("rate_limited", AuthForgeClient.NormalizeHeartbeatError(ex).Code);
        Assert.Equal(new[] { "/auth/selfban", "/auth/selfban", "/auth/selfban" }, server.Paths);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void RateLimited_MessageComesFromTheLastAttempt()
    {
        using var server = ScriptedServer.Respond((429, RateLimitedBody()));
        server.Script = index => index switch
        {
            0 => (429, RateLimitedBody("\"license\"", "20", "37")),
            1 => (429, RateLimitedBody()),
            _ => (429, RateLimitedBody("\"ip\"", "30", "5")),
        };
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.Equal("rate_limited", result.ErrorCode);
        Assert.Equal(
            "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds",
            result.Error!.Message);
        Assert.Equal(3, server.RequestCount);
    }

    [Fact]
    public void RateLimited_ExplainedOnlyOnEarlierAttempts_EndsAsTheBareCode()
    {
        using var server = ScriptedServer.Respond((429, RateLimitedBody()));
        server.Script = index => index < 2
            ? (429, RateLimitedBody("\"license\"", "20", "37"))
            : (429, RateLimitedBody());
        using var harness = new Harness(server.BaseUrl);

        var result = harness.Client.ValidateLicense("license-key");

        Assert.Equal("rate_limited", result.ErrorCode);
        Assert.Equal("rate_limited", result.Error!.Message);
        Assert.Equal(3, server.RequestCount);
    }

    [Theory]
    [InlineData("{\"message\":\"Too Many Requests\"}")]
    [InlineData("{\"message\":\"Too Many Requests\",\"limit\":\"license\",\"limitPerMinute\":20,\"retryAfter\":37}")]
    public void Gateway429WithoutErrorCode_IsReportedAsBefore(string body)
    {
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        var result = harness.Client.ValidateLicense("license-key");

        Assert.False(result.Valid);
        Assert.Equal("unknown_error", result.ErrorCode);
        Assert.Equal("unknown_error", Assert.IsType<ArgumentException>(result.Error).Message);
        Assert.Equal(3, server.RequestCount);
        Assert.Equal(new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5) }, harness.Sleeps);

        Assert.True(harness.Client.HeartbeatTick());

        var failure = harness.SingleFailure();
        Assert.Equal("unexpected_response", failure.Code);
        Assert.Equal("unexpected_response: status=<missing>, error=<missing>", failure.Message);
        Assert.True(failure.IsTransient);
        Assert.Equal(6, server.RequestCount);
    }

    [Fact]
    public void LimitFields_OnAnotherErrorCode_AreIgnored()
    {
        const string body =
            "{\"status\":\"failed\",\"error\":\"no_credits\",\"limit\":\"license\",\"limitPerMinute\":20,\"retryAfter\":37}";
        using var server = ScriptedServer.Respond((429, body));
        using var harness = new Harness(server.BaseUrl);
        harness.SeedOnlineSession();

        var result = harness.Client.ValidateLicense("license-key");
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal("no_credits", result.ErrorCode);
        Assert.Equal("no_credits", Assert.IsType<ArgumentException>(result.Error).Message);
        var failure = harness.SingleFailure();
        Assert.Equal("no_credits", failure.Code);
        Assert.Equal("no_credits", failure.Message);
        Assert.Equal(2, server.RequestCount);
        Assert.Empty(harness.Sleeps);
    }

    private static string FailedBody(string code)
    {
        return JsonSerializer.Serialize(new Dictionary<string, object?> { ["status"] = "failed", ["error"] = code });
    }

    /// <summary>
    /// A <c>rate_limited</c> answer; each argument is the raw JSON value of its field, or
    /// <c>null</c> to leave the field out. Without arguments it is an older server's answer.
    /// </summary>
    private static string RateLimitedBody(string? limit = null, string? limitPerMinute = null, string? retryAfter = null)
    {
        var body = new StringBuilder("{\"status\":\"failed\",\"error\":\"rate_limited\"");
        if (limit is not null)
        {
            body.Append(",\"limit\":").Append(limit);
        }
        if (limitPerMinute is not null)
        {
            body.Append(",\"limitPerMinute\":").Append(limitPerMinute);
        }
        if (retryAfter is not null)
        {
            body.Append(",\"retryAfter\":").Append(retryAfter);
        }
        return body.Append('}').ToString();
    }

    private static string SuccessBody(string payload, string signature)
    {
        return JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["status"] = "ok",
            ["payload"] = payload,
            ["signature"] = signature,
            ["keyId"] = "signing-key-1",
        });
    }

    private static object? GetField(AuthForgeClient client, string name)
    {
        var field = typeof(AuthForgeClient).GetField(name, InstanceNonPublic);
        Assert.NotNull(field);
        return field!.GetValue(client);
    }

    private static void SetField(AuthForgeClient client, string name, object? value)
    {
        var field = typeof(AuthForgeClient).GetField(name, InstanceNonPublic);
        Assert.NotNull(field);
        field!.SetValue(client, value);
    }

    /// <summary>Answers the client's requests from <paramref name="respond"/> instead of the network.</summary>
    private static void ReplaceHttpHandler(AuthForgeClient client, Func<HttpRequestMessage, HttpResponseMessage> respond)
    {
        ((HttpClient)GetField(client, "_httpClient")!).Dispose();
        SetField(client, "_httpClient", new HttpClient(new StubHandler(respond)));
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_respond(request));
    }

    private static int GetFreeTcpPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static class Vectors
    {
        private static readonly Lazy<JsonDocument> Document = new(() =>
            JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "test_vectors.json"))));

        public static (string Payload, string Signature) Case(string id)
        {
            var entry = Document.Value.RootElement.GetProperty("cases").EnumerateArray()
                .First(e => e.GetProperty("id").GetString() == id);
            return (entry.GetProperty("payload").GetString()!, entry.GetProperty("signature").GetString()!);
        }
    }

    private sealed class Harness : IDisposable
    {
        private readonly object _gate = new();
        private readonly List<(string Reason, Exception? Error)> _failures = new();
        private readonly List<TimeSpan> _sleeps = new();
        private readonly List<int> _exits = new();
        private readonly List<string> _warnings = new();

        public Harness(
            string baseUrl,
            bool onlineHeartbeat = true,
            int requestTimeout = 5,
            Action<AuthForgeClient, string, Exception?>? onFailure = null,
            bool withOnFailure = true,
            bool autoRenew = true)
        {
            Client = new AuthForgeClient(
                "app-id",
                "app-secret",
                TestPublicKey,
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
                        onFailure?.Invoke(Client!, reason, ex);
                    }
                    : null,
                requestTimeout: requestTimeout,
                hwidOverride: "test-hwid");
            Client.AutoRenew = autoRenew;
            Client.SleepFn = delay =>
            {
                lock (_gate)
                {
                    _sleeps.Add(delay);
                }
            };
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
        }

        public IReadOnlyList<int> Exits
        {
            get
            {
                lock (_gate)
                {
                    return _exits.ToList();
                }
            }
        }

        public IReadOnlyList<string> Warnings
        {
            get
            {
                lock (_gate)
                {
                    return _warnings.ToList();
                }
            }
        }

        public AuthForgeClient Client { get; }

        public IReadOnlyList<(string Reason, Exception? Error)> Failures
        {
            get
            {
                lock (_gate)
                {
                    return _failures.ToList();
                }
            }
        }

        public IReadOnlyList<TimeSpan> Sleeps
        {
            get
            {
                lock (_gate)
                {
                    return _sleeps.ToList();
                }
            }
        }

        public AuthForgeException SingleFailure()
        {
            var (reason, error) = Assert.Single(Failures);
            Assert.Equal("heartbeat_failed", reason);
            return Assert.IsType<AuthForgeException>(error);
        }

        public void SeedOnlineSession(long? expiresIn = null, string? payload = null, string? signature = null)
        {
            var expiry = expiresIn ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600;
            var wall = Client.WallClock();
            SetField(Client, "_licenseKey", "license-key");
            SetField(Client, "_sessionToken", "session.seed.token");
            SetField(Client, "_sessionExpiresIn", expiry);
            // A session received now that lasts until expiresIn (negative: already over).
            SetField(Client, "_sessionLifetime", expiry - wall);
            SetField(Client, "_receivedWall", wall);
            SetField(Client, "_receivedMono", Client.MonotonicClock());
            SetField(Client, "_rawPayloadB64", payload);
            SetField(Client, "_signature", signature);
            SetField(Client, "_authenticated", true);
            SetField(Client, "_sessionKind", SessionKind.Online);
        }

        public void Dispose()
        {
            Client.Logout();
        }
    }

    private sealed class ScriptedServer : IDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly (int Status, string Body)[] _script;
        private readonly bool _hang;
        private readonly List<HttpListenerContext> _hungContexts = new();
        private readonly List<string> _paths = new();
        private readonly Thread _thread;
        private int _requestCount;

        private ScriptedServer((int Status, string Body)[] script, bool hang)
        {
            _script = script;
            _hang = hang;
            var port = GetFreeTcpPort();
            BaseUrl = $"http://127.0.0.1:{port}";
            _listener.Prefixes.Add(BaseUrl + "/");
            _listener.Start();
            _thread = new Thread(Serve) { IsBackground = true };
            _thread.Start();
        }

        public static ScriptedServer Respond(params (int Status, string Body)[] script) => new(script, hang: false);

        public static ScriptedServer Hanging() => new(Array.Empty<(int, string)>(), hang: true);

        public string BaseUrl { get; }

        public int RequestCount => Volatile.Read(ref _requestCount);

        public IReadOnlyList<string> Paths
        {
            get
            {
                lock (_paths)
                {
                    return _paths.ToList();
                }
            }
        }

        public Action<int>? BeforeRespond { get; set; }

        /// <summary>When set, answers request <c>index</c> instead of the fixed script.</summary>
        public Func<int, (int Status, string Body)>? Script { get; set; }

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

                lock (_paths)
                {
                    _paths.Add(context.Request.Url!.AbsolutePath);
                }
                var index = Interlocked.Increment(ref _requestCount) - 1;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8))
                {
                    _ = reader.ReadToEnd();
                }
                if (_hang)
                {
                    lock (_hungContexts)
                    {
                        _hungContexts.Add(context);
                    }
                    continue;
                }

                BeforeRespond?.Invoke(index);
                var (status, body) = Script?.Invoke(index) ?? _script[Math.Min(index, _script.Length - 1)];
                try
                {
                    var buffer = Encoding.UTF8.GetBytes(body);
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
            lock (_hungContexts)
            {
                foreach (var context in _hungContexts)
                {
                    context.Response.Abort();
                }
            }
            _listener.Stop();
            _listener.Close();
            _thread.Join(TimeSpan.FromSeconds(2));
        }
    }
}

[CollectionDefinition(Name)]
public class TestNonceCollection
{
    public const string Name = "AuthForgeClient.TestNonceOverride";
}
