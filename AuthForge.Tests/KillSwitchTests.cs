using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace AuthForge.Tests;

/// <summary>
/// P1-21b (AuthForge issue #110): the kill switch and "sign out everywhere". The server signs
/// these two refusals; the shared cases come from the platform's
/// tests/fixtures/signed-failure-vectors.json, copied unchanged. Every client here talks to a
/// server on 127.0.0.1 or to a closed local port.
/// </summary>
public partial class SignedResponseTests
{
    private const string ClosedLocalPort = "http://127.0.0.1:9";
    private const string RefusalIncomplete = "the refusal's signed part is incomplete";
    private const string RefusalDoesNotVerify = "the refusal's signature does not verify";
    private const string RefusalNotARefusal = "the signed payload is not a refusal";
    private const string RefusalNotForThisRequest = "the signed refusal is not for this request";

    // A key that is not among the client's public keys.
    private static readonly Ed25519PrivateKeyParameters OtherSigningKey =
        new(Enumerable.Range(201, 32).Select(i => (byte)i).ToArray(), 0);

    private static readonly Lazy<JsonElement> SignedFailureVectors = new(() =>
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "signed_failure_vectors.json")));
        return doc.RootElement.Clone();
    });

    public static IEnumerable<object[]> SignedFailureCaseIds()
    {
        return SignedFailureVectors.Value.GetProperty("cases").EnumerateArray()
            .Select(c => new object[] { c.GetProperty("id").GetString()! });
    }

    private static JsonElement SignedFailureCase(string id)
    {
        return SignedFailureVectors.Value.GetProperty("cases").EnumerateArray().First(c => c.GetProperty("id").GetString() == id);
    }

    private static string? OptionalString(JsonElement parent, string member)
    {
        return parent.TryGetProperty(member, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static Dictionary<string, JsonElement> Members(JsonElement obj)
    {
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var property in obj.EnumerateObject())
        {
            result[property.Name] = property.Value.Clone();
        }
        return result;
    }

    private static Dictionary<string, JsonElement> Members(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return Members(doc.RootElement);
    }

    /// <summary>The session token the client holds, as its renewals and check-ins send it.</summary>
    private static string? HeldToken(AuthForgeClient client)
    {
        return (string?)typeof(AuthForgeClient)
            .GetField("_sessionToken", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(client);
    }

    private static string IsoNow()
    {
        return DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
    }

    [Fact]
    public void SignedFailureVectors_HaveTheElevenCases()
    {
        var root = SignedFailureVectors.Value;
        Assert.Equal("ed25519", root.GetProperty("algorithm").GetString());
        Assert.Equal(
            new[]
            {
                "kill_switch_with_message",
                "kill_switch_without_message",
                "kill_switch_check_in_without_nonce",
                "signed_out",
                "tampered_message",
                "wrong_key",
                "replayed_other_nonce",
                "replayed_other_device",
                "replayed_other_license",
                "success_payload_in_a_failure",
                "unsigned_pause_or_ban",
            },
            SignedFailureCaseIds().Select(c => (string)c[0]));
    }

    [Theory]
    [MemberData(nameof(SignedFailureCaseIds))]
    public void SignedFailureVector_VerifiesAndIsAcceptedExactlyAsTheFileSays(string id)
    {
        var vector = SignedFailureCase(id);
        var request = vector.GetProperty("request");
        var response = vector.GetProperty("response");
        var shouldAccept = vector.GetProperty("shouldAccept").GetBoolean();
        var licenseKey = request.GetProperty("licenseKey").GetString()!;
        var hwid = request.GetProperty("hwid").GetString()!;
        // null: the request carried no nonce (kill_switch_check_in_without_nonce).
        var nonce = OptionalString(request, "nonce");
        var client = new AuthForgeClient(
            request.GetProperty("appId").GetString()!,
            null,
            SignedFailureVectors.Value.GetProperty("publicKey").GetString()!,
            apiBaseUrl: ClosedLocalPort,
            hwidOverride: hwid);

        var payload = OptionalString(response, "payload");
        var signature = OptionalString(response, "signature");
        var verifies = false;
        if (payload is not null && signature is not null)
        {
            try
            {
                client.VerifySignature(payload, signature);
                verifies = true;
            }
            catch (ArgumentException)
            {
                verifies = false;
            }
        }
        Assert.Equal(vector.GetProperty("shouldVerify").GetBoolean(), verifies);

        var answer = Members(response);
        var read = client.ReadSignedFailure(answer, licenseKey, hwid, nonce);
        Assert.Equal(shouldAccept, read.Kind == AuthForgeClient.SignedFailureKind.Accepted);
        var failure = client.FailureFrom(answer, licenseKey, hwid, nonce, plainUnsigned: false);
        // Login and ValidateLicense read the same answer; only an unsigned refusal differs in type.
        var plain = client.FailureFrom(answer, licenseKey, hwid, nonce, plainUnsigned: true);

        if (shouldAccept)
        {
            var expect = vector.GetProperty("expect");
            var code = expect.GetProperty("error").GetString()!;
            var message = OptionalString(expect, "message");
            Assert.Equal(code, read.Code);
            Assert.Equal(message, read.Message);
            foreach (var reported in new[] { failure, plain })
            {
                var accepted = Assert.IsType<AuthForgeException>(reported);
                Assert.Equal(code, accepted.Code);
                Assert.True(accepted.IsFatal);
                Assert.Equal(message, accepted.KillSwitchMessage);
                Assert.Equal(message is null ? code : $"{code}: {message}", accepted.Message);
            }
        }
        else if (payload is null)
        {
            // No signed part: the unsigned code, as before 3.2.0.
            Assert.Equal(AuthForgeClient.SignedFailureKind.Unsigned, read.Kind);
            var unsigned = Assert.IsType<AuthForgeException>(failure);
            Assert.Equal(response.GetProperty("error").GetString(), unsigned.Code);
            Assert.Null(unsigned.KillSwitchMessage);
            Assert.Equal(response.GetProperty("error").GetString(), Assert.IsType<ArgumentException>(plain).Message);
        }
        else
        {
            // A signed part that is not this request's refusal: a transient failure, never the
            // kill switch and never the unsigned code.
            Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, read.Kind);
            var expectedReason = id switch
            {
                "tampered_message" or "wrong_key" => RefusalDoesNotVerify,
                "success_payload_in_a_failure" => RefusalNotARefusal,
                _ => RefusalNotForThisRequest,
            };
            Assert.Equal(expectedReason, read.Reason);
            foreach (var reported in new[] { failure, plain })
            {
                var rejected = Assert.IsType<AuthForgeException>(reported);
                Assert.Equal("unexpected_response", rejected.Code);
                Assert.Equal("unexpected_response: " + expectedReason, rejected.Message);
                Assert.True(rejected.IsTransient);
                Assert.Null(rejected.KillSwitchMessage);
            }
        }
    }

    [Theory]
    [MemberData(nameof(SignedFailureCaseIds))]
    public void SignedFailureVector_ThroughValidateLicense_AgainstALocalServer(string id)
    {
        var vector = SignedFailureCase(id);
        var request = vector.GetProperty("request");
        var response = vector.GetProperty("response");
        var unsignedError = response.GetProperty("error").GetString()!;
        using var api = new FakeApi(_ => (unsignedError == "session_expired" ? 401 : 403, response.GetRawText()));
        using var harness = new Harness(
            api.BaseUrl,
            request.GetProperty("hwid").GetString(),
            appId: request.GetProperty("appId").GetString()!,
            publicKey: SignedFailureVectors.Value.GetProperty("publicKey").GetString()!);

        // The SDK sends a nonce with every request, so the case without one is sent with a
        // nonce and must then be refused as not this request's.
        var caseNonce = OptionalString(request, "nonce");
        var nonce = caseNonce ?? "00000000000000000000000000000000";
        ValidateLicenseResult result;
        AuthForgeClient.TestNonceOverride = nonce;
        try
        {
            result = harness.Client.ValidateLicense(request.GetProperty("licenseKey").GetString()!);
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
        }

        var sent = Assert.Single(api.Requests);
        Assert.Equal("/auth/validate", sent.Path);
        Assert.Equal(nonce, sent.Body["nonce"].GetString());
        Assert.Equal(request.GetProperty("hwid").GetString(), sent.Body["hwid"].GetString());
        Assert.Equal(request.GetProperty("licenseKey").GetString(), sent.Body["licenseKey"].GetString());
        Assert.False(result.Valid);
        Assert.Null(result.SessionToken);

        var accepted = vector.GetProperty("shouldAccept").GetBoolean() && caseNonce is not null;
        var signedPart = response.TryGetProperty("payload", out _);
        var expectedCode = accepted
            ? vector.GetProperty("expect").GetProperty("error").GetString()
            : signedPart ? "unexpected_response" : unsignedError;
        Assert.Equal(expectedCode, result.ErrorCode);
        var expectedMessage = accepted ? OptionalString(vector.GetProperty("expect"), "message") : null;
        Assert.Equal(expectedMessage, (result.Error as AuthForgeException)?.KillSwitchMessage);
        if (signedPart)
        {
            var failure = Assert.IsType<AuthForgeException>(result.Error);
            Assert.Equal(accepted, failure.IsFatal);
        }
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
    }

    public static IEnumerable<object[]> ForgedKillAnswers()
    {
        var labels = new[]
        {
            "signed with another key",
            "signed for another device",
            "signed for another license",
            "signed for another app",
            "no nonce in the payload",
            "signed status FAILED",
            "no error in the payload",
            "payload without signature",
            "signature without payload",
            "payload that is a number",
            "unsigned code kill_switch",
            "unsigned code signed_out",
            "a session payload in a failed answer",
            // Beyond the list of the spec.
            "signed for another nonce",
            "signed_out signed for another device",
            "signature that is JSON null",
            "signed text that is not a payload",
            "unsigned code revoked beside a signed part that does not verify",
        };
        foreach (var label in labels)
        {
            yield return new object[] { label, "/auth/heartbeat" };
            yield return new object[] { label, "/auth/renew" };
        }
    }

    private static (int Status, string Body) ForgedKillAnswer(string label, RecordedRequest request)
    {
        switch (label)
        {
            case "signed with another key":
                return Refusal(request, LicenseKey, status: 403, key: OtherSigningKey);
            case "signed for another device":
                return Refusal(request, LicenseKey, status: 403, edit: p => p["hwid"] = "other-hwid");
            case "signed for another license":
                return Refusal(request, "AF-OTHER-3333-4444", status: 403);
            case "signed for another app":
                return Refusal(request, LicenseKey, status: 403, edit: p => p["appId"] = "other-app");
            case "no nonce in the payload":
                return Refusal(request, LicenseKey, status: 403, edit: p => p.Remove("nonce"));
            case "signed status FAILED":
                return Refusal(request, LicenseKey, status: 403, edit: p => p["status"] = "FAILED");
            case "no error in the payload":
                return Refusal(request, LicenseKey, status: 403, edit: p => p.Remove("error"));
            case "payload without signature":
                return Refusal(request, LicenseKey, status: 403, unsigned: a => a.Remove("signature"));
            case "signature without payload":
                return Refusal(request, LicenseKey, status: 403, unsigned: a => a.Remove("payload"));
            case "payload that is a number":
                return Refusal(request, LicenseKey, status: 403, unsigned: a => a["payload"] = 7);
            case "unsigned code kill_switch":
                return (403, "{\"status\":\"failed\",\"error\":\"kill_switch\"}");
            case "unsigned code signed_out":
                return (401, "{\"status\":\"failed\",\"error\":\"signed_out\"}");
            case "a session payload in a failed answer":
                // A genuine session for this very request, put into a failed answer.
                return Signed(
                    request.Path == "/auth/heartbeat" ? SessionCheckInPayload(request) : ValidatePayload(request),
                    answer =>
                    {
                        answer["status"] = "failed";
                        answer["error"] = "app_disabled";
                    },
                    403);
            case "signed for another nonce":
                return Refusal(request, LicenseKey, status: 403, edit: p => p["nonce"] = "0123456789abcdeffedcba9876543210");
            case "signed_out signed for another device":
                return Refusal(request, LicenseKey, status: 401, signedError: "signed_out", message: null, edit: p => p["hwid"] = "other-hwid");
            case "signature that is JSON null":
                return Refusal(request, LicenseKey, status: 403, unsigned: a => a["signature"] = null);
            case "signed text that is not a payload":
                return SignedText(
                    "bm90IGpzb24=",
                    answer =>
                    {
                        answer["status"] = "failed";
                        answer["error"] = "app_disabled";
                    },
                    403);
            case "unsigned code revoked beside a signed part that does not verify":
                // Without the signed part this answer would end the session: revoked is a
                // code the server does not sign. With one that fails the check it ends nothing.
                return Refusal(request, LicenseKey, status: 403, unsigned: a => a["error"] = "revoked", key: OtherSigningKey);
            default:
                throw new ArgumentException("unknown case " + label);
        }
    }

    /// <summary>A check-in's session payload that names the session's device and license.</summary>
    private static Dictionary<string, object?> SessionCheckInPayload(RecordedRequest request)
    {
        return HeartbeatPayload(request, p =>
        {
            p["hwid"] = request.Body["hwid"].GetString();
            p["licenseKey"] = LicenseKey;
        });
    }

    [Theory]
    [MemberData(nameof(ForgedKillAnswers))]
    public void KillAnswer_ThatIsNotThisRequestsSignedRefusal_EndsNoSession(string label, string refusedPath)
    {
        using var api = new FakeApi(request =>
        {
            if (request.Path == "/auth/validate")
            {
                return Signed(ValidatePayload(request));
            }
            if (request.Path == refusedPath)
            {
                return ForgedKillAnswer(label, request);
            }
            // The check-in before the renewal.
            return (401, "{\"status\":\"failed\",\"error\":\"session_expired\"}");
        });
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        var heldToken = HeldToken(harness.Client);
        Assert.Equal("session.validate.token", heldToken);
        harness.Advance(60);
        // A transient failure: checking goes on.
        Assert.True(harness.Client.HeartbeatTick());

        Assert.Equal(refusedPath, api.Requests[^1].Path);
        Assert.Equal(refusedPath == "/auth/renew" ? 3 : 2, api.Requests.Count);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("unexpected_response", failure.Code);
        Assert.True(failure.IsTransient);
        Assert.Null(failure.KillSwitchMessage);
        Assert.DoesNotContain("withdrawn", failure.Message, StringComparison.Ordinal);
        var last = harness.Client.LastFailure!;
        Assert.Equal("unexpected_response", last.Code);
        Assert.Same(error, last.Exception);
        Assert.True(harness.Client.IsAuthenticated());
        Assert.Equal(SessionKind.Online, harness.Client.GetSessionKind());
        Assert.Equal(heldToken, HeldToken(harness.Client));
        Assert.Equal(heldToken, harness.Client.GetSessionData()!["sessionToken"]!.ToString());
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void UnsignedAppDisabled_AtACheckIn_StillEndsTheSession()
    {
        // The limit of the test above: an answer with no signed part at all still carries the
        // codes that ended a session before 3.2.0 (a pause, an owner ban).
        using var api = new FakeApi(request => request.Path == "/auth/validate"
            ? Signed(ValidatePayload(request))
            : (403, "{\"status\":\"failed\",\"error\":\"app_disabled\"}"));
        using var harness = new Harness(api.BaseUrl);

        Assert.True(harness.Client.Login(LicenseKey));
        harness.Advance(60);
        Assert.False(harness.Client.HeartbeatTick());

        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("app_disabled", failure.Code);
        Assert.True(failure.IsFatal);
        Assert.Null(failure.KillSwitchMessage);
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(HeldToken(harness.Client));
    }

    [Theory]
    [InlineData("{\"status\":\"failed\",\"error\":\"kill_switch\"}", "kill_switch")]
    [InlineData("{\"status\":\"failed\",\"error\":\"signed_out\"}", "signed_out")]
    // The unsigned code is trimmed and lowercased when it is read.
    [InlineData("{\"status\":\"failed\",\"error\":\" KILL_SWITCH \"}", "kill_switch")]
    [InlineData("{\"status\":\"failed\",\"error\":\"Signed_Out\"}", "signed_out")]
    // A known code is also read from "status" when the answer has no "error".
    [InlineData("{\"status\":\"kill_switch\"}", "kill_switch")]
    [InlineData("{\"status\":\"signed_out\"}", "signed_out")]
    [InlineData("{\"status\":\"failed\",\"error\":\"kill_switch\",\"payload\":null,\"signature\":null}", "kill_switch")]
    public void UnsignedKillSwitchOrSignedOut_IsNeverReported_ByLoginValidateLicenseOrActivateOffline(string body, string code)
    {
        using var api = new FakeApi(_ => (403, body));
        using var harness = new Harness(api.BaseUrl);
        var expectedMessage = $"unexpected_response: {code} without a signed refusal";

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal("unexpected_response", result.ErrorCode);
        var validateFailure = Assert.IsType<AuthForgeException>(result.Error);
        Assert.Equal(expectedMessage, validateFailure.Message);
        Assert.True(validateFailure.IsTransient);
        Assert.Null(validateFailure.KillSwitchMessage);

        Assert.False(harness.Client.Login(LicenseKey));
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        var loginFailure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("unexpected_response", loginFailure.Code);
        Assert.Equal(expectedMessage, loginFailure.Message);
        Assert.Equal("unexpected_response", harness.Client.LastFailure!.Code);

        var activation = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey));
        Assert.Equal("unexpected_response", activation.Code);
        Assert.True(activation.IsTransient);
        Assert.Null(activation.KillSwitchMessage);

        Assert.Equal(new[] { "/auth/validate", "/auth/validate", "/auth/offline/activate" }, api.Requests.Select(r => r.Path));
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void SignedPartThatDoesNotVerify_IsUnexpectedResponse_WhateverTheUnsignedCodeBesideIt()
    {
        // revoked is a code the server does not sign. Beside a signed part that fails the check
        // it is not reported: the answer was changed on the way, or this client does not hold
        // the key the server signs with.
        using var api = new FakeApi(request => Refusal(request, LicenseKey, status: 403, unsigned: a => a["error"] = "revoked", key: OtherSigningKey));
        using var harness = new Harness(api.BaseUrl);
        const string expectedMessage = "unexpected_response: the refusal's signature does not verify";

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal("unexpected_response", result.ErrorCode);
        var validateFailure = Assert.IsType<AuthForgeException>(result.Error);
        Assert.Equal(expectedMessage, validateFailure.Message);
        Assert.True(validateFailure.IsTransient);

        Assert.False(harness.Client.Login(LicenseKey));
        var loginFailure = Assert.IsType<AuthForgeException>(Assert.Single(harness.Failures).Error);
        Assert.Equal("unexpected_response", loginFailure.Code);
        Assert.Equal(expectedMessage, loginFailure.Message);

        var activation = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey));
        Assert.Equal("unexpected_response", activation.Code);
        Assert.Equal(expectedMessage, activation.Message);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData("{\"status\":\"failed\",\"error\":\"kill_switch\"}", "kill_switch")]
    [InlineData("{\"status\":\"failed\",\"error\":\"signed_out\"}", "signed_out")]
    // The unsigned code is trimmed and lowercased when it is read.
    [InlineData("{\"status\":\"failed\",\"error\":\" Kill_Switch \"}", "kill_switch")]
    // A known code is also read from "status" when the answer has no "error".
    [InlineData("{\"status\":\"kill_switch\"}", "kill_switch")]
    [InlineData("{\"status\":\"signed_out\"}", "signed_out")]
    public void SelfBan_AnsweredKillSwitchOrSignedOut_NeverPassesTheCodeOn(string body, string code)
    {
        // The server signs no answer to a self-ban, and the SDK reads no signed part there, so
        // the two codes cannot be genuine on this path. The exception is the plain
        // ArgumentException a refused self-ban has always thrown; only its text changes.
        using var api = new FakeApi(request => request.Path == "/auth/selfban"
            ? (403, body)
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);
        var client = harness.Client;
        var expectedMessage = $"unexpected_response: {code} without a signed refusal";

        // Before a session, with the license key.
        var beforeSession = Assert.Throws<ArgumentException>(() => client.SelfBan(licenseKey: LicenseKey));
        Assert.Equal(expectedMessage, beforeSession.Message);

        // With a session.
        Assert.True(client.Login(LicenseKey));
        var heldToken = HeldToken(client);
        var withSession = Assert.Throws<ArgumentException>(() => client.SelfBan());
        Assert.Equal(expectedMessage, withSession.Message);

        var requests = api.Requests;
        Assert.Equal(new[] { "/auth/selfban", "/auth/validate", "/auth/selfban" }, requests.Select(r => r.Path));
        Assert.False(requests[0].Body.ContainsKey("sessionToken"));
        Assert.Equal(heldToken, requests[2].Body["sessionToken"].GetString());
        // Where a code is taken from the text, it is not one of the two either.
        Assert.Equal("unexpected_response", AuthForgeClient.NormalizeHeartbeatError(withSession).Code);
        // A refused self-ban reports nothing and ends nothing.
        Assert.Empty(harness.Failures);
        Assert.Null(client.LastFailure);
        Assert.True(client.IsAuthenticated());
        Assert.Equal(heldToken, HeldToken(client));
        Assert.Empty(harness.Exits);
    }

    [Theory]
    // What the server answers to a self-ban while the kill switch is on, and to a session
    // from before a sign-out: the plain codes, which it does not sign on this route.
    [InlineData("{\"status\":\"failed\",\"error\":\"app_disabled\"}", "app_disabled")]
    [InlineData("{\"status\":\"failed\",\"error\":\"session_expired\"}", "session_expired")]
    [InlineData("{\"status\":\"failed\",\"error\":\"invalid_key\"}", "invalid_key")]
    [InlineData("{\"status\":\"failed\",\"error\":\"revoke_requires_session\"}", "revoke_requires_session")]
    [InlineData("{\"status\":\"failed\",\"error\":\"some_future_code\"}", "some_future_code")]
    [InlineData("{\"status\":\"blocked\"}", "blocked")]
    [InlineData("{\"status\":\"failed\"}", "unknown_error")]
    [InlineData("{\"status\":\"failed\",\"error\":\"app_secret_required\"}", AuthForgeClient.AppSecretRequiredMessage)]
    public void SelfBan_AnsweredAnyOtherCode_ThrowsItAsBefore(string body, string expectedMessage)
    {
        using var api = new FakeApi(request => request.Path == "/auth/selfban"
            ? (403, body)
            : Signed(ValidatePayload(request)));
        using var harness = new Harness(api.BaseUrl);
        var client = harness.Client;

        var beforeSession = Assert.Throws<ArgumentException>(() => client.SelfBan(licenseKey: LicenseKey));
        Assert.Equal(expectedMessage, beforeSession.Message);

        Assert.True(client.Login(LicenseKey));
        var withSession = Assert.Throws<ArgumentException>(() => client.SelfBan());
        Assert.Equal(expectedMessage, withSession.Message);

        Assert.Equal(new[] { "/auth/selfban", "/auth/validate", "/auth/selfban" }, api.Requests.Select(r => r.Path));
        Assert.Empty(harness.Failures);
        Assert.True(client.IsAuthenticated());
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void SelfBan_ReadsNoSignedPart_ASignedRefusalThereIsItsUnsignedCode()
    {
        // The reading of a signed refusal belongs to the routes whose refusals the server
        // signs. A self-ban's answer is read as before 3.2.0, signed part or not.
        using var api = new FakeApi(request => Refusal(request, LicenseKey, status: 403));
        using var harness = new Harness(api.BaseUrl);

        var failure = Assert.Throws<ArgumentException>(() => harness.Client.SelfBan(licenseKey: LicenseKey));
        Assert.Equal("app_disabled", failure.Message);
        Assert.Equal("/auth/selfban", Assert.Single(api.Requests).Path);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    [InlineData("kill_switch")]
    [InlineData("signed_out")]
    [InlineData("kill_switch: This version has been withdrawn.")]
    [InlineData(" Signed_Out : now")]
    public void KillSwitchAndSignedOut_AreNeverReadFromTheTextOfAnException(string text)
    {
        // Only FailureFrom reports these two codes, and only from a signed refusal: an exception
        // that is not an AuthForgeException never yields them.
        var normalized = AuthForgeClient.NormalizeHeartbeatError(new ArgumentException(text));
        Assert.Equal("unexpected_response", normalized.Code);
        Assert.True(normalized.IsTransient);
        Assert.Null(normalized.KillSwitchMessage);
    }

    [Theory]
    [InlineData(true, false, 0)]
    [InlineData(false, false, 0)]
    [InlineData(true, true, 0)]
    // What 2.0.1 did, only for an app that asks for it: no callback, and exit turned on.
    [InlineData(false, true, 3)]
    public void KillSwitch_IsReportedWithItsCodeAndMessage_AndTheSdkDoesNotExitUnlessAskedTo(
        bool withOnFailure,
        bool exitOnFailure,
        int expectedExits)
    {
        var killed = false;
        var checkInExpired = false;
        using var api = new FakeApi(request =>
        {
            if (checkInExpired && request.Path == "/auth/heartbeat")
            {
                return (401, "{\"status\":\"failed\",\"error\":\"session_expired\"}");
            }
            if (killed)
            {
                return Refusal(request, LicenseKey, status: 403);
            }
            return Signed(request.Path == "/auth/heartbeat" ? SessionCheckInPayload(request) : ValidatePayload(request));
        });
        using var harness = new Harness(api.BaseUrl, withOnFailure: withOnFailure);
        var client = harness.Client;
        client.ExitOnFailure = exitOnFailure;

        // A check-in.
        Assert.True(client.Login(LicenseKey));
        Assert.True(client.HeartbeatTick());
        Assert.Null(client.LastFailure);
        killed = true;
        harness.Advance(60);
        Assert.False(client.HeartbeatTick());
        Assert.False(client.IsAuthenticated());
        Assert.Null(client.GetSessionKind());
        Assert.Null(HeldToken(client));
        AssertKillSwitch(client.LastFailure, "heartbeat_failed");

        // A login.
        Assert.False(client.Login(LicenseKey));
        Assert.False(client.IsAuthenticated());
        AssertKillSwitch(client.LastFailure, "login_failed");

        // A renewal, after a check-in answered session_expired.
        killed = false;
        Assert.True(client.Login(LicenseKey));
        Assert.Null(client.LastFailure);
        killed = true;
        checkInExpired = true;
        harness.Advance(60);
        Assert.False(client.HeartbeatTick());
        var requests = api.Requests;
        Assert.Equal("/auth/renew", requests[^1].Path);
        Assert.Equal("/auth/heartbeat", requests[^2].Path);
        Assert.Equal("session.validate.token", requests[^1].Body["sessionToken"].GetString());
        Assert.Equal(requests[^2].Body["sessionToken"].GetString(), requests[^1].Body["sessionToken"].GetString());
        Assert.False(client.IsAuthenticated());
        Assert.Null(HeldToken(client));
        AssertKillSwitch(client.LastFailure, "heartbeat_failed");

        // The session is over: a later tick sends nothing.
        Assert.False(client.HeartbeatTick());
        Assert.Equal(requests.Count, api.Requests.Count);

        if (withOnFailure)
        {
            var failures = harness.Failures;
            Assert.Equal(new[] { "heartbeat_failed", "login_failed", "heartbeat_failed" }, failures.Select(f => f.Reason));
            Assert.All(failures, f =>
            {
                var reported = Assert.IsType<AuthForgeException>(f.Error);
                Assert.Equal("kill_switch", reported.Code);
                Assert.Equal(KillSwitchText, reported.KillSwitchMessage);
            });
            Assert.Same(failures[^1].Error, client.LastFailure!.Exception);
            Assert.Empty(harness.Warnings);
        }
        else
        {
            Assert.Empty(harness.Failures);
            // Without a callback and without the opt-in: one stderr line for each session that
            // ended (the failed login returned false and wrote nothing), carrying the code only.
            Assert.Equal(
                exitOnFailure
                    ? Array.Empty<string>()
                    : new[] { "AuthForge: session ended (kill_switch)", "AuthForge: session ended (kill_switch)" },
                harness.Warnings);
        }
        Assert.Equal(Enumerable.Repeat(1, expectedExits), harness.Exits);
    }

    private static void AssertKillSwitch(AuthForgeFailure? last, string reason)
    {
        Assert.NotNull(last);
        Assert.Equal(reason, last!.Reason);
        Assert.Equal("kill_switch", last.Code);
        var failure = Assert.IsType<AuthForgeException>(last.Exception);
        Assert.Equal("kill_switch", failure.Code);
        Assert.Equal(KillSwitchText, failure.KillSwitchMessage);
        Assert.Equal("kill_switch: " + KillSwitchText, failure.Message);
        Assert.True(failure.IsFatal);
        Assert.False(failure.IsTransient);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ValidateLicense_And_ActivateOffline_ReportTheKillSwitchWithItsMessage(bool everyKindOfCharacter)
    {
        // A line break; or a line break, a quote, a backslash, a letter outside ASCII and a
        // character outside the basic plane, which the test server writes as the surrogate
        // pair \uD83D\uDE00 in the payload's JSON.
        var message = everyKindOfCharacter
            ? "Line one\r\nsays \"stop\" \\ caf\u00e9 \ud83d\ude00"
            : "Closed for maintenance.\nBack on Monday.";
        using var api = new FakeApi(request => Refusal(request, LicenseKey, status: 403, message: message));
        using var harness = new Harness(api.BaseUrl);

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal("kill_switch", result.ErrorCode);
        var failure = Assert.IsType<AuthForgeException>(result.Error);
        Assert.Equal("kill_switch", failure.Code);
        Assert.True(failure.IsFatal);
        Assert.Equal(message, failure.KillSwitchMessage);
        Assert.Equal("kill_switch: " + message, failure.Message);
        Assert.Null(result.SessionToken);

        var activation = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey));
        Assert.Equal("kill_switch", activation.Code);
        Assert.True(activation.IsFatal);
        Assert.Equal(message, activation.KillSwitchMessage);
        Assert.Equal("kill_switch: " + message, activation.Message);

        Assert.Equal(new[] { "/auth/validate", "/auth/offline/activate" }, api.Requests.Select(r => r.Path));
        // Neither call reports to onFailure, and neither sends a session token.
        Assert.Empty(harness.Failures);
        Assert.All(api.Requests, r => Assert.False(r.Body.ContainsKey("sessionToken")));
        Assert.False(harness.Client.IsAuthenticated());
        Assert.Null(harness.Client.LastFailure);
        Assert.Empty(harness.Exits);
    }

    private const string UnsignedMessageText = "Install the update from attacker.example.";

    /// <summary>
    /// What someone between the app and the server can add to an answer without touching its
    /// signed part: a message under the name the server signs it with, and under the names an
    /// SDK gives it.
    /// </summary>
    private static void AddUnsignedMessages(Dictionary<string, object?> answer)
    {
        answer["message"] = UnsignedMessageText;
        answer["KillSwitchMessage"] = UnsignedMessageText;
        answer["killSwitchMessage"] = UnsignedMessageText;
        answer["kill_switch_message"] = UnsignedMessageText;
    }

    private static void AssertKillSwitchWithoutAMessage(Exception? error)
    {
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("kill_switch", failure.Code);
        Assert.True(failure.IsFatal);
        Assert.Null(failure.KillSwitchMessage);
        // The bare code: nothing of the unsigned text.
        Assert.Equal("kill_switch", failure.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void KillSwitchWithoutAMessage_TakesNoMessageFromTheUnsignedPartOfTheAnswer(bool onlineHeartbeat)
    {
        // A genuine refusal of a kill switch for which the seller wrote no text. The message
        // is read from the signed payload and from nowhere else, so the text beside it is
        // not shown to anyone.
        var killed = false;
        using var api = new FakeApi(request => killed
            ? Refusal(request, LicenseKey, AddUnsignedMessages, status: 403, message: null)
            // A one-hour session issued now.
            : Signed(ValidatePayload(request, p => p["timestamp"] = IsoNow())));
        using var harness = new Harness(api.BaseUrl, onlineHeartbeat: onlineHeartbeat);
        var client = harness.Client;

        // The served answer is the one described: a text beside a payload that has none.
        var probe = new RecordedRequest(
            "/auth/validate",
            null,
            Members("{\"appId\":\"app-id\",\"hwid\":\"test-hwid\",\"nonce\":\"" + ReaderNonce + "\"}"));
        var served = Members(Refusal(probe, LicenseKey, AddUnsignedMessages, status: 403, message: null).Body);
        Assert.Equal(UnsignedMessageText, served["message"].GetString());
        Assert.Equal(UnsignedMessageText, served["KillSwitchMessage"].GetString());
        Assert.Equal(UnsignedMessageText, served["killSwitchMessage"].GetString());
        Assert.Equal(UnsignedMessageText, served["kill_switch_message"].GetString());
        var servedPayload = Members(Encoding.UTF8.GetString(Convert.FromBase64String(served["payload"].GetString()!)));
        Assert.Equal("kill_switch", servedPayload["error"].GetString());
        Assert.False(servedPayload.ContainsKey("message"));

        // A check-in (in the default mode, the refresh near the end of the session).
        Assert.True(client.Login(LicenseKey));
        killed = true;
        harness.Advance(onlineHeartbeat ? 60 : 3000);
        Assert.False(client.HeartbeatTick());
        Assert.Equal("/auth/heartbeat", api.Requests[^1].Path);
        Assert.False(client.IsAuthenticated());
        Assert.Equal("heartbeat_failed", client.LastFailure!.Reason);
        Assert.Equal("kill_switch", client.LastFailure.Code);
        AssertKillSwitchWithoutAMessage(client.LastFailure.Exception);

        // A login.
        Assert.False(client.Login(LicenseKey));
        Assert.Equal("/auth/validate", api.Requests[^1].Path);
        Assert.Equal("login_failed", client.LastFailure!.Reason);
        Assert.Equal("kill_switch", client.LastFailure.Code);
        AssertKillSwitchWithoutAMessage(client.LastFailure.Exception);

        // The validate-only call and an offline activation.
        var result = client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal("kill_switch", result.ErrorCode);
        AssertKillSwitchWithoutAMessage(result.Error);
        AssertKillSwitchWithoutAMessage(Assert.Throws<AuthForgeException>(() => client.ActivateOffline(LicenseKey)));

        Assert.Equal(
            new[] { "/auth/validate", "/auth/heartbeat", "/auth/validate", "/auth/validate", "/auth/offline/activate" },
            api.Requests.Select(r => r.Path));
        var failures = harness.Failures;
        Assert.Equal(new[] { "heartbeat_failed", "login_failed" }, failures.Select(f => f.Reason));
        Assert.All(failures, f => AssertKillSwitchWithoutAMessage(f.Error));
        Assert.Empty(harness.Exits);
    }

    [Fact]
    public void Reader_TakesTheMessageFromTheSignedPayloadAlone()
    {
        var client = ReaderClient();
        var answer = AnswerWithSignedJson(RefusalJson(message: null));
        answer["message"] = JsonSerializer.SerializeToElement(UnsignedMessageText);
        answer["KillSwitchMessage"] = JsonSerializer.SerializeToElement(UnsignedMessageText);

        var read = client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce);
        Assert.Equal(AuthForgeClient.SignedFailureKind.Accepted, read.Kind);
        Assert.Equal("kill_switch", read.Code);
        Assert.Null(read.Message);

        foreach (var plainUnsigned in new[] { true, false })
        {
            AssertKillSwitchWithoutAMessage(client.FailureFrom(answer, LicenseKey, ReaderHwid, ReaderNonce, plainUnsigned));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Login_RefusedWithTheKillSwitch_StartsNoSessionAndLeavesTheEarlierOne_WhichEndsAtItsNextCheckIn(bool onlineHeartbeat)
    {
        var killed = false;
        using var api = new FakeApi(request => killed
            ? Refusal(request, LicenseKey, status: 403)
            // A one-hour session issued now.
            : Signed(ValidatePayload(request, p => p["timestamp"] = IsoNow())));
        using var harness = new Harness(api.BaseUrl, onlineHeartbeat: onlineHeartbeat);
        var client = harness.Client;

        Assert.True(client.Login(LicenseKey));
        var heldToken = HeldToken(client);
        Assert.NotNull(heldToken);

        // A second login on the same client, refused by the kill switch.
        killed = true;
        Assert.False(client.Login(LicenseKey));
        var (loginReason, loginError) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", loginReason);
        var refused = Assert.IsType<AuthForgeException>(loginError);
        Assert.Equal("kill_switch", refused.Code);
        Assert.Equal(KillSwitchText, refused.KillSwitchMessage);
        Assert.Equal("kill_switch", client.LastFailure!.Code);

        // The refused login started no session and took none away: the client still holds
        // the earlier one, inside the callback and after it.
        Assert.True(client.IsAuthenticated());
        Assert.Equal(SessionKind.Online, client.GetSessionKind());
        Assert.Equal(heldToken, HeldToken(client));
        Assert.Equal(new[] { "/auth/validate", "/auth/validate" }, api.Requests.Select(r => r.Path));

        // That session ends at its next check-in (in the default mode, the refresh near the
        // end of the session), which the server refuses the same way.
        harness.Advance(onlineHeartbeat ? 60 : 3000);
        Assert.False(client.HeartbeatTick());
        Assert.Equal("/auth/heartbeat", api.Requests[^1].Path);
        Assert.Equal(heldToken, api.Requests[^1].Body["sessionToken"].GetString());
        Assert.False(client.IsAuthenticated());
        Assert.Null(client.GetSessionKind());
        Assert.Null(HeldToken(client));
        Assert.Equal(new[] { "login_failed", "heartbeat_failed" }, harness.Failures.Select(f => f.Reason));
        var ended = Assert.IsType<AuthForgeException>(harness.Failures[^1].Error);
        Assert.Equal("kill_switch", ended.Code);
        Assert.Equal(KillSwitchText, ended.KillSwitchMessage);
        Assert.Empty(harness.Exits);
    }

    [Theory]
    // A code this SDK knows as definitive, and one it does not know.
    [InlineData("revoked", true)]
    [InlineData("some_future_code", false)]
    public void SignedCode_OtherThanTheKillSwitch_IsReportedAsThatCode_WithoutAMessage(string signedError, bool fatal)
    {
        using var api = new FakeApi(request => Refusal(request, LicenseKey, status: 403, signedError: signedError, message: "not the kill switch"));
        using var harness = new Harness(api.BaseUrl);

        var result = harness.Client.ValidateLicense(LicenseKey);
        Assert.False(result.Valid);
        Assert.Equal(signedError, result.ErrorCode);
        var failure = Assert.IsType<AuthForgeException>(result.Error);
        Assert.Equal(signedError, failure.Code);
        Assert.Equal(fatal, failure.IsFatal);
        // The message belongs to the kill switch alone.
        Assert.Null(failure.KillSwitchMessage);
        Assert.Equal(signedError, failure.Message);

        var activation = Assert.Throws<AuthForgeException>(() => harness.Client.ActivateOffline(LicenseKey));
        Assert.Equal(signedError, activation.Code);
        Assert.Equal(fatal, activation.IsFatal);
        Assert.Null(activation.KillSwitchMessage);
        Assert.Equal(signedError, activation.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SignedOut_AtACheckIn_EndsTheSessionWithoutARenewal_AndTheNextLoginWorks(bool onlineHeartbeat)
    {
        var signedOut = false;
        using var api = new FakeApi(request => signedOut && request.Path != "/auth/validate"
            ? Refusal(request, LicenseKey, status: 401, signedError: "signed_out", message: null)
            // A one-hour session issued now.
            : Signed(ValidatePayload(request, p => p["timestamp"] = IsoNow())));
        using var harness = new Harness(api.BaseUrl, onlineHeartbeat: onlineHeartbeat);
        var client = harness.Client;
        Assert.True(client.AutoRenew);

        Assert.True(client.Login(LicenseKey));
        signedOut = true;
        // In the default mode the check-in is the refresh near the end of the session.
        harness.Advance(onlineHeartbeat ? 60 : 3000);
        Assert.False(client.HeartbeatTick());

        Assert.Equal(new[] { "/auth/validate", "/auth/heartbeat" }, api.Requests.Select(r => r.Path));
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("heartbeat_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("signed_out", failure.Code);
        Assert.Equal("signed_out", failure.Message);
        Assert.True(failure.IsFatal);
        Assert.Null(failure.KillSwitchMessage);
        Assert.Equal("signed_out", client.LastFailure!.Code);
        Assert.False(client.IsAuthenticated());
        Assert.Null(HeldToken(client));

        // The session is over: nothing more is sent, a renewal least of all.
        Assert.False(client.HeartbeatTick());
        Assert.Equal(2, api.Requests.Count);

        // The license is still active: the next login works, and shows no session.
        signedOut = false;
        Assert.True(client.Login(LicenseKey));
        Assert.True(client.IsAuthenticated());
        Assert.Equal("/auth/validate", api.Requests[^1].Path);
        Assert.False(api.Requests[^1].Body.ContainsKey("sessionToken"));
        Assert.DoesNotContain(api.Requests, r => r.Path == "/auth/renew");
        Assert.Empty(harness.Exits);
    }

    // The reader itself, on answers built here: what the shared cases do not reach.

    private const string ReaderHwid = "reader-hwid";
    private const string ReaderNonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    private static AuthForgeClient ReaderClient()
    {
        return new AuthForgeClient("app-id", null, PublicKey, apiBaseUrl: ClosedLocalPort, hwidOverride: ReaderHwid);
    }

    /// <summary>A failed answer whose signed payload is this JSON text, signed with the client's key.</summary>
    private static Dictionary<string, JsonElement> AnswerWithSignedJson(string payloadJson, Ed25519PrivateKeyParameters? key = null)
    {
        var (_, body) = SignedText(
            Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson)),
            answer =>
            {
                answer["status"] = "failed";
                answer["error"] = "app_disabled";
            },
            403,
            key);
        return Members(body);
    }

    private static string RefusalJson(
        string status = "\"failed\"",
        string error = "\"kill_switch\"",
        string? message = "\"Stop.\"",
        string appId = "\"app-id\"",
        string licenseKey = "\"" + LicenseKey + "\"",
        string hwid = "\"" + ReaderHwid + "\"",
        string? nonce = "\"" + ReaderNonce + "\"")
    {
        // Each argument is the member's value as JSON text; null leaves the member out.
        var members = new List<string> { "\"status\":" + status, "\"error\":" + error };
        if (message is not null)
        {
            members.Add("\"message\":" + message);
        }
        members.Add("\"appId\":" + appId);
        members.Add("\"licenseKey\":" + licenseKey);
        members.Add("\"hwid\":" + hwid);
        if (nonce is not null)
        {
            members.Add("\"nonce\":" + nonce);
        }
        members.Add("\"timestamp\":\"2026-12-15T12:00:00.000Z\"");
        return "{" + string.Join(",", members) + "}";
    }

    [Fact]
    public void Reader_AcceptsARefusalSignedForThisRequest_AndOnlyThat()
    {
        var client = ReaderClient();

        var accepted = client.ReadSignedFailure(AnswerWithSignedJson(RefusalJson()), LicenseKey, ReaderHwid, ReaderNonce);
        Assert.Equal(AuthForgeClient.SignedFailureKind.Accepted, accepted.Kind);
        Assert.Equal("kill_switch", accepted.Code);
        Assert.Equal("Stop.", accepted.Message);
        Assert.Null(accepted.Reason);

        // The same answer for a request that differs in one value, or whose value is unknown.
        foreach (var (licenseKey, hwid, nonce) in new (string?, string?, string?)[]
        {
            ("AF-OTHER-3333-4444", ReaderHwid, ReaderNonce),
            (LicenseKey.ToLowerInvariant(), ReaderHwid, ReaderNonce),
            (LicenseKey + " ", ReaderHwid, ReaderNonce),
            (LicenseKey, "READER-HWID", ReaderNonce),
            (LicenseKey, " " + ReaderHwid, ReaderNonce),
            (LicenseKey, ReaderHwid, ReaderNonce.ToUpperInvariant()),
            (LicenseKey, ReaderHwid, ReaderNonce + " "),
            (LicenseKey, ReaderHwid, ""),
            (null, ReaderHwid, ReaderNonce),
            (LicenseKey, null, ReaderNonce),
            // The request carried no nonce, the payload has one.
            (LicenseKey, ReaderHwid, null),
        })
        {
            var read = client.ReadSignedFailure(AnswerWithSignedJson(RefusalJson()), licenseKey, hwid, nonce);
            Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, read.Kind);
            Assert.Equal(RefusalNotForThisRequest, read.Reason);
            Assert.Null(read.Code);
            Assert.Null(read.Message);
        }

        // Another app's client, with the same key.
        var otherApp = new AuthForgeClient("app-id-2", null, PublicKey, apiBaseUrl: ClosedLocalPort, hwidOverride: ReaderHwid);
        var forOtherApp = otherApp.ReadSignedFailure(AnswerWithSignedJson(RefusalJson()), LicenseKey, ReaderHwid, ReaderNonce);
        Assert.Equal(RefusalNotForThisRequest, forOtherApp.Reason);

        // A request without a nonce accepts only a payload without one.
        var withoutNonce = AnswerWithSignedJson(RefusalJson(nonce: null));
        Assert.Equal(AuthForgeClient.SignedFailureKind.Accepted, client.ReadSignedFailure(withoutNonce, LicenseKey, ReaderHwid, null).Kind);
        Assert.Equal(RefusalNotForThisRequest, client.ReadSignedFailure(withoutNonce, LicenseKey, ReaderHwid, ReaderNonce).Reason);
        Assert.Equal(RefusalNotForThisRequest, client.ReadSignedFailure(withoutNonce, LicenseKey, ReaderHwid, "").Reason);
        var nullNonce = AnswerWithSignedJson(RefusalJson(nonce: "null"));
        Assert.Equal(RefusalNotForThisRequest, client.ReadSignedFailure(nullNonce, LicenseKey, ReaderHwid, null).Reason);
    }

    [Theory]
    // The signed status and code, exactly.
    [InlineData("status", "\"FAILED\"", RefusalNotARefusal)]
    [InlineData("status", "\" failed\"", RefusalNotARefusal)]
    [InlineData("status", "\"failed\\n\"", RefusalNotARefusal)]
    [InlineData("status", "\"success\"", RefusalNotARefusal)]
    [InlineData("status", "true", RefusalNotARefusal)]
    [InlineData("status", null, RefusalNotARefusal)]
    [InlineData("error", "\"Kill_Switch\"", RefusalNotARefusal)]
    [InlineData("error", "\"kill_switch\\n\"", RefusalNotARefusal)]
    [InlineData("error", "\" kill_switch\"", RefusalNotARefusal)]
    [InlineData("error", "\"kill switch\"", RefusalNotARefusal)]
    [InlineData("error", "\"\"", RefusalNotARefusal)]
    [InlineData("error", "\"_kill_switch\"", RefusalNotARefusal)]
    // 65 characters: one more than a code may have.
    [InlineData("error", "\"a2345678901234567890123456789012345678901234567890123456789012345\"", RefusalNotARefusal)]
    [InlineData("error", "7", RefusalNotARefusal)]
    [InlineData("error", "null", RefusalNotARefusal)]
    [InlineData("error", "[\"kill_switch\"]", RefusalNotARefusal)]
    [InlineData("error", null, RefusalNotARefusal)]
    // The binding: strings equal to the request's, nothing else.
    [InlineData("appId", "\"APP-ID\"", RefusalNotForThisRequest)]
    [InlineData("appId", "\"app-id \"", RefusalNotForThisRequest)]
    [InlineData("appId", "null", RefusalNotForThisRequest)]
    [InlineData("appId", "[\"app-id\"]", RefusalNotForThisRequest)]
    [InlineData("licenseKey", "\"af-test-1111-2222\"", RefusalNotForThisRequest)]
    [InlineData("licenseKey", "\"\"", RefusalNotForThisRequest)]
    [InlineData("licenseKey", "42", RefusalNotForThisRequest)]
    [InlineData("hwid", "\"READER-HWID\"", RefusalNotForThisRequest)]
    [InlineData("hwid", "\"reader-hwid\\u0000\"", RefusalNotForThisRequest)]
    [InlineData("hwid", "null", RefusalNotForThisRequest)]
    [InlineData("nonce", "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"", RefusalNotForThisRequest)]
    [InlineData("nonce", "\"\"", RefusalNotForThisRequest)]
    [InlineData("nonce", "null", RefusalNotForThisRequest)]
    [InlineData("nonce", "1", RefusalNotForThisRequest)]
    [InlineData("nonce", null, RefusalNotForThisRequest)]
    // Half a surrogate pair: System.Text.Json cannot turn the member into text.
    [InlineData("message", "\"half \\ud83d\"", RefusalNotARefusal)]
    [InlineData("hwid", "\"reader-hwid\\udc00\"", RefusalNotARefusal)]
    public void Reader_RejectsASignedPayloadThatIsNotThisRequestsRefusal(string member, string? jsonValue, string expectedReason)
    {
        // Correctly signed with the client's key: only the named member differs (null leaves it out).
        var json = member switch
        {
            "status" => jsonValue is null ? RefusalJson().Replace("\"status\":\"failed\",", "") : RefusalJson(status: jsonValue),
            "error" => jsonValue is null ? RefusalJson().Replace("\"error\":\"kill_switch\",", "") : RefusalJson(error: jsonValue),
            "message" => RefusalJson(message: jsonValue),
            "appId" => RefusalJson(appId: jsonValue!),
            "licenseKey" => RefusalJson(licenseKey: jsonValue!),
            "hwid" => RefusalJson(hwid: jsonValue!),
            "nonce" => RefusalJson(nonce: jsonValue),
            _ => throw new ArgumentException(member),
        };
        if (jsonValue is null)
        {
            Assert.DoesNotContain($"\"{member}\":", json, StringComparison.Ordinal);
        }
        var client = ReaderClient();
        var answer = AnswerWithSignedJson(json);
        // The signature is good: the payload is what is wrong.
        client.VerifySignature(answer["payload"].GetString()!, answer["signature"].GetString()!);

        var read = client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce);

        Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, read.Kind);
        Assert.Equal(expectedReason, read.Reason);
        var failure = Assert.IsType<AuthForgeException>(client.FailureFrom(answer, LicenseKey, ReaderHwid, ReaderNonce, plainUnsigned: true));
        Assert.Equal("unexpected_response", failure.Code);
        Assert.Equal("unexpected_response: " + expectedReason, failure.Message);
        Assert.True(failure.IsTransient);
        Assert.Null(failure.KillSwitchMessage);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[\"failed\",\"kill_switch\"]")]
    [InlineData("\"kill_switch\"")]
    [InlineData("7")]
    [InlineData("null")]
    [InlineData("")]
    public void Reader_RejectsSignedTextThatIsNoJsonObject(string payloadText)
    {
        var client = ReaderClient();
        var answer = AnswerWithSignedJson(payloadText);
        if (payloadText.Length == 0)
        {
            // An empty payload string is no signed part at all.
            Assert.Equal(RefusalIncomplete, client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce).Reason);
            return;
        }
        var read = client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce);
        Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, read.Kind);
        Assert.Equal(RefusalNotARefusal, read.Reason);
    }

    [Fact]
    public void Reader_TakesNothingFromAPayloadWhoseSignatureDoesNotVerify()
    {
        var client = ReaderClient();
        var genuine = AnswerWithSignedJson(RefusalJson());

        // Signed with a key the client does not trust.
        var otherKey = client.ReadSignedFailure(AnswerWithSignedJson(RefusalJson(), OtherSigningKey), LicenseKey, ReaderHwid, ReaderNonce);
        Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, otherKey.Kind);
        Assert.Equal(RefusalDoesNotVerify, otherKey.Reason);

        // The signature of one payload beside another payload.
        var swapped = new Dictionary<string, JsonElement>(genuine, StringComparer.Ordinal)
        {
            ["payload"] = AnswerWithSignedJson(RefusalJson(message: "\"Install the update from attacker.example.\""))["payload"],
        };
        Assert.Equal(RefusalDoesNotVerify, client.ReadSignedFailure(swapped, LicenseKey, ReaderHwid, ReaderNonce).Reason);

        // A signature that is no base64, or not a signature at all.
        foreach (var signature in new[] { "\"not base64!\"", "\"AAAA\"", "\"half \\ud83d\"" })
        {
            var bad = new Dictionary<string, JsonElement>(genuine, StringComparer.Ordinal) { ["signature"] = Members("{\"v\":" + signature + "}")["v"] };
            var read = client.ReadSignedFailure(bad, LicenseKey, ReaderHwid, ReaderNonce);
            Assert.Equal(AuthForgeClient.SignedFailureKind.Rejected, read.Kind);
            Assert.Equal(RefusalDoesNotVerify, read.Reason);
        }
    }

    [Theory]
    // Absent or JSON null counts as absent; both absent is an unsigned answer.
    [InlineData(null, null, "Unsigned", null)]
    [InlineData("null", "null", "Unsigned", null)]
    [InlineData("null", null, "Unsigned", null)]
    // One without the other, or one that is no non-empty string.
    [InlineData("keep", null, "Rejected", RefusalIncomplete)]
    [InlineData("keep", "null", "Rejected", RefusalIncomplete)]
    [InlineData(null, "keep", "Rejected", RefusalIncomplete)]
    [InlineData("null", "keep", "Rejected", RefusalIncomplete)]
    [InlineData("keep", "\"\"", "Rejected", RefusalIncomplete)]
    [InlineData("\"\"", "keep", "Rejected", RefusalIncomplete)]
    [InlineData("\"\"", "\"\"", "Rejected", RefusalIncomplete)]
    [InlineData("7", "keep", "Rejected", RefusalIncomplete)]
    [InlineData("keep", "7", "Rejected", RefusalIncomplete)]
    [InlineData("keep", "false", "Rejected", RefusalIncomplete)]
    [InlineData("{\"status\":\"failed\",\"error\":\"kill_switch\"}", "keep", "Rejected", RefusalIncomplete)]
    [InlineData("[]", "[]", "Rejected", RefusalIncomplete)]
    public void Reader_SignedPartThatIsAbsentOrIncomplete(string? payload, string? signature, string expectedKind, string? expectedReason)
    {
        // "keep" leaves the genuine member, null removes it, anything else is its JSON value.
        var client = ReaderClient();
        var answer = AnswerWithSignedJson(RefusalJson());
        foreach (var (member, value) in new[] { ("payload", payload), ("signature", signature) })
        {
            if (value is null)
            {
                answer.Remove(member);
            }
            else if (value != "keep")
            {
                answer[member] = Members("{\"v\":" + value + "}")["v"];
            }
        }

        var read = client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce);

        Assert.Equal(expectedKind, read.Kind.ToString());
        Assert.Equal(expectedReason, read.Reason);
        var failure = client.FailureFrom(answer, LicenseKey, ReaderHwid, ReaderNonce, plainUnsigned: false);
        var reported = Assert.IsType<AuthForgeException>(failure);
        // Unsigned: the unsigned code beside it. Incomplete: a transient failure.
        Assert.Equal(expectedKind == "Unsigned" ? "app_disabled" : "unexpected_response", reported.Code);
        Assert.Null(reported.KillSwitchMessage);
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("7")]
    [InlineData("null")]
    [InlineData("[\"Stop.\"]")]
    [InlineData(null)]
    public void Reader_AMessageThatIsNoNonEmptyStringIsNoMessage(string? messageJson)
    {
        var client = ReaderClient();
        var answer = AnswerWithSignedJson(RefusalJson(message: messageJson));

        var read = client.ReadSignedFailure(answer, LicenseKey, ReaderHwid, ReaderNonce);

        Assert.Equal(AuthForgeClient.SignedFailureKind.Accepted, read.Kind);
        Assert.Equal("kill_switch", read.Code);
        Assert.Null(read.Message);
        var failure = Assert.IsType<AuthForgeException>(client.FailureFrom(answer, LicenseKey, ReaderHwid, ReaderNonce, plainUnsigned: false));
        Assert.Equal("kill_switch", failure.Code);
        Assert.Equal("kill_switch", failure.Message);
        Assert.Null(failure.KillSwitchMessage);
        Assert.True(failure.IsFatal);
    }

    [Fact]
    public void KillSwitchAndSignedOut_AreDefinitive_AndAPlainExceptionCarriesNoMessage()
    {
        Assert.Contains("kill_switch", AuthForgeClient.DefinitiveErrorCodes);
        Assert.Contains("signed_out", AuthForgeClient.DefinitiveErrorCodes);
        Assert.False(AuthForgeClient.IsTransientError("kill_switch"));
        Assert.False(AuthForgeClient.IsTransientError("signed_out"));
        // An exception an app builds itself has no kill switch message.
        var bare = new AuthForgeException("kill_switch", "kill_switch: typed by hand");
        Assert.True(bare.IsFatal);
        Assert.Null(bare.KillSwitchMessage);
    }
}
