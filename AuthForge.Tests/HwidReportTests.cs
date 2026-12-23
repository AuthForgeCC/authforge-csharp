using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AuthForge.Tests;

/// <summary>
/// What a client says about its HWID in a request (hwidSource and the fields that go with
/// it), and the machine without a usable device ID: the OS machine id cannot be read and
/// the SDK read no network address it can use and no disk serial for the fallback
/// fingerprint. Part of <see cref="RenewalTests"/> for its local API and its harness.
/// </summary>
public partial class RenewalTests
{
    private const string TestMachineId = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";

    private static readonly AuthForgeClient.LegacyInputs DegenerateInputs = new("000000000000", "32-X64", "empty");

    private const string DegenerateWhy =
        "the OS machine id could not be read (/etc/machine-id and /var/lib/dbus/machine-id are missing, unreadable or not a valid id), "
        + "and the SDK read no network address it can use and no disk serial, so the fallback fingerprint would be the same on every machine "
        + "with 32 processor cores";

    private const string OverrideRequiredMessage =
        "hwid_override_required: this machine has no usable device ID: " + DegenerateWhy
        + ". Set hwidOverride to an identifier you control. See https://docs.authforge.cc/features/hwid-override";

    private const string OverrideRequiredWarning =
        "AuthForge: this machine has no usable device ID (" + DegenerateWhy
        + "); set hwidOverride. See https://docs.authforge.cc/features/hwid-override";

    private static AuthForgeClient.MachineIdRead NoMachineIdFile(bool late) => AuthForgeClient.MachineIdRead.Failed(
        "no-file", "/etc/machine-id and /var/lib/dbus/machine-id are missing, unreadable or not a valid id");

    /// <summary>
    /// Runs <paramref name="build"/> on a pretend machine: the clients it constructs read the
    /// OS machine id through <paramref name="reader"/> (at construction and at the first use
    /// of the HWID), take the inputs of the legacy fingerprint from <paramref name="inputs"/>
    /// and write their HWID warnings to <paramref name="warnings"/>, also after this returns.
    /// </summary>
    private static T OnMachine<T>(
        Func<bool, AuthForgeClient.MachineIdRead> reader,
        AuthForgeClient.LegacyInputs? inputs,
        List<string> warnings,
        Func<T> build)
    {
        AuthForgeClient.MachineIdReaderForTests = reader;
        AuthForgeClient.LegacyInputsReaderForTests =
            () => inputs ?? throw new InvalidOperationException("the legacy fingerprint must not be taken");
        AuthForgeClient.ConstructionWarnHookForTests = message => { lock (warnings) { warnings.Add(message); } };
        try
        {
            return build();
        }
        finally
        {
            AuthForgeClient.MachineIdReaderForTests = null;
            AuthForgeClient.LegacyInputsReaderForTests = null;
            AuthForgeClient.ConstructionWarnHookForTests = null;
        }
    }

    public static IEnumerable<object[]> ReportingMachines() => new[]
    {
        new object[] { "first", new[] { "hwidSource=machine-id", "hwidRead=first" } },
        new object[] { "retry", new[] { "hwidSource=machine-id", "hwidRead=retry" } },
        new object[] { "late", new[] { "hwidSource=machine-id", "hwidRead=late" } },
        new object[] { "legacy", new[] { "hwidSource=legacy", "hwidFallbackReason=timeout", "hwidFallbackAddress=found" } },
        new object[] { "legacy-no-address", new[] { "hwidSource=legacy", "hwidFallbackReason=no-file", "hwidFallbackAddress=none" } },
    };

    [Theory]
    [MemberData(nameof(ReportingMachines))]
    public void TheHwidReport_GoesWithLoginValidateRenewalAndActivation_NeverWithACheckInOrASelfBan(string machine, string[] expected)
    {
        Func<bool, AuthForgeClient.MachineIdRead> reader = machine switch
        {
            "first" => _ => AuthForgeClient.MachineIdRead.Ok(TestMachineId),
            "retry" => _ => AuthForgeClient.MachineIdRead.Ok(TestMachineId, attempt: 2),
            "late" => late => late
                ? AuthForgeClient.MachineIdRead.Ok(TestMachineId)
                : AuthForgeClient.MachineIdRead.Failed("timeout", "ioreg did not finish within 5 s"),
            "legacy" => _ => AuthForgeClient.MachineIdRead.Failed("timeout", "ioreg did not finish within 5 s"),
            _ => NoMachineIdFile,
        };
        AuthForgeClient.LegacyInputs? inputs = machine switch
        {
            "legacy" => new AuthForgeClient.LegacyInputs("aabbccddeeff", "8-X64", "S3RIAL0001"),
            // No network address, but a disk serial: still a fingerprint of this machine.
            "legacy-no-address" => new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "S3RIAL0001"),
            _ => null,
        };
        var warnings = new List<string>();
        var requests = OnMachine(reader, inputs, warnings, () => RunTheCalls(AppSecret, appVersion: "1.2.3", hwidOverride: null));
        var (login, validate, checkIn, renew, selfBan, activate) =
            (requests[0], requests[1], requests[2], requests[3], requests[4], requests[5]);

        var names = expected.Select(e => e.Split('=')[0]).ToArray();
        foreach (var request in new[] { login, validate, renew, activate })
        {
            // After every field 3.2.0 sent, appVersion included, and in this order.
            Assert.Equal(names, request.Keys.Skip(request.Keys.Count - names.Length));
            Assert.Equal("appVersion", request.Keys[request.Keys.Count - names.Length - 1]);
            Assert.Equal(expected, names.Select(n => n + "=" + request.Str(n)));
            Assert.Equal(names, request.Keys.Where(k => k.StartsWith("hwid", StringComparison.Ordinal) && k != "hwid"));
        }
        // A check-in and a self-ban carry the HWID and nothing about it.
        Assert.Equal(CheckInFields, checkIn.Keys);
        Assert.Equal(
            WithSecretFields.Concat(new[] { "revokeLicense", "blacklistHwid", "blacklistIp" }),
            selfBan.Keys);
        // One client, one HWID, in all six requests.
        Assert.Single(requests.Select(r => r.Str("hwid")).Distinct());
        Assert.Matches("^[0-9a-f]{64}$", login.Str("hwid")!);
        Assert.Equal(machine.StartsWith("legacy", StringComparison.Ordinal) ? 1 : 0, warnings.Count);
    }

    [Fact]
    public void AMachineWithoutAUsableDeviceId_SendsNoRequest_AndEveryCallSaysHwidOverrideRequired()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall));
        var warnings = new List<string>();
        using var harness = OnMachine(
            NoMachineIdFile, DegenerateInputs, warnings, () => new Harness(api.BaseUrl, clock, hwidOverride: null));
        var client = harness.Client;
        // Nothing is decided, and nothing is written, at construction.
        Assert.Empty(warnings);

        Assert.False(client.Login(LicenseKey));
        Assert.Equal(new[] { OverrideRequiredWarning }, warnings);
        var (reason, error) = Assert.Single(harness.Failures);
        Assert.Equal("login_failed", reason);
        var failure = Assert.IsType<AuthForgeException>(error);
        Assert.Equal("hwid_override_required", failure.Code);
        Assert.Equal(OverrideRequiredMessage, failure.Message);
        Assert.True(failure.IsFatal);
        Assert.Equal("login_failed", client.LastFailure!.Reason);
        Assert.Equal("hwid_override_required", client.LastFailure!.Code);
        Assert.False(client.IsAuthenticated());

        Assert.Equal("unavailable", client.HwidSource);
        Assert.Equal(string.Empty, client.GetHwid());

        var validated = client.ValidateLicense(LicenseKey);
        Assert.False(validated.Valid);
        Assert.Equal("hwid_override_required", validated.ErrorCode);
        Assert.Equal(OverrideRequiredMessage, Assert.IsType<AuthForgeException>(validated.Error).Message);

        Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.ActivateOffline(LicenseKey)).Code);
        Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.SelfBan(licenseKey: LicenseKey)).Code);
        Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.SelfBan(sessionToken: "token-0")).Code);
        Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest()).Code);
        Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.HwidReport()).Code);

        // No request was sent, the process was not ended, and the line on stderr came once.
        Assert.Empty(api.Requests);
        Assert.Empty(harness.Exits);
        Assert.Empty(harness.Sleeps);
        Assert.Equal(new[] { OverrideRequiredWarning }, warnings);
        Assert.Single(harness.Failures);
    }

    [Fact]
    public void OnSuchAMachine_AnOverrideWorks_AndSoDoesALateReadOfTheMachineId()
    {
        var clock = new FakeClock();
        using var api = new FakeApi(r => Session(r, clock.Wall));
        var warnings = new List<string>();
        using (var harness = OnMachine(NoMachineIdFile, DegenerateInputs, warnings, () => new Harness(api.BaseUrl, clock)))
        {
            Assert.True(harness.Client.Login(LicenseKey));
            Assert.Equal(Hwid, api.Requests[0].Str("hwid"));
            Assert.Equal("override", api.Requests[0].Str("hwidSource"));
        }
        // The machine id file is there by the first use: the fingerprint is never looked at.
        using (var harness = OnMachine(
            late => late ? AuthForgeClient.MachineIdRead.Ok(TestMachineId) : NoMachineIdFile(late),
            null,
            warnings,
            () => new Harness(api.BaseUrl, clock, hwidOverride: null)))
        {
            Assert.True(harness.Client.Login(LicenseKey));
            Assert.Equal(AuthForgeClient.HwidFromMachineId(AppId, TestMachineId), api.Requests[1].Str("hwid"));
            Assert.Equal("late", api.Requests[1].Str("hwidRead"));
        }
        Assert.Empty(warnings);
    }

    [Theory]
    // No network address and no disk serial: only the processor count is left.
    [InlineData("000000000000", "empty", "unavailable", null)]
    [InlineData("00", "empty", "unavailable", null)]
    [InlineData("mac-unavailable", "empty", "unavailable", null)]
    [InlineData("000000000000", "unavailable", "unavailable", null)]
    [InlineData("mac-unavailable", "disk-unavailable", "unavailable", null)]
    // One of the two is real: a fingerprint of this machine, used exactly as before.
    [InlineData("000000000000", "S3RIAL0001", "legacy", "none")]
    [InlineData("mac-unavailable", "S3RIAL0001", "legacy", "none")]
    [InlineData("000000000000", "Empty", "legacy", "none")]
    [InlineData("aabbccddeeff", "empty", "legacy", "found")]
    [InlineData("000000000001", "unavailable", "legacy", "found")]
    [InlineData("aabbccddeeff", "disk-unavailable", "legacy", "found")]
    [InlineData("aabbccddeeff", "S3RIAL0001", "legacy", "found")]
    public void OnlyAFingerprintWithoutAddressAndWithoutDiskSerial_IsRefused(string mac, string disk, string source, string? address)
    {
        var warnings = new List<string>();
        var inputs = new AuthForgeClient.LegacyInputs(mac, "32-X64", disk);
        var client = OnMachine(
            NoMachineIdFile, inputs, warnings,
            () => new AuthForgeClient(AppId, AppSecret, PublicKey, apiBaseUrl: "http://127.0.0.1:9", requestTimeout: 2));

        Assert.Equal(source, client.HwidSource);
        Assert.Single(warnings);
        if (source == "unavailable")
        {
            Assert.Equal(string.Empty, client.GetHwid());
            Assert.Equal(OverrideRequiredWarning, warnings[0]);
            Assert.Equal("hwid_override_required", Assert.Throws<AuthForgeException>(() => client.HwidReport()).Code);
            return;
        }

        // The 3.2.0 fingerprint, byte for byte.
        using var sha = SHA256.Create();
        var legacy = Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes($"mac:{mac}|cpu:32-X64|disk:{disk}"))).ToLowerInvariant();
        Assert.Equal(AuthForgeClient.HwidFromMachineId(AppId, "legacy:" + legacy), client.GetHwid());
        Assert.StartsWith("AuthForge: could not read the OS machine id (", warnings[0]);
        var report = client.HwidReport().ToDictionary(f => f.Key, f => f.Value);
        Assert.Equal("no-file", report["hwidFallbackReason"]);
        Assert.Equal(address, report["hwidFallbackAddress"]);
    }

    [Fact]
    public void TheRuleForAFingerprintThatIdentifiesNothing_MatchesVectors()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "hwid_vectors.json")));
        var unusable = doc.RootElement.GetProperty("unusable");
        Assert.Equal(AuthForgeClient.HwidOverrideRequiredCode, unusable.GetProperty("code").GetString());
        Assert.Equal(AuthForgeClient.HwidSourceUnavailable, unusable.GetProperty("source").GetString());
        Assert.Equal(
            AuthForgeClient.MissingDiskInputs,
            unusable.GetProperty("missingDiskInputs").EnumerateArray().Select(e => e.GetString()!).ToArray());

        var cases = unusable.GetProperty("macDisk").EnumerateArray().ToList();
        Assert.True(cases.Count >= 13, "unusable.macDisk cases are missing");
        Assert.Contains(cases, c => c.GetProperty("usable").GetBoolean());
        Assert.Contains(cases, c => !c.GetProperty("usable").GetBoolean());
        foreach (var item in cases)
        {
            var name = item.GetProperty("name").GetString()!;
            var mac = item.GetProperty("mac").GetString()!;
            var disk = item.GetProperty("disk").GetString()!;
            var usable = item.GetProperty("usable").GetBoolean();

            // The rule as a client applies it: the machine id cannot be read, and these are
            // the inputs of the fallback fingerprint.
            var warnings = new List<string>();
            var client = OnMachine(
                NoMachineIdFile, new AuthForgeClient.LegacyInputs(mac, "32-X64", disk), warnings,
                () => new AuthForgeClient(AppId, AppSecret, PublicKey, apiBaseUrl: "http://127.0.0.1:9", requestTimeout: 2));
            Assert.True((usable ? "legacy" : "unavailable") == client.HwidSource, name);
            if (usable)
            {
                using var sha = SHA256.Create();
                var legacy = Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes($"mac:{mac}|cpu:32-X64|disk:{disk}"))).ToLowerInvariant();
                Assert.True(AuthForgeClient.HwidFromMachineId(AppId, "legacy:" + legacy) == client.GetHwid(), name);
                Assert.True("legacy" == client.HwidReport().First(f => f.Key == "hwidSource").Value, name);
            }
            else
            {
                Assert.True(client.GetHwid().Length == 0, name);
                Assert.True("hwid_override_required" == Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest()).Code, name);
                Assert.True(OverrideRequiredWarning == warnings.Single(), name);
            }
        }
    }

    [Fact]
    public void OnAMachineWithoutAUsableDeviceId_AFileForAnyDeviceWorks_AndABoundFileDoesNot()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "offline_license_vectors.json")));
        JsonElement Case(string name) =>
            doc.RootElement.GetProperty("cases").EnumerateArray().First(c => c.GetProperty("name").GetString() == name);
        var anyMachine = Case("good_any_machine");
        var bound = Case("good_bound");

        var failures = new List<(string Reason, Exception? Error)>();
        var warnings = new List<string>();
        var client = OnMachine(
            NoMachineIdFile, DegenerateInputs, warnings,
            () => new AuthForgeClient(
                anyMachine.GetProperty("appId").GetString()!,
                null,
                anyMachine.GetProperty("publicKey").GetString()!,
                apiBaseUrl: "http://127.0.0.1:9",
                onFailure: (reason, ex) => failures.Add((reason, ex)),
                requestTimeout: 2));
        var now = DateTimeOffset.Parse(anyMachine.GetProperty("now").GetString()!, System.Globalization.CultureInfo.InvariantCulture);
        client.WallClock = () => now.ToUnixTimeMilliseconds() / 1000.0;

        // Verification never throws: a bound file does not match a machine that has no HWID.
        Assert.True(client.VerifyLicenseFile(anyMachine.GetProperty("file").GetString()!, now).Ok);
        var boundResult = client.VerifyLicenseFile(bound.GetProperty("file").GetString()!, now);
        Assert.False(boundResult.Ok);
        Assert.Equal("hwid_mismatch", boundResult.Error);
        Assert.Equal(new[] { OverrideRequiredWarning }, warnings);

        Assert.False(client.LoginFromFile(bound.GetProperty("file").GetString()!));
        var (reason, error) = Assert.Single(failures);
        Assert.Equal("offline_login_failed", reason);
        Assert.Equal("hwid_override_required", Assert.IsType<AuthForgeException>(error).Code);
        Assert.Equal("offline_login_failed", client.LastFailure!.Reason);
        Assert.Equal("hwid_override_required", client.LastFailure!.Code);
        Assert.False(client.IsAuthenticated());

        Assert.True(client.LoginFromFile(anyMachine.GetProperty("file").GetString()!));
        Assert.True(client.IsAuthenticated());
        Assert.Single(failures);
        // An offline session, with or without a usable device ID, sends no self-ban of its own.
        Assert.Equal("offline_session", Assert.Throws<ArgumentException>(() => client.SelfBan()).Message);
        Assert.Single(warnings);
    }

    [Fact]
    public void HwidOverrideRequired_IsADefinitiveCode()
    {
        Assert.Contains("hwid_override_required", AuthForgeClient.DefinitiveErrorCodes);
        Assert.False(AuthForgeClient.IsTransientError("hwid_override_required"));
        Assert.True(new AuthForgeException("hwid_override_required").IsFatal);
    }
}
