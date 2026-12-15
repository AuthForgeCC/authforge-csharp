using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Xunit;

namespace AuthForge.Tests;

/// <summary>HWID v2 conformance against the shared <c>hwid_vectors.json</c>.</summary>
[Collection(TestNonceCollection.Name)]
public class HwidTests
{
    private const string TestPublicKey = "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=";

    private static JsonElement LoadVectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "hwid_vectors.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.Clone();
    }

    private static string? OptString(JsonElement element) =>
        element.ValueKind == JsonValueKind.Null ? null : element.GetString();

    [Fact]
    public void Vectors_HaveExpectedShape()
    {
        var root = LoadVectors();
        Assert.Equal(2, root.GetProperty("version").GetInt32());
        Assert.Equal(AuthForgeClient.HwidV2Prefix, root.GetProperty("prefix").GetString());
        foreach (var key in new[] { "hwid", "normalize", "ioreg", "regQuery" })
        {
            Assert.True(root.GetProperty(key).GetArrayLength() > 0, $"{key} vectors are empty");
        }
    }

    [Fact]
    public void HwidFromMachineId_MatchesVectors()
    {
        foreach (var v in LoadVectors().GetProperty("hwid").EnumerateArray())
        {
            var name = v.GetProperty("name").GetString();
            var actual = AuthForgeClient.HwidFromMachineId(
                v.GetProperty("appId").GetString()!,
                v.GetProperty("machineId").GetString()!);
            Assert.True(v.GetProperty("hwid").GetString() == actual, $"hwid vector {name}");
        }
    }

    [Fact]
    public void NormalizeMachineId_MatchesVectors()
    {
        foreach (var v in LoadVectors().GetProperty("normalize").EnumerateArray())
        {
            var name = v.GetProperty("name").GetString();
            var actual = AuthForgeClient.NormalizeMachineId(OptString(v.GetProperty("raw")));
            Assert.True(OptString(v.GetProperty("expect")) == actual, $"normalize vector {name}: got {actual ?? "null"}");
        }
    }

    [Fact]
    public void ParseIoregPlatformUuid_MatchesVectors()
    {
        foreach (var v in LoadVectors().GetProperty("ioreg").EnumerateArray())
        {
            var name = v.GetProperty("name").GetString();
            var actual = AuthForgeClient.ParseIoregPlatformUuid(v.GetProperty("output").GetString());
            Assert.True(OptString(v.GetProperty("expect")) == actual, $"ioreg vector {name}: got {actual ?? "null"}");
        }
    }

    [Fact]
    public void ParseRegQueryMachineGuid_MatchesVectors()
    {
        foreach (var v in LoadVectors().GetProperty("regQuery").EnumerateArray())
        {
            var name = v.GetProperty("name").GetString();
            var actual = AuthForgeClient.ParseRegQueryMachineGuid(v.GetProperty("output").GetString());
            Assert.True(OptString(v.GetProperty("expect")) == actual, $"regQuery vector {name}: got {actual ?? "null"}");
        }
    }

    [Fact]
    public void HwidOverride_IsSentVerbatim()
    {
        var client = new AuthForgeClient("test-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1", hwidOverride: "  tg:123  ");
        Assert.Equal("tg:123", client.GetHwid());
        Assert.Equal("override", client.HwidSource);
    }

    [Fact]
    public void HwidOverride_DoesNotReadTheMachineId()
    {
        var (client, warnings) = Construct(() => throw new InvalidOperationException("must not be read"), hwidOverride: "tg:123");
        Assert.Equal("override", client.HwidSource);
        Assert.Empty(warnings);
    }

    [Fact]
    public void MachineId_IsTheHwidSource_WithoutAWarning()
    {
        const string machineId = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
        var (client, warnings) = Construct(() => (machineId, null));
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Equal(AuthForgeClient.HwidFromMachineId("test-app", machineId), client.GetHwid());
        Assert.Empty(warnings);
    }

    [Fact]
    public void UnreadableMachineId_FallsBackToTheLegacyFingerprint_WithOneWarning()
    {
        var (client, warnings) = Construct(() => (null, "ioreg did not finish within 5 s"));
        Assert.Equal("legacy", client.HwidSource);
        Assert.Matches("^[0-9a-f]{64}$", client.GetHwid());
        Assert.Equal(
            new[] { "AuthForge: could not read the OS machine id (ioreg did not finish within 5 s); using the legacy fingerprint as the HWID" },
            warnings);
    }

    [Fact]
    public void MachineIdReadThatThrows_FallsBackWithTheReason()
    {
        var (client, warnings) = Construct(() => throw new InvalidOperationException("boom"));
        Assert.Equal("legacy", client.HwidSource);
        Assert.Equal(
            new[] { "AuthForge: could not read the OS machine id (unexpected error: InvalidOperationException); using the legacy fingerprint as the HWID" },
            warnings);
    }

    private static (AuthForgeClient Client, List<string> Warnings) Construct(
        Func<(string? Id, string? Failure)> reader,
        string? hwidOverride = null)
    {
        var warnings = new List<string>();
        AuthForgeClient.MachineIdReaderForTests = reader;
        AuthForgeClient.ConstructionWarnHookForTests = warnings.Add;
        try
        {
            var client = new AuthForgeClient("test-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1", hwidOverride: hwidOverride);
            return (client, warnings);
        }
        finally
        {
            AuthForgeClient.MachineIdReaderForTests = null;
            AuthForgeClient.ConstructionWarnHookForTests = null;
        }
    }

    /// <summary>A client built with the real machine id read, and the warnings it wrote.</summary>
    private static (AuthForgeClient Client, List<string> Warnings) ConstructLive(string appId)
    {
        var warnings = new List<string>();
        AuthForgeClient.ConstructionWarnHookForTests = warnings.Add;
        try
        {
            return (new AuthForgeClient(appId, "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1"), warnings);
        }
        finally
        {
            AuthForgeClient.ConstructionWarnHookForTests = null;
        }
    }

    [Fact]
    public void LiveWindows_HwidMatchesTheRegistryMachineGuid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // Live check only runs on Windows.
        }

        // Read through the managed registry API, independently of the SDK's RegGetValueW call.
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        var machineId = AuthForgeClient.NormalizeMachineId(key?.GetValue("MachineGuid") as string);
        Assert.NotNull(machineId);

        const string appId = "live-test-app";
        var (client, warnings) = ConstructLive(appId);
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Empty(warnings);
        Assert.Equal(AuthForgeClient.HwidFromMachineId(appId, machineId!), client.GetHwid());
    }

    [Fact]
    public void LiveLinux_HwidMatchesTheMachineIdFile()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // Live check only runs on Linux.
        }

        string? machineId = null;
        foreach (var path in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
        {
            machineId = File.Exists(path) ? AuthForgeClient.NormalizeMachineId(File.ReadAllText(path)) : null;
            if (machineId is not null)
            {
                break;
            }
        }
        if (machineId is null)
        {
            return; // No machine id on this host (some containers): nothing to compare.
        }

        const string appId = "live-test-app";
        var (client, warnings) = ConstructLive(appId);
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Empty(warnings);
        Assert.Equal(AuthForgeClient.HwidFromMachineId(appId, machineId), client.GetHwid());
    }

    [Fact]
    public void ComputedHwid_IsStableLowercaseSha256Hex()
    {
        var a = new AuthForgeClient("test-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        var b = new AuthForgeClient("test-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        var other = new AuthForgeClient("other-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        Assert.Equal(a, b);
        Assert.Matches("^[0-9a-f]{64}$", a);
        Assert.NotEqual(a, other);
    }

    /// <summary>
    /// Reinstall safety (P1-23): a reinstalled app constructs a fresh client, possibly
    /// started from another working directory. It must send the same HWID, or the
    /// reinstall takes a second seat. The working directory is changed for the third
    /// client only and restored; every test in this collection runs one at a time, and
    /// the other test classes read their files through AppContext.BaseDirectory.
    /// </summary>
    [Fact]
    public void Reinstall_TwoFreshClientsAndAnotherWorkingDirectory_GiveTheSameHwid()
    {
        const string appId = "reinstall-app";
        var (first, _) = ConstructLive(appId);
        var (second, _) = ConstructLive(appId);
        Assert.Equal(first.GetHwid(), second.GetHwid());
        Assert.Equal(first.HwidSource, second.HwidSource);

        var original = Directory.GetCurrentDirectory();
        var elsewhere = Path.Combine(Path.GetTempPath(), "authforge-reinstall-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(elsewhere);
        try
        {
            Directory.SetCurrentDirectory(elsewhere);
            var (third, _) = ConstructLive(appId);
            Assert.Equal(first.GetHwid(), third.GetHwid());
            Assert.Equal(first.HwidSource, third.HwidSource);
        }
        finally
        {
            Directory.SetCurrentDirectory(original);
            Directory.Delete(elsewhere, recursive: true);
        }
    }

    [Fact]
    public void LiveMacOs_HwidMatchesIoregPlatformUuid()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            return; // Live check only runs on macOS.
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = "/usr/sbin/ioreg",
            Arguments = "-rd1 -c IOPlatformExpertDevice",
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var process = Process.Start(startInfo)!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        var machineId = AuthForgeClient.NormalizeMachineId(AuthForgeClient.ParseIoregPlatformUuid(output));
        Assert.NotNull(machineId);

        const string appId = "live-test-app";
        var (client, warnings) = ConstructLive(appId);
        var first = client.GetHwid();
        var second = new AuthForgeClient(appId, "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        Assert.Equal(first, second);
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Empty(warnings);
        Assert.Equal(AuthForgeClient.HwidFromMachineId(appId, machineId!), first);
    }
}
