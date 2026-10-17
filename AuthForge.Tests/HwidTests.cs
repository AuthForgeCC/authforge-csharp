using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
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
        var first = new AuthForgeClient(appId, "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        var second = new AuthForgeClient(appId, "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1").GetHwid();
        Assert.Equal(first, second);
        Assert.Equal(AuthForgeClient.HwidFromMachineId(appId, machineId!), first);
    }
}
