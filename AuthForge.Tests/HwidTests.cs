using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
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
        Assert.Equal(3, root.GetProperty("version").GetInt32());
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

    private const string MachineId = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
    private static readonly string MachineIdHwid = AuthForgeClient.HwidFromMachineId("test-app", MachineId);

    private static string FallbackWarning(string reason) =>
        $"AuthForge: could not read the OS machine id ({reason}); using the legacy fingerprint as the HWID";

    private static AuthForgeClient.MachineIdRead Ok(int attempt = 1) => AuthForgeClient.MachineIdRead.Ok(MachineId, attempt);

    private static AuthForgeClient.MachineIdRead Failed(string code, string failure = "the read failed") =>
        AuthForgeClient.MachineIdRead.Failed(code, failure);

    /// <summary>A fallback fingerprint that tells machines apart: a network address and a disk serial.</summary>
    private static readonly AuthForgeClient.LegacyInputs RealInputs = new("aabbccddeeff", "8-X64", "S3RIAL0001");

    private static Dictionary<string, string> Report(AuthForgeClient client) =>
        client.HwidReport().ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal);

    [Fact]
    public void HwidOverride_DoesNotReadTheMachineId()
    {
        var machine = new FakeMachine(_ => throw new InvalidOperationException("must not be read"));
        var client = machine.Construct(hwidOverride: "tg:123");
        Assert.Equal("override", client.HwidSource);
        Assert.Equal("tg:123", client.GetHwid());
        Assert.Equal(new Dictionary<string, string> { ["hwidSource"] = "override" }, Report(client));
        Assert.Empty(machine.Reads);
        Assert.Equal(0, machine.InputReads);
        Assert.Empty(machine.Warnings);
    }

    [Theory]
    [InlineData(1, "first")]
    [InlineData(2, "retry")]
    public void MachineId_IsTheHwidSource_WithoutAWarning(int attempt, string read)
    {
        var machine = new FakeMachine(_ => Ok(attempt));
        var client = machine.Construct();
        Assert.Equal(new[] { false }, machine.Reads);
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Equal(MachineIdHwid, client.GetHwid());
        Assert.Equal(new Dictionary<string, string> { ["hwidSource"] = "machine-id", ["hwidRead"] = read }, Report(client));
        // Settled at construction: nothing more is read, and no fingerprint is taken.
        Assert.Equal(new[] { false }, machine.Reads);
        Assert.Equal(0, machine.InputReads);
        Assert.Empty(machine.Warnings);
    }

    public static IEnumerable<object[]> FirstUses() => new[]
    {
        new object[] { "GetHwid" }, new object[] { "HwidSource" }, new object[] { "CreateActivationRequest" },
        new object[] { "VerifyLicenseFile" }, new object[] { "LoginFromFile" }, new object[] { "HwidReport" },
    };

    private static void Use(AuthForgeClient client, string use)
    {
        const string notAFile = "-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n";
        switch (use)
        {
            case "GetHwid": client.GetHwid(); break;
            case "HwidSource": _ = client.HwidSource; break;
            case "CreateActivationRequest": client.CreateActivationRequest(); break;
            case "VerifyLicenseFile": client.VerifyLicenseFile(notAFile); break;
            case "LoginFromFile": client.LoginFromFile(notAFile); break;
            case "HwidReport": client.HwidReport(); break;
            default: throw new InvalidOperationException(use);
        }
    }

    [Theory]
    [MemberData(nameof(FirstUses))]
    public void AMachineIdThatCannotBeReadAtConstruction_IsReadOnceMoreAtTheFirstUse(string use)
    {
        var machine = new FakeMachine(late => late ? Ok() : Failed("timeout", "ioreg did not finish within 5 s"));
        var client = machine.Construct();
        // Construction decides nothing: no warning, and no fallback fingerprint is taken.
        Assert.Equal(new[] { false }, machine.Reads);
        Assert.Equal(0, machine.InputReads);
        Assert.Empty(machine.Warnings);

        Use(client, use);

        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal("machine-id", client.HwidSource);
        Assert.Equal(MachineIdHwid, client.GetHwid());
        Assert.Equal(new Dictionary<string, string> { ["hwidSource"] = "machine-id", ["hwidRead"] = "late" }, Report(client));
        // A settled HWID is never read again; the fallback was never computed.
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(0, machine.InputReads);
        Assert.Empty(machine.Warnings);
    }

    [Fact]
    public void UnreadableMachineId_FallsBackToTheLegacyFingerprint_WithOneWarningAtTheFirstUse()
    {
        var machine = new FakeMachine(
            late => late ? Failed("failed", "ioreg exited with code 1") : Failed("timeout", "ioreg did not finish within 5 s"),
            RealInputs);
        var client = machine.Construct();
        Assert.Equal(new[] { false }, machine.Reads);
        Assert.Empty(machine.Warnings);

        Assert.Equal("legacy", client.HwidSource);
        // The warning and the report name the reason of the late read.
        Assert.Equal(new[] { FallbackWarning("ioreg exited with code 1") }, machine.Warnings);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["hwidSource"] = "legacy", ["hwidFallbackReason"] = "failed", ["hwidFallbackAddress"] = "found",
            },
            Report(client));
        Assert.Equal(client.GetHwid(), client.GetHwid());
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(1, machine.InputReads);
        Assert.Single(machine.Warnings);
    }

    [Fact]
    public void TheLegacyFingerprint_IsTheOneOf320_TheSameInputsInTheSameOrder()
    {
        var machine = new FakeMachine(_ => Failed("no-file"), RealInputs);
        var client = machine.Construct();
        using var sha = System.Security.Cryptography.SHA256.Create();
        var legacy = Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes("mac:aabbccddeeff|cpu:8-X64|disk:S3RIAL0001"))).ToLowerInvariant();
        Assert.Equal(legacy, AuthForgeClient.LegacyFingerprint(RealInputs));
        Assert.Equal(AuthForgeClient.HwidFromMachineId("test-app", "legacy:" + legacy), client.GetHwid());
    }

    [Fact]
    public void MachineIdReadThatThrows_FallsBackWithTheReason()
    {
        var machine = new FakeMachine(_ => throw new InvalidOperationException("boom"), RealInputs);
        var client = machine.Construct();
        Assert.Empty(machine.Warnings);
        Assert.Equal("legacy", client.HwidSource);
        Assert.Equal(new[] { FallbackWarning("unexpected error: InvalidOperationException") }, machine.Warnings);
        Assert.Equal("error", Report(client)["hwidFallbackReason"]);
    }

    [Fact]
    public void ConcurrentFirstUses_SettleTheHwidOnce()
    {
        using var release = new ManualResetEventSlim(false);
        var machine = new FakeMachine(
            late =>
            {
                if (late)
                {
                    // Hold the late read until every thread is waiting for the HWID.
                    release.Wait(TimeSpan.FromSeconds(10));
                }
                return Failed("timeout", "ioreg did not finish within 5 s");
            },
            RealInputs);
        var client = machine.Construct();

        const int threads = 16;
        var hwids = new string[threads];
        var sources = new string[threads];
        using var started = new CountdownEvent(threads);
        var workers = Enumerable.Range(0, threads).Select(n => new Thread(() =>
        {
            started.Signal();
            hwids[n] = n % 2 == 0 ? client.GetHwid() : client.HwidReport()[0].Value == "legacy" ? client.GetHwid() : "wrong";
            sources[n] = client.HwidSource;
        })).ToList();
        workers.ForEach(t => t.Start());
        Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
        Thread.Sleep(200);
        release.Set();
        workers.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(20))));

        Assert.Single(hwids.Distinct());
        Assert.Matches("^[0-9a-f]{64}$", hwids[0]);
        Assert.All(sources, s => Assert.Equal("legacy", s));
        // One late read, one fingerprint and one warning, whatever the number of callers.
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(1, machine.InputReads);
        Assert.Single(machine.Warnings);
    }

    // ----- The disk input of the legacy fingerprint -----

    private const string MacOsDescription = "darwin 24.6.0 darwin kernel version 24.6.0";
    private const string WindowsDescription = "microsoft windows 10.0.26100";
    // Linux as .NET 8 describes it in Microsoft's Debian-based image (tested on December 22, 2026:
    // the distribution's name), as older runtimes did (the kernel), and Ubuntu under .NET 8,
    // whose name does not hold the word the check looks for.
    private const string LinuxDescription = "debian gnu/linux 12 (bookworm)";
    private const string LinuxKernelDescription = "linux 6.8.0-45-generic #45-ubuntu smp";
    private const string UbuntuDescription = "ubuntu 24.04.1 lts";
    private const string MacOsDiskCommand = "/usr/sbin/system_profiler SPStorageDataType";

    /// <summary>A pretend command line: answers by file name and records what was asked.</summary>
    private sealed class FakeCommands
    {
        private readonly Func<string, AuthForgeClient.CommandRun> _answer;
        public List<string> Asked { get; } = new();
        public List<int> Deadlines { get; } = new();

        public FakeCommands(Func<string, AuthForgeClient.CommandRun> answer) => _answer = answer;

        public AuthForgeClient.CommandRun Run(string fileName, string arguments, int deadlineMs)
        {
            Asked.Add(fileName + " " + arguments);
            Deadlines.Add(deadlineMs);
            return _answer(fileName);
        }
    }

    /// <summary>What a command printed, or that it could not be run (<c>null</c>).</summary>
    private static AuthForgeClient.CommandRun Printed(string? output) =>
        output is null ? AuthForgeClient.CommandRun.NotRun : AuthForgeClient.CommandRun.Printed(output);

    private static string DiskInputOn(string system, bool isMacOs, string? output, params string[] asked)
    {
        var commands = new FakeCommands(_ => Printed(output));
        var read = AuthForgeClient.DiskInput(system, isMacOs, commands.Run);
        Assert.Equal(asked, commands.Asked);
        // Only a command that ran out of time says so.
        Assert.False(read.TimedOut);
        return read.Input;
    }

    private static List<(string Name, string Report, string Expected)> MacosDiskCases()
    {
        var section = LoadVectors().GetProperty("macosDiskInput");
        // The command the vectors name is the one this SDK asks for on macOS.
        Assert.Equal(MacOsDiskCommand, string.Join(" ", section.GetProperty("command").EnumerateArray().Select(e => e.GetString()!)));
        var cases = section.GetProperty("cases").EnumerateArray()
            .Select(c => (c.GetProperty("name").GetString()!, c.GetProperty("report").GetString()!, c.GetProperty("expected").GetString()!))
            .ToList();
        Assert.True(cases.Count >= 13, "macosDiskInput cases are missing");
        return cases;
    }

    [Fact]
    public void MacosDiskInput_MatchesVectors()
    {
        var cases = MacosDiskCases();
        foreach (var (name, report, expected) in cases)
        {
            Assert.True(expected == AuthForgeClient.MacosDiskInput(report), $"{name}: expected {expected}, got {AuthForgeClient.MacosDiskInput(report)}");
        }

        // What the cases are there for: the same Mac gives the same input when its free space
        // changed and whatever else is mounted, and the input is never the first volume's.
        string Of(string name) => AuthForgeClient.MacosDiskInput(cases.Single(c => c.Name == name).Report);
        var dataVolume = Of("data_volume");
        Assert.Equal("7b1d9c2e-3f4a-4b5c-8d6e-9f0a1b2c3d4e", dataVolume);
        foreach (var name in new[]
        {
            "data_volume_other_free_space", "data_volume_without_the_update_mount", "data_volume_with_a_disk_image_mounted",
            "data_volume_crlf", "labels_in_another_language", "lowercase_uuid_in_the_report",
        })
        {
            Assert.Equal(dataVolume, Of(name));
        }
        Assert.NotEqual(cases.Single(c => c.Name == "data_volume").Report, cases.Single(c => c.Name == "data_volume_other_free_space").Report);
        Assert.Equal("a1b2c3d4-e5f6-4789-8abc-def012345678", Of("root_volume_only"));
        Assert.Equal("a1b2c3d4-e5f6-4789-8abc-def012345678", Of("data_volume_without_a_uuid"));
        Assert.Equal("empty", Of("empty_report"));
    }

    [Fact]
    public void OnMacOs_TheDiskInputIsTheDataVolumesUuid_ReadFromTheWholeReport()
    {
        const string Asked = MacOsDiskCommand;
        foreach (var (name, report, expected) in MacosDiskCases())
        {
            Assert.True(expected == DiskInputOn(MacOsDescription, true, report, Asked), name);
            // Either sign of macOS is enough, as before.
            Assert.True(expected == DiskInputOn(MacOsDescription, false, report, Asked), name);
            Assert.True(expected == DiskInputOn("unix 24.6.0", true, report, Asked), name);
        }

        // The data volume is past the 256th character of the report, and its UUID is found:
        // the report is neither compacted nor cut before it is read.
        var dataVolume = MacosDiskCases().Single(c => c.Name == "data_volume");
        Assert.True(dataVolume.Report.IndexOf(": /System/Volumes/Data", StringComparison.Ordinal) > 256);
        var input = DiskInputOn(MacOsDescription, true, dataVolume.Report, Asked);
        Assert.Equal("7b1d9c2e-3f4a-4b5c-8d6e-9f0a1b2c3d4e", input);
        // Nothing of the free space is in it.
        Assert.DoesNotContain("113", input);
        Assert.DoesNotContain(" ", input);

        // A report that could not be read, and one that says nothing: as before.
        Assert.Equal("unavailable", DiskInputOn(MacOsDescription, true, null, Asked));
        Assert.Equal("empty", DiskInputOn(MacOsDescription, true, string.Empty, Asked));
        Assert.Equal("empty", DiskInputOn(MacOsDescription, true, " \n\t\n", Asked));
    }

    [Fact]
    public void OnWindowsAndLinux_TheDiskInputIsWhatItWasIn320_TheCompactedOutputCutAt256()
    {
        const string Wmic = "wmic diskdrive get serialnumber";
        const string Lsblk = "lsblk -ndo SERIAL";

        Assert.Equal("SerialNumber S3Z9NB0K123456A WD-WCC4N0123456", DiskInputOn(
            WindowsDescription, false, "SerialNumber    \r\r\nS3Z9NB0K123456A  \r\r\n  WD-WCC4N0123456\t\r\r\n\r\r\n", Wmic));
        Assert.Equal("S3Z9NB0K123456A WD-WCC4N0123456", DiskInputOn(LinuxDescription, false, "S3Z9NB0K123456A\n\nWD-WCC4N0123456\n", Lsblk));

        // The cut: 256 characters of the compacted text, counted after the compaction.
        var longOutput = string.Join("\n", Enumerable.Range(0, 40).Select(i => $"  SERIAL{i:D4}  "));
        var compacted = string.Join(" ", Enumerable.Range(0, 40).Select(i => $"SERIAL{i:D4}"));
        Assert.Equal(439, compacted.Length);
        Assert.Equal(compacted.Substring(0, 256), DiskInputOn(WindowsDescription, false, longOutput, Wmic));
        Assert.Equal(compacted.Substring(0, 256), DiskInputOn(LinuxDescription, false, longOutput, Lsblk));
        Assert.Equal(new string('a', 256), DiskInputOn(LinuxDescription, false, new string('a', 256), Lsblk));
        Assert.Equal(new string('a', 256), DiskInputOn(LinuxDescription, false, new string('a', 257), Lsblk));

        // Nothing printed is "empty" and no command is "unavailable"; on Linux both end the
        // search, so udevadm is never asked (as in every release since 2.0).
        Assert.Equal("empty", DiskInputOn(WindowsDescription, false, string.Empty, Wmic));
        Assert.Equal("empty", DiskInputOn(WindowsDescription, false, " \r\n \r\n", Wmic));
        Assert.Equal("unavailable", DiskInputOn(WindowsDescription, false, null, Wmic));
        Assert.Equal("empty", DiskInputOn(LinuxDescription, false, "\n\n", Lsblk));
        Assert.Equal("unavailable", DiskInputOn(LinuxDescription, false, null, Lsblk));

        // Only macOS reads a storage report: the same text on Windows or Linux is compacted and
        // cut like any other output, and its first 256 characters are not a volume UUID.
        var report = MacosDiskCases().Single(c => c.Name == "data_volume").Report;
        var old = string.Join(" ", report.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Substring(0, 256);
        Assert.StartsWith("Storage: Macintosh HD: Free: 113.12 GB (113,124,442,112 bytes)", old);
        Assert.Equal(old, DiskInputOn(WindowsDescription, false, report, Wmic));
        Assert.Equal(old, DiskInputOn(LinuxDescription, false, report, Lsblk));

        // Another OS has no command, and a command line that throws is no disk.
        Assert.Equal("disk-unavailable", DiskInputOn("freebsd 14.1", false, "S3RIAL0001"));
        Assert.Equal("disk-unavailable", AuthForgeClient.DiskInput(WindowsDescription, false, (_, _, _) => throw new InvalidOperationException()).Input);
        Assert.Equal("disk-unavailable", AuthForgeClient.DiskInput(MacOsDescription, true, (_, _, _) => throw new InvalidOperationException()).Input);

        // The check for Linux looks for the word in .NET's description of the system. The
        // kernel form of older runtimes has it, like the Debian name above. Ubuntu's name
        // under .NET 8 has not: no command is run there and there is no disk input. This is
        // how 3.2.0 behaves, and changing it would change HWIDs.
        Assert.Equal("S3RIAL0001", DiskInputOn(LinuxKernelDescription, false, "S3RIAL0001\n", Lsblk));
        Assert.Equal("disk-unavailable", DiskInputOn(UbuntuDescription, false, "S3RIAL0001\n"));
    }

    [Fact]
    public void ADiskCommand_HasItsDeadline_AndOnlyARunOutOfTimeSaysSo()
    {
        (AuthForgeClient.DiskRead Read, FakeCommands Commands) On(string system, bool isMacOs, AuthForgeClient.CommandRun answer)
        {
            var commands = new FakeCommands(_ => answer);
            return (AuthForgeClient.DiskInput(system, isMacOs, commands.Run), commands);
        }

        // wmic keeps its 2 s; lsblk and the macOS storage report have 10 s, as in the C++ SDK.
        Assert.Equal(new[] { 2000 }, On(WindowsDescription, false, Printed("S3RIAL0001")).Commands.Deadlines);
        Assert.Equal(new[] { 10000 }, On(LinuxDescription, false, Printed("S3RIAL0001")).Commands.Deadlines);
        Assert.Equal(new[] { 10000 }, On(MacOsDescription, true, Printed(string.Empty)).Commands.Deadlines);

        foreach (var (system, isMacOs) in new[] { (WindowsDescription, false), (LinuxDescription, false), (MacOsDescription, true) })
        {
            // Out of time: the input is "unavailable" as in 3.2.0, and the read says why.
            var late = On(system, isMacOs, AuthForgeClient.CommandRun.OutOfTime);
            Assert.Equal("unavailable", late.Read.Input);
            Assert.True(late.Read.TimedOut);
            Assert.Single(late.Commands.Asked);

            // Not there, or nothing printed: the same words, and not "out of time".
            var absent = On(system, isMacOs, AuthForgeClient.CommandRun.NotRun);
            Assert.Equal("unavailable", absent.Read.Input);
            Assert.False(absent.Read.TimedOut);
            var silent = On(system, isMacOs, Printed(string.Empty));
            Assert.Equal("empty", silent.Read.Input);
            Assert.False(silent.Read.TimedOut);
        }
        Assert.False(On(UbuntuDescription, false, AuthForgeClient.CommandRun.OutOfTime).Read.TimedOut);
    }

    [Fact]
    public void ARealCommandThatDoesNotEndByItsDeadline_IsReportedAsOutOfTime_AndOneThatCannotBeStartedIsNot()
    {
        // No pretend command line here: a program of this system that sleeps past the deadline.
        var windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        var clock = Stopwatch.StartNew();
        var slow = windows
            ? AuthForgeClient.RunCommand("powershell.exe", "-NoProfile -NonInteractive -Command Start-Sleep -Seconds 30", 500)
            : AuthForgeClient.RunCommand("sleep", "30", 500);
        Assert.True(slow.TimedOut, "a command that did not end by its deadline must say so");
        Assert.Null(slow.Output);
        // It was not waited for: the run ended at the deadline, not after the 30 s.
        Assert.InRange(clock.Elapsed, TimeSpan.FromMilliseconds(400), TimeSpan.FromSeconds(20));

        // A command that is not there gives the same missing output, and is not "out of time".
        var absent = AuthForgeClient.RunCommand("authforge-no-such-command-fix6", string.Empty, 500);
        Assert.False(absent.TimedOut);
        Assert.Null(absent.Output);

        // One that ends in time is what it printed.
        var quick = windows
            ? AuthForgeClient.RunCommand("cmd.exe", "/c echo S3RIAL0001", 10000)
            : AuthForgeClient.RunCommand("echo", "S3RIAL0001", 10000);
        Assert.False(quick.TimedOut);
        Assert.Equal("S3RIAL0001", quick.Output?.Trim());
    }

    [Fact]
    public void TheDiskInputOfThisMachine_IsReadWithTheCommandOfItsOs()
    {
        // The OS this suite runs on, with a pretend command line: which command is asked for here.
        var system = RuntimeInformation.OSDescription.ToLowerInvariant();
        var commands = new FakeCommands(_ => AuthForgeClient.CommandRun.NotRun);
        var input = AuthForgeClient.DiskInput(system, RuntimeInformation.IsOSPlatform(OSPlatform.OSX), commands.Run).Input;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            Assert.Equal(new[] { "wmic diskdrive get serialnumber" }, commands.Asked);
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            // Only where .NET's description of the system holds the word (see the Ubuntu case above).
            Assert.Equal(system.Contains("linux") ? new[] { "lsblk -ndo SERIAL" } : Array.Empty<string>(), commands.Asked);
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            Assert.Equal(new[] { MacOsDiskCommand }, commands.Asked);
        }
        Assert.Equal(commands.Asked.Count == 0 ? "disk-unavailable" : "unavailable", input);
    }

    // ----- The network address and the processor input of the legacy fingerprint -----

    private static string Mac(params byte[][] physicalAddresses) => AuthForgeClient.MacAddressInput(physicalAddresses);

    private static IEnumerable<byte[]> ThenThrows(params byte[][] physicalAddresses)
    {
        foreach (var address in physicalAddresses)
        {
            yield return address;
        }
        throw new InvalidOperationException("the listing failed");
    }

    [Fact]
    public void TheNetworkAddressInput_IsTheFirstListedAddressAsItIs_ZerosIncluded()
    {
        var loopback = new byte[6];
        var docker = new byte[] { 0x02, 0x42, 0xAC, 0x11, 0x00, 0x02 };
        var wired = new byte[] { 0xA4, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5 };

        // An address of zeros is taken like any other. On Linux .NET lists the loopback
        // interface first, so this is the input of every Linux machine on the fingerprint:
        // a version that skipped it would give all of them another HWID.
        Assert.Equal("000000000000", Mac(loopback, docker));
        Assert.Equal("000000000000", Mac(loopback));
        Assert.Equal("000000000000", Mac(Array.Empty<byte>(), loopback, wired));

        // Which interface: the first in .NET's order that has an address at all.
        Assert.Equal("0242ac110002", Mac(docker, wired));
        Assert.Equal("a4b1c2d3e4f5", Mac(wired, docker));
        Assert.Equal("a4b1c2d3e4f5", Mac(Array.Empty<byte>(), Array.Empty<byte>(), wired, docker));
        // The listing is not read past that one.
        Assert.Equal("000000000000", AuthForgeClient.MacAddressInput(ThenThrows(loopback)));

        // The text form: every byte as two lower-case hex digits, no separators, whatever the length.
        Assert.Equal("0a002700000b", Mac(new byte[] { 0x0A, 0x00, 0x27, 0x00, 0x00, 0x0B }));
        Assert.Equal("0002c90300a1b2c3", Mac(new byte[] { 0x00, 0x02, 0xC9, 0x03, 0x00, 0xA1, 0xB2, 0xC3 }));
        Assert.Equal("ff", Mac(new byte[] { 0xFF }));

        // No interface with an address, or a listing that fails: the fixed word.
        Assert.Equal("mac-unavailable", Mac());
        Assert.Equal("mac-unavailable", Mac(Array.Empty<byte>(), Array.Empty<byte>()));
        Assert.Equal("mac-unavailable", AuthForgeClient.MacAddressInput(ThenThrows()));
        Assert.Equal("mac-unavailable", AuthForgeClient.MacAddressInput(ThenThrows(Array.Empty<byte>())));
    }

    [Fact]
    public void TheProcessorInput_IsTheCountAHyphenAndDotNetsNameOfTheArchitecture()
    {
        Assert.Equal("8-X64", AuthForgeClient.CpuInput(8, Architecture.X64));
        Assert.Equal("32-X64", AuthForgeClient.CpuInput(32, Architecture.X64));
        Assert.Equal("4-X86", AuthForgeClient.CpuInput(4, Architecture.X86));
        Assert.Equal("10-Arm64", AuthForgeClient.CpuInput(10, Architecture.Arm64));
        Assert.Equal("1-Arm", AuthForgeClient.CpuInput(1, Architecture.Arm));
    }

    [Fact]
    public void OnThisMachine_TheInputsAreReadAsIn320_AndGoIntoTheFingerprintInTheirPlaces()
    {
        // The processor input of this machine.
        var cpu = AuthForgeClient.SafeCpuInfo();
        Assert.Equal(Environment.ProcessorCount + "-" + RuntimeInformation.ProcessArchitecture, cpu);
        Assert.Matches("^[1-9][0-9]*-(X86|X64|Arm|Arm64|Wasm|S390x|LoongArch64|Armv6|Ppc64le|RiscV64)$", cpu);

        // The network address of this machine: the first interface .NET lists that has one.
        var listed = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
        var first = listed.Select(i => i.GetPhysicalAddress().GetAddressBytes()).FirstOrDefault(bytes => bytes.Length > 0);
        var mac = AuthForgeClient.SafeMacAddress();
        Assert.Equal(first is null ? "mac-unavailable" : Convert.ToHexString(first).ToLowerInvariant(), mac);
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && listed.Length > 0
            && listed[0].NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback
            && listed[0].GetPhysicalAddress().GetAddressBytes().Length > 0)
        {
            // What the README says about Linux: the loopback comes first, and its zeros are the input.
            Assert.Equal("000000000000", mac);
        }

        // A client whose machine id cannot be read takes exactly these three, in this order.
        var disk = AuthForgeClient.SafeDiskSerial();
        var machine = new FakeMachine(_ => Failed("no-file"), realInputs: true);
        var client = machine.Construct();
        if (AuthForgeClient.IsMissingMacAddress(mac) && AuthForgeClient.IsMissingDiskSerial(disk.Input))
        {
            Assert.Equal("unavailable", client.HwidSource);
            return;
        }
        using var sha = System.Security.Cryptography.SHA256.Create();
        var legacy = Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes($"mac:{mac}|cpu:{cpu}|disk:{disk.Input}"))).ToLowerInvariant();
        Assert.Equal(AuthForgeClient.HwidFromMachineId("test-app", "legacy:" + legacy), client.GetHwid());
        Assert.Equal("legacy", client.HwidSource);
    }

    // ----- A stderr that asks the client for its HWID -----

    /// <summary>
    /// The stderr of an app that adds the device ID to every line it logs: each line written
    /// to it asks the client for its HWID and where it came from.
    /// </summary>
    private sealed class HwidAskingWriter : TextWriter
    {
        private int _depth;
        public AuthForgeClient? Client { get; set; }
        public List<(string Line, string Hwid, string Source)> Lines { get; } = new();
        public int WritesWhileWriting { get; private set; }

        public override Encoding Encoding => Encoding.UTF8;

        public override void WriteLine(string? value)
        {
            if (Client is null || value is null || !value.StartsWith("AuthForge: ", StringComparison.Ordinal))
            {
                return;
            }
            if (_depth > 0)
            {
                // The SDK wrote a line while it was answering this writer. Asking again from
                // here is what ends in a stack overflow, so this only counts it.
                WritesWhileWriting++;
                return;
            }
            _depth++;
            try
            {
                Lines.Add((value, Client.GetHwid(), Client.HwidSource));
            }
            finally
            {
                _depth--;
            }
        }
    }

    [Theory]
    [InlineData("fallback")]
    [InlineData("refused")]
    [InlineData("not-settled")]
    public void AStderrThatAsksForTheHwid_GetsTheSettledValue_AndTheLineIsWrittenOnce(string path)
    {
        var inputs = path switch
        {
            "fallback" => RealInputs,
            "refused" => new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "empty"),
            _ => new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "unavailable", diskTimedOut: true),
        };
        var machine = new FakeMachine(_ => Failed("no-file"), inputs);
        var writer = new HwidAskingWriter();
        var stderr = Console.Error;
        string hwid = "not read", source = "not read";
        var use = Task.Run(() =>
        {
            var client = machine.Construct(warningsToStderr: true);
            writer.Client = client;
            Console.SetError(writer);
            try
            {
                hwid = client.GetHwid();
                source = client.HwidSource;
            }
            finally
            {
                Console.SetError(stderr);
            }
        });
        try
        {
            // The deadline: a client that waits for itself must fail this test, not stop the suite.
            Assert.True(use.Wait(TimeSpan.FromSeconds(30)), "the first use of the HWID did not return");
        }
        finally
        {
            Console.SetError(stderr);
        }

        // One line, written after the result was stored: the writer was not entered again
        // while it asked, and what it was told is what the client says afterwards.
        Assert.Equal(0, writer.WritesWhileWriting);
        var line = Assert.Single(writer.Lines);
        Assert.Equal(hwid, line.Hwid);
        Assert.Equal(source, line.Source);
        switch (path)
        {
            case "fallback":
                Assert.Equal(FallbackWarning("the read failed"), line.Line);
                Assert.Equal("legacy", source);
                Assert.Equal(AuthForgeClient.HwidFromMachineId("test-app", "legacy:" + AuthForgeClient.LegacyFingerprint(RealInputs)), hwid);
                Assert.Equal(new[] { false, true }, machine.Reads);
                Assert.Equal(1, machine.InputReads);
                break;
            case "refused":
                Assert.StartsWith("AuthForge: this machine has no usable device ID (", line.Line);
                Assert.Equal("unavailable", source);
                Assert.Equal(string.Empty, hwid);
                Assert.Equal(new[] { false, true }, machine.Reads);
                Assert.Equal(1, machine.InputReads);
                break;
            default:
                // Nothing is settled here, so every question reads again (GetHwid, the two of
                // the writer, HwidSource), but the line is not written again.
                Assert.StartsWith("AuthForge: this machine has no usable device ID yet (", line.Line);
                Assert.Equal("unavailable", source);
                Assert.Equal(string.Empty, hwid);
                Assert.Equal(4, machine.InputReads);
                break;
        }
    }

    // ----- A disk command that ran out of time -----

    private static readonly AuthForgeClient.LegacyInputs NoAddressDiskOutOfTime = new("000000000000", "8-X64", "unavailable", diskTimedOut: true);

    private const string OutOfTimeWhy =
        "the OS machine id could not be read (the read failed), the SDK read no network address it can use, "
        + "and the command that reads the disk serial did not answer in time";

    private const string OutOfTimeWarning =
        "AuthForge: this machine has no usable device ID yet (" + OutOfTimeWhy + "); the SDK reads again at the next call that needs the HWID. "
        + "Set hwidOverride if this goes on. See https://docs.authforge.cc/features/hwid-override";

    private const string OutOfTimeMessage =
        "hwid_override_required: this machine has no usable device ID: " + OutOfTimeWhy
        + "; the SDK reads again at the next call that needs the HWID. Set hwidOverride to an identifier you control. "
        + "See https://docs.authforge.cc/features/hwid-override";

    private static string Fingerprint320(string mac, string cpu, string disk)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        var legacy = Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes($"mac:{mac}|cpu:{cpu}|disk:{disk}"))).ToLowerInvariant();
        return AuthForgeClient.HwidFromMachineId("test-app", "legacy:" + legacy);
    }

    [Fact]
    public void ADiskCommandOutOfTime_ThenASerial_GivesThe320FingerprintOfThatSerial()
    {
        var machine = new FakeMachine(
            _ => Failed("no-file"),
            read => read == 1 ? NoAddressDiskOutOfTime : new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "S3RIAL0001"));
        var failures = new List<Exception?>();
        var client = machine.Construct(onFailure: (_, ex) => failures.Add(ex));

        // This call is refused as on a machine without a usable device ID, and nothing is sent
        // (the port is closed: a request would give network_error).
        Assert.False(client.Login("AAAA-BBBB-CCCC-DDDD"));
        Assert.Equal("hwid_override_required", client.LastFailure?.Code);
        Assert.Equal(OutOfTimeMessage, Assert.IsType<AuthForgeException>(Assert.Single(failures)).Message);
        Assert.Equal(new[] { OutOfTimeWarning }, machine.Warnings);

        // The next call reads again: the machine id first, then the inputs.
        Assert.Equal(Fingerprint320("000000000000", "8-X64", "S3RIAL0001"), client.GetHwid());
        Assert.Equal("legacy", client.HwidSource);
        Assert.Equal(new[] { false, true, true }, machine.Reads);
        Assert.Equal(2, machine.InputReads);
        Assert.Equal(new[] { OutOfTimeWarning, FallbackWarning("the read failed") }, machine.Warnings);
        Assert.Equal("none", Report(client)["hwidFallbackAddress"]);

        // Settled: nothing is read again.
        Assert.Equal(Fingerprint320("000000000000", "8-X64", "S3RIAL0001"), client.GetHwid());
        Assert.Equal(2, machine.InputReads);
    }

    [Fact]
    public void ADiskCommandOutOfTime_ThenNoSerial_SettlesAsAMachineWithoutAUsableDeviceId()
    {
        var machine = new FakeMachine(
            _ => Failed("no-file"),
            read => read == 1 ? NoAddressDiskOutOfTime : new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "empty"));
        var client = machine.Construct();

        // For the call that met the slow command the accessors answer as on a refused machine.
        Assert.Equal("unavailable", client.HwidSource);
        Assert.Equal(new[] { OutOfTimeWarning }, machine.Warnings);

        // The second read printed nothing: that is final.
        Assert.Equal(string.Empty, client.GetHwid());
        Assert.Equal("unavailable", client.HwidSource);
        var refused = Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest());
        Assert.Equal("hwid_override_required", refused.Code);
        Assert.DoesNotContain("reads again", refused.Message);
        Assert.Contains("no disk serial", refused.Message);
        Assert.Equal(new[] { false, true, true }, machine.Reads);
        Assert.Equal(2, machine.InputReads);
        Assert.Equal(2, machine.Warnings.Count);
        Assert.StartsWith("AuthForge: this machine has no usable device ID (", machine.Warnings[1]);
    }

    [Fact]
    public void ADiskCommandOutOfTimeTwice_StaysUnsettled_AndItsLineIsWrittenOnce()
    {
        var machine = new FakeMachine(
            _ => Failed("no-file"),
            read => read <= 3 ? NoAddressDiskOutOfTime : new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "S3RIAL0001"));
        var client = machine.Construct();

        Assert.Equal(string.Empty, client.GetHwid());
        Assert.Equal("unavailable", client.HwidSource);
        var refused = Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest());
        Assert.Equal("hwid_override_required", refused.Code);
        Assert.Equal(OutOfTimeMessage, refused.Message);
        // Three calls, three reads of the machine id and of the inputs, one line.
        Assert.Equal(new[] { false, true, true, true }, machine.Reads);
        Assert.Equal(3, machine.InputReads);
        Assert.Equal(new[] { OutOfTimeWarning }, machine.Warnings);

        // The command answers at the fourth call.
        Assert.Equal(Fingerprint320("000000000000", "8-X64", "S3RIAL0001"), client.GetHwid());
        Assert.Equal(4, machine.InputReads);
    }

    [Fact]
    public void CallersThatWaitedForAReadThatEndedUnsettled_TakeItsAnswer_AndOnlyALaterCallReadsAgain()
    {
        const int threads = 8;
        var workers = new List<Thread>();
        using var started = new CountdownEvent(threads);
        var machine = new FakeMachine(
            _ => Failed("no-file"),
            read =>
            {
                if (read == 1)
                {
                    // The slow disk command: it ends once every other caller waits for this read.
                    started.Wait(TimeSpan.FromSeconds(10));
                    var reader = Thread.CurrentThread;
                    var clock = Stopwatch.StartNew();
                    while (clock.Elapsed < TimeSpan.FromSeconds(10)
                        && workers.Any(t => t != reader && (t.ThreadState & System.Threading.ThreadState.WaitSleepJoin) == 0))
                    {
                        Thread.Sleep(10);
                    }
                    Thread.Sleep(100);
                }
                return NoAddressDiskOutOfTime;
            });
        var client = machine.Construct();

        var answers = new string[threads];
        workers.AddRange(Enumerable.Range(0, threads).Select(n => new Thread(() =>
        {
            started.Signal();
            // One call each: a second call would begin after the read ended, and read again.
            switch (n % 3)
            {
                case 0:
                    answers[n] = "hwid:" + client.GetHwid();
                    break;
                case 1:
                    answers[n] = "source:" + client.HwidSource;
                    break;
                default:
                    answers[n] = "error:" + Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest()).Message;
                    break;
            }
        })));
        workers.ForEach(t => t.Start());
        workers.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));

        // Every caller has the answer of the one read: refused for this call, nothing settled.
        for (var n = 0; n < threads; n++)
        {
            Assert.Equal(n % 3 == 0 ? "hwid:" : n % 3 == 1 ? "source:unavailable" : "error:" + OutOfTimeMessage, answers[n]);
        }
        // One read of the machine id and one disk command for the eight callers, and one line.
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(1, machine.InputReads);
        Assert.Equal(new[] { OutOfTimeWarning }, machine.Warnings);

        // A call that begins after that read ended reads again.
        Assert.Equal(string.Empty, client.GetHwid());
        Assert.Equal(new[] { false, true, true }, machine.Reads);
        Assert.Equal(2, machine.InputReads);
        Assert.Equal(new[] { OutOfTimeWarning }, machine.Warnings);
    }

    [Fact]
    public void ADiskCommandOutOfTime_OnAMachineWithANetworkAddress_IsThe320FingerprintAtOnce()
    {
        var machine = new FakeMachine(
            _ => Failed("no-file"), new AuthForgeClient.LegacyInputs("a4b1c2d3e4f5", "8-X64", "unavailable", diskTimedOut: true));
        var client = machine.Construct();

        // 3.2.0 took "unavailable" for the disk and went on. So does this client, for good.
        Assert.Equal(Fingerprint320("a4b1c2d3e4f5", "8-X64", "unavailable"), client.GetHwid());
        Assert.Equal("legacy", client.HwidSource);
        Assert.Equal(Fingerprint320("a4b1c2d3e4f5", "8-X64", "unavailable"), client.GetHwid());
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(1, machine.InputReads);
        Assert.Equal(new[] { FallbackWarning("the read failed") }, machine.Warnings);
    }

    [Fact]
    public void ADiskCommandThatIsNotThere_OnAMachineWithoutAnAddress_IsRefusedForGoodAtOnce()
    {
        // "unavailable" because the command could not be started, not because it was slow.
        var machine = new FakeMachine(_ => Failed("no-file"), new AuthForgeClient.LegacyInputs("000000000000", "8-X64", "unavailable"));
        var client = machine.Construct();

        Assert.Equal("unavailable", client.HwidSource);
        Assert.Equal(string.Empty, client.GetHwid());
        Assert.DoesNotContain("reads again", Assert.Throws<AuthForgeException>(() => client.CreateActivationRequest()).Message);
        Assert.Equal(new[] { false, true }, machine.Reads);
        Assert.Equal(1, machine.InputReads);
        Assert.StartsWith("AuthForge: this machine has no usable device ID (", Assert.Single(machine.Warnings));
    }

    // What the reader of a pretend machine answers for a word of hwid_vectors.json.
    private static AuthForgeClient.MachineIdRead ReadFor(JsonElement spec)
    {
        var result = spec.GetProperty("result").GetString()!;
        return result == "id" ? Ok(spec.GetProperty("attempt").GetInt32()) : Failed(result, "reason " + result);
    }

    [Fact]
    public void HwidReport_MatchesVectors_TheWordListsAndEveryCaseFromConstructionToTheFirstUse()
    {
        var report = LoadVectors().GetProperty("report");
        string[] Words(string name) => report.GetProperty(name).EnumerateArray().Select(e => e.GetString()!).ToArray();
        Assert.Equal(Words("sources"), AuthForgeClient.HwidReportSources);
        Assert.Equal(Words("reads"), AuthForgeClient.HwidReportReads);
        Assert.Equal(Words("fallbackReasons"), AuthForgeClient.HwidReportFallbackReasons);
        Assert.Equal(Words("fallbackAddresses"), AuthForgeClient.HwidReportFallbackAddresses);
        Assert.Equal(new[] { "hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress" }, Words("fields"));

        var reasonsSeen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in report.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var expect = c.GetProperty("expect");
            string? Opt(JsonElement parent, string key) =>
                parent.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            var source = expect.GetProperty("source").GetString()!;
            // The fields, in the order they are sent.
            var fields = c.GetProperty("fields").EnumerateObject().Select(p => new KeyValuePair<string, string>(p.Name, p.Value.GetString()!)).ToList();
            Assert.True(
                fields.SequenceEqual(AuthForgeClient.HwidReportFields(source, Opt(expect, "read"), Opt(expect, "reason"), Opt(expect, "address"))),
                $"report case {name}: fields");

            // The same case through a client: every reason word can be produced by a reader.
            var construction = c.GetProperty("construction");
            var late = c.GetProperty("late");
            var machine = new FakeMachine(
                isLate =>
                {
                    var spec = isLate ? late : construction;
                    Assert.True(spec.ValueKind == JsonValueKind.Object, $"report case {name}: a read that must not happen");
                    return ReadFor(spec);
                },
                // "none": no network address, but a disk serial, so the fingerprint still tells machines apart.
                Opt(c, "address") == "none" ? new AuthForgeClient.LegacyInputs("mac-unavailable", "8-X64", "S3RIAL0001") : RealInputs);
            var client = machine.Construct(hwidOverride: c.GetProperty("override").GetBoolean() ? "seat-7" : null);
            Assert.True(machine.Warnings.Count == 0, $"report case {name}: nothing is written at construction");
            Assert.True(fields.SequenceEqual(client.HwidReport()), $"report case {name}: the client's report");
            Assert.Equal(source, client.HwidSource);
            Assert.True(expect.GetProperty("warnings").GetInt32() == machine.Warnings.Count, $"report case {name}: warnings");
            var expectedReads = new List<bool>();
            if (construction.ValueKind == JsonValueKind.Object) expectedReads.Add(false);
            if (late.ValueKind == JsonValueKind.Object) expectedReads.Add(true);
            Assert.True(expectedReads.SequenceEqual(machine.Reads), $"report case {name}: reads");
            if (Opt(expect, "reason") is { } reason)
            {
                reasonsSeen.Add(reason);
            }
        }
        Assert.Equal(AuthForgeClient.HwidReportFallbackReasons.OrderBy(r => r, StringComparer.Ordinal), reasonsSeen.OrderBy(r => r, StringComparer.Ordinal));
    }

    [Fact]
    public void HwidReportFields_RefuseAWordOutsideTheFixedLists()
    {
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("guess", null, null, null));
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("unavailable", null, null, null));
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("machine-id", "second", null, null));
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("machine-id", null, null, null));
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("legacy", null, "/etc/machine-id: missing", "found"));
        Assert.Throws<ArgumentException>(() => AuthForgeClient.HwidReportFields("legacy", null, "timeout", "aa:bb:cc:dd:ee:ff"));
    }

    [Fact]
    public void AReaderWordOutsideTheList_IsReportedAsError()
    {
        var machine = new FakeMachine(_ => Failed("C:\\Users\\name", "a reader that names a path"), RealInputs);
        var client = machine.Construct();
        Assert.Equal("error", Report(client)["hwidFallbackReason"]);
    }

    /// <summary>
    /// A pretend machine: what a read of the OS machine id gives at construction
    /// (<c>false</c>) and at the first use of the HWID (<c>true</c>), and the inputs of the
    /// legacy fingerprint. Records the reads, how often the inputs were taken and the
    /// warnings, from construction on.
    /// </summary>
    private sealed class FakeMachine
    {
        private readonly Func<bool, AuthForgeClient.MachineIdRead> _reader;
        private readonly Func<int, AuthForgeClient.LegacyInputs>? _inputs;
        private readonly bool _realInputs;
        private readonly object _gate = new();
        private readonly List<bool> _reads = new();
        private readonly List<string> _warnings = new();
        private int _inputReads;

        public FakeMachine(Func<bool, AuthForgeClient.MachineIdRead> reader, AuthForgeClient.LegacyInputs? inputs = null, bool realInputs = false)
        {
            _reader = reader;
            _inputs = inputs is null ? null : _ => inputs.Value;
            _realInputs = realInputs;
        }

        /// <summary>The inputs of the legacy fingerprint by how often they were read (1, 2, ...).</summary>
        public FakeMachine(Func<bool, AuthForgeClient.MachineIdRead> reader, Func<int, AuthForgeClient.LegacyInputs> inputsByRead)
        {
            _reader = reader;
            _inputs = inputsByRead;
        }

        public IReadOnlyList<bool> Reads { get { lock (_gate) { return _reads.ToList(); } } }
        public IReadOnlyList<string> Warnings { get { lock (_gate) { return _warnings.ToList(); } } }
        public int InputReads => Volatile.Read(ref _inputReads);

        public AuthForgeClient Construct(
            string? hwidOverride = null, string apiBaseUrl = "http://127.0.0.1:9", Action<string, Exception?>? onFailure = null,
            bool warningsToStderr = false)
        {
            AuthForgeClient.MachineIdReaderForTests = late =>
            {
                lock (_gate) { _reads.Add(late); }
                return _reader(late);
            };
            AuthForgeClient.LegacyInputsReaderForTests = _realInputs ? null : () =>
            {
                var read = Interlocked.Increment(ref _inputReads);
                return _inputs is null ? throw new InvalidOperationException("the legacy fingerprint must not be taken") : _inputs(read);
            };
            AuthForgeClient.ConstructionWarnHookForTests =
                warningsToStderr ? null : message => { lock (_gate) { _warnings.Add(message); } };
            try
            {
                return new AuthForgeClient(
                    "test-app", "s", TestPublicKey, apiBaseUrl: apiBaseUrl, onFailure: onFailure, requestTimeout: 2, hwidOverride: hwidOverride);
            }
            finally
            {
                AuthForgeClient.MachineIdReaderForTests = null;
                AuthForgeClient.LegacyInputsReaderForTests = null;
                AuthForgeClient.ConstructionWarnHookForTests = null;
            }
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
        var first = new AuthForgeClient("test-app", "s", TestPublicKey, apiBaseUrl: "http://127.0.0.1");
        if (first.HwidSource == "unavailable")
        {
            // A machine without a usable device ID (a container without /etc/machine-id,
            // network address and disk serial): there is no HWID to compare.
            Assert.Equal(string.Empty, first.GetHwid());
            return;
        }
        var a = first.GetHwid();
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
