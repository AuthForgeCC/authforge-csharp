using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using Xunit;

namespace AuthForge.Tests;

/// <summary>
/// The messages of the app's owner and the minimum version: <see cref="AuthForgeClient.OnMessage"/>,
/// <see cref="AuthForgeClient.MessageStatePath"/> and the getters. On the fake API and clocks
/// of the renewal tests.
/// </summary>
public partial class RenewalTests
{
    private const string VectorNonce = "0123456789abcdeffedcba9876543210";
    private const string VectorKey = "TEST-KEY0-0000-0001";

    private static readonly JsonElement MessageVectors = JsonDocument.Parse(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "app_messages_vectors.json"))).RootElement;

    public static IEnumerable<object[]> MessageCases() =>
        MessageVectors.GetProperty("cases").EnumerateArray().Select(c => new object[] { c.GetProperty("id").GetString()! });

    private static JsonElement MessageCase(string id) =>
        MessageVectors.GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("id").GetString() == id);

    private static double UnixSeconds(string iso) =>
        DateTimeOffset.Parse(iso, CultureInfo.InvariantCulture).ToUnixTimeMilliseconds() / 1000.0;

    /// <summary>A client of the vectors' app whose requests are answered with <paramref name="cases"/>, in order.</summary>
    private static void WithVectorClient(string[] cases, Action<AuthForgeClient, FakeClock> run) =>
        WithVectorClient(r => MessageCase(cases[r.Index]).GetProperty("response").GetRawText(), run);

    private static void WithVectorClient(Func<RecordedRequest, string> answer, Action<AuthForgeClient, FakeClock> run)
    {
        var clock = new FakeClock { Wall = UnixSeconds(MessageVectors.GetProperty("serverNow").GetString()!) };
        using var api = new FakeApi(r => (200, answer(r)));
        var client = new AuthForgeClient(
            "test-app",
            null,
            MessageVectors.GetProperty("publicKey").GetString()!,
            onlineHeartbeat: true,
            heartbeatInterval: 900,
            apiBaseUrl: api.BaseUrl,
            onFailure: (_, _) => { },
            hwidOverride: "testhwid")
        {
            HeartbeatThreadEnabled = false,
            MessageStatePath = string.Empty,
            WallClock = () => clock.Wall,
            MonotonicClock = () => clock.Mono,
        };
        AuthForgeClient.TestNonceOverride = VectorNonce;
        try
        {
            run(client, clock);
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
            client.Logout();
        }
    }

    /// <summary>What GetAppMessages returns, in the shape of the shared vectors.</summary>
    private static string AsSent(IEnumerable<AppMessage> messages) => JsonSerializer.Serialize(messages.Select(m =>
    {
        var fields = new Dictionary<string, object?> { ["id"] = m.Id, ["title"] = m.Title, ["body"] = m.Body, ["severity"] = m.Severity };
        if (m.Link != null) { fields["link"] = m.Link; }
        if (m.ShowOnce) { fields["showOnce"] = true; }
        if (m.EndsAt != null) { fields["endsAt"] = m.EndsAt; }
        return fields;
    }));

    [Theory]
    [MemberData(nameof(MessageCases))]
    public void MessageVector(string id)
    {
        Assert.Equal(10, MessageVectors.GetProperty("cases").GetArrayLength());
        var c = MessageCase(id);
        var surface = c.GetProperty("surface").GetString();
        var checkIn = surface == "check-in";
        WithVectorClient(checkIn ? new[] { "validate_with_messages_and_versions", id } : new[] { id }, (client, clock) =>
        {
            var received = new List<string>();
            client.OnMessage = m => received.Add(m.Id);
            var accepted = surface == "offline-file"
                ? client.LoginFromFile(c.GetProperty("file").GetString()!)
                : client.Login(VectorKey);
            if (checkIn)
            {
                Assert.Equal(2, client.GetAppMessages().Count);
                accepted = client.HeartbeatTick() && client.IsAuthenticated();
            }
            Assert.Equal(c.GetProperty("shouldVerify").GetBoolean(), accepted);
            if (!accepted)
            {
                Assert.Empty(client.GetAppMessages());
                Assert.Empty(received);
                Assert.Null(client.GetMinAppVersion());
                return;
            }
            if (c.TryGetProperty("clientNow", out var clientNow))
            {
                clock.Wall = UnixSeconds(clientNow.GetString()!);
            }
            var expect = c.GetProperty("expect");
            var delivered = (checkIn ? MessageCase("validate_with_messages_and_versions") : c)
                .GetProperty("expect").GetProperty("appMessages").EnumerateArray().Select(m => m.GetProperty("id").GetString());
            Assert.Equal(delivered, received);
            var current = expect.TryGetProperty("currentIds", out var ids)
                ? ids.EnumerateArray().Select(e => e.GetString()).ToList()
                : null;
            var expected = expect.GetProperty("appMessages").EnumerateArray()
                .Where(m => current is null || current.Contains(m.GetProperty("id").GetString()));
            Assert.Equal(JsonSerializer.Serialize(expected), AsSent(client.GetAppMessages()));
            Assert.Equal(expect.GetProperty("minAppVersion").GetString(), client.GetMinAppVersion());
            Assert.Equal(expect.GetProperty("latestAppVersion").GetString(), client.GetLatestAppVersion());
        });
    }

    [Fact]
    public void MessagesOfAnActivatedFile_AreDelivered()
    {
        var c = MessageCase("offline_file_with_messages");
        var answer = JsonSerializer.Serialize(new { status = "success", file = c.GetProperty("file").GetString() });
        WithVectorClient(_ => answer, (client, _) =>
        {
            var received = new List<AppMessage>();
            client.OnMessage = received.Add;
            Assert.True(client.ActivateOffline(VectorKey));
            Assert.Equal(JsonSerializer.Serialize(c.GetProperty("expect").GetProperty("appMessages")), AsSent(received));
        });
    }

    [Fact]
    public void MessageVectors_VersionsAndTheUpdateRequiredFlag()
    {
        var versions = MessageVectors.GetProperty("versions");
        Assert.All(versions.GetProperty("valid").EnumerateArray(), v => Assert.NotNull(AuthForgeClient.VersionNumbers(v.GetString())));
        Assert.All(versions.GetProperty("invalid").EnumerateArray(), v => Assert.Null(AuthForgeClient.VersionNumbers(v.GetString())));
        Assert.Null(AuthForgeClient.VersionNumbers("2.4\n"));
        foreach (var row in versions.GetProperty("compare").EnumerateArray())
        {
            Assert.Equal(row[2].GetInt32(), AuthForgeClient.CompareVersionNumbers(
                AuthForgeClient.VersionNumbers(row[0].GetString())!,
                AuthForgeClient.VersionNumbers(row[1].GetString())!));
        }
        // The case's latest version is 2.4.0.
        var available = new Queue<bool?>(new bool?[] { true, true, true, false, true, false, null, null });
        foreach (var row in versions.GetProperty("updateRequiredAtMin_2_1_0").EnumerateArray())
        {
            WithVectorClient(new[] { "validate_with_messages_and_versions" }, (client, _) =>
            {
                client.AppVersion = " " + row[0].GetString() + " ";
                Assert.Null(client.IsUpdateRequired());
                Assert.Null(client.IsUpdateAvailable());
                Assert.True(client.Login(VectorKey));
                Assert.Equal(row[1].ValueKind == JsonValueKind.Null ? (bool?)null : row[1].GetBoolean(), client.IsUpdateRequired());
                Assert.Equal(available.Dequeue(), client.IsUpdateAvailable());
                // Only reported: the session goes on.
                Assert.True(client.IsAuthenticated());
                Assert.Null(client.LastFailure);
            });
        }
    }

    private static readonly Dictionary<string, object?> Once = new()
        { ["id"] = "msg_1", ["title"] = "Once", ["body"] = "b", ["severity"] = "warning", ["showOnce"] = true };

    private static readonly Dictionary<string, object?> Each = new()
        { ["id"] = "msg_2", ["title"] = "Each start", ["body"] = "", ["severity"] = "info" };

    /// <summary>An API whose signed answers carry <see cref="Fields"/>, and clients that start as the app does.</summary>
    private sealed class MessageApp : IDisposable
    {
        private readonly FakeApi _api;
        private readonly List<Harness> _starts = new();

        public MessageApp()
        {
            _api = new FakeApi(r => r.Path == "/auth/heartbeat" && Expired
                ? Failed(401, "session_expired")
                : Session(r, Clock.Wall, payload =>
                {
                    foreach (var field in Fields)
                    {
                        payload[field.Key] = field.Value;
                    }
                }));
        }

        public FakeClock Clock { get; } = new();

        public bool Expired { get; set; }

        public Dictionary<string, object?> Fields { get; } = new();

        public List<string> Received { get; } = new();

        public string Folder { get; } = Path.Combine(Path.GetTempPath(), "authforge-messages-" + Guid.NewGuid().ToString("N"));

        public string StatePath => Path.Combine(Folder, "new folder", "messages.json");

        public IReadOnlyList<string> Paths => _api.Paths.ToList();

        public void Send(params object?[] messages)
        {
            Fields.Clear();
            if (messages.Length > 0)
            {
                Fields["appMessages"] = messages;
            }
        }

        public Harness Start(bool remember = true, Action<AppMessage>? onMessage = null)
        {
            var harness = new Harness(_api.BaseUrl, Clock, onlineHeartbeat: true);
            harness.Client.OnMessage = onMessage ?? (m => Received.Add(m.Id));
            harness.Client.MessageStatePath = remember ? StatePath : string.Empty;
            _starts.Add(harness);
            return harness;
        }

        public Harness Login(bool remember = true, Action<AppMessage>? onMessage = null)
        {
            var harness = Start(remember, onMessage);
            Assert.True(harness.Client.Login(LicenseKey));
            return harness;
        }

        public void Dispose()
        {
            _starts.ForEach(h => h.Dispose());
            _api.Dispose();
            if (Directory.Exists(Folder))
            {
                Directory.Delete(Folder, recursive: true);
            }
        }
    }

    [Fact]
    public void ShowOnce_IsDeliveredOnceAcrossRestarts()
    {
        using var app = new MessageApp();
        app.Send(Once, Each);
        for (var start = 0; start < 3; start++)
        {
            var client = app.Login().Client;
            Assert.True(client.HeartbeatTick());
            Assert.True(client.HeartbeatTick());
            // The getter lists what is current, delivered or not.
            Assert.Equal(new[] { "msg_1", "msg_2" }, client.GetAppMessages().Select(m => m.Id));
        }
        Assert.Equal(new[] { "msg_1", "msg_2", "msg_2", "msg_2" }, app.Received);
        Assert.Equal("{\"shownMessages\":[\"msg_1\"]}\n", File.ReadAllText(app.StatePath));
        Assert.Equal(new[] { app.StatePath }, Directory.GetFiles(Path.GetDirectoryName(app.StatePath)!));
    }

    [Fact]
    public void AStateFileAnotherCopyIsWriting_IsTriedAgain()
    {
        using var app = new MessageApp();
        foreach (var error in new Exception[] { new IOException("in use"), new UnauthorizedAccessException("in use") })
        {
            var client = app.Start().Client;
            var calls = 0;
            Assert.Equal("read", client.TryMessageState(() => ++calls < 5 ? throw error : "read"));
            Assert.Equal(5, calls);
            Assert.Same(error, Record.Exception(() => client.TryMessageState<string>(() => { calls++; throw error; })));
            Assert.Equal(10, calls);
        }
        var foreign = 0;
        Assert.Throws<InvalidDataException>(() => app.Start().Client.TryMessageState<string>(() =>
        {
            foreign++;
            throw new InvalidDataException("not an AuthForge message state file");
        }));
        Assert.Equal(1, foreign);
    }

    /// <summary>JsonElement.GetString throws for text with half a surrogate pair.</summary>
    [Fact]
    public void TextWithHalfASurrogatePair_IsLeftOutAndTheLoginGoesOn()
    {
        using var app = new MessageApp();
        app.Send(
            new { id = "msg_3", title = "x half-pair", body = "b", severity = "info" },
            new { id = "msg_4", title = "t", body = "x half-pair", severity = "info" },
            Each);
        var harness = app.Login();
        Assert.Equal(new[] { "msg_4", "msg_2" }, app.Received);
        Assert.Equal(string.Empty, harness.Client.GetAppMessages()[0].Body);
        Assert.True(harness.Client.HeartbeatTick());
        Assert.True(harness.Client.IsAuthenticated());
    }

    [Fact]
    public void WithoutAStatePath_TheFileIsInTheUsersDataFolder()
    {
        using var app = new MessageApp();
        var home = app.Folder;
        var state = Path.Combine(home, "state");
        var name = Path.Combine("messages", "b58b0cb4ecdea3c65311b4ca8833fe47.json");
        void Expect(OSPlatform os, string? expected, params (string Name, string Value)[] environment) =>
            Assert.Equal(expected, AuthForgeClient.DefaultMessageStatePath(
                "test-app", os, variable => environment.FirstOrDefault(e => e.Name == variable).Value));
        Expect(OSPlatform.Windows, Path.Combine(home, "AuthForge", name), ("LOCALAPPDATA", home), ("HOME", state));
        Expect(OSPlatform.OSX, Path.Combine(home, "Library", "Application Support", "AuthForge", name), ("HOME", home));
        Expect(OSPlatform.Linux, Path.Combine(home, ".local", "state", "authforge", name), ("HOME", home));
        Expect(OSPlatform.Linux, Path.Combine(state, "authforge", name), ("HOME", home), ("XDG_STATE_HOME", state));
        Expect(OSPlatform.Windows, null);
        Expect(OSPlatform.OSX, null);
        Expect(OSPlatform.Linux, null, ("HOME", string.Empty));
        Expect(OSPlatform.Linux, null, ("HOME", "relative"));

        app.Send(Once);
        for (var start = 0; start < 2; start++)
        {
            var client = app.Start().Client;
            client.MessageStatePath = null;
            client.EnvironmentFn = _ => home;
            Assert.True(client.Login(LicenseKey));
        }
        Assert.Equal(new[] { "msg_1" }, app.Received);
        var file = Assert.Single(Directory.GetFiles(home, "*", SearchOption.AllDirectories));
        Assert.Equal("{\"shownMessages\":[\"msg_1\"]}\n", File.ReadAllText(file));
    }

    [Fact]
    public void WithTheStateFileTurnedOff_OrWithoutACallback_NoFileIsWritten()
    {
        using var app = new MessageApp();
        app.Send(Once);
        for (var start = 0; start < 2; start++)
        {
            Assert.True(app.Login(remember: false).Client.HeartbeatTick());
        }
        Assert.Equal(new[] { "msg_1", "msg_1" }, app.Received);

        var silent = app.Start();
        silent.Client.OnMessage = null;
        Assert.True(silent.Client.Login(LicenseKey));
        Assert.False(Directory.Exists(app.Folder));
    }

    [Fact]
    public void ACheckInAndARenewal_DeliverNewMessagesAndDropRemovedOnes()
    {
        using var app = new MessageApp();
        var harness = app.Login();
        var client = harness.Client;
        Assert.Empty(client.GetAppMessages());
        app.Send(Each);
        app.Fields["minAppVersion"] = "2.0";
        app.Fields["latestAppVersion"] = "3";
        Assert.True(client.HeartbeatTick());
        Assert.Equal("2.0", client.GetMinAppVersion());
        Assert.Equal("3", client.GetLatestAppVersion());
        // Edited: the getter has the new text, and it is not delivered again.
        app.Send(new Dictionary<string, object?>(Each) { ["title"] = "Edited" });
        Assert.True(client.HeartbeatTick());
        Assert.Equal("Edited", Assert.Single(client.GetAppMessages()).Title);
        app.Send();
        Assert.True(client.HeartbeatTick());
        Assert.Empty(client.GetAppMessages());
        Assert.Null(client.GetMinAppVersion());
        Assert.Equal(new[] { "msg_2" }, app.Received);

        app.Send(Once);
        app.Expired = true;
        app.Clock.Advance(Lifetime + 1);
        Assert.True(client.HeartbeatTick());
        Assert.Equal("/auth/renew", app.Paths[^1]);
        Assert.Equal(new[] { "msg_2", "msg_1" }, app.Received);
        Assert.Empty(harness.Failures);
    }

    [Fact]
    public void OnMessage_MayLogOut()
    {
        using var app = new MessageApp();
        app.Send(Once, Each);
        var seen = new List<string>();
        Harness? harness = null;
        harness = app.Start(onMessage: m =>
        {
            seen.Add($"{m.Id} {harness!.Client.IsAuthenticated()} {harness.Client.GetAppMessages().Count}");
            harness.Client.Logout();
        });
        Assert.True(harness.Client.Login(LicenseKey));
        Assert.Equal(new[] { "msg_1 True 2", "msg_2 False 0" }, seen);
        Assert.Null(harness.Client.IsUpdateRequired());
    }

    [Fact]
    public void AnOnMessageThatThrows_IsReported_AndTheMessageComesAgain()
    {
        using var app = new MessageApp();
        app.Send(Once, Each);
        var harness = app.Start(onMessage: m =>
        {
            app.Received.Add(m.Id);
            throw new InvalidOperationException("no window yet");
        });
        harness.Client.ExitOnFailure = true;
        Assert.True(harness.Client.Login(LicenseKey));
        Assert.True(harness.Client.HeartbeatTick());
        Assert.Equal(
            Enumerable.Repeat("AuthForge: OnMessage threw InvalidOperationException: no window yet", 2),
            harness.Warnings);
        Assert.Empty(harness.Failures);
        Assert.Empty(harness.Exits);
        app.Login();
        Assert.Equal(new[] { "msg_1", "msg_2", "msg_1", "msg_2" }, app.Received);
    }

    [Theory]
    [InlineData("{\"theme\":\"dark\"}")]
    [InlineData("[1]")]
    [InlineData("not json")]
    [InlineData("{\"shownMessages\":\"msg_1\"}")]
    public void AFileThatIsNotTheSdks_IsNeverOverwritten(string content)
    {
        using var app = new MessageApp();
        app.Send(Once, new Dictionary<string, object?>(Once) { ["id"] = "msg_3" });
        Directory.CreateDirectory(Path.GetDirectoryName(app.StatePath)!);
        File.WriteAllText(app.StatePath, content);
        var harness = app.Login();
        Assert.Equal(new[] { "msg_1", "msg_3" }, app.Received);
        Assert.Equal(content, File.ReadAllText(app.StatePath));
        Assert.Contains("cannot use the message state file", Assert.Single(harness.Warnings));
    }

    [Fact]
    public void TheStateFile_KeepsWhatOthersWrote_UpToALimit()
    {
        using var app = new MessageApp();
        app.Send(Once);
        Directory.CreateDirectory(Path.GetDirectoryName(app.StatePath)!);
        var old = Enumerable.Range(0, AuthForgeClient.MessageStateLimit).Select(i => "old_" + i).ToList();
        File.WriteAllText(app.StatePath, JsonSerializer.Serialize(new { shownMessages = old }));
        app.Login();
        Assert.Equal(
            JsonSerializer.Serialize(new { shownMessages = old.Skip(1).Append("msg_1") }) + "\n",
            File.ReadAllText(app.StatePath));
        File.WriteAllText(app.StatePath, string.Empty);
        app.Login();
        Assert.Equal("{\"shownMessages\":[\"msg_1\"]}\n", File.ReadAllText(app.StatePath));
    }

    [Fact]
    public void AMessagesEnd_IsJudgedByTheServersTime()
    {
        var server = new FakeClock();
        var local = new FakeClock { Wall = server.Wall + 3 * 365 * 86400 };
        using var api = new FakeApi(r => Session(r, server.Wall, payload =>
            payload["appMessages"] = new[] { new Dictionary<string, object?>(Each) { ["endsAt"] = Iso(server.Wall + 600) } }));
        using var harness = new Harness(api.BaseUrl, local);
        // A local clock three years ahead does not hide the message.
        Assert.True(harness.Client.Login(LicenseKey));
        local.Mono += 599;
        Assert.Single(harness.Client.GetAppMessages());
        local.Mono += 1;
        Assert.Empty(harness.Client.GetAppMessages());
    }

    [Fact]
    public void OddEntries_AreLeftOut_AndValidateLicenseDeliversNothing()
    {
        using var app = new MessageApp();
        app.Send(
            "text", null, new { id = "msg_x" }, new { id = "", title = "t" }, new { title = "t" }, new { id = 5, title = "t" },
            new { id = "msg_a", title = "t", link = "javascript:alert(1)", showOnce = "yes", endsAt = "soon", body = 7 });
        app.Fields["minAppVersion"] = "2.x";
        app.Fields["latestAppVersion"] = 3;
        var harness = app.Start();
        Assert.True(harness.Client.ValidateLicense(LicenseKey).Valid);
        Assert.Empty(app.Received);
        Assert.Empty(harness.Client.GetAppMessages());
        Assert.True(harness.Client.Login(LicenseKey));
        Assert.Equal("[{\"id\":\"msg_a\",\"title\":\"t\",\"body\":\"\",\"severity\":\"info\",\"endsAt\":\"soon\"}]",
            AsSent(harness.Client.GetAppMessages()));
        Assert.Null(harness.Client.GetMinAppVersion());
        Assert.Null(harness.Client.GetLatestAppVersion());
        Assert.False(harness.Client.IsUpdateRequired());
    }
}
