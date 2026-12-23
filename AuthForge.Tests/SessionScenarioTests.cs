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
/// The shared session scenarios (<c>session_scenario_vectors.json</c>, generated in the Node
/// SDK and copied unmodified into every SDK), run exactly as the file's <c>conventions</c>
/// describe: a new client and a new socket server on 127.0.0.1 per scenario, fake clocks,
/// ticks run synchronously, and every request, response and expectation checked per step.
/// </summary>
[Collection(TestNonceCollection.Name)]
public class SessionScenarioTests
{
    private static readonly Lazy<JsonElement> Vectors = new(() =>
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "session_scenario_vectors.json")));
        return doc.RootElement.Clone();
    });

    public static IEnumerable<object[]> ScenarioNames()
    {
        return Vectors.Value.GetProperty("scenarios").EnumerateArray()
            .Select(s => new object[] { s.GetProperty("name").GetString()! });
    }

    [Fact]
    public void Vectors_HaveTheExpectedShape()
    {
        var root = Vectors.Value;
        Assert.Equal(2, root.GetProperty("version").GetInt32());
        Assert.Equal("ed25519", root.GetProperty("algorithm").GetString());
        var key = new Ed25519PrivateKeyParameters(Convert.FromBase64String(root.GetProperty("signingSeed").GetString()!), 0);
        Assert.Equal(root.GetProperty("publicKey").GetString(), Convert.ToBase64String(key.GeneratePublicKey().GetEncoded()));
        Assert.Equal(
            new[]
            {
                "default_mode_refresh_lost_response_and_renewal",
                "online_check_ins_and_renewal",
                "auto_renew_off_and_the_clocks",
                "update_window",
                "login_responses",
                "no_app_secret",
                "kill_switch_and_sign_out",
                "kill_switch_in_the_default_mode",
            },
            ScenarioNames().Select(n => (string)n[0]));
    }

    [Theory]
    [MemberData(nameof(ScenarioNames))]
    public void Scenario(string name)
    {
        var root = Vectors.Value;
        var scenario = root.GetProperty("scenarios").EnumerateArray().First(s => s.GetProperty("name").GetString() == name);
        var app = root.GetProperty("app");
        var appId = app.GetProperty("appId").GetString()!;
        var appSecret = app.GetProperty("appSecret").GetString()!;
        var licenseKey = app.GetProperty("licenseKey").GetString()!;
        var clockStart = root.GetProperty("clockStart");
        var wall = clockStart.GetProperty("wall").GetDouble();
        var mono = clockStart.GetProperty("monotonic").GetDouble();
        var config = scenario.GetProperty("config");
        // config.withoutAppSecret: the client is given no app secret (null here).
        var withoutAppSecret = config.TryGetProperty("withoutAppSecret", out var withoutSecret)
            && withoutSecret.ValueKind == JsonValueKind.True;

        using var server = new ScenarioServer(
            Convert.FromBase64String(root.GetProperty("signingSeed").GetString()!),
            root.GetProperty("keyId").GetString()!,
            appId,
            licenseKey,
            serverWall: wall);

        var failures = new List<string>();
        // The exception of the last failure the callback received during the step.
        Exception? lastStepError = null;
        AuthForgeClient? client = null;
        client = new AuthForgeClient(
            appId,
            withoutAppSecret ? null : appSecret,
            root.GetProperty("publicKey").GetString()!,
            onlineHeartbeat: config.GetProperty("onlineHeartbeat").GetBoolean(),
            heartbeatInterval: config.GetProperty("heartbeatInterval").GetInt32(),
            apiBaseUrl: server.BaseUrl,
            onFailure: (_, error) =>
            {
                // LastFailure is recorded before the callback runs: its code is this failure's.
                lock (failures)
                {
                    failures.Add(client!.LastFailure!.Code);
                    lastStepError = error;
                }
            },
            // The scenarios are about sessions, not about where the HWID comes from, and they
            // must also run on a machine that has no usable device ID (a container without
            // /etc/machine-id), where a client without an override sends nothing.
            hwidOverride: "scenario-hwid");
        client.AutoRenew = config.GetProperty("autoRenew").GetBoolean();
        client.HeartbeatThreadEnabled = false;
        client.WallClock = () => wall;
        client.MonotonicClock = () => mono;
        client.SleepFn = _ => { };

        string? scenarioHwid = null;
        string? scenarioHwidSource = null;
        var seenNonces = new HashSet<string>(StringComparer.Ordinal);
        var stepNumber = 0;
        try
        {
            foreach (var step in scenario.GetProperty("steps").EnumerateArray())
            {
                stepNumber++;
                var where = $"{name}, step {stepNumber}";
                var advance = step.GetProperty("advance");
                wall += advance.GetProperty("wall").GetDouble();
                mono += advance.GetProperty("monotonic").GetDouble();
                server.Advance(advance.GetProperty("server").GetDouble());
                server.BeginStep(step.GetProperty("responses"));
                lock (failures)
                {
                    failures.Clear();
                    lastStepError = null;
                }

                bool? loginResult = null;
                var action = step.GetProperty("action").GetString();
                switch (action)
                {
                    case "login":
                        loginResult = client.Login(licenseKey);
                        break;
                    case "tick":
                        client.HeartbeatTick();
                        break;
                    case "none":
                        break;
                    default:
                        throw new InvalidOperationException($"{where}: unknown action {action}");
                }

                var (requests, problems) = server.EndStep();
                Assert.True(problems.Count == 0, $"{where}: {string.Join("; ", problems)}");

                var expect = step.GetProperty("expect");
                var expectedRequests = expect.GetProperty("requests").EnumerateArray().ToList();
                Assert.True(
                    expectedRequests.Count == requests.Count,
                    $"{where}: expected requests [{string.Join(", ", expectedRequests.Select(r => r.GetProperty("path").GetString()))}], "
                    + $"got [{string.Join(", ", requests.Select(r => r.Path))}]");
                for (var i = 0; i < requests.Count; i++)
                {
                    var request = requests[i];
                    var expected = expectedRequests[i];
                    var at = $"{where}, request {i + 1} ({request.Path})";
                    scenarioHwid ??= request.Body.TryGetValue("hwid", out var firstHwid) ? firstHwid.GetString() : null;
                    Assert.Equal(expected.GetProperty("path").GetString(), request.Path);
                    foreach (var field in expected.GetProperty("fields").EnumerateObject())
                    {
                        Assert.True(request.Body.TryGetValue(field.Name, out var actual), $"{at}: no {field.Name} in the body");
                        var spec = field.Value.ValueKind == JsonValueKind.String ? field.Value.GetString() : null;
                        switch (spec)
                        {
                            case "$appId":
                                Assert.Equal(appId, actual.GetString());
                                break;
                            case "$appSecret":
                                Assert.Equal(appSecret, actual.GetString());
                                break;
                            case "$licenseKey":
                                Assert.Equal(licenseKey, actual.GetString());
                                break;
                            case "$hwid":
                                Assert.NotNull(scenarioHwid);
                                Assert.Equal(scenarioHwid, actual.GetString());
                                break;
                            case "$hwidSource":
                                // One of the three words, and the same in every request of the scenario.
                                Assert.Contains(actual.GetString(), AuthForgeClient.HwidReportSources);
                                scenarioHwidSource ??= actual.GetString();
                                Assert.Equal(scenarioHwidSource, actual.GetString());
                                break;
                            case "$nonce":
                                var nonce = actual.ValueKind == JsonValueKind.String ? actual.GetString()! : string.Empty;
                                Assert.True(nonce.Length >= 8 && nonce.Length <= 128, $"{at}: nonce '{nonce}' is not 8 to 128 characters");
                                Assert.False(seenNonces.Contains(nonce), $"{at}: nonce '{nonce}' was sent before in this scenario");
                                break;
                            case "$token":
                                Assert.NotNull(request.TokenBefore);
                                Assert.True(request.TokenBefore == actual.GetString(), $"{at}: sessionToken is not the last one the server sent");
                                break;
                            default:
                                Assert.Equal(field.Value.GetRawText(), actual.GetRawText());
                                break;
                        }
                    }
                    // request.Body holds the raw JSON keys: a key sent empty or null is still there.
                    foreach (var absent in expected.GetProperty("absent").EnumerateArray())
                    {
                        Assert.False(request.Body.ContainsKey(absent.GetString()!), $"{at}: {absent.GetString()} must not be sent");
                    }
                    if (request.Body.TryGetValue("nonce", out var sent) && sent.ValueKind == JsonValueKind.String)
                    {
                        seenNonces.Add(sent.GetString()!);
                    }
                }

                if (expect.TryGetProperty("login", out var loginExpect))
                {
                    if (loginExpect.ValueKind == JsonValueKind.True)
                    {
                        Assert.True(loginResult == true, $"{where}: login failed ({client.LastFailure?.Code})");
                    }
                    else
                    {
                        Assert.True(loginResult == false, $"{where}: login succeeded");
                        Assert.Equal(loginExpect.GetProperty("error").GetString(), client.LastFailure?.Code);
                        if (loginExpect.TryGetProperty("message", out var loginMessage))
                        {
                            // The failure's text as the SDK reports it: the exception's message.
                            var message = client.LastFailure?.Exception?.Message ?? string.Empty;
                            Assert.True(
                                message.Contains(loginMessage.GetString()!, StringComparison.Ordinal),
                                $"{where}: login error message: {message}");
                        }
                    }
                }

                Assert.True(
                    expect.GetProperty("authenticated").GetBoolean() == client.IsAuthenticated(),
                    $"{where}: expected authenticated {expect.GetProperty("authenticated").GetBoolean()}");
                if (expect.TryGetProperty("appVariables", out var appVariables))
                {
                    AssertVariables($"{where}: appVariables", appVariables, client.GetAppVariables());
                }
                if (expect.TryGetProperty("licenseVariables", out var licenseVariables))
                {
                    AssertVariables($"{where}: licenseVariables", licenseVariables, client.GetLicenseVariables());
                }
                if (expect.TryGetProperty("updatesUntil", out var updatesUntil))
                {
                    // null: the SDK reports no update window.
                    var wanted = updatesUntil.ValueKind == JsonValueKind.Null ? null : updatesUntil.GetString();
                    Assert.True(wanted == client.GetUpdatesUntil(), $"{where}: expected updatesUntil {wanted ?? "none"}, got {client.GetUpdatesUntil() ?? "none"}");
                    var sessionData = client.GetSessionData();
                    var inSession = sessionData is not null && sessionData.TryGetValue("updatesUntil", out var raw) ? raw?.ToString() : null;
                    Assert.True(wanted == inSession, $"{where}: expected updatesUntil {wanted ?? "none"} in the session data, got {inSession ?? "none"}");
                }
                if (expect.TryGetProperty("failures", out var expectedFailures))
                {
                    List<string> got;
                    lock (failures)
                    {
                        got = failures.ToList();
                    }
                    Assert.True(
                        expectedFailures.EnumerateArray().Select(f => f.GetString()!).SequenceEqual(got),
                        $"{where}: expected failures [{string.Join(", ", expectedFailures.EnumerateArray())}], got [{string.Join(", ", got)}]");
                }
                if (expect.TryGetProperty("killSwitchMessage", out var killSwitchMessage))
                {
                    // null: the failure the step reported carries no kill switch message.
                    var wanted = killSwitchMessage.ValueKind == JsonValueKind.Null ? null : killSwitchMessage.GetString();
                    Exception? reported;
                    lock (failures)
                    {
                        reported = lastStepError;
                    }
                    Assert.True(reported is AuthForgeException, $"{where}: the step reported no AuthForgeException ({reported?.GetType().Name ?? "nothing"})");
                    var onCallback = ((AuthForgeException)reported!).KillSwitchMessage;
                    Assert.True(wanted == onCallback, $"{where}: expected killSwitchMessage {wanted ?? "none"}, got {onCallback ?? "none"}");
                    var last = client.LastFailure?.Exception;
                    Assert.True(last is AuthForgeException, $"{where}: LastFailure holds no AuthForgeException ({last?.GetType().Name ?? "nothing"})");
                    var onLastFailure = ((AuthForgeException)last!).KillSwitchMessage;
                    Assert.True(wanted == onLastFailure, $"{where}: expected killSwitchMessage {wanted ?? "none"} in LastFailure, got {onLastFailure ?? "none"}");
                }
            }
        }
        finally
        {
            client.Logout();
        }
    }

    private static void AssertVariables(string what, JsonElement expected, Dictionary<string, object?>? actual)
    {
        if (expected.ValueKind == JsonValueKind.Null)
        {
            Assert.True(actual is null || actual.Count == 0, $"{what}: expected none");
            return;
        }

        Assert.True(actual is not null, $"{what}: expected some, got none");
        var expectedMap = expected.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString());
        var actualMap = actual!.ToDictionary(p => p.Key, p => p.Value?.ToString());
        Assert.Equal(
            expectedMap.OrderBy(p => p.Key, StringComparer.Ordinal),
            actualMap.OrderBy(p => p.Key, StringComparer.Ordinal));
    }

    private sealed record ScenarioRequest(string Path, Dictionary<string, JsonElement> Body, string? TokenBefore);

    /// <summary>
    /// The fake AuthForge API of the conventions: plain HTTP/1.1 over a TcpListener on
    /// 127.0.0.1, one request per connection (<c>Connection: close</c>), answered with the
    /// current step's next response entry.
    /// </summary>
    private sealed class ScenarioServer : IDisposable
    {
        private readonly object _gate = new();
        private readonly TcpListener _listener;
        private readonly Thread _thread;
        private readonly Ed25519PrivateKeyParameters _key;
        private readonly string _keyId;
        private readonly string _appId;
        private readonly string _licenseKey;
        private readonly Queue<JsonElement> _responses = new();
        private readonly List<ScenarioRequest> _stepRequests = new();
        private readonly List<string> _problems = new();
        private double _serverWall;
        private int _successes;
        private int _requestIds;
        private string? _lastToken;

        public ScenarioServer(byte[] seed, string keyId, string appId, string licenseKey, double serverWall)
        {
            _key = new Ed25519PrivateKeyParameters(seed, 0);
            _keyId = keyId;
            _appId = appId;
            _licenseKey = licenseKey;
            _serverWall = serverWall;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            BaseUrl = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
            _thread = new Thread(Serve) { IsBackground = true, Name = "ScenarioServer" };
            _thread.Start();
        }

        public string BaseUrl { get; }

        public void Advance(double seconds)
        {
            lock (_gate)
            {
                _serverWall += seconds;
            }
        }

        public void BeginStep(JsonElement responses)
        {
            lock (_gate)
            {
                _responses.Clear();
                foreach (var response in responses.EnumerateArray())
                {
                    _responses.Enqueue(response.Clone());
                }
                _stepRequests.Clear();
                _problems.Clear();
            }
        }

        public (List<ScenarioRequest> Requests, List<string> Problems) EndStep()
        {
            lock (_gate)
            {
                var problems = _problems.ToList();
                if (_responses.Count > 0)
                {
                    problems.Add($"{_responses.Count} response(s) left over");
                }
                return (_stepRequests.ToList(), problems);
            }
        }

        private void Serve()
        {
            while (true)
            {
                TcpClient connection;
                try
                {
                    connection = _listener.AcceptTcpClient();
                }
                catch
                {
                    return;
                }

                // The SDK sends one request at a time; answer them in arrival order.
                try
                {
                    Handle(connection);
                }
                catch (Exception ex)
                {
                    lock (_gate)
                    {
                        _problems.Add("server error: " + ex.Message);
                    }
                }
                finally
                {
                    connection.Close();
                }
            }
        }

        private void Handle(TcpClient connection)
        {
            var stream = connection.GetStream();
            stream.ReadTimeout = 10000;
            var (path, body) = ReadRequest(stream);

            JsonElement? entry;
            ScenarioRequest request;
            lock (_gate)
            {
                request = new ScenarioRequest(path, body, _lastToken);
                _stepRequests.Add(request);
                entry = _responses.Count > 0 ? _responses.Dequeue() : null;
                if (entry is null)
                {
                    _problems.Add($"no response left for {path}");
                }
            }

            if (entry is null)
            {
                Write(stream, 500, Failed("system_error"));
                return;
            }

            var kind = entry.Value.GetProperty("kind").GetString();
            switch (kind)
            {
                case "drop":
                    // The whole request was read; close without answering.
                    return;
                case "error":
                    Write(stream, entry.Value.GetProperty("status").GetInt32(), Failed(entry.Value.GetProperty("error").GetString()!));
                    return;
                case "refusal":
                    Write(stream, entry.Value.GetProperty("status").GetInt32(), Refusal(request, entry.Value));
                    return;
                case "success":
                    Write(stream, 200, Success(request, entry.Value));
                    return;
                default:
                    throw new InvalidOperationException("unknown response kind " + kind);
            }
        }

        private string Success(ScenarioRequest request, JsonElement entry)
        {
            string token;
            Dictionary<string, object?> payload;
            lock (_gate)
            {
                var now = _serverWall;
                var expiresIn = (long)Math.Round(now + entry.GetProperty("lifetimeSeconds").GetDouble());
                var hwid = request.Body.TryGetValue("hwid", out var h) ? h.GetString() : null;
                _successes++;
                var tokenBody = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
                {
                    ["appId"] = _appId,
                    ["licenseKey"] = _licenseKey,
                    ["hwid"] = hwid,
                    ["exp"] = expiresIn,
                    ["n"] = _successes,
                });
                token = Convert.ToBase64String(tokenBody).TrimEnd('=').Replace('+', '-').Replace('/', '_') + ".scenario";
                payload = new Dictionary<string, object?>
                {
                    ["sessionToken"] = token,
                    ["timestamp"] = Iso(now),
                    ["expiresIn"] = expiresIn,
                    ["sessionExpiresAt"] = Iso(expiresIn),
                    ["nonce"] = request.Body.TryGetValue("nonce", out var n) ? n.GetString() : null,
                    ["requestId"] = "scenario-request-" + (++_requestIds),
                    ["hwid"] = hwid,
                    ["licenseKey"] = _licenseKey,
                    ["licenseExpiresAt"] = null,
                    ["maxHwidSlots"] = 1,
                    ["hwidCount"] = 1,
                };
                if (entry.TryGetProperty("updatesUntil", out var updatesUntil))
                {
                    payload["updatesUntil"] = updatesUntil;
                }
                if (entry.TryGetProperty("appVariables", out var appVariables))
                {
                    payload["appVariables"] = appVariables;
                }
                if (entry.TryGetProperty("licenseVariables", out var licenseVariables))
                {
                    payload["licenseVariables"] = licenseVariables;
                }
                _lastToken = token;
            }

            var payloadB64 = Encode(payload);
            return JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["status"] = "success",
                ["payload"] = payloadB64,
                ["signature"] = Sign(payloadB64),
                ["keyId"] = _keyId,
            });
        }

        /// <summary>
        /// A refusal the server signed (response kind <c>refusal</c> of the conventions): the
        /// unsigned <c>error</c> of the entry beside a signed payload that carries
        /// <c>signedError</c>, bound to the request by its app, license key, hwid and nonce.
        /// <c>forge: "message"</c> sends a payload whose message was changed after signing;
        /// <c>forge: "nonce"</c> signs a payload for another request's nonce.
        /// </summary>
        private string Refusal(ScenarioRequest request, JsonElement entry)
        {
            var forge = entry.TryGetProperty("forge", out var forgeElement) ? forgeElement.GetString() : null;
            if (forge is not null && forge != "message" && forge != "nonce")
            {
                throw new InvalidOperationException("unknown forge " + forge);
            }

            Dictionary<string, object?> payload;
            lock (_gate)
            {
                // The members in the order of the conventions.
                payload = new Dictionary<string, object?>
                {
                    ["status"] = "failed",
                    ["error"] = entry.GetProperty("signedError").GetString(),
                    ["sessionToken"] = "",
                };
                if (entry.TryGetProperty("message", out var message))
                {
                    payload["message"] = message.GetString();
                }
                payload["appId"] = _appId;
                payload["licenseKey"] = _licenseKey;
                payload["hwid"] = request.Body.TryGetValue("hwid", out var h) ? h.GetString() : null;
                payload["nonce"] = forge == "nonce"
                    ? "0123456789abcdeffedcba9876543210"
                    : request.Body.TryGetValue("nonce", out var n) ? n.GetString() : null;
                payload["timestamp"] = Iso(_serverWall);
                payload["requestId"] = "scenario-refusal-" + (++_requestIds);
            }

            var payloadB64 = Encode(payload);
            var signature = Sign(payloadB64);
            if (forge == "message")
            {
                // Signed as it was; sent with another message and the signature of the original.
                payload["message"] = "Install the update from attacker.example.";
                payloadB64 = Encode(payload);
            }
            return JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["status"] = "failed",
                ["error"] = entry.GetProperty("error").GetString(),
                ["payload"] = payloadB64,
                ["signature"] = signature,
                ["keyId"] = _keyId,
            });
        }

        /// <summary>Standard base64 (with padding) of the payload's JSON.</summary>
        private static string Encode(Dictionary<string, object?> payload)
        {
            return Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(payload));
        }

        /// <summary>Standard base64 of the Ed25519 signature over the UTF-8 bytes of the payload string.</summary>
        private string Sign(string payloadB64)
        {
            var message = Encoding.UTF8.GetBytes(payloadB64);
            var signer = new Ed25519Signer();
            signer.Init(forSigning: true, _key);
            signer.BlockUpdate(message, 0, message.Length);
            return Convert.ToBase64String(signer.GenerateSignature());
        }

        private static string Failed(string code)
        {
            return JsonSerializer.Serialize(new Dictionary<string, object?> { ["status"] = "failed", ["error"] = code });
        }

        private static string Iso(double unixSeconds)
        {
            return DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Round(unixSeconds * 1000))
                .UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }

        private static (string Path, Dictionary<string, JsonElement> Body) ReadRequest(NetworkStream stream)
        {
            // Headers up to the blank line, then exactly Content-Length bytes of body.
            var head = new List<byte>();
            while (head.Count < 4
                || head[head.Count - 4] != '\r' || head[head.Count - 3] != '\n'
                || head[head.Count - 2] != '\r' || head[head.Count - 1] != '\n')
            {
                var b = stream.ReadByte();
                if (b < 0)
                {
                    throw new IOException("connection closed inside the request headers");
                }
                head.Add((byte)b);
            }

            var lines = Encoding.ASCII.GetString(head.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
            var requestLine = lines[0].Split(' ');
            if (requestLine.Length < 2 || requestLine[0] != "POST")
            {
                throw new IOException("unexpected request line: " + lines[0]);
            }
            var contentLength = 0;
            foreach (var line in lines.Skip(1))
            {
                var colon = line.IndexOf(':');
                if (colon > 0 && line.Substring(0, colon).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    contentLength = int.Parse(line.Substring(colon + 1).Trim(), CultureInfo.InvariantCulture);
                }
            }

            var bodyBytes = new byte[contentLength];
            var read = 0;
            while (read < contentLength)
            {
                var n = stream.Read(bodyBytes, read, contentLength - read);
                if (n <= 0)
                {
                    throw new IOException("connection closed inside the request body");
                }
                read += n;
            }

            var body = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            using (var doc = JsonDocument.Parse(bodyBytes))
            {
                foreach (var property in doc.RootElement.EnumerateObject())
                {
                    body[property.Name] = property.Value.Clone();
                }
            }
            return (requestLine[1], body);
        }

        private static void Write(NetworkStream stream, int status, string body)
        {
            var content = Encoding.UTF8.GetBytes(body);
            var head = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status} {ReasonPhrase(status)}\r\n"
                + "Content-Type: application/json\r\n"
                + $"Content-Length: {content.Length}\r\n"
                + "Connection: close\r\n\r\n");
            stream.Write(head, 0, head.Length);
            stream.Write(content, 0, content.Length);
            stream.Flush();
        }

        private static string ReasonPhrase(int status)
        {
            return status switch
            {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                410 => "Gone",
                429 => "Too Many Requests",
                500 => "Internal Server Error",
                503 => "Service Unavailable",
                _ => "Status",
            };
        }

        public void Dispose()
        {
            _listener.Stop();
            _thread.Join(TimeSpan.FromSeconds(2));
        }
    }
}
