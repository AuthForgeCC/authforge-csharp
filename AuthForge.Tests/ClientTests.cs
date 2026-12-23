using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AuthForge.Tests;

[Collection(TestNonceCollection.Name)]
public class ClientTests
{
    private static readonly BindingFlags StaticNonPublic = BindingFlags.Static | BindingFlags.NonPublic;
    private const string TestPublicKey = "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=";

    [Fact]
    public void IsAuthenticated_IsFalse_BeforeLogin()
    {
        var client = new AuthForgeClient(
            "test-app",
            "test-secret",
            TestPublicKey,
            heartbeatInterval: 3600,
            apiBaseUrl: "http://127.0.0.1");

        Assert.False(client.IsAuthenticated());
    }

    [Theory]
    [InlineData("http://auth.example.com")]
    [InlineData("http://192.168.1.10:8080")]
    [InlineData("HTTP://auth.authforge.cc")]
    [InlineData("http://127.0.0.2")]
    [InlineData("http://localhost.example.com")]
    public void Constructor_RefusesPlainHttpToAnotherMachine(string baseUrl)
    {
        var ex = Assert.Throws<ArgumentException>(() => new AuthForgeClient("a", "b", TestPublicKey, apiBaseUrl: baseUrl));
        Assert.Equal("apiBaseUrl", ex.ParamName);
    }

    [Theory]
    [InlineData("https://auth.authforge.cc")]
    [InlineData("https://auth.example.com/")]
    [InlineData("http://127.0.0.1")]
    [InlineData("http://127.0.0.1:8080/")]
    [InlineData("http://localhost:3000")]
    [InlineData("http://LOCALHOST")]
    [InlineData("http://[::1]:8080")]
    public void Constructor_AcceptsHttpsAndLocalHttp(string baseUrl)
    {
        var client = new AuthForgeClient("a", "b", TestPublicKey, apiBaseUrl: baseUrl, hwidOverride: "test-hwid");
        Assert.Equal(baseUrl.TrimEnd('/'), client.ApiBaseUrl);
    }

    [Fact]
    public void Constructor_Default_HasOnlineHeartbeatFalse()
    {
        var client = new AuthForgeClient("a", "b", TestPublicKey, apiBaseUrl: "http://127.0.0.1");
        Assert.False(client.OnlineHeartbeat);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Constructor_EmptyAppSecret_IsAllowed_AndLoginSendsNoAppSecret(string? appSecret)
    {
        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        listener.Start();

        var bodies = new List<string>();
        var serverThread = new Thread(() =>
        {
            try
            {
                while (true)
                {
                    var context = listener.GetContext();
                    using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
                    var raw = reader.ReadToEnd();
                    lock (bodies)
                    {
                        bodies.Add(context.Request.Url!.AbsolutePath + " " + raw);
                    }
                    var buffer = Encoding.UTF8.GetBytes("{\"status\":\"failed\",\"error\":\"invalid_key\"}");
                    context.Response.StatusCode = 401;
                    context.Response.ContentType = "application/json";
                    context.Response.OutputStream.Write(buffer, 0, buffer.Length);
                    context.Response.Close();
                }
            }
            catch (Exception ex) when (ex is HttpListenerException || ex is ObjectDisposedException || ex is InvalidOperationException)
            {
                // The listener was stopped.
            }
        })
        {
            IsBackground = true,
        };
        serverThread.Start();

        try
        {
            var client = new AuthForgeClient("a", appSecret, TestPublicKey, apiBaseUrl: prefix.TrimEnd('/'), hwidOverride: "test-hwid");
            Assert.Equal("", client.AppSecret);

            // No local refusal for the missing secret: the request goes out, without the field.
            Assert.False(client.Login("XXXX-XXXX-XXXX-XXXX"));

            Assert.Equal("invalid_key", client.LastFailure!.Code);
            string sent;
            lock (bodies)
            {
                sent = Assert.Single(bodies);
            }
            Assert.StartsWith("/auth/validate ", sent, StringComparison.Ordinal);
            using var doc = JsonDocument.Parse(sent.Substring("/auth/validate ".Length));
            Assert.Equal(
                new[] { "appId", "licenseKey", "hwid", "nonce", "hwidSource" },
                doc.RootElement.EnumerateObject().Select(p => p.Name));
            Assert.Equal("override", doc.RootElement.GetProperty("hwidSource").GetString());
            Assert.Equal("XXXX-XXXX-XXXX-XXXX", doc.RootElement.GetProperty("licenseKey").GetString());
        }
        finally
        {
            listener.Stop();
            listener.Close();
        }
    }

    [Fact]
    public void Constructor_OnlineHeartbeatTrue_IsAccepted()
    {
        var client = new AuthForgeClient(
            "a",
            "b",
            TestPublicKey,
            onlineHeartbeat: true,
            heartbeatInterval: 3600,
            apiBaseUrl: "http://127.0.0.1");
        Assert.True(client.OnlineHeartbeat);
    }

#pragma warning disable CS0618 // Intentional coverage of the legacy heartbeatMode overloads.
    [Theory]
    [InlineData("OFF")]
    [InlineData("")]
    [InlineData("CLIENT")]
    public void Constructor_RejectsInvalidHeartbeatMode(string mode)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            new AuthForgeClient("a", "b", TestPublicKey, mode, 900, apiBaseUrl: "http://127.0.0.1"));
        Assert.Equal("heartbeatMode", ex.ParamName);
    }

    [Fact]
    public void Constructor_LegacyServerMode_MapsToOnlineHeartbeatTrue()
    {
        var client = new AuthForgeClient("a", "b", TestPublicKey, "SERVER", apiBaseUrl: "http://127.0.0.1");
        Assert.True(client.OnlineHeartbeat);
        Assert.Equal("SERVER", client.HeartbeatMode);
    }

    [Fact]
    public void Constructor_LegacyLocalMode_MapsToOnlineHeartbeatFalse()
    {
        var client = new AuthForgeClient("a", "b", TestPublicKey, "LOCAL", apiBaseUrl: "http://127.0.0.1");
        Assert.False(client.OnlineHeartbeat);
        Assert.Equal("LOCAL", client.HeartbeatMode);
    }
#pragma warning restore CS0618

    [Fact]
    public void GenerateNonce_ProducesUniqueValues()
    {
        const int iterations = 64;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < iterations; i++)
        {
            Assert.True(seen.Add(InvokeGenerateNonce()));
        }
    }

    private static string InvokeGenerateNonce()
    {
        var method = typeof(AuthForgeClient).GetMethod("GenerateNonce", StaticNonPublic);
        Assert.NotNull(method);
        return (string)method.Invoke(null, null)!;
    }

    [Fact]
    public void ValidateLicense_Success_DoesNotAuthenticate()
    {
        var vectorsPath = Path.Combine(AppContext.BaseDirectory, "test_vectors.json");
        using var vectorsDoc = JsonDocument.Parse(File.ReadAllText(vectorsPath));
        var successCase = vectorsDoc.RootElement.GetProperty("cases").EnumerateArray()
            .First(e => e.GetProperty("id").GetString() == "validate_success");
        var payload = successCase.GetProperty("payload").GetString()!;
        var signature = successCase.GetProperty("signature").GetString()!;
        var publicKey = vectorsDoc.RootElement.GetProperty("publicKey").GetString()!;

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        listener.Start();

        var responseJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["status"] = "ok",
            ["payload"] = payload,
            ["signature"] = signature,
            ["keyId"] = "signing-key-1",
        });

        var serverThread = new Thread(() =>
        {
            var context = listener.GetContext();
            using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
            _ = reader.ReadToEnd();
            var buffer = Encoding.UTF8.GetBytes(responseJson);
            context.Response.StatusCode = 200;
            context.Response.ContentType = "application/json";
            context.Response.OutputStream.Write(buffer, 0, buffer.Length);
            context.Response.Close();
        })
        {
            IsBackground = true,
        };
        serverThread.Start();

        AuthForgeClient.TestNonceOverride = "nonce-validate-001";
        try
        {
            var client = new AuthForgeClient(
                "app-id",
                "app-secret",
                publicKey,
                heartbeatInterval: 3600,
                apiBaseUrl: prefix.TrimEnd('/'),
                // Not about the HWID: the test must also run where the machine has none (a container).
                hwidOverride: "test-hwid");
            var result = client.ValidateLicense("license-key");
            Assert.True(result.Valid);
            Assert.False(client.IsAuthenticated());
        }
        finally
        {
            AuthForgeClient.TestNonceOverride = null;
            listener.Stop();
            listener.Close();
        }
    }

    [Fact]
    public void ValidateLicense_ServerError_IsNotValid()
    {
        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        listener.Start();

        var responseJson = "{\"status\":\"invalid_key\",\"error\":\"invalid_key\"}";

        var serverThread = new Thread(() =>
        {
            var context = listener.GetContext();
            using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
            _ = reader.ReadToEnd();
            var buffer = Encoding.UTF8.GetBytes(responseJson);
            context.Response.StatusCode = 200;
            context.Response.ContentType = "application/json";
            context.Response.OutputStream.Write(buffer, 0, buffer.Length);
            context.Response.Close();
        })
        {
            IsBackground = true,
        };
        serverThread.Start();

        try
        {
            var client = new AuthForgeClient(
                "app-id",
                "app-secret",
                TestPublicKey,
                heartbeatInterval: 3600,
                apiBaseUrl: prefix.TrimEnd('/'),
                hwidOverride: "test-hwid");
            var result = client.ValidateLicense("bad");
            Assert.False(result.Valid);
            Assert.Equal("invalid_key", result.ErrorCode);
            Assert.False(client.IsAuthenticated());
        }
        finally
        {
            listener.Stop();
            listener.Close();
        }
    }

    // Valid Ed25519 public key (random) used purely as a "previous" entry in
    // the trust list, to exercise rotation handling without relying on the
    // wire-test signature.
    private const string DecoyPublicKey = "fKvaqROXtVWLV4h/AExsQetlJc811klm9ikLkt3fVbU=";

    [Fact]
    public void Constructor_AcceptsRotationSet_ViaIEnumerable()
    {
        var client = new AuthForgeClient(
            "app",
            "secret",
            new[] { DecoyPublicKey, TestPublicKey },
            heartbeatInterval: 3600,
            apiBaseUrl: "http://127.0.0.1");
        Assert.Equal(2, client.PublicKeys.Count);
        Assert.Equal(DecoyPublicKey, client.PublicKey);
    }

    [Fact]
    public void Constructor_AcceptsRotationSet_ViaCommaSeparatedString()
    {
        var client = new AuthForgeClient(
            "app",
            "secret",
            DecoyPublicKey + "," + TestPublicKey,
            heartbeatInterval: 3600,
            apiBaseUrl: "http://127.0.0.1");
        Assert.Equal(2, client.PublicKeys.Count);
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
