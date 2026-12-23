using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AuthForge
{
    /// <summary>
    /// Kind of session the client currently holds: an online server session
    /// (from <see cref="AuthForgeClient.Login"/>) or an offline license file
    /// (from <see cref="AuthForgeClient.LoginFromFile"/>).
    /// </summary>
    public enum SessionKind
    {
        Online,
        Offline,
    }

    public sealed partial class AuthForgeClient
    {
        private const string DefaultApiBaseUrl = "https://auth.authforge.cc";
        // Sent on every API request so the server can tell SDK builds apart.
        internal const string SdkHeaderName = "X-AuthForge-SDK";
        internal const string SdkHeaderValue = "authforge-" + ActivationRequestSdkTag;
        private static readonly JsonSerializerOptions CompactJsonOptions = new JsonSerializerOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };

        private readonly object _lock = new object();
        private readonly HttpClient _httpClient;
        private readonly HashSet<string> _knownServerErrors = new HashSet<string>(StringComparer.Ordinal)
        {
            "invalid_app",
            "app_secret_required",
            "invalid_key",
            "expired",
            "revoked",
            "hwid_mismatch",
            "no_credits",
            "app_burn_cap_reached",
            "blocked",
            "rate_limited",
            "replay_detected",
            "app_disabled",
            "session_expired",
            "revoke_requires_session",
            "bad_request",
            "malformed_request",
            "demo_quota_exceeded",
            "server_error",
            "system_error",
            // Only inside a refusal the server signed: see SignedOnlyErrorCodes.
            "kill_switch",
            "signed_out",
            "offline_activation_disabled",
            "offline_activation_requires_perpetual",
            "offline_activation_requires_seats",
            "offline_activation_limit_reached",
            "offline_file_rejected",
            // SDK code: see HwidOverrideRequiredCode.
            "hwid_override_required",
        };
        // The codes of the kill switch and of "sign out everywhere". The server sends them only
        // inside a signed refusal, next to an unsigned code that older SDKs know (app_disabled,
        // session_expired). They end a session, so this SDK takes them from a refusal it has
        // verified and from nowhere else: as the unsigned error of an answer, or as the text of
        // an exception, they are unexpected_response.
        private static readonly HashSet<string> SignedOnlyErrorCodes = new HashSet<string>(StringComparer.Ordinal)
        {
            "kill_switch",
            "signed_out",
        };
        private const string KillSwitchCode = "kill_switch";
        private const string UnexpectedResponseCode = "unexpected_response";
        private static readonly Regex ServerErrorCodeRegex = new Regex("^[a-z][a-z0-9_]{0,63}$", RegexOptions.CultureInvariant);
        // The same for the SDK's own checks of an answer, some of which name a field in its
        // spelling (missing_sessionToken).
        private static readonly Regex ResultCodeRegex = new Regex("^[a-z][A-Za-z0-9_]{0,63}\\z", RegexOptions.CultureInvariant);
        // The code inside a signed refusal. It is matched as signed, without trimming, so the
        // pattern ends in \z: $ also matches before a line break at the end of the text.
        private static readonly Regex SignedErrorCodeRegex = new Regex("^[a-z][a-z0-9_]{0,63}\\z", RegexOptions.CultureInvariant);
        private static readonly string[] DefinitiveErrorCodeList =
        {
            "revoked",
            "expired",
            "hwid_mismatch",
            "blocked",
            "session_expired",
            "malformed_request",
            "app_disabled",
            "invalid_app",
            "app_secret_required",
            "signature_mismatch",
            "kill_switch",
            "signed_out",
            "offline_activation_disabled",
            "offline_activation_requires_perpetual",
            "offline_activation_requires_seats",
            "offline_activation_limit_reached",
            "offline_file_rejected",
            "hwid_override_required",
        };
        private static readonly HashSet<string> DefinitiveErrorCodeSet = new HashSet<string>(DefinitiveErrorCodeList, StringComparer.Ordinal);

        /// <summary>
        /// Codes that are an AuthForge verdict on the session or license. Every
        /// other code (network, timeout, <c>http_error_N</c>, <c>rate_limited</c>,
        /// <c>no_credits</c>, <c>unexpected_response</c>, unknown codes, ...) is transient.
        /// <c>kill_switch</c> (the app's kill switch is on) and <c>signed_out</c> ("sign out
        /// everywhere" for the license) are among them; the SDK reports these two only from a
        /// refusal the server signed for the request it answers.
        /// </summary>
        public static IReadOnlyCollection<string> DefinitiveErrorCodes { get; } = Array.AsReadOnly(DefinitiveErrorCodeList);

        /// <summary>True unless <paramref name="code"/> is in <see cref="DefinitiveErrorCodes"/>.</summary>
        public static bool IsTransientError(string? code)
        {
            return code is null || !DefinitiveErrorCodeSet.Contains(code);
        }

        private Thread? _heartbeatThread;
        private bool _heartbeatStarted;
        private ManualResetEventSlim? _heartbeatStopSignal;
        private int _sessionGeneration;

        private string? _licenseKey;
        private string? _sessionToken;
        private long? _sessionExpiresIn;
        private string? _lastNonce;
        private string? _rawPayloadB64;
        private string? _signature;
        private string? _keyId;
        private Dictionary<string, object?>? _sessionData;
        private Dictionary<string, object?>? _appVariables;
        private Dictionary<string, object?>? _licenseVariables;
        private bool _authenticated;
        private SessionKind? _sessionKind;
        private OfflineLicense? _offlineLicense;
        // Expiry of the offline file in use (Unix seconds), null for a lifetime file.
        private double? _offlineExpiresAt;
        // The online session's lifetime on the local clocks: the signed lifetime
        // (expiry minus the signed issue time) and the wall and monotonic clocks
        // when it was received. See SessionLeftLocked.
        private double _sessionLifetime;
        private double _receivedWall;
        private double _receivedMono;
        private AuthForgeFailure? _lastFailure;
        // Ids handed to OnMessage by this client, and whether the state file's failure was reported.
        private readonly HashSet<string> _deliveredMessageIds = new HashSet<string>(StringComparer.Ordinal);
        private bool _messageStateWarned;
        // The HWID with its source, or null while it is pending: the machine id could not be
        // read at construction, and the first use reads it once more before any fallback.
        // Written once, under _hwidLock. See SettleHwid.
        private volatile HwidState? _hwidState;
        private readonly object _hwidLock = new object();
        // Under _hwidLock: the line about a disk command that ran out of time was written.
        private bool _hwidRetryWarned;
        // How many reads ended without settling the HWID, and what the last of them answered.
        // Written under _hwidLock. A caller that waited for the lock while such a read ended
        // takes that answer and starts no disk command of its own.
        private int _hwidUnsettledReads;
        private HwidState? _hwidUnsettled;
        // The test hooks of the constructing thread, kept so that the read at the first use
        // and its warning go where the read at construction went.
        private readonly Func<bool, MachineIdRead>? _machineIdReader;
        private readonly Func<LegacyInputs>? _legacyInputsReader;
        private readonly Action<string>? _hwidWarnHook;

        internal const string HwidSourceMachineId = "machine-id";
        internal const string HwidSourceLegacy = "legacy";
        internal const string HwidSourceOverride = "override";
        /// <summary>
        /// <see cref="HwidSource"/> of a machine without a usable device ID: the OS machine id
        /// cannot be read and the fallback fingerprint could not tell this machine from
        /// others. Never sent: every call that needs the HWID fails with
        /// <see cref="HwidOverrideRequiredCode"/> before any request.
        /// </summary>
        internal const string HwidSourceUnavailable = "unavailable";
        /// <summary>
        /// SDK code (definitive): this machine has no usable device ID and the app gave no
        /// <c>hwidOverride</c>.
        /// </summary>
        internal const string HwidOverrideRequiredCode = "hwid_override_required";
        internal const string HwidOverrideDocsUrl = "https://docs.authforge.cc/features/hwid-override";

        // What a request says about the HWID it carries (hwid_vectors.json, "report"). Fixed
        // words only: the server records them and decides nothing from them.
        internal static readonly string[] HwidReportSources = { HwidSourceMachineId, HwidSourceLegacy, HwidSourceOverride };
        internal static readonly string[] HwidReportReads = { "first", "retry", "late" };
        internal static readonly string[] HwidReportFallbackReasons =
        {
            "no-source", "no-file", "bad-file", "not-started", "timeout", "failed", "no-id", "registry", "error",
        };
        internal static readonly string[] HwidReportFallbackAddresses = { "found", "none" };

        private const int MinSessionTtlSeconds = 3600;
        private const int MaxSessionTtlSeconds = 604800;
        private const int DefaultSessionTtlSeconds = 86400;

        public string AppId { get; }
        /// <summary>
        /// Application secret; empty when the client was given none. Optional: it is needed
        /// only while the app requires its app secret (the app's Settings, General,
        /// "App secret requirement" in the dashboard); such an app answers a request without
        /// it <c>app_secret_required</c>. A client without one sends no secret on
        /// <see cref="Login"/>, <see cref="ValidateLicense"/>, a renewal, <see cref="SelfBan"/>
        /// and <see cref="ActivateOffline"/>, and the build then contains nothing secret.
        /// When set, it is sent as before.
        /// </summary>
        public string AppSecret { get; }
        public string PublicKey { get; }
        /// <summary>
        /// Full trust list of Ed25519 public keys. Always contains at least
        /// one entry; the first is the primary (current) key, additional
        /// entries are previous keys still trusted during a rotation window.
        /// </summary>
        public IReadOnlyList<string> PublicKeys { get; }
        /// <summary>
        /// When <c>true</c>, the SDK performs online check-ins: it calls
        /// <c>/auth/heartbeat</c> every <see cref="HeartbeatInterval"/> seconds, so a
        /// revocation, an expiry or a device reset ends the session within one interval.
        /// When <c>false</c> (the default), the app runs through the grace period: it keeps
        /// re-verifying the signed session locally, with no network traffic after activation
        /// until the session nears its end; then <see cref="AutoRenew"/> refreshes it with one
        /// check-in (or, with <see cref="AutoRenew"/> off, the session ends with its TTL).
        /// </summary>
        public bool OnlineHeartbeat { get; }
        /// <summary>
        /// Legacy mode string derived from <see cref="OnlineHeartbeat"/>:
        /// "SERVER" when online check-ins are enabled, otherwise "LOCAL".
        /// </summary>
        [Obsolete("HeartbeatMode is deprecated: use OnlineHeartbeat instead. \"SERVER\" corresponds to OnlineHeartbeat == true and \"LOCAL\" to the default (false).")]
        public string HeartbeatMode => OnlineHeartbeat ? "SERVER" : "LOCAL";
        public int HeartbeatInterval { get; }
        public string ApiBaseUrl { get; }
        /// <summary>
        /// Called with <c>("login_failed" | "heartbeat_failed" | "offline_login_failed", exception)</c>
        /// for every failure the client reports, after <see cref="LastFailure"/> is recorded.
        /// Optional: without it the client never exits unless <see cref="ExitOnFailure"/> is set.
        /// When the app's kill switch is on, the exception is an <see cref="AuthForgeException"/>
        /// with the code <c>kill_switch</c> and your text in
        /// <see cref="AuthForgeException.KillSwitchMessage"/>; after "sign out everywhere" the
        /// code is <c>signed_out</c>. At a background check both have ended the session before
        /// the callback runs. A <see cref="Login"/> refused with one starts no session and
        /// leaves a session the client already holds, which ends at its next check-in or renewal.
        /// </summary>
        public Action<string, Exception?>? OnFailure { get; }
        public int RequestTimeout { get; }
        /// <summary>
        /// Requested grace period duration (seconds), sent to /auth/validate as
        /// the session token lifetime. The grace period is how long the app
        /// keeps running on the signed session without contacting AuthForge.
        /// <c>null</c> (or &lt;= 0) means "let the server pick its default"
        /// (24h today). The server clamps to [3600, 604800] (1h to 7d);
        /// out-of-range values are silently clamped. Online check-ins refresh
        /// the token while preserving the requested lifetime; a renewal sends it too.
        /// A <see cref="HeartbeatInterval"/> of half the TTL or more writes a warning
        /// at construction: the session could run out between two checks.
        /// </summary>
        public int? TtlSeconds { get; }

        /// <summary>
        /// Keep the session going past its lifetime (default <c>true</c>). In the default
        /// mode the SDK sends one check-in (<c>/auth/heartbeat</c>, billed as a check-in)
        /// when a fifth of the session is left, or two <see cref="HeartbeatInterval"/>s if
        /// that is more; when a session has lapsed (a check-in answered
        /// <c>session_expired</c>, or the lifetime ran out during a long sleep or an
        /// outage) it renews it with <c>/auth/renew</c> (1 credit, like a login) without a
        /// new <see cref="Login"/>. A renewal never takes a new seat. With <c>false</c> the
        /// client behaves as 2.0.1: the default mode makes no request after
        /// <see cref="Login"/> and a session ends at the end of its lifetime. Set it before
        /// <see cref="Login"/>.
        /// </summary>
        public bool AutoRenew { get; set; } = true;

        /// <summary>
        /// Exit the process with code 1 when a failure has no <see cref="OnFailure"/> to go
        /// to (default <c>false</c>), as every release up to 2.0.1 did: a failed
        /// <see cref="Login"/>, a background check that ends the session, or an
        /// <see cref="OnFailure"/> that throws. With the default <c>false</c> the SDK never
        /// exits: <see cref="Login"/> returns <c>false</c>, a session that ends makes
        /// <see cref="IsAuthenticated"/> <c>false</c> (and, without <see cref="OnFailure"/>,
        /// writes <c>AuthForge: session ended (&lt;code&gt;)</c> to stderr), and
        /// <see cref="LastFailure"/> says why.
        /// </summary>
        public bool ExitOnFailure { get; set; }

        /// <summary>
        /// The version of your own app, for example <c>2.4.1</c> (default <c>null</c>:
        /// nothing is sent). Sent with <see cref="Login"/>, <see cref="ValidateLicense"/>, a
        /// renewal and <c>ActivateOffline</c>, and recorded in the app's auth log; AuthForge
        /// decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces
        /// and <c>. _ + - ( )</c>, starting with a letter or a digit; the server ignores a value
        /// of another form. Set it before
        /// <see cref="Login"/>.
        /// </summary>
        public string? AppVersion { get; set; }

        /// <summary>
        /// Called with each new message of the app's owner: on <see cref="Login"/>,
        /// <see cref="LoginFromFile"/> and <c>ActivateOffline</c> before they return, and on the
        /// background thread after a check that brought one. Each message once per client, by
        /// its id. A <see cref="AppMessage.ShowOnce"/> message is delivered once across restarts
        /// (see <see cref="MessageStatePath"/>). Set it
        /// before <see cref="Login"/> and return soon. An exception it throws is written to
        /// stderr as one line; nothing else happens, except that a show-once message is then
        /// delivered again at the next start. It may call any method of the client. The texts
        /// are plain text: never render them as HTML or Markdown.
        /// </summary>
        public Action<AppMessage>? OnMessage { get; set; }

        /// <summary>
        /// The file in which the SDK remembers which show-once messages <see cref="OnMessage"/>
        /// has received. With <c>null</c> (the default) it is a file for this app in the user's
        /// own data folder: <c>%LOCALAPPDATA%\AuthForge\messages</c> on Windows,
        /// <c>~/Library/Application Support/AuthForge/messages</c> on macOS, otherwise
        /// <c>$XDG_STATE_HOME/authforge/messages</c> or <c>~/.local/state/authforge/messages</c>.
        /// The SDK creates the file and its folder when the first such message is delivered; it
        /// holds the ids of the messages and nothing else. A file the SDK did not write is never
        /// overwritten. With <c>""</c> the SDK writes no file. Set it before <see cref="Login"/>.
        /// </summary>
        public string? MessageStatePath { get; set; }

        /// <summary>
        /// The last failure this client reported (<c>login_failed</c>, <c>heartbeat_failed</c>
        /// or <c>offline_login_failed</c>), recorded before <see cref="OnFailure"/> runs and
        /// whether or not it is set; <c>null</c> when there was none. A successful
        /// <see cref="Login"/>, <see cref="LoginFromFile"/> or <see cref="ActivateOffline"/>
        /// clears it; <see cref="Logout"/> does not.
        /// </summary>
        public AuthForgeFailure? LastFailure
        {
            get
            {
                lock (_lock)
                {
                    return _lastFailure;
                }
            }
        }

        /// <summary>
        /// Where the HWID in use came from: <c>"machine-id"</c> (the OS machine id: Windows
        /// MachineGuid, macOS IOPlatformUUID, Linux /etc/machine-id), <c>"legacy"</c> (the
        /// pre-2.0 fingerprint, used only when the machine id could not be read at construction
        /// and again at the first use of the HWID; a one-line stderr warning then names the
        /// reason) or <c>"override"</c> (<c>hwidOverride</c>). <c>"unavailable"</c> means that
        /// this machine has no usable device ID: the machine id cannot be read, and the SDK
        /// read no network address it can use and no disk serial for the fallback fingerprint,
        /// so it would be the same on every such machine. On Linux the address the SDK takes is
        /// the loopback interface's zeros, so treat every Linux machine or container without a
        /// machine id as such a machine. <see cref="GetHwid"/> is then empty and every
        /// call that needs the HWID fails with <c>hwid_override_required</c>: pass
        /// <c>hwidOverride</c>. When the machine id could not be read at construction, reading
        /// this property reads it once more (on macOS up to 5 s) and, when that fails too,
        /// runs the fingerprint's disk command (Windows up to 2 s, Linux and macOS up to 10 s).
        /// </summary>
        public string HwidSource => SettleHwid().Source;

        private readonly IReadOnlyList<Ed25519PublicKeyParameters> _verifyPublicKeys;

        /// <summary>
        /// Single-key constructor. Forwards to the rotation-aware overload
        /// with a single-entry trust list. Activates online via
        /// <c>/auth/validate</c>; by default the app then runs through the
        /// grace period (the session TTL) without contacting AuthForge. Set
        /// <paramref name="onlineHeartbeat"/> to <c>true</c> to enable online
        /// check-ins via <c>/auth/heartbeat</c>.
        /// </summary>
        public AuthForgeClient(
            string appId,
            string? appSecret,
            string publicKey,
            bool onlineHeartbeat = false,
            int heartbeatInterval = 900,
            string apiBaseUrl = DefaultApiBaseUrl,
            Action<string, Exception?>? onFailure = null,
            int requestTimeout = 15,
            int? ttlSeconds = null,
            string? hwidOverride = null)
            : this(
                appId,
                appSecret,
                NormalizePublicKeys(publicKey),
                onlineHeartbeat,
                heartbeatInterval,
                apiBaseUrl,
                onFailure,
                requestTimeout,
                ttlSeconds,
                hwidOverride)
        {
        }

        /// <summary>
        /// Legacy single-key constructor kept for source compatibility.
        /// Validates <paramref name="heartbeatMode"/> ("LOCAL" or "SERVER")
        /// and delegates to the <c>bool onlineHeartbeat</c> overload.
        /// </summary>
        [Obsolete("heartbeatMode is deprecated: LOCAL maps to the default grace period behavior (just remove the argument) and SERVER maps to onlineHeartbeat: true.")]
        public AuthForgeClient(
            string appId,
            string? appSecret,
            string publicKey,
            string heartbeatMode,
            int heartbeatInterval = 900,
            string apiBaseUrl = DefaultApiBaseUrl,
            Action<string, Exception?>? onFailure = null,
            int requestTimeout = 15,
            int? ttlSeconds = null,
            string? hwidOverride = null)
            : this(
                appId,
                appSecret,
                publicKey,
                ParseHeartbeatMode(heartbeatMode),
                heartbeatInterval,
                apiBaseUrl,
                onFailure,
                requestTimeout,
                ttlSeconds,
                hwidOverride)
        {
        }

        /// <summary>
        /// Legacy rotation-aware constructor kept for source compatibility.
        /// Validates <paramref name="heartbeatMode"/> ("LOCAL" or "SERVER")
        /// and delegates to the <c>bool onlineHeartbeat</c> overload.
        /// </summary>
        [Obsolete("heartbeatMode is deprecated: LOCAL maps to the default grace period behavior (just remove the argument) and SERVER maps to onlineHeartbeat: true.")]
        public AuthForgeClient(
            string appId,
            string? appSecret,
            IEnumerable<string> publicKeys,
            string heartbeatMode,
            int heartbeatInterval = 900,
            string apiBaseUrl = DefaultApiBaseUrl,
            Action<string, Exception?>? onFailure = null,
            int requestTimeout = 15,
            int? ttlSeconds = null,
            string? hwidOverride = null)
            : this(
                appId,
                appSecret,
                publicKeys,
                ParseHeartbeatMode(heartbeatMode),
                heartbeatInterval,
                apiBaseUrl,
                onFailure,
                requestTimeout,
                ttlSeconds,
                hwidOverride)
        {
        }

        /// <summary>
        /// Maps the legacy heartbeat mode string onto the onlineHeartbeat
        /// flag, preserving the historical validation error.
        /// </summary>
        private static bool ParseHeartbeatMode(string heartbeatMode)
        {
            var mode = (heartbeatMode ?? string.Empty).ToUpperInvariant();
            if (mode != "LOCAL" && mode != "SERVER")
            {
                throw new ArgumentException("heartbeat_mode must be LOCAL or SERVER", nameof(heartbeatMode));
            }
            return mode == "SERVER";
        }

        /// <summary>
        /// Primary rotation-aware constructor. Pass the current public key
        /// first, followed by any previous keys you want to remain trusted
        /// during a cutover. Verification accepts a signature that matches
        /// *any* key. Activates online via <c>/auth/validate</c>; by default
        /// the app then runs through the grace period (the session TTL)
        /// without contacting AuthForge. Set <paramref name="onlineHeartbeat"/>
        /// to <c>true</c> to enable online check-ins via <c>/auth/heartbeat</c>.
        /// <paramref name="appSecret"/> is optional: pass <c>null</c> or <c>""</c> for an app
        /// that does not require its app secret (the app's Settings, General,
        /// "App secret requirement" in the dashboard) and for offline-only clients
        /// (<see cref="LoginFromFile"/>); the client then sends no secret. An app that
        /// requires it answers such a request <c>app_secret_required</c>.
        /// </summary>
        public AuthForgeClient(
            string appId,
            string? appSecret,
            IEnumerable<string> publicKeys,
            bool onlineHeartbeat = false,
            int heartbeatInterval = 900,
            string apiBaseUrl = DefaultApiBaseUrl,
            Action<string, Exception?>? onFailure = null,
            int requestTimeout = 15,
            int? ttlSeconds = null,
            string? hwidOverride = null)
        {
            if (string.IsNullOrEmpty(appId))
            {
                throw new ArgumentException("app_id must be a non-empty string", nameof(appId));
            }

            // Optional. Empty/null: the client sends no app secret. That is right for an app
            // that does not require it (the app's setting in the dashboard) and for
            // offline-only clients (LoginFromFile). An app that requires it answers such a
            // request app_secret_required.
            AppSecret = appSecret ?? string.Empty;
            var keyList = (publicKeys ?? Array.Empty<string>())
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Select(k => k.Trim())
                .Distinct(StringComparer.Ordinal)
                .ToList();
            if (keyList.Count == 0)
            {
                throw new ArgumentException(
                    "publicKeys must contain at least one non-empty base64 string",
                    nameof(publicKeys));
            }

            if (heartbeatInterval < 10)
            {
                throw new ArgumentException("heartbeat_interval must be >= 10", nameof(heartbeatInterval));
            }

            var baseUrl = (apiBaseUrl ?? string.Empty).TrimEnd('/');
            if (!IsAllowedApiBaseUrl(baseUrl))
            {
                // The app secret and the license key travel in request bodies.
                throw new ArgumentException(
                    "api_base_url must use https; http is accepted only for 127.0.0.1, ::1 or localhost",
                    nameof(apiBaseUrl));
            }

            AppId = appId;
            PublicKeys = keyList;
            PublicKey = keyList[0];
            OnlineHeartbeat = onlineHeartbeat;
            HeartbeatInterval = heartbeatInterval;
            ApiBaseUrl = baseUrl;
            OnFailure = onFailure;
            RequestTimeout = requestTimeout;
            TtlSeconds = ttlSeconds.HasValue && ttlSeconds.Value > 0 ? ttlSeconds : null;
            _httpClient = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(RequestTimeout),
            };
            _httpClient.DefaultRequestHeaders.TryAddWithoutValidation(SdkHeaderName, SdkHeaderValue);
            var verifyKeys = new List<Ed25519PublicKeyParameters>(keyList.Count);
            foreach (var key in keyList)
            {
                byte[] publicKeyBytes;
                try
                {
                    publicKeyBytes = Convert.FromBase64String(key);
                }
                catch (FormatException ex)
                {
                    throw new ArgumentException("public_key must be valid base64", nameof(publicKeys), ex);
                }
                if (publicKeyBytes.Length != 32)
                {
                    throw new ArgumentException(
                        "public_key must be 32 bytes (base64 Ed25519 raw key)",
                        nameof(publicKeys));
                }
                verifyKeys.Add(new Ed25519PublicKeyParameters(publicKeyBytes, 0));
            }
            _verifyPublicKeys = verifyKeys;
            _machineIdReader = MachineIdReaderForTests;
            _legacyInputsReader = LegacyInputsReaderForTests;
            _hwidWarnHook = ConstructionWarnHookForTests;
            _hwidState = ResolveHwid(hwidOverride);

            // A session lasts its TTL; checking less often than twice per TTL lets it run
            // out between two checks (each lapse then costs a renewal, or ends the session).
            var ttl = TtlSeconds.HasValue
                ? Math.Min(Math.Max(TtlSeconds.Value, MinSessionTtlSeconds), MaxSessionTtlSeconds)
                : DefaultSessionTtlSeconds;
            if (HeartbeatInterval >= ttl / 2.0)
            {
                WarnAtConstruction(
                    $"AuthForge: heartbeatInterval {HeartbeatInterval}s is at least half the session TTL {ttl}s; sessions may lapse between background checks");
            }
        }

        /// <summary>
        /// <c>https://</c> anywhere; plain <c>http://</c> only to this machine (a local test
        /// server). Other values are left to fail at the first request, as before.
        /// </summary>
        internal static bool IsAllowedApiBaseUrl(string baseUrl)
        {
            if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri)
                || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var host = uri.Host.Trim('[', ']').ToLowerInvariant();
            return host == "127.0.0.1" || host == "::1" || host == "localhost";
        }

        [ThreadStatic]
        private static Action<string>? _constructionWarnHookForTests;

        /// <summary>
        /// Test hook: receives the warnings written while a client is constructed (on this
        /// thread) instead of stderr.
        /// </summary>
        internal static Action<string>? ConstructionWarnHookForTests
        {
            get => _constructionWarnHookForTests;
            set => _constructionWarnHookForTests = value;
        }

        private static void WarnAtConstruction(string message)
        {
            var hook = ConstructionWarnHookForTests;
            if (hook is not null)
            {
                hook(message);
                return;
            }

            try
            {
                Console.Error.WriteLine(message);
            }
            catch
            {
                // No usable stderr (a GUI process): nothing else to do.
            }
        }

        /// <summary>
        /// Splits the historical single-string <c>publicKey</c> argument into
        /// the canonical list form. A comma separator is honoured so callers
        /// can plumb a trust list through environment variables.
        /// </summary>
        private static IEnumerable<string> NormalizePublicKeys(string publicKey)
        {
            if (string.IsNullOrWhiteSpace(publicKey))
            {
                return Array.Empty<string>();
            }
            return publicKey.Contains(',')
                ? publicKey.Split(',')
                : new[] { publicKey };
        }

        /// <summary>
        /// Starts the body of a request that can carry the app secret: <c>appId</c>, then
        /// <c>appSecret</c> when the client has one. Without a secret the field is left out
        /// entirely (never sent empty or <c>null</c>).
        /// </summary>
        private Dictionary<string, object?> BodyWithAppSecret()
        {
            var body = new Dictionary<string, object?>
            {
                ["appId"] = AppId,
            };
            if (!string.IsNullOrEmpty(AppSecret))
            {
                body["appSecret"] = AppSecret;
            }
            return body;
        }

        /// <summary>
        /// Adds <c>appVersion</c> to a request body when the app gave its version; otherwise
        /// the field is left out entirely.
        /// </summary>
        private void AddAppVersion(Dictionary<string, object?> body)
        {
            var version = AppVersion?.Trim();
            if (!string.IsNullOrEmpty(version))
            {
                body["appVersion"] = version;
            }
        }

        /// <summary>
        /// Adds what a validation, a renewal and an offline activation say about the HWID they
        /// carry: where it came from, which read gave the machine id, or why the SDK fell back
        /// and whether the fallback has a network address. The server records it in the auth
        /// log and decides nothing from it. A check-in and a self-ban do not carry it.
        /// </summary>
        private void AddHwidReport(Dictionary<string, object?> body)
        {
            foreach (var field in HwidReport())
            {
                body[field.Key] = field.Value;
            }
        }

        /// <summary>The HWID report of this client; settles a pending HWID.</summary>
        internal IReadOnlyList<KeyValuePair<string, string>> HwidReport()
        {
            var state = SettleHwid();
            if (state.Unusable is not null)
            {
                throw HwidOverrideRequired(state);
            }
            return HwidReportFields(state.Source, state.Read, state.Reason, state.Address);
        }

        /// <summary>
        /// The request fields that say where an HWID came from, in the order they are sent:
        /// <c>hwidSource</c>, and with it <c>hwidRead</c> or <c>hwidFallbackReason</c> and
        /// <c>hwidFallbackAddress</c>. A word outside the fixed lists is an error, never a field.
        /// </summary>
        internal static IReadOnlyList<KeyValuePair<string, string>> HwidReportFields(
            string source, string? read, string? reason, string? address)
        {
            string Word(string[] list, string? value, string name)
            {
                if (value is null || Array.IndexOf(list, value) < 0)
                {
                    throw new ArgumentException(name + " is not a word of the HWID report");
                }
                return value;
            }

            var fields = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("hwidSource", Word(HwidReportSources, source, "source")),
            };
            if (source == HwidSourceMachineId)
            {
                fields.Add(new KeyValuePair<string, string>("hwidRead", Word(HwidReportReads, read, "read")));
            }
            else if (source == HwidSourceLegacy)
            {
                fields.Add(new KeyValuePair<string, string>("hwidFallbackReason", Word(HwidReportFallbackReasons, reason, "reason")));
                fields.Add(new KeyValuePair<string, string>("hwidFallbackAddress", Word(HwidReportFallbackAddresses, address, "address")));
            }
            return fields;
        }

        public bool Login(string licenseKey)
        {
            if (string.IsNullOrEmpty(licenseKey))
            {
                throw new ArgumentException("license_key must be a non-empty string", nameof(licenseKey));
            }

            lock (_lock)
            {
                // A background check still in flight belongs to the session this call
                // replaces: its result is dropped, whatever this login's outcome.
                _sessionGeneration++;
            }

            try
            {
                ValidateAndStore(licenseKey);
                lock (_lock)
                {
                    _lastFailure = null;
                }
                StartHeartbeatOnce();
            }
            catch (Exception ex)
            {
                Fail("login_failed", ex);
                return false;
            }
            DeliverMessages();
            return true;
        }

        /// <summary>
        /// Performs the same <c>/auth/validate</c> request and Ed25519 verification as <see cref="Login"/>,
        /// without updating client session state or starting the heartbeat thread. While the app's
        /// kill switch is on, the result's <see cref="ValidateLicenseResult.ErrorCode"/> is
        /// <c>kill_switch</c> and its <see cref="ValidateLicenseResult.Error"/> is an
        /// <see cref="AuthForgeException"/> with your text in
        /// <see cref="AuthForgeException.KillSwitchMessage"/>.
        /// </summary>
        public ValidateLicenseResult ValidateLicense(string licenseKey)
        {
            if (string.IsNullOrEmpty(licenseKey))
            {
                throw new ArgumentException("license_key must be a non-empty string", nameof(licenseKey));
            }

            try
            {
                var body = BodyWithAppSecret();
                body["licenseKey"] = licenseKey;
                var hwid = RequireHwid();
                body["hwid"] = hwid;
                body["nonce"] = GenerateNonce();
                if (TtlSeconds.HasValue)
                {
                    body["ttlSeconds"] = TtlSeconds.Value;
                }
                AddAppVersion(body);
                AddHwidReport(body);

                var responseObj = PostJson("/auth/validate", body);
                var parsed = ParseSignedValidateResponse(responseObj, SentNonce(body), hwid, licenseKey, WallClock());
                var sessionData = ConvertToObjectMap(parsed.PayloadJson);
                var appVars = parsed.PayloadJson.TryGetValue("appVariables", out var appVarsElement)
                    ? ConvertJsonElementObject(appVarsElement)
                    : null;
                var licenseVars = parsed.PayloadJson.TryGetValue("licenseVariables", out var licenseVarsElement)
                    ? ConvertJsonElementObject(licenseVarsElement)
                    : null;
                return new ValidateLicenseResult
                {
                    Valid = true,
                    SessionToken = parsed.SessionToken,
                    ExpiresIn = parsed.ExpiresIn,
                    SessionData = new Dictionary<string, object?>(sessionData, StringComparer.Ordinal),
                    AppVariables = appVars is null ? null : new Dictionary<string, object?>(appVars, StringComparer.Ordinal),
                    LicenseVariables = licenseVars is null ? null : new Dictionary<string, object?>(licenseVars, StringComparer.Ordinal),
                    KeyId = parsed.KeyId,
                    SessionExpiresAt = parsed.SessionExpiresAt,
                    LicenseExpirationPresent = parsed.LicenseExpirationPresent,
                    LicenseExpiresAt = parsed.LicenseExpiresAt,
                    UpdatesUntil = parsed.UpdatesUntil,
                    MaxHwidSlots = parsed.MaxHwidSlots,
                    HwidCount = parsed.HwidCount,
                    LicenseLabel = parsed.LicenseLabel,
                };
            }
            catch (Exception ex)
            {
                return new ValidateLicenseResult
                {
                    Valid = false,
                    ErrorCode = ResultCode(ex),
                    Error = ex,
                };
            }
        }

        /// <summary>
        /// The <see cref="ValidateLicenseResult.ErrorCode"/> of a failure: an
        /// <see cref="AuthForgeException"/>'s own code. Any other exception carries the code as its
        /// message, alone (<c>revoked</c>, <c>nonce_mismatch</c>) or followed by an explanation
        /// (<c>rate_limited: ...</c>); a message that does not start with a code is
        /// <c>unknown_error</c>. The whole text stays in <see cref="ValidateLicenseResult.Error"/>.
        /// </summary>
        private static string ResultCode(Exception ex)
        {
            if (ex is AuthForgeException failure)
            {
                return failure.Code;
            }
            var code = ex.Message.Split(':')[0];
            if (SignedOnlyErrorCodes.Contains(code))
            {
                // Never read from a text: only FailureFrom reports these two, from a signed refusal.
                return UnexpectedResponseCode;
            }
            return ResultCodeRegex.IsMatch(code) ? code : "unknown_error";
        }

        /// <summary>
        /// Tamper response: asks <c>/auth/selfban</c> to blacklist this HWID (and, when
        /// <paramref name="blacklistIp"/> is <c>true</c>, the caller's IP address) and, with a
        /// session, to revoke the license. <paramref name="blacklistIp"/> defaults to
        /// <c>false</c>, as on the server: one IP address is often a whole office, school or
        /// carrier NAT, so blocking it can lock out other customers. Failures throw; this never
        /// calls <see cref="OnFailure"/> or exits. A server rejection is an
        /// <see cref="ArgumentException"/> whose message is the code. The server signs no answer
        /// to a self-ban, so <c>kill_switch</c> and <c>signed_out</c>, which this SDK takes only
        /// from a signed refusal, are never reported here: an answer that carries one is
        /// <c>unexpected_response: &lt;code&gt; without a signed refusal</c>.
        /// </summary>
        public Dictionary<string, object?> SelfBan(
            string? licenseKey = null,
            string? sessionToken = null,
            bool revokeLicense = true,
            bool blacklistHwid = true,
            bool blacklistIp = false)
        {
            string? currentSessionToken;
            string? currentLicenseKey;
            SessionKind? currentKind;
            lock (_lock)
            {
                currentSessionToken = _sessionToken;
                currentLicenseKey = _licenseKey;
                currentKind = _sessionKind;
            }

            // An offline session has no server session to revoke and no
            // license key the server should hear about: fail locally, no HTTP.
            if (currentKind == SessionKind.Offline
                && string.IsNullOrWhiteSpace(sessionToken)
                && string.IsNullOrWhiteSpace(licenseKey))
            {
                throw new ArgumentException("offline_session");
            }

            // Outside the lock: the first use of the HWID may read the machine id once more.
            // A machine without a usable device ID is refused here, before any request.
            var hwid = RequireHwid();

            var resolvedSessionToken = string.IsNullOrWhiteSpace(sessionToken)
                ? currentSessionToken
                : sessionToken.Trim();
            if (!string.IsNullOrWhiteSpace(resolvedSessionToken))
            {
                var sessionBody = new Dictionary<string, object?>
                {
                    ["appId"] = AppId,
                    ["sessionToken"] = resolvedSessionToken,
                    ["hwid"] = hwid,
                    ["revokeLicense"] = revokeLicense,
                    ["blacklistHwid"] = blacklistHwid,
                    ["blacklistIp"] = blacklistIp,
                };
                var responseObj = PostJson("/auth/selfban", sessionBody);
                responseObj.TryGetValue("status", out var statusElement);
                if (!IsSuccessStatus(statusElement))
                {
                    throw SelfBanRejection(responseObj);
                }
                return ConvertToObjectMap(responseObj);
            }

            var resolvedLicenseKey = string.IsNullOrWhiteSpace(licenseKey)
                ? currentLicenseKey
                : licenseKey.Trim();
            if (string.IsNullOrWhiteSpace(resolvedLicenseKey))
            {
                throw new ArgumentException("missing_license_key");
            }

            var preSessionBody = BodyWithAppSecret();
            preSessionBody["licenseKey"] = resolvedLicenseKey;
            preSessionBody["hwid"] = hwid;
            preSessionBody["nonce"] = GenerateNonce();
            // Pre-session self-ban cannot revoke licenses.
            preSessionBody["revokeLicense"] = false;
            preSessionBody["blacklistHwid"] = blacklistHwid;
            preSessionBody["blacklistIp"] = blacklistIp;
            var preSessionResponse = PostJson("/auth/selfban", preSessionBody);
            preSessionResponse.TryGetValue("status", out var preSessionStatus);
            if (!IsSuccessStatus(preSessionStatus))
            {
                throw SelfBanRejection(preSessionResponse);
            }
            return ConvertToObjectMap(preSessionResponse);
        }

        /// <summary>
        /// The failure of a refused self-ban: an <see cref="ArgumentException"/> whose message
        /// is the unsigned code, as always. The two codes that only a signed refusal may carry
        /// are not passed on as that text, since no signed part is read on this path.
        /// </summary>
        private ArgumentException SelfBanRejection(Dictionary<string, JsonElement> responseObj)
        {
            var code = ExtractServerError(responseObj);
            return new ArgumentException(
                SignedOnlyErrorCodes.Contains(code) ? WithoutSignedRefusalMessage(code) : ServerErrorMessage(responseObj));
        }

        /// <summary>Test hook: when <c>false</c>, <see cref="Login"/> starts no background thread.</summary>
        internal bool HeartbeatThreadEnabled { get; set; } = true;

        private void StartHeartbeatOnce()
        {
            lock (_lock)
            {
                if (_heartbeatStarted || _sessionKind == SessionKind.Offline || !HeartbeatThreadEnabled)
                {
                    return;
                }

                var stopSignal = new ManualResetEventSlim(false);
                _heartbeatStopSignal = stopSignal;
                _heartbeatStarted = true;
                _heartbeatThread = new Thread(() => HeartbeatLoop(stopSignal))
                {
                    Name = "AuthForgeHeartbeat",
                    IsBackground = true,
                };
                _heartbeatThread.Start();
            }
        }

        private void HeartbeatLoop(ManualResetEventSlim stopSignal)
        {
            var interval = TimeSpan.FromSeconds(HeartbeatInterval);
            while (!stopSignal.Wait(interval))
            {
                if (!HeartbeatTick())
                {
                    break;
                }
            }
        }

        /// <summary>
        /// Runs one background check (what the background thread runs every
        /// <see cref="HeartbeatInterval"/> seconds):
        /// <list type="bullet">
        /// <item>Online check-ins: one <c>/auth/heartbeat</c>. With <see cref="AutoRenew"/>, a
        /// <c>session_expired</c> answer, or a transient failure once the session's lifetime
        /// is over, renews the session (<c>/auth/renew</c>) in the same tick.</item>
        /// <item>Default mode: the stored signature is checked again. With
        /// <see cref="AutoRenew"/>, one check-in once the session is near its end and a renewal
        /// once it is over; without it, the session ends when its lifetime is over.</item>
        /// </list>
        /// Transient failures keep the session and return <c>true</c> (online check-ins report
        /// them; without <see cref="OnFailure"/> as a one-line stderr warning). Definitive
        /// failures end the session before they are reported and return <c>false</c>. A result
        /// for a session that was replaced or logged out meanwhile is dropped, and after a
        /// session has ended a tick does nothing.
        /// </summary>
        internal bool HeartbeatTick()
        {
            int generation;
            lock (_lock)
            {
                if (_sessionKind != SessionKind.Online)
                {
                    return false;
                }
                generation = _sessionGeneration;
            }

            var autoRenew = AutoRenew;
            TickFailure? outcome;
            try
            {
                outcome = OnlineHeartbeat ? OnlineCheck(generation, autoRenew) : GraceCheck(generation, autoRenew);
            }
            catch (Exception ex)
            {
                outcome = TickFailure.Reported(NormalizeHeartbeatError(ex));
            }

            var failure = outcome?.Error;
            lock (_lock)
            {
                if (generation != _sessionGeneration)
                {
                    return _sessionKind == SessionKind.Online;
                }
                if (failure != null && failure.IsFatal)
                {
                    ClearSessionLocked();
                }
            }

            if (failure is null)
            {
                DeliverMessages();
                return true;
            }
            if (failure.IsTransient && !outcome!.Report)
            {
                return true;
            }

            ReportBackgroundFailure(failure);
            return failure.IsTransient;
        }

        /// <summary>A background failure, and whether a transient one is reported (definitive ones always are).</summary>
        private sealed class TickFailure
        {
            private TickFailure(AuthForgeException error, bool report)
            {
                Error = error;
                Report = report;
            }

            public AuthForgeException Error { get; }

            public bool Report { get; }

            public static TickFailure Reported(AuthForgeException error) => new TickFailure(error, report: true);

            public static TickFailure Silent(AuthForgeException error) => new TickFailure(error, report: false);
        }

        private static AuthForgeException SessionExpired(AuthForgeException? cause = null)
        {
            return new AuthForgeException("session_expired", "session_expired", cause);
        }

        /// <summary>Online check-ins: one <c>/auth/heartbeat</c>, renewing when the session has lapsed.</summary>
        private TickFailure? OnlineCheck(int generation, bool autoRenew)
        {
            AuthForgeException error;
            try
            {
                ServerHeartbeat(generation);
                return null;
            }
            catch (Exception ex)
            {
                error = NormalizeHeartbeatError(ex);
            }

            if (error.Code == "session_expired" && autoRenew)
            {
                // An expired token, or one signed with a session secret that has since been rotated.
                return Renew(generation, reportTransient: true);
            }
            if (error.IsFatal)
            {
                return TickFailure.Reported(error);
            }

            bool lapsed;
            lock (_lock)
            {
                lapsed = generation == _sessionGeneration && SessionLeftLocked() <= 0;
            }
            if (!lapsed)
            {
                return TickFailure.Reported(error);
            }
            // A transient failure cannot keep a session past its signed lifetime.
            return autoRenew ? Renew(generation, reportTransient: true) : TickFailure.Reported(SessionExpired(error));
        }

        /// <summary>
        /// Default mode: re-check the stored signature; with <see cref="AutoRenew"/>, refresh
        /// the session with one check-in when it is near its end and renew it once it is over.
        /// </summary>
        private TickFailure? GraceCheck(int generation, bool autoRenew)
        {
            GracePeriodCheck();

            double left;
            double lifetime;
            lock (_lock)
            {
                if (generation != _sessionGeneration)
                {
                    return null;
                }
                left = SessionLeftLocked();
                lifetime = _sessionLifetime;
            }

            if (!autoRenew)
            {
                return left > 0 ? null : TickFailure.Reported(SessionExpired());
            }
            if (left <= 0)
            {
                return Renew(generation, reportTransient: false);
            }
            // The last fifth of the session, or two intervals if that is more, so that one
            // failed attempt can be retried at the next tick before the session ends.
            if (left > Math.Max(lifetime / 5.0, 2.0 * HeartbeatInterval))
            {
                return null;
            }

            try
            {
                ServerHeartbeat(generation);
                return null;
            }
            catch (Exception ex)
            {
                var error = NormalizeHeartbeatError(ex);
                if (error.Code == "session_expired")
                {
                    return Renew(generation, reportTransient: false);
                }
                // The default mode never reported a check-in it did not need: a transient
                // failure is retried at the next tick, silently.
                return error.IsFatal ? TickFailure.Reported(error) : TickFailure.Silent(error);
            }
        }

        /// <summary>
        /// <c>POST /auth/renew</c>: a new signed session for this device, checked as a login
        /// response is, replacing the session and both variable maps. A definitive answer ends
        /// the session; a transient one keeps it while its lifetime lasts (reported only with
        /// online check-ins) and ends it with <c>session_expired</c> once the lifetime is over.
        /// </summary>
        private TickFailure? Renew(int generation, bool reportTransient)
        {
            string? licenseKey;
            string? sessionToken;
            lock (_lock)
            {
                if (generation != _sessionGeneration)
                {
                    return null;
                }
                licenseKey = _licenseKey;
                sessionToken = _sessionToken;
            }

            AuthForgeException error;
            try
            {
                if (string.IsNullOrEmpty(licenseKey))
                {
                    throw new AuthForgeException("missing_license_key", "missing_license_key: nothing to renew the session with");
                }

                var body = BodyWithAppSecret();
                body["licenseKey"] = licenseKey;
                var renewHwid = RequireHwid();
                body["hwid"] = renewHwid;
                body["nonce"] = GenerateNonce();
                // The session being renewed, expired or not, exactly as held. After "sign out
                // everywhere" the server renews only for a device that shows a session issued
                // since then; without it every later renewal would be refused.
                if (!string.IsNullOrEmpty(sessionToken))
                {
                    body["sessionToken"] = sessionToken;
                }
                if (TtlSeconds.HasValue)
                {
                    body["ttlSeconds"] = TtlSeconds.Value;
                }
                AddAppVersion(body);
                AddHwidReport(body);
                var responseObj = PostJson(RenewPath, body);
                responseObj.TryGetValue("status", out var statusElement);
                if (!IsSuccessStatus(statusElement))
                {
                    // Only {"status":"failed","error":"<code>"} is a verdict; a server without
                    // the route (404) or a proxy page is transient. The verdict is the code of
                    // the refusal the server signed for this request, when it signed one.
                    throw HeartbeatRejection(responseObj, licenseKey, renewHwid, SentNonce(body));
                }
                ApplySignedResponse(responseObj, SentNonce(body), licenseKey!, SessionUpdate.Renewal, generation);
                return null;
            }
            catch (Exception ex)
            {
                error = NormalizeHeartbeatError(ex);
            }

            if (error.IsFatal)
            {
                return TickFailure.Reported(error);
            }

            bool live;
            lock (_lock)
            {
                if (generation != _sessionGeneration)
                {
                    return null;
                }
                live = SessionLeftLocked() > 0;
            }
            if (!live)
            {
                return TickFailure.Reported(SessionExpired(error));
            }
            return reportTransient ? TickFailure.Reported(error) : TickFailure.Silent(error);
        }

        private const string RenewPath = "/auth/renew";

        private static string SentNonce(Dictionary<string, object?> body)
        {
            return body.TryGetValue("nonce", out var usedNonce) ? (usedNonce?.ToString() ?? string.Empty) : string.Empty;
        }

        /// <summary>
        /// Reports a background failure (recorded in <see cref="LastFailure"/>, then
        /// <see cref="OnFailure"/>). Without a callback a transient failure is one stderr line
        /// and checking continues, and a definitive one, which has ended the session, is
        /// <c>AuthForge: session ended (&lt;code&gt;)</c> (or exit 1 with <see cref="ExitOnFailure"/>).
        /// </summary>
        private void ReportBackgroundFailure(AuthForgeException failure)
        {
            if (failure.IsTransient && OnFailure is null)
            {
                RecordFailure("heartbeat_failed", failure.Code, failure);
                WarnFn($"AuthForge: background check failed ({failure.Code}); retrying next interval");
                return;
            }
            Fail("heartbeat_failed", failure, sessionEnded: failure.IsFatal);
        }

        internal static AuthForgeException NormalizeHeartbeatError(Exception ex)
        {
            if (ex is AuthForgeException authForgeException)
            {
                return authForgeException;
            }
            var message = ex.Message ?? string.Empty;
            if (ex.InnerException is TaskCanceledException)
            {
                return new AuthForgeException("timeout", message, ex);
            }
            var prefix = message.Split(':')[0].Trim().ToLowerInvariant();
            if (prefix == "url_error")
            {
                return new AuthForgeException("network_error", message, ex);
            }
            var code = ServerErrorCodeRegex.IsMatch(prefix) ? prefix : "unknown_error";
            if (SignedOnlyErrorCodes.Contains(code))
            {
                // Never read from a text: only FailureFrom reports these two, from a signed refusal.
                code = UnexpectedResponseCode;
            }
            return new AuthForgeException(code, message, ex);
        }

        /// <summary>
        /// Seconds the online session has left: its signed lifetime minus the time elapsed
        /// since it was received, measured on both clocks and taking the larger. A wall clock
        /// that is wrong by a constant amount does not matter, setting it back does not
        /// stretch the session (the monotonic clock keeps counting), and sleep still counts
        /// (the wall clock keeps counting where a monotonic clock may not).
        /// </summary>
        private double SessionLeftLocked()
        {
            var elapsed = Math.Max(MonotonicClock() - _receivedMono, WallClock() - _receivedWall);
            return _sessionLifetime - elapsed;
        }

        /// <summary>Wall clock, Unix seconds; replaceable in tests.</summary>
        internal Func<double> WallClock { get; set; } = () => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

        /// <summary>Monotonic clock, seconds from an arbitrary start; replaceable in tests.</summary>
        internal Func<double> MonotonicClock { get; set; } = () => Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;

        private DateTimeOffset WallNow()
        {
            return DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Round(WallClock() * 1000.0));
        }

        private void ServerHeartbeat(int generation)
        {
            string? sessionToken;
            string? licenseKey;
            lock (_lock)
            {
                sessionToken = _sessionToken;
                licenseKey = _licenseKey;
            }

            if (sessionToken is null || sessionToken.Length == 0)
            {
                throw new InvalidOperationException("missing_session_token");
            }

            // A session exists, so the HWID was settled when it was sent with the login.
            var hwid = RequireHwid();

            var body = new Dictionary<string, object?>
            {
                ["appId"] = AppId,
                ["sessionToken"] = sessionToken,
                ["nonce"] = GenerateNonce(),
                ["hwid"] = hwid,
            };
            var responseObj = PostJson("/auth/heartbeat", body);
            responseObj.TryGetValue("status", out var statusElement);
            if (!IsSuccessStatus(statusElement))
            {
                // A signed refusal of a check-in names the session's license key.
                throw HeartbeatRejection(responseObj, licenseKey, hwid, SentNonce(body));
            }
            // The check-in payload is signed with the session's hwid and licenseKey: a
            // response for another device or license is refused like a bad signature.
            ApplySignedResponse(responseObj, SentNonce(body), licenseKey, SessionUpdate.CheckIn, generation);
        }

        /// <summary>
        /// A failed heartbeat body is an AuthForge verdict only when it is
        /// <c>{"status":"failed","error":"&lt;code&gt;"}</c>; anything else is
        /// <c>unexpected_response</c> (transient). A verdict is then read by
        /// <see cref="FailureFrom"/>, with the <paramref name="licenseKey"/>,
        /// <paramref name="hwid"/> and <paramref name="nonce"/> of the request it answers.
        /// </summary>
        private Exception HeartbeatRejection(
            Dictionary<string, JsonElement> responseObj,
            string? licenseKey,
            string? hwid,
            string? nonce)
        {
            responseObj.TryGetValue("status", out var statusElement);
            responseObj.TryGetValue("error", out var errorElement);
            var wellFormed = statusElement.ValueKind == JsonValueKind.String
                && string.Equals((statusElement.GetString() ?? string.Empty).Trim(), "failed", StringComparison.OrdinalIgnoreCase)
                && errorElement.ValueKind == JsonValueKind.String
                && (errorElement.GetString() ?? string.Empty).Trim().Length > 0;
            if (wellFormed)
            {
                return FailureFrom(responseObj, licenseKey, hwid, nonce, plainUnsigned: false);
            }
            return new AuthForgeException(
                UnexpectedResponseCode,
                $"unexpected_response: status={DescribeJson(statusElement)}, error={DescribeJson(errorElement)}");
        }

        /// <summary>
        /// The text for <c>kill_switch</c> or <c>signed_out</c> as the unsigned code of an
        /// answer: the SDK reports these two only from a refusal the server signed.
        /// </summary>
        private static string WithoutSignedRefusalMessage(string code)
        {
            return $"{UnexpectedResponseCode}: {code} without a signed refusal";
        }

        /// <summary>What <see cref="ReadSignedFailure"/> found in a failed answer.</summary>
        internal enum SignedFailureKind
        {
            /// <summary>The answer has no signed part: it is read as before 3.2.0.</summary>
            Unsigned,
            /// <summary>A refusal the server signed for this request.</summary>
            Accepted,
            /// <summary>A signed part that is not this request's refusal.</summary>
            Rejected,
        }

        /// <summary>The result of <see cref="ReadSignedFailure"/>.</summary>
        internal readonly struct SignedFailure
        {
            private SignedFailure(SignedFailureKind kind, string? code, string? message, string? reason)
            {
                Kind = kind;
                Code = code;
                Message = message;
                Reason = reason;
            }

            public SignedFailureKind Kind { get; }

            /// <summary>The signed code, when <see cref="Kind"/> is <c>Accepted</c>.</summary>
            public string? Code { get; }

            /// <summary>The signed <c>message</c> when it is a non-empty string; otherwise <c>null</c>.</summary>
            public string? Message { get; }

            /// <summary>Why the signed part was refused, when <see cref="Kind"/> is <c>Rejected</c>.</summary>
            public string? Reason { get; }

            public static SignedFailure Unsigned() => new SignedFailure(SignedFailureKind.Unsigned, null, null, null);

            public static SignedFailure Accepted(string code, string? message) =>
                new SignedFailure(SignedFailureKind.Accepted, code, message, null);

            public static SignedFailure Rejected(string reason) =>
                new SignedFailure(SignedFailureKind.Rejected, null, null, reason);
        }

        private const string RefusalIncomplete = "the refusal's signed part is incomplete";
        private const string RefusalDoesNotVerify = "the refusal's signature does not verify";
        private const string RefusalNotARefusal = "the signed payload is not a refusal";
        private const string RefusalNotForThisRequest = "the signed refusal is not for this request";

        /// <summary>
        /// The failure of an answer whose unsigned <c>status</c> is not a success. The
        /// <paramref name="licenseKey"/>, <paramref name="hwid"/> and <paramref name="nonce"/>
        /// are what the answer has to be bound to: the ones this client sent in that request
        /// (for a check-in, the license key of its session).
        /// <list type="bullet">
        /// <item>No signed part (no <c>payload</c>, no <c>signature</c>): the unsigned
        /// <c>error</c>, as in every release before 3.2.0. The two codes that only a signed
        /// refusal may carry (<c>kill_switch</c>, <c>signed_out</c>) are
        /// <c>unexpected_response</c> here.</item>
        /// <item>A signed part that verifies and is bound to this request: the code inside it,
        /// and for the kill switch the seller's message
        /// (<see cref="AuthForgeException.KillSwitchMessage"/>). The unsigned <c>error</c>
        /// beside it is ignored.</item>
        /// <item>A signed part that does not verify, or that was signed for another request,
        /// device, license or app, or that is no refusal: <c>unexpected_response</c>, a
        /// transient code. It is treated as an answer that got damaged on the way, so it ends
        /// no session.</item>
        /// </list>
        /// With <paramref name="plainUnsigned"/> an unsigned refusal is an
        /// <see cref="ArgumentException"/> whose message is the code, as <see cref="Login"/> and
        /// <see cref="ValidateLicense"/> have always reported it; every other result is an
        /// <see cref="AuthForgeException"/>.
        /// </summary>
        internal Exception FailureFrom(
            Dictionary<string, JsonElement> responseObj,
            string? licenseKey,
            string? hwid,
            string? nonce,
            bool plainUnsigned)
        {
            var signed = ReadSignedFailure(responseObj, licenseKey, hwid, nonce);
            if (signed.Kind == SignedFailureKind.Accepted)
            {
                var signedCode = signed.Code!;
                // The message belongs to the kill switch alone.
                return signedCode == KillSwitchCode && signed.Message is not null
                    ? AuthForgeException.WithKillSwitchMessage(signedCode, signed.Message)
                    : new AuthForgeException(signedCode);
            }
            if (signed.Kind == SignedFailureKind.Rejected)
            {
                return new AuthForgeException(UnexpectedResponseCode, $"{UnexpectedResponseCode}: {signed.Reason}");
            }

            var code = ExtractServerError(responseObj);
            if (SignedOnlyErrorCodes.Contains(code))
            {
                return new AuthForgeException(UnexpectedResponseCode, WithoutSignedRefusalMessage(code));
            }
            var message = ServerErrorMessage(responseObj);
            return plainUnsigned ? new ArgumentException(message) : new AuthForgeException(code, message);
        }

        /// <summary>
        /// Reads the signed part of a refusal (the server's public-auth/signed-failure.ts; the
        /// shared cases are in <c>signed_failure_vectors.json</c>). <c>Unsigned</c> when the
        /// answer has none, <c>Accepted</c> with the signed code and message when it verifies
        /// and is this request's, <c>Rejected</c> with a reason otherwise.
        ///
        /// Accepted means all of: <c>payload</c> and <c>signature</c> are non-empty strings; the
        /// signature over the payload text verifies with one of this client's public keys; the
        /// payload is a JSON object whose own <c>status</c> is exactly <c>failed</c> and whose
        /// <c>error</c> is a code; its <c>appId</c>, <c>licenseKey</c> and <c>hwid</c> are strings
        /// equal to this client's app ID and to the request's values; its <c>nonce</c> is the
        /// request's (a request that sent none, <paramref name="nonce"/> <c>null</c>, accepts
        /// only a payload that has no <c>nonce</c> member). Comparisons are exact: no trimming,
        /// no case folding. Nothing is taken from a payload before its signature has verified.
        /// </summary>
        internal SignedFailure ReadSignedFailure(
            Dictionary<string, JsonElement> responseObj,
            string? licenseKey,
            string? hwid,
            string? nonce)
        {
            // Absent or JSON null counts as absent.
            var hasPayload = responseObj.TryGetValue("payload", out var payloadElement)
                && payloadElement.ValueKind != JsonValueKind.Null;
            var hasSignature = responseObj.TryGetValue("signature", out var signatureElement)
                && signatureElement.ValueKind != JsonValueKind.Null;
            if (!hasPayload && !hasSignature)
            {
                return SignedFailure.Unsigned();
            }
            if (!hasPayload
                || !hasSignature
                || payloadElement.ValueKind != JsonValueKind.String
                || signatureElement.ValueKind != JsonValueKind.String)
            {
                return SignedFailure.Rejected(RefusalIncomplete);
            }

            string payload;
            string signature;
            try
            {
                payload = payloadElement.GetString() ?? string.Empty;
                signature = signatureElement.GetString() ?? string.Empty;
            }
            catch (InvalidOperationException)
            {
                // A string the JSON reader cannot turn into text (half a surrogate pair): there
                // are no bytes a signature over it could cover.
                return SignedFailure.Rejected(RefusalDoesNotVerify);
            }
            if (payload.Length == 0 || signature.Length == 0)
            {
                return SignedFailure.Rejected(RefusalIncomplete);
            }

            try
            {
                VerifySignature(payload, signature);
            }
            catch (Exception)
            {
                return SignedFailure.Rejected(RefusalDoesNotVerify);
            }

            // From here on the payload is the server's own text.
            try
            {
                var signedPayload = DecodePayloadJson(payload);
                if (!TrySignedString(signedPayload, "status", out var status)
                    || !string.Equals(status, "failed", StringComparison.Ordinal)
                    || !TrySignedString(signedPayload, "error", out var code)
                    || !SignedErrorCodeRegex.IsMatch(code))
                {
                    return SignedFailure.Rejected(RefusalNotARefusal);
                }

                var nonceMatches = nonce is null
                    ? !signedPayload.ContainsKey("nonce")
                    : SignedStringEquals(signedPayload, "nonce", nonce);
                if (!SignedStringEquals(signedPayload, "appId", AppId)
                    || !SignedStringEquals(signedPayload, "licenseKey", licenseKey)
                    || !SignedStringEquals(signedPayload, "hwid", hwid)
                    || !nonceMatches)
                {
                    return SignedFailure.Rejected(RefusalNotForThisRequest);
                }

                var message = TrySignedString(signedPayload, "message", out var text) && text.Length > 0 ? text : null;
                return SignedFailure.Accepted(code, message);
            }
            catch (Exception)
            {
                // Not base64, not JSON, not an object, or a string that cannot be read as text.
                return SignedFailure.Rejected(RefusalNotARefusal);
            }
        }

        /// <summary>The member <paramref name="field"/> of a signed payload when it is a JSON string.</summary>
        private static bool TrySignedString(Dictionary<string, JsonElement> signedPayload, string field, out string value)
        {
            if (signedPayload.TryGetValue(field, out var element) && element.ValueKind == JsonValueKind.String)
            {
                value = element.GetString() ?? string.Empty;
                return true;
            }
            value = string.Empty;
            return false;
        }

        /// <summary>
        /// True when the member <paramref name="field"/> of a signed payload is a JSON string
        /// equal to <paramref name="sent"/>, character for character. A request value the
        /// client does not have (<c>null</c>) matches nothing.
        /// </summary>
        private static bool SignedStringEquals(Dictionary<string, JsonElement> signedPayload, string field, string? sent)
        {
            return sent is not null
                && TrySignedString(signedPayload, field, out var signedValue)
                && string.Equals(signedValue, sent, StringComparison.Ordinal);
        }

        private static string DescribeJson(JsonElement element)
        {
            return element.ValueKind == JsonValueKind.Undefined ? "<missing>" : element.GetRawText();
        }

        /// <summary>
        /// Default mode, every tick: without any network traffic, re-verifies the signed
        /// session captured at activation. The session's lifetime is judged by the tick
        /// (<see cref="GraceCheck"/>) on both clocks.
        /// </summary>
        private void GracePeriodCheck()
        {
            string? rawPayloadB64;
            string? signature;

            lock (_lock)
            {
                rawPayloadB64 = _rawPayloadB64;
                signature = _signature;
            }

            if (string.IsNullOrEmpty(rawPayloadB64) || string.IsNullOrEmpty(signature))
            {
                throw new InvalidOperationException("missing_local_verification_state");
            }

            VerifySignature(rawPayloadB64, signature);
        }

        private void ValidateAndStore(string licenseKey)
        {
            var body = BodyWithAppSecret();
            body["licenseKey"] = licenseKey;
            body["hwid"] = RequireHwid();
            body["nonce"] = GenerateNonce();
            if (TtlSeconds.HasValue)
            {
                body["ttlSeconds"] = TtlSeconds.Value;
            }
            AddAppVersion(body);
            AddHwidReport(body);
            // A network failure throws here; Login() reports it once, as login_failed.
            var responseObj = PostJson("/auth/validate", body);
            ApplySignedResponse(responseObj, SentNonce(body), licenseKey, SessionUpdate.Login);
        }

        private sealed class ParsedValidateSession
        {
            public string SessionToken { get; set; } = string.Empty;
            public long ExpiresIn { get; set; }
            public string RawPayloadB64 { get; set; } = string.Empty;
            public string Signature { get; set; } = string.Empty;
            public string? KeyId { get; set; }
            public string? SessionExpiresAt { get; set; }
            public bool LicenseExpirationPresent { get; set; }
            public string? LicenseExpiresAt { get; set; }
            public string? UpdatesUntil { get; set; }
            public int? MaxHwidSlots { get; set; }
            public int? HwidCount { get; set; }
            public string? LicenseLabel { get; set; }
            /// <summary>Seconds the session lasts from when it was received (always positive).</summary>
            public double Lifetime { get; set; }
            public Dictionary<string, JsonElement> PayloadJson { get; set; } = new(StringComparer.Ordinal);
        }

        /// <summary>
        /// Checks a signed session response (status, nonce, signature, the signed
        /// <c>hwid</c> / <c>licenseKey</c> when given) and reads it. The session's lifetime is
        /// its signed expiry (lowered to the license's expiry when that comes first) minus its
        /// signed issue time, or minus <paramref name="receivedWall"/> when the payload has no
        /// usable <c>timestamp</c>; a session with no lifetime left is refused as
        /// <c>session_expired</c>.
        /// </summary>
        private ParsedValidateSession ParseSignedValidateResponse(
            Dictionary<string, JsonElement> responseObj,
            string expectedNonce,
            string? sentHwid,
            string? sentLicenseKey,
            double receivedWall)
        {
            responseObj.TryGetValue("status", out var statusElement);
            if (!IsSuccessStatus(statusElement))
            {
                // A refusal: the signed code when the server signed one for this request,
                // otherwise the unsigned one, as an ArgumentException as before.
                throw FailureFrom(responseObj, sentLicenseKey, sentHwid, expectedNonce, plainUnsigned: true);
            }

            var rawPayloadB64 = RequireStr(responseObj, "payload");
            var signature = RequireStr(responseObj, "signature");
            var payloadJson = DecodePayloadJson(rawPayloadB64);

            var receivedNonce = payloadJson.TryGetValue("nonce", out var nonceElement)
                ? (nonceElement.ToString() ?? string.Empty).Trim()
                : string.Empty;
            if (!string.Equals(receivedNonce, expectedNonce, StringComparison.Ordinal))
            {
                throw new ArgumentException("nonce_mismatch");
            }

            VerifySignature(rawPayloadB64, signature);
            RequireRequestEcho(payloadJson, "hwid", sentHwid);
            RequireRequestEcho(payloadJson, "licenseKey", sentLicenseKey);

            // A refusal the server signed (the kill switch, a sign-out) says "status":"failed"
            // inside the payload. It is never a session, whatever the unsigned status beside the
            // payload says: that one can be changed on the way. It is no verdict on the license
            // either, so the code is a transient one.
            if (payloadJson.TryGetValue("status", out var signedStatus)
                && signedStatus.ValueKind == JsonValueKind.String
                && string.Equals((signedStatus.GetString() ?? string.Empty).Trim(), "failed", StringComparison.OrdinalIgnoreCase))
            {
                throw new AuthForgeException(
                    "unexpected_response",
                    "unexpected_response: the signed payload is a refusal, the answer says success");
            }

            var sessionToken = payloadJson.TryGetValue("sessionToken", out var sessionTokenElement)
                ? (sessionTokenElement.ToString() ?? string.Empty).Trim()
                : string.Empty;
            if (string.IsNullOrEmpty(sessionToken))
            {
                throw new ArgumentException("missing_sessionToken");
            }

            var expiresFromToken = ExtractExpiresInFromSessionToken(sessionToken);
            long? expiresFromPayload = null;
            if (payloadJson.TryGetValue("expiresIn", out var expiresElement) && expiresElement.ValueKind != JsonValueKind.Null)
            {
                expiresFromPayload = ConvertToInt64(expiresElement);
            }

            var expiresIn = expiresFromToken ?? expiresFromPayload;
            if (expiresIn is null)
            {
                throw new ArgumentException("missing_expiresIn");
            }

            string? sessionExpiresAt = null;
            if (payloadJson.TryGetValue("sessionExpiresAt", out var sea) && sea.ValueKind == JsonValueKind.String)
            {
                sessionExpiresAt = sea.GetString();
            }

            var licenseExpirationPresent = payloadJson.TryGetValue("licenseExpiresAt", out var lee);
            string? licenseExpiresAt = null;
            if (licenseExpirationPresent)
            {
                licenseExpiresAt = lee.ValueKind == JsonValueKind.Null ? null : lee.GetString();
            }

            int? maxHwidSlots = null;
            if (payloadJson.TryGetValue("maxHwidSlots", out var mh) && mh.ValueKind != JsonValueKind.Null)
            {
                maxHwidSlots = ConvertToInt32Nullable(mh);
            }

            int? hwidCount = null;
            if (payloadJson.TryGetValue("hwidCount", out var hc) && hc.ValueKind != JsonValueKind.Null)
            {
                hwidCount = ConvertToInt32Nullable(hc);
            }

            string? licenseLabel = null;
            if (payloadJson.TryGetValue("licenseLabel", out var ll) && ll.ValueKind == JsonValueKind.String)
            {
                licenseLabel = ll.GetString();
            }

            // Both ends come from the signed payload, so a local clock that is off by a
            // constant amount does not shorten or stretch the session.
            double end = expiresIn.Value;
            if (TryParseIsoSeconds(licenseExpiresAt, out var licenseEnd) && licenseEnd < end)
            {
                end = licenseEnd;
            }
            var issued = receivedWall;
            if (payloadJson.TryGetValue("timestamp", out var timestampElement))
            {
                if (timestampElement.ValueKind == JsonValueKind.Number && timestampElement.TryGetDouble(out var unixSeconds))
                {
                    issued = unixSeconds;
                }
                else if (timestampElement.ValueKind == JsonValueKind.String
                    && TryParseIsoSeconds(timestampElement.GetString(), out var isoSeconds))
                {
                    issued = isoSeconds;
                }
            }
            var lifetime = end - issued;
            if (!(lifetime > 0))
            {
                throw new AuthForgeException("session_expired");
            }

            return new ParsedValidateSession
            {
                Lifetime = lifetime,
                SessionToken = sessionToken,
                ExpiresIn = expiresIn.Value,
                RawPayloadB64 = rawPayloadB64,
                Signature = signature,
                KeyId = responseObj.TryGetValue("keyId", out var keyIdElement) ? keyIdElement.ToString() : null,
                SessionExpiresAt = sessionExpiresAt,
                LicenseExpirationPresent = licenseExpirationPresent,
                LicenseExpiresAt = licenseExpiresAt,
                UpdatesUntil = payloadJson.TryGetValue("updatesUntil", out var updatesUntilElement)
                    ? UpdatesUntilFrom(updatesUntilElement)
                    : null,
                MaxHwidSlots = maxHwidSlots,
                HwidCount = hwidCount,
                LicenseLabel = licenseLabel,
                PayloadJson = payloadJson,
            };
        }

        /// <summary>
        /// The <c>updatesUntil</c> of a signed payload (a login, renewal or check-in answer, or an
        /// offline license file): the end of the license's update window as the server signed it,
        /// an ISO 8601 string. <c>null</c> when the license has no window, which is also what a
        /// value that is not a non-empty string counts as. The SDK reports it and decides nothing
        /// from it: a license whose window has ended logs in like any other.
        /// </summary>
        private static string? UpdatesUntilFrom(object? value)
        {
            if (value is JsonElement element)
            {
                value = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
            }
            return value is string text && text.Length > 0 ? text : null;
        }

        private static readonly Regex IsoDatePrefixRegex = new Regex(@"^\d{4}-\d{2}-\d{2}", RegexOptions.CultureInvariant);

        /// <summary>An ISO 8601 time (UTC when it has no offset) as Unix seconds with milliseconds.</summary>
        private static bool TryParseIsoSeconds(string? value, out double unixSeconds)
        {
            unixSeconds = 0;
            if (value is null || !IsoDatePrefixRegex.IsMatch(value))
            {
                return false;
            }
            if (!DateTimeOffset.TryParse(
                    value,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var parsed))
            {
                return false;
            }
            unixSeconds = parsed.ToUnixTimeMilliseconds() / 1000.0;
            return true;
        }

        /// <summary>
        /// The server signs the <c>hwid</c> and <c>licenseKey</c> of the request it answered
        /// (for a check-in, the session's). A validly signed response issued for another
        /// device or license (for example relayed by a proxy) is refused like a bad
        /// signature. Payloads without the field (older servers) are not checked.
        /// </summary>
        private static void RequireRequestEcho(Dictionary<string, JsonElement> payloadJson, string field, string? sent)
        {
            if (sent is null
                || !payloadJson.TryGetValue(field, out var echoed)
                || echoed.ValueKind != JsonValueKind.String)
            {
                return;
            }

            if (!string.Equals(echoed.GetString(), sent, StringComparison.Ordinal))
            {
                // Message stays the bare code, as for a failed signature check;
                // the explanation travels as the inner exception.
                throw new ArgumentException(
                    "signature_mismatch",
                    new InvalidOperationException("signed response is for a different device or license"));
            }
        }

        /// <summary>What a signed session response is applied as.</summary>
        private enum SessionUpdate
        {
            /// <summary><c>/auth/validate</c> from <see cref="Login"/>: a new session.</summary>
            Login,
            /// <summary><c>/auth/heartbeat</c>: continues the session; variables kept unless resent.</summary>
            CheckIn,
            /// <summary><c>/auth/renew</c>: replaces the session and both variable maps.</summary>
            Renewal,
        }

        /// <summary>
        /// Stores a verified session and the clocks at its receipt. A login starts a new
        /// session generation; a check-in or renewal (<paramref name="expectedGeneration"/>) is
        /// skipped if the session was logged out or replaced since its request started.
        /// </summary>
        private void ApplySignedResponse(
            Dictionary<string, JsonElement> responseObj,
            string expectedNonce,
            string? licenseKey,
            SessionUpdate update,
            int? expectedGeneration = null)
        {
            var receivedWall = WallClock();
            var receivedMono = MonotonicClock();
            // Every session payload is signed with this device's hwid and the session's
            // licenseKey: one for another device or license is refused as signature_mismatch.
            var parsed = ParseSignedValidateResponse(responseObj, expectedNonce, RequireHwid(), licenseKey, receivedWall);

            lock (_lock)
            {
                if (update == SessionUpdate.Login)
                {
                    _sessionGeneration++;
                    _licenseKey = licenseKey;
                }
                else if (expectedGeneration != _sessionGeneration)
                {
                    return;
                }

                _sessionToken = parsed.SessionToken;
                _sessionExpiresIn = parsed.ExpiresIn;
                _sessionLifetime = parsed.Lifetime;
                _receivedWall = receivedWall;
                _receivedMono = receivedMono;
                _lastNonce = expectedNonce;
                _rawPayloadB64 = parsed.RawPayloadB64;
                _signature = parsed.Signature;
                _keyId = parsed.KeyId;
                _sessionData = ConvertToObjectMap(parsed.PayloadJson);
                // Check-in responses carry no variables: a check-in keeps the ones it has
                // unless the payload sends a new set. A login or renewal always replaces them.
                var keepUnlessResent = update == SessionUpdate.CheckIn;
                var hasAppVariables = parsed.PayloadJson.TryGetValue("appVariables", out var appVarsElement);
                if (hasAppVariables || !keepUnlessResent)
                {
                    _appVariables = hasAppVariables ? ConvertJsonElementObject(appVarsElement) : null;
                }
                var hasLicenseVariables = parsed.PayloadJson.TryGetValue("licenseVariables", out var licenseVarsElement);
                if (hasLicenseVariables || !keepUnlessResent)
                {
                    _licenseVariables = hasLicenseVariables ? ConvertJsonElementObject(licenseVarsElement) : null;
                }
                _authenticated = true;
                _sessionKind = SessionKind.Online;
            }
        }

        private Dictionary<string, JsonElement> PostJson(string path, Dictionary<string, object?> data)
        {
            var url = $"{ApiBaseUrl}{path}";
            var body = new Dictionary<string, object?>(data, StringComparer.Ordinal);
            var rateRetryDelays = new[] { 2, 5 };
            var networkRetried = false;
            var rateAttempt = 0;
            var attempt = 0;

            while (true)
            {
                if (attempt++ > 0 && body.ContainsKey("nonce"))
                {
                    // Every attempt, the transport retry included, carries a fresh nonce: the
                    // server records each nonce it sees, so a lost request's nonce resent would
                    // be refused as replay_detected. The caller checks the response against
                    // data["nonce"], the nonce of the attempt that produced it.
                    body["nonce"] = GenerateNonce();
                    data["nonce"] = body["nonce"];
                }

                var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(body, CompactJsonOptions);
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new ByteArrayContent(payloadBytes),
                };
                request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");

                try
                {
                    using var response = _httpClient.SendAsync(request).GetAwaiter().GetResult();
                    var statusCode = (int)response.StatusCode;
                    var rawResponse = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                    Dictionary<string, JsonElement> parsed;
                    try
                    {
                        parsed = ParseResponseObject(rawResponse);
                    }
                    catch (Exception ex)
                    {
                        if (statusCode >= 400)
                        {
                            throw new AuthForgeException($"http_error_{statusCode}", $"http_error_{statusCode}", ex);
                        }
                        throw;
                    }
                    // no_credits / app_burn_cap_reached / demo_quota_exceeded also use
                    // HTTP 429 but are not worth retrying; only retry a genuine rate limit.
                    var serverError = ExtractServerError(parsed);
                    var isRateLimited = serverError == "rate_limited"
                        || (statusCode == 429 && serverError == "unknown_error");
                    if (isRateLimited && rateAttempt < rateRetryDelays.Length)
                    {
                        SleepFn(TimeSpan.FromSeconds(rateRetryDelays[rateAttempt]));
                        rateAttempt++;
                        continue;
                    }
                    return parsed;
                }
                catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException)
                {
                    // No complete HTTP response arrived (refused, reset, closed before the
                    // response, timeout): retried once. Any HTTP response, a 5xx included, is
                    // final above, except a rate limit.
                    if (!networkRetried)
                    {
                        networkRetried = true;
                        SleepFn(TimeSpan.FromSeconds(2));
                        continue;
                    }
                    var code = ex is TaskCanceledException ? "timeout" : "network_error";
                    throw new AuthForgeException(code, $"url_error: {ex.Message}", ex);
                }
            }
        }

        /// <summary>Delay used between request retries; replaceable in tests.</summary>
        internal Action<TimeSpan> SleepFn { get; set; } = Thread.Sleep;

        /// <summary>Process exit used with <see cref="ExitOnFailure"/>; replaceable in tests.</summary>
        internal Action<int> ExitFn { get; set; } = Environment.Exit;

        /// <summary>Writes the stderr lines for background failures without <see cref="OnFailure"/>; replaceable in tests.</summary>
        internal Action<string> WarnFn { get; set; } = message => Console.Error.WriteLine(message);

        private static Dictionary<string, JsonElement> ParseResponseObject(string rawResponse)
        {
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(rawResponse);
            }
            catch (JsonException ex)
            {
                throw new ArgumentException("invalid_json_response", ex);
            }

            using (document)
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("response_not_json_object");
                }

                var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                foreach (var property in document.RootElement.EnumerateObject())
                {
                    result[property.Name] = property.Value.Clone();
                }

                return result;
            }
        }

        // HWID v2: sha256("authforge-hwid-v2|" + appId + "|" + machineId), where machineId is
        // the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
        // Every SDK derives the same value; conformance is pinned by hwid_vectors.json.
        internal const string HwidV2Prefix = "authforge-hwid-v2|";
        private const int MachineIdCommandTimeoutMs = 2000;
        private static readonly string[] LinuxMachineIdPaths = { "/etc/machine-id", "/var/lib/dbus/machine-id" };
        private static readonly Regex IoregPlatformUuidRegex = new Regex("\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"", RegexOptions.CultureInvariant);
        private static readonly char[] AsciiWhitespace = { ' ', '\t', '\r', '\n' };

        /// <summary>The settled HWID of a client.</summary>
        private sealed class HwidState
        {
            /// <summary>The HWID; empty when <see cref="Source"/> is <c>unavailable</c>.</summary>
            public string Hwid = string.Empty;
            public string Source = HwidSourceMachineId;
            /// <summary>With <c>machine-id</c>: which read gave it (first, retry, late).</summary>
            public string? Read;
            /// <summary>With <c>legacy</c>: the word for why the machine id could not be read.</summary>
            public string? Reason;
            /// <summary>With <c>legacy</c>: whether the fingerprint has a network address (found, none).</summary>
            public string? Address;
            /// <summary>With <c>unavailable</c>: why, for the error's message.</summary>
            public string? Unusable;
        }

        /// <summary>
        /// One read of the OS machine id: the normalized id, or <c>null</c> with why in words
        /// (<see cref="Failure"/>, for the warning) and as a word of the HWID report
        /// (<see cref="Code"/>). <see cref="Attempt"/> is 2 when the second run of a command
        /// gave the id.
        /// </summary>
        internal readonly struct MachineIdRead
        {
            private MachineIdRead(string? id, string? failure, string? code, int attempt)
            {
                Id = id;
                Failure = failure;
                Code = code;
                Attempt = attempt;
            }

            public string? Id { get; }
            public string? Failure { get; }
            public string? Code { get; }
            public int Attempt { get; }

            public static MachineIdRead Ok(string id, int attempt = 1) => new MachineIdRead(id, null, null, attempt);
            public static MachineIdRead Failed(string code, string failure) => new MachineIdRead(null, failure, code, 1);
        }

        /// <summary>The three inputs of the pre-2.0 fingerprint.</summary>
        internal readonly struct LegacyInputs
        {
            public LegacyInputs(string mac, string cpu, string disk, bool diskTimedOut = false)
            {
                Mac = mac;
                Cpu = cpu;
                Disk = disk;
                DiskTimedOut = diskTimedOut;
            }

            public string Mac { get; }
            public string Cpu { get; }
            public string Disk { get; }
            /// <summary>
            /// The disk input is <c>unavailable</c> because its command did not end in time,
            /// not because there is no command or no serial. Not part of the fingerprint.
            /// </summary>
            public bool DiskTimedOut { get; }
        }

        /// <summary>
        /// At construction: the settled HWID for an override or a machine id that was read, or
        /// <c>null</c> (pending) when the machine id could not be read. Nothing is decided
        /// then: see <see cref="SettleHwid"/>.
        /// </summary>
        private HwidState? ResolveHwid(string? hwidOverride)
        {
            var trimmed = (hwidOverride ?? string.Empty).Trim();
            if (trimmed.Length > 0)
            {
                return new HwidState { Hwid = trimmed, Source = HwidSourceOverride };
            }

            var read = ReadMachineId(late: false);
            if (read.Id is null)
            {
                return null;
            }

            return new HwidState
            {
                Hwid = HwidFromMachineId(AppId, read.Id),
                Source = HwidSourceMachineId,
                Read = read.Attempt == 2 ? "retry" : "first",
            };
        }

        /// <summary>
        /// The HWID with its source, fixed from here on. A client whose machine id could not be
        /// read at construction reads it once more at the first use of the HWID (a slow start
        /// at logon may be over by then) and falls back to the legacy fingerprint, with one
        /// warning, only when that fails too. One client never reports two HWIDs: the first
        /// caller settles it under a lock and every other caller waits for that result.
        /// The line on stderr is written by the call that settled it, after the result is
        /// stored and the lock released: stderr may be a writer of the app's that asks this
        /// client for its HWID, and it then gets the settled value.
        /// One case is not settled: the machine would be refused, and its disk input is
        /// missing only because the disk command did not end in time. That call is refused,
        /// and so is every call that was waiting for it: they take its answer and run no
        /// command of their own. A call that begins after that read ended reads again.
        /// </summary>
        private HwidState SettleHwid()
        {
            var state = _hwidState;
            if (state is not null)
            {
                return state;
            }

            var unsettledReadsSeen = Volatile.Read(ref _hwidUnsettledReads);
            string? warning;
            lock (_hwidLock)
            {
                state = _hwidState;
                if (state is not null)
                {
                    return state;
                }

                if (_hwidUnsettledReads != unsettledReadsSeen && _hwidUnsettled is not null)
                {
                    // A read ended without settling while this call waited for the lock.
                    return _hwidUnsettled;
                }

                state = SettlePendingHwid(out var settled, out warning);
                if (settled)
                {
                    _hwidState = state;
                }
                else
                {
                    _hwidUnsettled = state;
                    Volatile.Write(ref _hwidUnsettledReads, _hwidUnsettledReads + 1);
                    if (_hwidRetryWarned)
                    {
                        warning = null;
                    }
                    else
                    {
                        _hwidRetryWarned = true;
                    }
                }
            }

            if (warning is not null)
            {
                WarnHwid(warning);
            }
            return state;
        }

        /// <summary>
        /// Under <see cref="_hwidLock"/>. Writes nothing: <paramref name="warning"/> is the
        /// line for stderr, which the caller writes after it has released the lock.
        /// <paramref name="settled"/> is false when the answer holds for this call only.
        /// </summary>
        private HwidState SettlePendingHwid(out bool settled, out string? warning)
        {
            settled = true;
            warning = null;
            var read = ReadMachineId(late: true);
            if (read.Id is not null)
            {
                return new HwidState { Hwid = HwidFromMachineId(AppId, read.Id), Source = HwidSourceMachineId, Read = "late" };
            }

            var failure = read.Failure ?? "no reason given";
            var inputs = ReadLegacyInputs();
            var noAddress = IsMissingMacAddress(inputs.Mac);
            if (noAddress && IsMissingDiskSerial(inputs.Disk))
            {
                if (inputs.DiskTimedOut)
                {
                    // There may be a serial: the command that reads it ran out of time. A
                    // refusal for the life of the client would rest on one slow run, so
                    // nothing is settled and the next call reads again.
                    var waiting = $"the OS machine id could not be read ({failure}), the SDK read no network address it can use, "
                        + "and the command that reads the disk serial did not answer in time";
                    settled = false;
                    warning = $"AuthForge: this machine has no usable device ID yet ({waiting}); the SDK reads again at the next "
                        + $"call that needs the HWID. Set hwidOverride if this goes on. See {HwidOverrideDocsUrl}";
                    return new HwidState
                    {
                        Source = HwidSourceUnavailable,
                        Unusable = waiting + "; the SDK reads again at the next call that needs the HWID",
                    };
                }

                // Only the processor count and the architecture are left: the same HWID on
                // every such machine, for example in every container of one size. Such an ID
                // cannot hold a seat, so no request is sent with it.
                var cores = inputs.Cpu.Split('-')[0];
                var why = $"the OS machine id could not be read ({failure}), and the SDK read no network address it can use "
                    + $"and no disk serial, so the fallback fingerprint would be the same on every machine with {cores} processor cores";
                warning = $"AuthForge: this machine has no usable device ID ({why}); set hwidOverride. See {HwidOverrideDocsUrl}";
                return new HwidState { Source = HwidSourceUnavailable, Unusable = why };
            }

            // The legacy fingerprint changes with network adapters and disks, so a device on
            // it can lose its seat: say so once, with the reason, instead of falling back silently.
            warning = $"AuthForge: could not read the OS machine id ({failure}); using the legacy fingerprint as the HWID";
            return new HwidState
            {
                Hwid = HwidFromMachineId(AppId, "legacy:" + LegacyFingerprint(inputs)),
                Source = HwidSourceLegacy,
                Reason = Array.IndexOf(HwidReportFallbackReasons, read.Code) >= 0 ? read.Code : "error",
                Address = noAddress ? "none" : "found",
            };
        }

        /// <summary>
        /// The HWID for a request, an activation request or a comparison. Throws
        /// <c>hwid_override_required</c> on a machine without a usable device ID.
        /// </summary>
        private string RequireHwid()
        {
            var state = SettleHwid();
            if (state.Unusable is not null)
            {
                throw HwidOverrideRequired(state);
            }
            return state.Hwid;
        }

        private static AuthForgeException HwidOverrideRequired(HwidState state)
        {
            return new AuthForgeException(
                HwidOverrideRequiredCode,
                $"{HwidOverrideRequiredCode}: this machine has no usable device ID: {state.Unusable}. "
                + $"Set hwidOverride to an identifier you control. See {HwidOverrideDocsUrl}");
        }

        /// <summary>No network address in the fingerprint: none was found, or it is all zeros (a loopback interface).</summary>
        internal static bool IsMissingMacAddress(string mac)
        {
            if (mac == "mac-unavailable")
            {
                return true;
            }
            foreach (var c in mac)
            {
                if (c != '0')
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>No disk serial in the fingerprint: the command printed nothing, or could not be run.</summary>
        internal static bool IsMissingDiskSerial(string disk)
        {
            return Array.IndexOf(MissingDiskInputs, disk) >= 0;
        }

        /// <summary>What the disk input is when there is no serial: nothing printed, no command, no known OS.</summary>
        internal static readonly string[] MissingDiskInputs = { "empty", "unavailable", "disk-unavailable" };

        private void WarnHwid(string message)
        {
            if (_hwidWarnHook is not null)
            {
                _hwidWarnHook(message);
                return;
            }

            try
            {
                Console.Error.WriteLine(message);
            }
            catch
            {
                // A warning must never break the call that needed the HWID.
            }
        }

        /// <summary>
        /// One read of the OS machine id, through the test hook when the client was
        /// constructed with one. <paramref name="late"/> is the read at the first use of the
        /// HWID: a command runs once, with the longer deadline.
        /// </summary>
        private MachineIdRead ReadMachineId(bool late)
        {
            try
            {
                return _machineIdReader is not null ? _machineIdReader(late) : ReadOsMachineId(late);
            }
            catch (Exception ex)
            {
                return MachineIdRead.Failed("error", "unexpected error: " + ex.GetType().Name);
            }
        }

        [ThreadStatic]
        private static Func<bool, MachineIdRead>? _machineIdReaderForTests;

        /// <summary>
        /// Test hook: replaces the OS machine id read of clients constructed on this thread,
        /// at construction (<c>false</c>) and at the first use of the HWID (<c>true</c>).
        /// </summary>
        internal static Func<bool, MachineIdRead>? MachineIdReaderForTests
        {
            get => _machineIdReaderForTests;
            set => _machineIdReaderForTests = value;
        }

        [ThreadStatic]
        private static Func<LegacyInputs>? _legacyInputsReaderForTests;

        /// <summary>Test hook: replaces the inputs of the legacy fingerprint of clients constructed on this thread.</summary>
        internal static Func<LegacyInputs>? LegacyInputsReaderForTests
        {
            get => _legacyInputsReaderForTests;
            set => _legacyInputsReaderForTests = value;
        }

        /// <summary>Derive the HWID from an already-normalized machine id (or a <c>legacy:</c> fallback id).</summary>
        internal static string HwidFromMachineId(string appId, string machineId)
        {
            byte[] hash;
            using (var sha256 = SHA256.Create())
            {
                hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(HwidV2Prefix + appId + "|" + machineId));
            }
            return ToHexLower(hash);
        }

        /// <summary>Trim and lowercase an OS machine id; <c>null</c> when it is not a usable id.</summary>
        internal static string? NormalizeMachineId(string? raw)
        {
            if (raw is null)
            {
                return null;
            }

            var value = raw.Trim(AsciiWhitespace).ToLowerInvariant();
            if (value.Length < 8 || value.Length > 128)
            {
                return null;
            }

            var hasSignificant = false;
            foreach (var c in value)
            {
                var isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!isHex && c != '-')
                {
                    return null;
                }
                if (c != '0' && c != '-')
                {
                    hasSignificant = true;
                }
            }

            return hasSignificant ? value : null;
        }

        /// <summary>Extract IOPlatformUUID from <c>ioreg -rd1 -c IOPlatformExpertDevice</c> output.</summary>
        internal static string? ParseIoregPlatformUuid(string? output)
        {
            if (output is null)
            {
                return null;
            }

            var match = IoregPlatformUuidRegex.Match(output);
            return match.Success ? match.Groups[1].Value : null;
        }

        /// <summary>
        /// Extract MachineGuid from <c>reg.exe query ... /v MachineGuid</c> output. The SDK
        /// itself reads the registry directly (<see cref="ReadWindowsMachineGuid"/>); this parser
        /// stays so the shared <c>hwid_vectors.json</c> cases keep being checked.
        /// </summary>
        internal static string? ParseRegQueryMachineGuid(string? output)
        {
            if (output is null)
            {
                return null;
            }

            foreach (var line in output.Split('\n'))
            {
                var tokens = line.Split(AsciiWhitespace, StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length >= 3
                    && string.Equals(tokens[0], "MachineGuid", StringComparison.OrdinalIgnoreCase)
                    && tokens[1] == "REG_SZ")
                {
                    return tokens[2];
                }
            }

            return null;
        }

        private const int IoregRetryTimeoutMs = 5000;

        /// <summary>
        /// Reads the OS machine id. At construction ioreg gets a second run with a longer
        /// deadline; the late read (at the first use of the HWID) is one run with that deadline.
        /// </summary>
        private static MachineIdRead ReadOsMachineId(bool late)
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                if (late)
                {
                    return ReadIoregPlatformUuid(IoregRetryTimeoutMs, attempt: 1);
                }

                // ioreg can be slow right after boot or under load: one more try, with a
                // longer deadline, before giving up for now.
                var first = ReadIoregPlatformUuid(MachineIdCommandTimeoutMs, attempt: 1);
                return first.Id is not null ? first : ReadIoregPlatformUuid(IoregRetryTimeoutMs, attempt: 2);
            }

            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                var code = "no-file";
                foreach (var file in LinuxMachineIdPaths)
                {
                    try
                    {
                        var id = NormalizeMachineId(System.IO.File.ReadAllText(file));
                        if (id != null)
                        {
                            return MachineIdRead.Ok(id);
                        }
                        code = "bad-file";
                    }
                    catch
                    {
                        // Missing or unreadable: try the next source.
                    }
                }

                return MachineIdRead.Failed(code, string.Join(" and ", LinuxMachineIdPaths) + " are missing, unreadable or not a valid id");
            }

            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                return ReadWindowsMachineGuid();
            }

            return MachineIdRead.Failed("no-source", "no machine id source on " + RuntimeInformation.OSDescription);
        }

        private static MachineIdRead ReadIoregPlatformUuid(int timeoutMs, int attempt)
        {
            var output = RunMachineIdCommand("/usr/sbin/ioreg", "-rd1 -c IOPlatformExpertDevice", timeoutMs, out var failure, out var code);
            if (output is null)
            {
                return MachineIdRead.Failed(code ?? "failed", failure ?? "ioreg could not be run");
            }

            var id = NormalizeMachineId(ParseIoregPlatformUuid(output));
            return id is not null ? MachineIdRead.Ok(id, attempt) : MachineIdRead.Failed("no-id", "ioreg printed no valid IOPlatformUUID");
        }

        private const int ErrorSuccess = 0;
        private const int ErrorInvalidParameter = 87;
        private const uint RrfRtRegSz = 0x00000002;
        private const uint RrfSubkeyWow6464Key = 0x00010000;
        private const int KeyQueryValue = 0x0001;
        private const int KeyWow6464Key = 0x0100;
        private static readonly IntPtr HkeyLocalMachine = new IntPtr(unchecked((int)0x80000002));
        private const string CryptographyKey = @"SOFTWARE\Microsoft\Cryptography";

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegGetValueW(
            IntPtr hkey,
            string? lpSubKey,
            string lpValue,
            uint dwFlags,
            IntPtr pdwType,
            [Out] char[] pvData,
            ref uint pcbData);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegOpenKeyExW(IntPtr hKey, string lpSubKey, int ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern int RegCloseKey(IntPtr hKey);

        /// <summary>
        /// HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid from the 64-bit registry view (also
        /// from a 32-bit process), read with RegGetValueW: no reg.exe child process.
        /// </summary>
        private static MachineIdRead ReadWindowsMachineGuid()
        {
            try
            {
                var buffer = new char[256];
                var size = (uint)(buffer.Length * sizeof(char));
                var rc = RegGetValueW(
                    HkeyLocalMachine, CryptographyKey, "MachineGuid", RrfRtRegSz | RrfSubkeyWow6464Key, IntPtr.Zero, buffer, ref size);
                if (rc == ErrorInvalidParameter)
                {
                    // RRF_SUBKEY_WOW6464KEY needs Windows 10; before it, open the key in the
                    // 64-bit view first.
                    size = (uint)(buffer.Length * sizeof(char));
                    rc = RegOpenKeyExW(HkeyLocalMachine, CryptographyKey, 0, KeyQueryValue | KeyWow6464Key, out var key);
                    if (rc == ErrorSuccess)
                    {
                        try
                        {
                            rc = RegGetValueW(key, null, "MachineGuid", RrfRtRegSz, IntPtr.Zero, buffer, ref size);
                        }
                        finally
                        {
                            RegCloseKey(key);
                        }
                    }
                }

                if (rc != ErrorSuccess)
                {
                    return MachineIdRead.Failed("registry", $"reading MachineGuid from the registry failed (error {rc})");
                }

                var length = (int)Math.Min(size / sizeof(char), (uint)buffer.Length);
                var id = NormalizeMachineId(new string(buffer, 0, length).TrimEnd('\0'));
                return id is not null ? MachineIdRead.Ok(id) : MachineIdRead.Failed("no-id", "MachineGuid in the registry is not a valid id");
            }
            catch (Exception ex)
            {
                return MachineIdRead.Failed("error", "reading MachineGuid from the registry failed (" + ex.GetType().Name + ")");
            }
        }

        /// <summary>
        /// Runs a command and returns its full stdout, or <c>null</c> with the reason in words
        /// and as a word of the HWID report (not-started, timeout, failed).
        /// </summary>
        private static string? RunMachineIdCommand(string fileName, string arguments, int timeoutMs, out string? failure, out string? code)
        {
            var name = System.IO.Path.GetFileName(fileName);
            var started = false;
            code = null;
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };

                using var process = Process.Start(startInfo);
                if (process is null)
                {
                    failure = name + " could not be started";
                    code = "not-started";
                    return null;
                }
                started = true;

                // Read asynchronously so a full pipe buffer cannot block the child past the timeout.
                // Stderr is drained and discarded.
                var stdoutTask = process.StandardOutput.ReadToEndAsync();
                _ = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(timeoutMs))
                {
                    try
                    {
                        process.Kill();
                    }
                    catch
                    {
                        // Ignore kill failures.
                    }

                    failure = $"{name} did not finish within {timeoutMs / 1000} s";
                    code = "timeout";
                    return null;
                }

                if (!stdoutTask.Wait(timeoutMs))
                {
                    failure = $"{name} did not finish within {timeoutMs / 1000} s";
                    code = "timeout";
                    return null;
                }

                if (process.ExitCode != 0)
                {
                    failure = $"{name} exited with code {process.ExitCode}";
                    code = "failed";
                    return null;
                }

                failure = null;
                return stdoutTask.Result;
            }
            catch (Exception ex)
            {
                failure = $"{name} could not be run ({ex.GetType().Name})";
                code = started ? "failed" : "not-started";
                return null;
            }
        }

        // Pre-2.0 fingerprint, kept only as the fallback when no OS machine id is readable.
        // Its inputs, their order and the hash are those of every release since 2.0, so a
        // machine that is on it stays on the same HWID. The one exception is the disk input on
        // macOS, which changed with 3.3.0 (see MacosDiskInput).
        private LegacyInputs ReadLegacyInputs()
        {
            if (_legacyInputsReader is not null)
            {
                return _legacyInputsReader();
            }

            var mac = SafeMacAddress();
            var cpu = SafeCpuInfo();
            var disk = SafeDiskSerial();
            return new LegacyInputs(mac, cpu, disk.Input, disk.TimedOut);
        }

        internal static string LegacyFingerprint(LegacyInputs inputs)
        {
            var material = $"mac:{inputs.Mac}|cpu:{inputs.Cpu}|disk:{inputs.Disk}";
            byte[] hash;
            using (var sha256 = SHA256.Create())
            {
                hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(material));
            }
            return ToHexLower(hash);
        }

        internal static string SafeMacAddress()
        {
            try
            {
                return MacAddressInput(
                    NetworkInterface.GetAllNetworkInterfaces().Select(networkInterface => networkInterface.GetPhysicalAddress().GetAddressBytes()));
            }
            catch
            {
                return "mac-unavailable";
            }
        }

        /// <summary>
        /// The network address input of the legacy fingerprint, from the physical addresses of
        /// the interfaces in the order .NET lists them: the first one that has any bytes, as
        /// lower-case hex without separators; <c>mac-unavailable</c> when none has. An address
        /// of zeros is taken like any other. On Linux .NET lists the loopback interface first,
        /// so the input there is <c>000000000000</c>: skipping it would change the HWID of
        /// every Linux machine that is on the fingerprint. Do not "fix" this.
        /// </summary>
        internal static string MacAddressInput(IEnumerable<byte[]> physicalAddresses)
        {
            try
            {
                foreach (var bytes in physicalAddresses)
                {
                    if (bytes.Length > 0)
                    {
                        return BitConverter.ToString(bytes).Replace("-", string.Empty).ToLowerInvariant();
                    }
                }

                return "mac-unavailable";
            }
            catch
            {
                return "mac-unavailable";
            }
        }

        internal static string SafeCpuInfo()
        {
            try
            {
                return CpuInput(Environment.ProcessorCount, RuntimeInformation.ProcessArchitecture);
            }
            catch
            {
                return "cpu-unavailable";
            }
        }

        /// <summary>
        /// The processor input of the legacy fingerprint: the number of logical processors, a
        /// hyphen, and .NET's name of the process architecture (<c>8-X64</c>, <c>10-Arm64</c>).
        /// </summary>
        internal static string CpuInput(int processorCount, Architecture architecture)
        {
            var value = $"{processorCount}-{architecture}";
            return string.IsNullOrWhiteSpace(value) ? "cpu-unavailable" : value;
        }

        internal static DiskRead SafeDiskSerial()
        {
            return DiskInput(
                RuntimeInformation.OSDescription.ToLowerInvariant(),
                RuntimeInformation.IsOSPlatform(OSPlatform.OSX),
                RunCommand);
        }

        // How long a disk command may take. lsblk and the macOS storage report get the 10 s
        // the C++ SDK gives them: a run cut short gives another HWID on that start.
        internal const int DiskCommandTimeoutMs = 2000;
        internal const int SlowDiskCommandTimeoutMs = 10000;

        /// <summary>What one run of a command gave: what it printed, or nothing, and whether it ran out of time.</summary>
        internal readonly struct CommandRun
        {
            private CommandRun(string? output, bool timedOut)
            {
                Output = output;
                TimedOut = timedOut;
            }

            /// <summary><c>null</c> when the command could not be run or did not end in time.</summary>
            public string? Output { get; }
            public bool TimedOut { get; }

            public static CommandRun Printed(string output) => new CommandRun(output, false);
            public static CommandRun NotRun => new CommandRun(null, false);
            public static CommandRun OutOfTime => new CommandRun(null, true);
        }

        /// <summary>Runs a command with a deadline in milliseconds.</summary>
        internal delegate CommandRun CommandRunner(string fileName, string arguments, int deadlineMs);

        /// <summary>The disk input of the legacy fingerprint, and whether it is <c>unavailable</c> because the command ran out of time.</summary>
        internal readonly struct DiskRead
        {
            public DiskRead(string input, bool timedOut)
            {
                Input = input;
                TimedOut = timedOut;
            }

            public string Input { get; }
            public bool TimedOut { get; }
        }

        /// <summary>
        /// The disk input of the legacy fingerprint. <paramref name="system"/> is the lower-cased OS
        /// description; <paramref name="run"/> runs a command. On Windows and Linux the input is
        /// what it has been since 2.0: the compacted output, cut at 256 characters. On macOS it is
        /// the data volume's UUID (see <see cref="MacosDiskInput"/>).
        /// The check for Linux looks for "linux" in .NET's description of the system. Tested with
        /// .NET 8 on December 22, 2026: the description is the distribution's name there, which
        /// holds the word in Microsoft's Debian-based .NET image ("Debian GNU/Linux 12") and does
        /// not on Ubuntu ("Ubuntu 24.04"), where no command is run and the input is
        /// <c>disk-unavailable</c>. Changing the check would change the HWID of machines that are
        /// on the fingerprint.
        /// </summary>
        internal static DiskRead DiskInput(string system, bool isMacOs, CommandRunner run)
        {
            try
            {
                if (system.Contains("windows", StringComparison.Ordinal))
                {
                    var wmic = run("wmic", "diskdrive get serialnumber", DiskCommandTimeoutMs);
                    return new DiskRead(CompactCommandOutput(wmic.Output), wmic.TimedOut);
                }

                if (system.Contains("linux", StringComparison.Ordinal))
                {
                    var lsblk = run("lsblk", "-ndo SERIAL", SlowDiskCommandTimeoutMs);
                    var outText = CompactCommandOutput(lsblk.Output);
                    if (!string.IsNullOrWhiteSpace(outText))
                    {
                        return new DiskRead(outText, lsblk.TimedOut);
                    }

                    var udevadm = run("udevadm", "info --query=property --name=sda", DiskCommandTimeoutMs);
                    return new DiskRead(CompactCommandOutput(udevadm.Output), udevadm.TimedOut);
                }

                if (system.Contains("darwin", StringComparison.Ordinal) || isMacOs)
                {
                    // The raw report: the volumes are told apart by its lines. By its full path,
                    // like ioreg (until 3.2.0 by name, found through PATH).
                    var report = run("/usr/sbin/system_profiler", "SPStorageDataType", SlowDiskCommandTimeoutMs);
                    return new DiskRead(report.Output is null ? "unavailable" : MacosDiskInput(report.Output), report.TimedOut);
                }
            }
            catch
            {
                return new DiskRead("disk-unavailable", false);
            }

            return new DiskRead("disk-unavailable", false);
        }

        private static readonly Regex UuidToken = new Regex(
            "[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}",
            RegexOptions.CultureInvariant);

        private static readonly char[] AsciiWhiteSpace = { ' ', '\t', '\r', '\n', '\v', '\f' };

        /// <summary>
        /// The disk input of the legacy fingerprint on macOS, from the text that
        /// <c>/usr/sbin/system_profiler SPStorageDataType</c> prints: the volume UUID of the data volume
        /// (mounted at <c>/System/Volumes/Data</c>), or of the root volume where the report shows no
        /// data volume or no UUID for it, in lower case; <c>empty</c> when it shows neither.
        /// Only the mount point and the shape of the UUID are read, never a label, so the language
        /// of the report does not matter. Until 3.2.0 the input was the first 256 characters of the
        /// report, which hold the free space of the first volume in bytes: the fingerprint was new
        /// on nearly every start.
        /// </summary>
        internal static string MacosDiskInput(string report)
        {
            var lines = (report ?? string.Empty).Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                lines[i] = lines[i].Trim(AsciiWhiteSpace);
            }

            return MacosVolumeUuid(lines, "/System/Volumes/Data") ?? MacosVolumeUuid(lines, "/") ?? "empty";
        }

        private static string? MacosVolumeUuid(string[] lines, string mountPoint)
        {
            var ending = ": " + mountPoint;
            var at = Array.FindIndex(lines, line => line.EndsWith(ending, StringComparison.Ordinal));
            if (at < 0)
            {
                return null;
            }

            // The lines of one volume, up to the blank line that ends them.
            for (var i = at + 1; i < lines.Length && lines[i].Length > 0; i++)
            {
                var token = UuidToken.Match(lines[i]);
                if (token.Success)
                {
                    return token.Value.ToLowerInvariant();
                }
            }

            return null;
        }

        /// <summary>
        /// What a command printed, as the Windows and Linux disk input: runs of white space become
        /// one space, at most 256 characters; <c>empty</c> when nothing was printed and
        /// <c>unavailable</c> when the command could not be run (<c>null</c>).
        /// </summary>
        internal static string CompactCommandOutput(string? output)
        {
            if (output is null)
            {
                return "unavailable";
            }

            var cleaned = string.Join(" ", output.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            return string.IsNullOrEmpty(cleaned) ? "empty" : (cleaned.Length > 256 ? cleaned.Substring(0, 256) : cleaned);
        }

        /// <summary>One run of a command: what it printed, that it could not be run, or that it did not end by the deadline.</summary>
        internal static CommandRun RunCommand(string fileName, string arguments, int deadlineMs)
        {
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };

                using var process = Process.Start(startInfo);
                if (process is null)
                {
                    return CommandRun.NotRun;
                }

                if (!process.WaitForExit(deadlineMs))
                {
                    try
                    {
                        process.Kill();
                    }
                    catch
                    {
                        // Ignore kill failures and return unavailable.
                    }

                    return CommandRun.OutOfTime;
                }

                return CommandRun.Printed(process.StandardOutput.ReadToEnd() ?? string.Empty);
            }
            catch
            {
                return CommandRun.NotRun;
            }
        }

        private static Dictionary<string, JsonElement> DecodePayloadJson(string payloadB64)
        {
            var payloadBytes = DecodeBase64Any(payloadB64);
            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(payloadBytes);
            }
            catch (Exception ex)
            {
                throw new ArgumentException("invalid_payload_json", ex);
            }

            using (doc)
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("payload_not_json_object");
                }

                var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                foreach (var property in doc.RootElement.EnumerateObject())
                {
                    result[property.Name] = property.Value.Clone();
                }

                return result;
            }
        }

        private static byte[] DecodeBase64Any(string value)
        {
            var padded = AddBase64Padding(value);
            try
            {
                return Convert.FromBase64String(padded);
            }
            catch
            {
                var normalized = padded.Replace('-', '+').Replace('_', '/');
                return Convert.FromBase64String(normalized);
            }
        }

        private static JsonDocument? TryDecodeSessionTokenBody(string sessionToken)
        {
            var parts = sessionToken.Split('.');
            if (parts.Length < 2)
            {
                return null;
            }

            var padded = AddBase64Padding(parts[0]);
            try
            {
                var normalized = padded.Replace('-', '+').Replace('_', '/');
                var decoded = Convert.FromBase64String(normalized);
                var doc = JsonDocument.Parse(decoded);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    doc.Dispose();
                    return null;
                }
                return doc;
            }
            catch
            {
                return null;
            }
        }

        private static long? ExtractExpiresInFromSessionToken(string sessionToken)
        {
            using var doc = TryDecodeSessionTokenBody(sessionToken);
            if (doc is null)
            {
                return null;
            }

            if (!doc.RootElement.TryGetProperty("exp", out var expiresInElement))
            {
                return null;
            }

            try
            {
                return ConvertToInt64(expiresInElement);
            }
            catch
            {
                return null;
            }
        }

        private static string AddBase64Padding(string text)
        {
            var remainder = text.Length % 4;
            if (remainder == 0)
            {
                return text;
            }

            return text + new string('=', 4 - remainder);
        }

        internal void VerifySignature(string rawPayloadB64, string signature)
        {
            byte[] signatureBytes;
            try
            {
                signatureBytes = Convert.FromBase64String(signature);
            }
            catch (FormatException ex)
            {
                throw new ArgumentException("invalid_signature", ex);
            }

            // Walk the trust list and accept on first match. Allows callers
            // to keep verifying during a server-side key rotation by pinning
            // both the previous and the current key.
            var payloadBytes = Encoding.UTF8.GetBytes(rawPayloadB64);
            foreach (var key in _verifyPublicKeys)
            {
                var verifier = new Ed25519Signer();
                verifier.Init(forSigning: false, key);
                verifier.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
                if (verifier.VerifySignature(signatureBytes))
                {
                    return;
                }
            }
            throw new ArgumentException("signature_mismatch");
        }

        /// <summary>
        /// Integration test hook: when set, returned by <see cref="GenerateNonce"/> (same assembly only).
        /// </summary>
        internal static string? TestNonceOverride { get; set; }

        private static string GenerateNonce()
        {
            if (!string.IsNullOrEmpty(TestNonceOverride))
            {
                return TestNonceOverride!;
            }

            var bytes = new byte[16];
            using (var random = RandomNumberGenerator.Create())
            {
                random.GetBytes(bytes);
            }
            return ToHexStringCompat(bytes).ToLowerInvariant();
        }

        private static bool IsSuccessStatus(JsonElement status)
        {
            if (status.ValueKind == JsonValueKind.True)
            {
                return true;
            }

            if (status.ValueKind == JsonValueKind.False || status.ValueKind == JsonValueKind.Null || status.ValueKind == JsonValueKind.Undefined)
            {
                return false;
            }

            var value = (status.ToString() ?? string.Empty).Trim().ToLowerInvariant();
            return value == "ok" || value == "success" || value == "valid" || value == "true" || value == "1";
        }

        private static string RequireStr(Dictionary<string, JsonElement> obj, string key)
        {
            if (!obj.TryGetValue(key, out var value) || value.ValueKind == JsonValueKind.Null || value.ValueKind == JsonValueKind.Undefined)
            {
                throw new ArgumentException($"missing_{key}");
            }

            var text = value.ToString() ?? string.Empty;
            if (text.Length == 0)
            {
                throw new ArgumentException($"empty_{key}");
            }

            return text;
        }

        /// <summary>
        /// Reports a failure: records it in <see cref="LastFailure"/>, then calls
        /// <see cref="OnFailure"/>. Exits only with <see cref="ExitOnFailure"/>, exactly where
        /// 2.0.1 exited: no callback, or a callback that throws. Without it a throwing callback
        /// is ignored, and with no callback a failure that ended the session writes one stderr
        /// line (a failed <see cref="Login"/> writes nothing: it returns <c>false</c>).
        /// </summary>
        private void Fail(string reason, Exception? ex, bool sessionEnded = false)
        {
            var code = FailureCode(ex);
            RecordFailure(reason, code, ex);
            var onFailure = OnFailure;
            if (onFailure is not null)
            {
                try
                {
                    onFailure(reason, ex);
                }
                catch
                {
                    if (ExitOnFailure)
                    {
                        ExitFn(1);
                    }
                }
                return;
            }

            if (ExitOnFailure)
            {
                ExitFn(1);
                return;
            }
            if (sessionEnded)
            {
                WarnFn($"AuthForge: session ended ({code})");
            }
        }

        private void RecordFailure(string reason, string code, Exception? ex)
        {
            lock (_lock)
            {
                _lastFailure = new AuthForgeFailure(reason, code, ex);
            }
        }

        private static string FailureCode(Exception? ex)
        {
            return ex is null ? "unknown_error" : NormalizeHeartbeatError(ex).Code;
        }

        private string ExtractServerError(Dictionary<string, JsonElement> responseObj)
        {
            if (responseObj.TryGetValue("error", out var errorElement))
            {
                var error = (errorElement.ToString() ?? string.Empty).Trim().ToLowerInvariant();
                if (_knownServerErrors.Contains(error) || ServerErrorCodeRegex.IsMatch(error))
                {
                    return error;
                }
            }

            if (responseObj.TryGetValue("status", out var statusElement))
            {
                var status = (statusElement.ToString() ?? string.Empty).Trim().ToLowerInvariant();
                if (_knownServerErrors.Contains(status))
                {
                    return status;
                }
            }

            return "unknown_error";
        }

        private const string RateLimitedCode = "rate_limited";
        private const string RateLimitExplanationPrefix = RateLimitedCode + ": ";
        private const string AppSecretRequiredCode = "app_secret_required";

        /// <summary>
        /// The message of an <c>app_secret_required</c> failure: the app requires its app
        /// secret and this client sent none. Final until the client is given the secret or
        /// the app's setting is changed, so the message names both.
        /// </summary>
        internal const string AppSecretRequiredMessage =
            AppSecretRequiredCode + ": this app requires its app secret and the request sent none. Give the client the app "
            + "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

        /// <summary>
        /// The message of a failed response: its error code, for <c>rate_limited</c> the
        /// explanation from <see cref="RateLimitMessage"/>, and for
        /// <c>app_secret_required</c> the code followed by what to change
        /// (<see cref="AppSecretRequiredMessage"/>).
        /// </summary>
        private string ServerErrorMessage(Dictionary<string, JsonElement> responseObj)
        {
            var code = ExtractServerError(responseObj);
            if (code == RateLimitedCode)
            {
                return RateLimitMessage(responseObj);
            }
            return code == AppSecretRequiredCode ? AppSecretRequiredMessage : code;
        }

        /// <summary>
        /// The message of a <c>rate_limited</c> failure. A current server says which limit was
        /// hit (<c>limit</c>, <c>limitPerMinute</c>) and how many seconds its one-minute window
        /// still lasts (<c>retryAfter</c>). That answer is not signed, so it only becomes text:
        /// the SDK takes no decision from it and never waits on <c>retryAfter</c>. None of its
        /// text is copied either: <c>limit</c> selects one of the sentences below, and the two
        /// numbers count only as whole JSON numbers in range. Without usable fields (an older
        /// server) the message is the bare code, as before.
        /// </summary>
        internal static string RateLimitMessage(Dictionary<string, JsonElement> responseObj)
        {
            string? limitPart = null;
            if (responseObj.TryGetValue("limit", out var limit)
                && limit.ValueKind == JsonValueKind.String
                && TryGetWholeNumber(responseObj, "limitPerMinute", 1, 100000, out var perMinute))
            {
                var n = perMinute.ToString(CultureInfo.InvariantCulture);
                limitPart = limit.GetString() switch
                {
                    "license" => $"this license was checked more than {n} times in the last minute",
                    "seat" or "device" => $"this device checked this license more than {n} times in the last minute",
                    "shared_license" => $"this license was checked more than {n} times in the last minute across all its devices",
                    "ip" => $"this IP address sent more than {n} requests in the last minute",
                    _ => null,
                };
            }

            string? retryPart = null;
            if (TryGetWholeNumber(responseObj, "retryAfter", 1, 60, out var seconds))
            {
                retryPart = seconds == 1
                    ? "retry in 1 second"
                    : $"retry in {seconds.ToString(CultureInfo.InvariantCulture)} seconds";
            }

            if (limitPart is null && retryPart is null)
            {
                return RateLimitedCode;
            }
            return RateLimitExplanationPrefix + (limitPart is not null && retryPart is not null
                ? limitPart + "; " + retryPart
                : limitPart ?? retryPart);
        }

        /// <summary>
        /// Reads a JSON number written as a whole number from <paramref name="min"/> to
        /// <paramref name="max"/>. A string, a fraction, <c>true</c> or <c>null</c> does not count.
        /// </summary>
        private static bool TryGetWholeNumber(Dictionary<string, JsonElement> obj, string name, int min, int max, out int value)
        {
            value = 0;
            return obj.TryGetValue(name, out var element)
                && element.ValueKind == JsonValueKind.Number
                && element.TryGetInt32(out value)
                && value >= min
                && value <= max;
        }

        /// <summary>
        /// Stops the background thread and clears all session state. Safe to
        /// call from <see cref="OnFailure"/> (including on the heartbeat thread):
        /// it signals the thread to stop and never waits for it.
        /// </summary>
        public void Logout()
        {
            lock (_lock)
            {
                ClearSessionLocked();
            }
        }

        private void ClearSessionLocked()
        {
            _sessionGeneration++;
            _heartbeatStopSignal?.Set();
            _heartbeatStopSignal = null;
            _heartbeatStarted = false;
            _heartbeatThread = null;
            _licenseKey = null;
            _sessionToken = null;
            _sessionExpiresIn = null;
            _sessionLifetime = 0;
            _receivedWall = 0;
            _receivedMono = 0;
            _lastNonce = null;
            _rawPayloadB64 = null;
            _signature = null;
            _keyId = null;
            _sessionData = null;
            _appVariables = null;
            _licenseVariables = null;
            _authenticated = false;
            _sessionKind = null;
            _offlineLicense = null;
            _offlineExpiresAt = null;
        }

        /// <summary>
        /// Whether the client holds a session that is still valid now: an online session
        /// whose lifetime has not run out (judged on both clocks, see <see cref="AutoRenew"/>),
        /// or an offline license file that has not expired. A pure query: it never ends the
        /// session, sends a request or calls <see cref="OnFailure"/>.
        /// </summary>
        public bool IsAuthenticated()
        {
            lock (_lock)
            {
                switch (_sessionKind)
                {
                    case SessionKind.Online:
                        return _authenticated && !string.IsNullOrEmpty(_sessionToken) && SessionLeftLocked() > 0;
                    case SessionKind.Offline:
                        return _authenticated
                            && _offlineLicense != null
                            && (_offlineExpiresAt is null || WallClock() < _offlineExpiresAt.Value);
                    case null:
                        return false;
                    default:
                        throw new InvalidOperationException($"unhandled session kind: {_sessionKind}");
                }
            }
        }

        /// <summary>
        /// <see cref="SessionKind.Online"/> after <see cref="Login"/>,
        /// <see cref="SessionKind.Offline"/> after <see cref="LoginFromFile"/>,
        /// <c>null</c> when logged out.
        /// </summary>
        public SessionKind? GetSessionKind()
        {
            lock (_lock)
            {
                return _sessionKind;
            }
        }

        public Dictionary<string, object?>? GetSessionData()
        {
            lock (_lock)
            {
                return _sessionData is null ? null : new Dictionary<string, object?>(_sessionData, StringComparer.Ordinal);
            }
        }

        /// <summary>
        /// The end of the license's update window (ISO 8601), or <c>null</c> when the license has
        /// none or the client holds no session. It comes from the latest signed payload: a login,
        /// a renewal, a check-in (so it follows a renewal of the customer's subscription while the
        /// app runs with online check-ins), or the offline file, where it is the value at the time
        /// the file was made. The SDK decides nothing from it: a license whose window has ended
        /// logs in like any other. Compare it with the date of your build.
        /// </summary>
        public string? GetUpdatesUntil()
        {
            lock (_lock)
            {
                return _sessionData is not null && _sessionData.TryGetValue("updatesUntil", out var value)
                    ? UpdatesUntilFrom(value)
                    : null;
            }
        }

        /// <summary>
        /// The current messages of the app's owner, in the dashboard's order; empty when there
        /// are none or the client holds no session. They come from the latest signed payload: a
        /// login, a renewal, a check-in, or the offline file, which holds the ones that were
        /// current when it was made. A message is left out once its
        /// <see cref="AppMessage.EndsAt"/> has passed. All current ones are listed, also those
        /// <see cref="OnMessage"/> has already received.
        /// </summary>
        public IReadOnlyList<AppMessage> GetAppMessages()
        {
            lock (_lock)
            {
                return CurrentMessagesLocked();
            }
        }

        /// <summary>
        /// The oldest version of the app its owner still supports (for example <c>2.1.0</c>), or
        /// <c>null</c> when none is set or the client holds no session.
        /// </summary>
        public string? GetMinAppVersion() => SignedAppVersion("minAppVersion");

        /// <summary>The newest version of the app, as its owner set it, or <c>null</c>.</summary>
        public string? GetLatestAppVersion() => SignedAppVersion("latestAppVersion");

        /// <summary>
        /// Whether this copy of the app (<see cref="AppVersion"/>) is older than
        /// <see cref="GetMinAppVersion"/>. <c>false</c> also when no minimum is set.
        /// <c>null</c> when the SDK cannot tell: the client holds no session, or there is a
        /// minimum but <see cref="AppVersion"/> is not set or is not one to four whole numbers
        /// joined by dots (<c>2.4.1</c> can be compared, <c>2.4.1-beta</c> cannot). The SDK only
        /// reports it: the session goes on, and what to show or block is up to the app.
        /// </summary>
        public bool? IsUpdateRequired() => IsOlderThan("minAppVersion");

        /// <summary>
        /// Whether this copy of the app is older than <see cref="GetLatestAppVersion"/>.
        /// <c>false</c> also when no latest version is set, and <c>null</c> as for
        /// <see cref="IsUpdateRequired"/>.
        /// </summary>
        public bool? IsUpdateAvailable() => IsOlderThan("latestAppVersion");

        private bool? IsOlderThan(string field)
        {
            lock (_lock)
            {
                if (_sessionData is null)
                {
                    return null;
                }
            }
            var signed = VersionNumbers(SignedAppVersion(field));
            if (signed is null)
            {
                return false;
            }
            var own = VersionNumbers(AppVersion?.Trim());
            return own is null ? (bool?)null : CompareVersionNumbers(own, signed) < 0;
        }

        private string? SignedAppVersion(string field)
        {
            lock (_lock)
            {
                object? value = null;
                _sessionData?.TryGetValue(field, out value);
                var version = JsonText(value as JsonElement?);
                return VersionNumbers(version) is null ? null : version;
            }
        }

        /// <summary>
        /// An app version as four numbers, or <c>null</c> when it is not one to four whole
        /// numbers of at most nine digits joined by dots. A missing part counts as 0, so
        /// <c>2.4</c> equals <c>2.4.0</c>.
        /// </summary>
        internal static int[]? VersionNumbers(string? version)
        {
            if (version is null || !AppVersionRegex.IsMatch(version))
            {
                return null;
            }
            var numbers = new int[4];
            var parts = version.Split('.');
            for (var i = 0; i < parts.Length; i++)
            {
                numbers[i] = int.Parse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture);
            }
            return numbers;
        }

        internal static int CompareVersionNumbers(int[] left, int[] right)
        {
            for (var i = 0; i < left.Length; i++)
            {
                if (left[i] != right[i])
                {
                    return left[i] < right[i] ? -1 : 1;
                }
            }
            return 0;
        }

        private static readonly Regex AppVersionRegex =
            new Regex(@"^[0-9]{1,9}(\.[0-9]{1,9}){0,3}\z", RegexOptions.CultureInvariant);

        /// <summary>
        /// A non-empty JSON string, or <c>null</c>. Text with half a surrogate pair is not
        /// text: <see cref="JsonElement.GetString"/> throws for it.
        /// </summary>
        private static string? JsonText(JsonElement? element)
        {
            try
            {
                var text = element?.ValueKind == JsonValueKind.String ? element.Value.GetString() : null;
                return string.IsNullOrEmpty(text) ? null : text;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }

        private static string? JsonText(JsonElement parent, string field) =>
            parent.TryGetProperty(field, out var value) ? JsonText(value) : null;

        /// <summary>The messages of the latest signed payload that have not ended.</summary>
        private List<AppMessage> CurrentMessagesLocked()
        {
            var current = new List<AppMessage>();
            if (_sessionData is null
                || !_sessionData.TryGetValue("appMessages", out var value)
                || !(value is JsonElement list)
                || list.ValueKind != JsonValueKind.Array)
            {
                return current;
            }
            var now = ServerNowLocked();
            foreach (var entry in list.EnumerateArray())
            {
                if (entry.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                var id = JsonText(entry, "id");
                var title = JsonText(entry, "title");
                var endsAt = JsonText(entry, "endsAt");
                if (id is null || title is null || (TryParseIsoSeconds(endsAt, out var ends) && now >= ends))
                {
                    continue;
                }
                var link = JsonText(entry, "link");
                current.Add(new AppMessage
                {
                    Id = id,
                    Title = title,
                    Body = JsonText(entry, "body") ?? string.Empty,
                    Severity = JsonText(entry, "severity") ?? "info",
                    Link = link != null && link.StartsWith("https://", StringComparison.Ordinal) ? link : null,
                    ShowOnce = entry.TryGetProperty("showOnce", out var once) && once.ValueKind == JsonValueKind.True,
                    EndsAt = endsAt,
                });
            }
            return current;
        }

        /// <summary>
        /// The time to judge a message's end by, in Unix seconds. For an online session it is
        /// the signed time of the latest answer plus the time since it arrived, so a local clock
        /// that is wrong does not matter. An offline file has only the local clock, as its own
        /// expiry has.
        /// </summary>
        private double ServerNowLocked()
        {
            if (_sessionKind == SessionKind.Online
                && _sessionData != null
                && _sessionData.TryGetValue("timestamp", out var value)
                && value is JsonElement timestamp)
            {
                var elapsed = _sessionLifetime - SessionLeftLocked();
                if (timestamp.ValueKind == JsonValueKind.Number && timestamp.TryGetDouble(out var unixSeconds))
                {
                    return unixSeconds + elapsed;
                }
                if (TryParseIsoSeconds(JsonText(timestamp), out var isoSeconds))
                {
                    return isoSeconds + elapsed;
                }
            }
            return WallClock();
        }

        /// <summary>
        /// Hands each message this client has not delivered yet to <see cref="OnMessage"/>.
        /// Runs after a login, a renewal, a check-in or an offline file was accepted, with no
        /// lock held. A message is delivered once per client, by its id, so an edited one is not
        /// delivered again. A show-once message is also skipped when the state file has its id,
        /// and its id is written there once the callback has returned: one whose callback threw
        /// comes again at the next start.
        /// </summary>
        private void DeliverMessages()
        {
            var onMessage = OnMessage;
            if (onMessage is null)
            {
                return;
            }
            List<AppMessage> pending;
            lock (_lock)
            {
                pending = CurrentMessagesLocked().Where(message => _deliveredMessageIds.Add(message.Id)).ToList();
            }
            foreach (var message in pending)
            {
                var id = message.Id;
                var statePath = message.ShowOnce ? MessageStatePath ?? DefaultMessageStatePath(AppId, Os, EnvironmentFn) : null;
                if (!string.IsNullOrEmpty(statePath))
                {
                    try
                    {
                        if (TryMessageState(() => ReadMessageState(statePath!)).Contains(id))
                        {
                            continue;
                        }
                    }
                    catch (Exception ex)
                    {
                        WarnMessageState(statePath!, ex);
                        statePath = null;
                    }
                }
                try
                {
                    onMessage(message);
                }
                catch (Exception ex)
                {
                    WarnQuietly($"AuthForge: OnMessage threw {ex.GetType().Name}: {ex.Message}");
                    continue;
                }
                if (!string.IsNullOrEmpty(statePath))
                {
                    try
                    {
                        TryMessageState(() =>
                        {
                            RecordShownMessage(statePath!, id);
                            return true;
                        });
                    }
                    catch (Exception ex)
                    {
                        WarnMessageState(statePath!, ex);
                    }
                }
            }
        }

        /// <summary>
        /// Reads or writes the state file. Windows refuses access to a file that another copy of
        /// the app is replacing, so a failure is tried again for a tenth of a second; no longer
        /// once the file was reported unusable.
        /// </summary>
        internal T TryMessageState<T>(Func<T> action)
        {
            for (var left = _messageStateWarned ? 0 : 4; left > 0; left--)
            {
                try
                {
                    return action();
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    Thread.Sleep(25);
                }
            }
            return action();
        }

        /// <summary>Says once that show-once messages cannot be remembered.</summary>
        private void WarnMessageState(string path, Exception error)
        {
            lock (_lock)
            {
                if (_messageStateWarned)
                {
                    return;
                }
                _messageStateWarned = true;
            }
            WarnQuietly(
                $"AuthForge: cannot use the message state file {path} ({error.Message}); "
                + "show-once messages are shown again at the next start");
        }

        private void WarnQuietly(string message)
        {
            try
            {
                WarnFn(message);
            }
            catch
            {
                // No usable stderr (a GUI process): nothing else to do.
            }
        }

        /// <summary>
        /// The message state file of an app that names none: one per app in the user's own data
        /// folder, the same for every AuthForge SDK. <c>null</c> when there is no such folder (a
        /// service without <c>HOME</c>).
        /// </summary>
        internal static string? DefaultMessageStatePath(string appId, OSPlatform os, Func<string, string?> environment)
        {
            var home = environment("HOME");
            var folder = "AuthForge";
            string? data;
            if (os == OSPlatform.Windows)
            {
                data = environment("LOCALAPPDATA");
            }
            else if (os == OSPlatform.OSX)
            {
                data = string.IsNullOrEmpty(home) ? null : Path.Combine(home!, "Library", "Application Support");
            }
            else
            {
                folder = "authforge";
                data = environment("XDG_STATE_HOME");
                if (string.IsNullOrEmpty(data) && !string.IsNullOrEmpty(home))
                {
                    data = Path.Combine(home!, ".local", "state");
                }
            }
            if (string.IsNullOrEmpty(data) || !Path.IsPathRooted(data))
            {
                return null;
            }
            byte[] hash;
            using (var sha256 = SHA256.Create())
            {
                hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(appId));
            }
            var name = BitConverter.ToString(hash, 0, 16).Replace("-", string.Empty).ToLowerInvariant();
            return Path.Combine(data!, folder, "messages", name + ".json");
        }

        private static OSPlatform Os =>
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? OSPlatform.Windows
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? OSPlatform.OSX
            : OSPlatform.Linux;

        /// <summary>Environment variables; replaced in tests.</summary>
        internal Func<string, string?> EnvironmentFn { get; set; } = Environment.GetEnvironmentVariable;

        /// <summary>How many delivered show-once messages the state file remembers.</summary>
        internal const int MessageStateLimit = 500;

        /// <summary>One writer at a time, for several clients in one process.</summary>
        private static readonly object MessageStateLock = new object();

        /// <summary>
        /// The ids in the message state file; none when there is no file yet. Throws when it
        /// cannot be read or is not a file the SDK wrote, so that another file is never
        /// overwritten.
        /// </summary>
        private static List<string> ReadMessageState(string path)
        {
            string content;
            try
            {
                content = File.ReadAllText(path);
            }
            catch (Exception ex) when (ex is FileNotFoundException || ex is DirectoryNotFoundException)
            {
                return new List<string>();
            }
            if (string.IsNullOrWhiteSpace(content))
            {
                return new List<string>();
            }
            using (var state = JsonDocument.Parse(content))
            {
                if (state.RootElement.ValueKind != JsonValueKind.Object
                    || !state.RootElement.TryGetProperty("shownMessages", out var shown)
                    || shown.ValueKind != JsonValueKind.Array)
                {
                    throw new InvalidDataException("not an AuthForge message state file");
                }
                return shown.EnumerateArray()
                    .Where(entry => entry.ValueKind == JsonValueKind.String)
                    .Select(entry => entry.GetString()!)
                    .ToList();
            }
        }

        /// <summary>
        /// Adds an id to the message state file. It is read again before and after, because
        /// another client or another copy of the app may be writing to it too.
        /// </summary>
        private static void RecordShownMessage(string path, string id)
        {
            lock (MessageStateLock)
            {
                for (var i = 0; i < 3; i++)
                {
                    var shown = ReadMessageState(path);
                    if (shown.Contains(id))
                    {
                        return;
                    }
                    shown.Add(id);
                    shown.RemoveRange(0, Math.Max(0, shown.Count - MessageStateLimit));
                    ReplaceFile(
                        path,
                        JsonSerializer.Serialize(new Dictionary<string, List<string>> { ["shownMessages"] = shown }) + "\n");
                }
            }
        }

        public Dictionary<string, object?>? GetAppVariables()
        {
            lock (_lock)
            {
                return _appVariables is null ? null : new Dictionary<string, object?>(_appVariables, StringComparer.Ordinal);
            }
        }

        public Dictionary<string, object?>? GetLicenseVariables()
        {
            lock (_lock)
            {
                return _licenseVariables is null ? null : new Dictionary<string, object?>(_licenseVariables, StringComparer.Ordinal);
            }
        }

        private static int? ConvertToInt32Nullable(JsonElement element)
        {
            try
            {
                var v = ConvertToInt64(element);
                if (v > int.MaxValue || v < int.MinValue)
                {
                    return null;
                }
                return (int)v;
            }
            catch (ArgumentException)
            {
                return null;
            }
            catch (OverflowException)
            {
                return null;
            }
            catch (FormatException)
            {
                return null;
            }
        }

        private static long ConvertToInt64(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out var int64Value))
            {
                return int64Value;
            }

            var text = element.ToString();
            if (text is null)
            {
                throw new ArgumentException("invalid_integer_value");
            }

            return long.Parse(text, NumberStyles.Integer, CultureInfo.InvariantCulture);
        }

        private static string ToHexLower(byte[] bytes)
        {
            return ToHexStringCompat(bytes).ToLowerInvariant();
        }

        private static string ToHexStringCompat(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", string.Empty);
        }

        private static Dictionary<string, object?>? ConvertJsonElementObject(JsonElement element)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            return JsonSerializer.Deserialize<Dictionary<string, object?>>(element.GetRawText());
        }

        private static Dictionary<string, object?> ConvertToObjectMap(Dictionary<string, JsonElement> source)
        {
            var result = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var entry in source)
            {
                result[entry.Key] = JsonSerializer.Deserialize<object?>(entry.Value.GetRawText());
            }
            return result;
        }
    }

    /// <summary>
    /// A message the app's owner wrote in the AuthForge dashboard, as the server signed it.
    /// <see cref="Title"/> and <see cref="Body"/> are plain text, whatever they look like: show
    /// them as text and never render them as HTML or Markdown.
    /// </summary>
    public sealed class AppMessage
    {
        public string Id { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        /// <summary>May be empty, and may contain line breaks (<c>\n</c>).</summary>
        public string Body { get; set; } = string.Empty;
        /// <summary><c>info</c>, <c>warning</c> or <c>critical</c>.</summary>
        public string Severity { get; set; } = "info";
        /// <summary>An <c>https://</c> address, or <c>null</c>.</summary>
        public string? Link { get; set; }
        /// <summary>The owner wants it shown once on each machine; see <see cref="AuthForgeClient.MessageStatePath"/>.</summary>
        public bool ShowOnce { get; set; }
        /// <summary>When it stops being current (ISO 8601), or <c>null</c>.</summary>
        public string? EndsAt { get; set; }
    }

    public sealed class ValidateLicenseResult
    {
        public bool Valid { get; set; }
        /// <summary>
        /// The code when <see cref="Valid"/> is <c>false</c>: the server's (<c>revoked</c>, ...) or the
        /// SDK's (<c>network_error</c>, <c>timeout</c>, <c>nonce_mismatch</c>, ...), never a sentence.
        /// </summary>
        public string? ErrorCode { get; set; }
        /// <summary>
        /// The exception behind <see cref="ErrorCode"/>. Its message can say more than the code, for
        /// example what the connection reported after a network failure (<c>url_error: ...</c>).
        /// For <c>kill_switch</c> it is an <see cref="AuthForgeException"/> whose
        /// <see cref="AuthForgeException.KillSwitchMessage"/> is the text you wrote in the dashboard.
        /// </summary>
        public Exception? Error { get; set; }
        public string? SessionToken { get; set; }
        public long? ExpiresIn { get; set; }
        public Dictionary<string, object?>? SessionData { get; set; }
        public Dictionary<string, object?>? AppVariables { get; set; }
        public Dictionary<string, object?>? LicenseVariables { get; set; }
        public string? KeyId { get; set; }
        /// <summary>ISO 8601 session expiry when the server includes <c>sessionExpiresAt</c>.</summary>
        public string? SessionExpiresAt { get; set; }
        /// <summary>True when the signed payload included <c>licenseExpiresAt</c> (lifetime keys use JSON null).</summary>
        public bool LicenseExpirationPresent { get; set; }
        /// <summary>License expiry when <see cref="LicenseExpirationPresent"/>; null for lifetime keys.</summary>
        public string? LicenseExpiresAt { get; set; }
        /// <summary>
        /// ISO 8601 end of the license's update window; <c>null</c> when the license has none.
        /// Compare it with your build's date to decide whether this customer is entitled to the
        /// version. The SDK decides nothing from it.
        /// </summary>
        public string? UpdatesUntil { get; set; }
        public int? MaxHwidSlots { get; set; }
        public int? HwidCount { get; set; }
        /// <summary>Optional dashboard label from the signed payload.</summary>
        public string? LicenseLabel { get; set; }
    }
}
