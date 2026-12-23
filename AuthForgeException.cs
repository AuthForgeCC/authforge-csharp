using System;

namespace AuthForge
{
    /// <summary>
    /// A failure with a machine-readable <see cref="Code"/>: the server's error
    /// code (<c>revoked</c>, <c>hwid_mismatch</c>, ...) or an SDK code
    /// (<c>network_error</c>, <c>timeout</c>, <c>http_error_502</c>,
    /// <c>unexpected_response</c>, ...). For server errors <see cref="Exception.Message"/>
    /// equals <see cref="Code"/>; network failures keep the <c>url_error: ...</c> message.
    /// A <c>rate_limited</c> failure keeps that <see cref="Code"/>, and its message adds what
    /// the server said about the limit: <c>rate_limited: this license was checked more than
    /// 20 times in the last minute; retry in 37 seconds</c>.
    /// An <c>app_secret_required</c> failure (the app requires its app secret and the client
    /// sent none; definitive) keeps that <see cref="Code"/>, and its message adds what to
    /// change: pass <c>appSecret</c>, or stop requiring it in the dashboard under the app's
    /// Settings, General, "App secret requirement".
    /// A <c>kill_switch</c> failure (the app's kill switch is on; definitive) keeps that
    /// <see cref="Code"/>; when you wrote a message in the dashboard, the exception's message is
    /// <c>kill_switch: </c> followed by that text, and <see cref="KillSwitchMessage"/> holds the
    /// text alone. <c>kill_switch</c> and <c>signed_out</c> ("sign out everywhere"; definitive)
    /// are reported only from a refusal the server signed for the request it answers.
    /// A <c>hwid_override_required</c> failure (definitive) comes from the SDK alone, before any
    /// request: the machine has no usable device ID (see <see cref="AuthForgeClient.HwidSource"/>)
    /// and the client was given no <c>hwidOverride</c>; its message says why.
    /// </summary>
    public sealed class AuthForgeException : Exception
    {
        public AuthForgeException(string code, string? message = null, Exception? innerException = null)
            : base(message ?? code, innerException)
        {
            Code = code ?? throw new ArgumentNullException(nameof(code));
        }

        /// <summary>
        /// The failure of a signed refusal that carries a text for the user: the message is
        /// the code, a colon and the text, and <see cref="KillSwitchMessage"/> is the text.
        /// </summary>
        internal static AuthForgeException WithKillSwitchMessage(string code, string text)
        {
            return new AuthForgeException(code, code + ": " + text) { KillSwitchMessage = text };
        }

        public string Code { get; }

        /// <summary>
        /// The text you wrote for the kill switch in the dashboard, when <see cref="Code"/> is
        /// <c>kill_switch</c> and you wrote one; <c>null</c> when you wrote none, and for every
        /// other code. It is part of a refusal the server signed, so it is your text unchanged:
        /// one line of plain text of up to 200 characters. Show it as text; never render it as
        /// HTML or Markdown. <see cref="Exception.Message"/> holds it too, after <c>kill_switch: </c>.
        /// </summary>
        public string? KillSwitchMessage { get; private set; }

        /// <summary>True when AuthForge gave no verdict on the session, so a later check-in can succeed.</summary>
        public bool IsTransient => AuthForgeClient.IsTransientError(Code);

        /// <summary>True when AuthForge definitively rejected the session or license.</summary>
        public bool IsFatal => !IsTransient;
    }

    /// <summary>
    /// The last failure the client reported (<see cref="AuthForgeClient.LastFailure"/>):
    /// the same <see cref="Reason"/> and exception <c>onFailure</c> receives, plus the
    /// machine-readable <see cref="Code"/>. Recorded whether or not <c>onFailure</c> is set,
    /// so a caller without a callback can still tell why <see cref="AuthForgeClient.Login"/>
    /// returned <c>false</c>.
    /// </summary>
    public sealed class AuthForgeFailure
    {
        internal AuthForgeFailure(string reason, string code, Exception? exception)
        {
            Reason = reason;
            Code = code;
            Exception = exception;
        }

        /// <summary><c>login_failed</c>, <c>heartbeat_failed</c> or <c>offline_login_failed</c>.</summary>
        public string Reason { get; }

        /// <summary>
        /// The server's error code (<c>invalid_key</c>, <c>revoked</c>, <c>hwid_mismatch</c>,
        /// <c>kill_switch</c>, <c>signed_out</c>, ...)
        /// or an SDK code (<c>network_error</c>, <c>timeout</c>, <c>session_expired</c>,
        /// <c>signature_mismatch</c>, ...). For <c>offline_login_failed</c> it is the offline
        /// file error (<c>bad_signature</c>, <c>expired</c>, ...) or <c>read_error</c>.
        /// </summary>
        public string Code { get; }

        /// <summary>
        /// The exception passed to <c>onFailure</c>, when there was one. For <c>kill_switch</c>
        /// it is an <see cref="AuthForgeException"/> whose
        /// <see cref="AuthForgeException.KillSwitchMessage"/> is the text you wrote.
        /// </summary>
        public Exception? Exception { get; }

        public override string ToString() => $"{Reason}: {Code}";
    }
}
