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
    /// </summary>
    public sealed class AuthForgeException : Exception
    {
        public AuthForgeException(string code, string? message = null, Exception? innerException = null)
            : base(message ?? code, innerException)
        {
            Code = code ?? throw new ArgumentNullException(nameof(code));
        }

        public string Code { get; }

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
        /// The server's error code (<c>invalid_key</c>, <c>revoked</c>, <c>hwid_mismatch</c>, ...)
        /// or an SDK code (<c>network_error</c>, <c>timeout</c>, <c>session_expired</c>,
        /// <c>signature_mismatch</c>, ...). For <c>offline_login_failed</c> it is the offline
        /// file error (<c>bad_signature</c>, <c>expired</c>, ...) or <c>read_error</c>.
        /// </summary>
        public string Code { get; }

        /// <summary>The exception passed to <c>onFailure</c>, when there was one.</summary>
        public Exception? Exception { get; }

        public override string ToString() => $"{Reason}: {Code}";
    }
}
