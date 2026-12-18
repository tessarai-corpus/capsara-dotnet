using System;
using System.Net.Http;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Per-request settings carried through the handler pipeline.</summary>
    internal static class RequestOptions
    {
        private const string RefreshedKey = "Capsara.Refreshed";
        private const string AttemptTimeoutKey = "Capsara.AttemptTimeout";
        private const string IdleTimeoutKey = "Capsara.IdleTimeout";
        private const string MaxBodyLengthKey = "Capsara.MaxBodyLength";
        private const string WaitHintKey = "Capsara.WaitHint";
        private const string ResendableKey = "Capsara.Resendable";
        private const string RefreshKey = "Capsara.Refresh";

#if NET6_0_OR_GREATER
        private static readonly HttpRequestOptionsKey<bool> ResendableOption = new(ResendableKey);

        /// <summary>
        /// Whether the request may be sent again after the server may have processed it. The token refresh and the
        /// audit entry are marked: their Idempotency-Key makes the server answer a resend with the first outcome.
        /// </summary>
        public static bool IsResendable(HttpRequestMessage request) =>
            request.Options.TryGetValue(ResendableOption, out var resendable) && resendable;

        /// <summary>Marks the request as safe to send again after its answer was lost.</summary>
        public static void MarkResendable(HttpRequestMessage request) => request.Options.Set(ResendableOption, true);

        private static readonly HttpRequestOptionsKey<bool> RefreshOption = new(RefreshKey);

        /// <summary>Whether the request is a token refresh, whose resends all start within a minute of its first attempt.</summary>
        public static bool IsRefresh(HttpRequestMessage request) =>
            request.Options.TryGetValue(RefreshOption, out var refresh) && refresh;

        /// <summary>Marks the request as a token refresh.</summary>
        public static void MarkRefresh(HttpRequestMessage request) => request.Options.Set(RefreshOption, true);

        private static readonly HttpRequestOptionsKey<bool> RefreshedOption = new(RefreshedKey);
        private static readonly HttpRequestOptionsKey<TimeSpan> AttemptTimeoutOption = new(AttemptTimeoutKey);

        public static bool WasRefreshed(HttpRequestMessage request) =>
            request.Options.TryGetValue(RefreshedOption, out var refreshed) && refreshed;

        public static void MarkRefreshed(HttpRequestMessage request) => request.Options.Set(RefreshedOption, true);

        public static TimeSpan? GetAttemptTimeout(HttpRequestMessage request) =>
            request.Options.TryGetValue(AttemptTimeoutOption, out var timeout) ? timeout : (TimeSpan?)null;

        public static void SetAttemptTimeout(HttpRequestMessage request, TimeSpan timeout) =>
            request.Options.Set(AttemptTimeoutOption, timeout);

        public static TimeSpan? GetIdleTimeout(HttpRequestMessage request) =>
            request.Options.TryGetValue(IdleTimeoutOption, out var timeout) ? timeout : (TimeSpan?)null;

        public static void SetIdleTimeout(HttpRequestMessage request, TimeSpan timeout) =>
            request.Options.Set(IdleTimeoutOption, timeout);

        private static readonly HttpRequestOptionsKey<TimeSpan> IdleTimeoutOption = new(IdleTimeoutKey);

        public static long? GetMaxBodyLength(HttpRequestMessage request) =>
            request.Options.TryGetValue(MaxBodyLengthOption, out var length) ? length : (long?)null;

        /// <summary>The largest successful response body accepted for this request, in bytes.</summary>
        public static void SetMaxBodyLength(HttpRequestMessage request, long length) =>
            request.Options.Set(MaxBodyLengthOption, length);

        private static readonly HttpRequestOptionsKey<long> MaxBodyLengthOption = new(MaxBodyLengthKey);

        private static readonly HttpRequestOptionsKey<double> WaitHintOption = new(WaitHintKey);

        /// <summary>The wait, in seconds, the last 429 or 503 answer to this request asked for; null when it asked for none.</summary>
        public static double? GetWaitHint(HttpRequestMessage request) =>
            request.Options.TryGetValue(WaitHintOption, out var seconds) && !double.IsNaN(seconds) ? seconds : (double?)null;

        /// <summary>Records the wait the last 429 or 503 answer asked for, or that it asked for none.</summary>
        public static void SetWaitHint(HttpRequestMessage request, double? seconds) =>
            request.Options.Set(WaitHintOption, seconds ?? double.NaN);
#else
        /// <summary>
        /// Whether the request may be sent again after the server may have processed it. The token refresh and the
        /// audit entry are marked: their Idempotency-Key makes the server answer a resend with the first outcome.
        /// </summary>
        public static bool IsResendable(HttpRequestMessage request) =>
            request.Properties.TryGetValue(ResendableKey, out var resendable) && resendable is bool flag && flag;

        /// <summary>Marks the request as safe to send again after its answer was lost.</summary>
        public static void MarkResendable(HttpRequestMessage request) => request.Properties[ResendableKey] = true;

        /// <summary>Whether the request is a token refresh, whose resends all start within a minute of its first attempt.</summary>
        public static bool IsRefresh(HttpRequestMessage request) =>
            request.Properties.TryGetValue(RefreshKey, out var refresh) && refresh is bool flag && flag;

        /// <summary>Marks the request as a token refresh.</summary>
        public static void MarkRefresh(HttpRequestMessage request) => request.Properties[RefreshKey] = true;

        public static bool WasRefreshed(HttpRequestMessage request) =>
            request.Properties.TryGetValue(RefreshedKey, out var refreshed) && refreshed is bool flag && flag;

        public static void MarkRefreshed(HttpRequestMessage request) => request.Properties[RefreshedKey] = true;

        public static TimeSpan? GetAttemptTimeout(HttpRequestMessage request) =>
            request.Properties.TryGetValue(AttemptTimeoutKey, out var timeout) && timeout is TimeSpan value ? value : (TimeSpan?)null;

        public static void SetAttemptTimeout(HttpRequestMessage request, TimeSpan timeout) =>
            request.Properties[AttemptTimeoutKey] = timeout;

        public static TimeSpan? GetIdleTimeout(HttpRequestMessage request) =>
            request.Properties.TryGetValue(IdleTimeoutKey, out var timeout) && timeout is TimeSpan value ? value : (TimeSpan?)null;

        public static void SetIdleTimeout(HttpRequestMessage request, TimeSpan timeout) =>
            request.Properties[IdleTimeoutKey] = timeout;

        public static long? GetMaxBodyLength(HttpRequestMessage request) =>
            request.Properties.TryGetValue(MaxBodyLengthKey, out var length) && length is long value ? value : (long?)null;

        /// <summary>The largest successful response body accepted for this request, in bytes.</summary>
        public static void SetMaxBodyLength(HttpRequestMessage request, long length) =>
            request.Properties[MaxBodyLengthKey] = length;

        /// <summary>The wait, in seconds, the last 429 or 503 answer to this request asked for; null when it asked for none.</summary>
        public static double? GetWaitHint(HttpRequestMessage request) =>
            request.Properties.TryGetValue(WaitHintKey, out var seconds) && seconds is double value ? value : (double?)null;

        /// <summary>Records the wait the last 429 or 503 answer asked for, or that it asked for none.</summary>
        public static void SetWaitHint(HttpRequestMessage request, double? seconds)
        {
            if (seconds.HasValue)
            {
                request.Properties[WaitHintKey] = seconds.Value;
            }
            else
            {
                request.Properties.Remove(WaitHintKey);
            }
        }
#endif
    }
}
