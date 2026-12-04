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

#if NET6_0_OR_GREATER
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
#else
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
#endif
    }
}
