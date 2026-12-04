using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
#if NETFRAMEWORK
using Thread = System.Threading.Thread;
#endif

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Retries 429, 503, dropped connections and non-POST attempt timeouts with backoff.</summary>
    internal sealed class RetryHandler : DelegatingHandler
    {
        /// <summary>Longest server-suggested wait the SDK honours.</summary>
        internal static readonly TimeSpan MaxServerDelay = TimeSpan.FromSeconds(30);

        private readonly RetryConfig _config;
        private readonly SdkLogger _logger;
        private readonly TimeSpan? _attemptTimeout;
#if NET6_0_OR_GREATER
        private static Random RandomInstance => Random.Shared;
#else
        [ThreadStatic]
        private static Random? _threadLocalRandom;
        private static Random RandomInstance => _threadLocalRandom ??= new Random(Environment.TickCount ^ Thread.CurrentThread.ManagedThreadId);
#endif

        public RetryHandler(RetryConfig? config = null)
            : base()
        {
            _config = config ?? RetryConfig.Default;
            _logger = SdkLogger.Create(_config.Logger);
        }

        public RetryHandler(HttpMessageHandler innerHandler, RetryConfig? config = null, TimeSpan? attemptTimeout = null)
            : base(innerHandler)
        {
            _config = config ?? RetryConfig.Default;
            _logger = SdkLogger.Create(_config.Logger);
            _attemptTimeout = Normalize(attemptTimeout);
        }

        private static TimeSpan? Normalize(TimeSpan? timeout) =>
            timeout.HasValue && timeout.Value > TimeSpan.Zero && timeout.Value != Timeout.InfiniteTimeSpan
                ? timeout
                : null;

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int retryCount = 0;
            var idleTimeout = Normalize(RequestOptions.GetIdleTimeout(request));
            var attemptTimeout = idleTimeout ?? Normalize(RequestOptions.GetAttemptTimeout(request)) ?? _attemptTimeout;
            var activity = idleTimeout.HasValue ? request.Content as ActivityContent : null;

            while (true)
            {
                TimeSpan delay;
                using (var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    if (attemptTimeout.HasValue)
                    {
                        attempt.CancelAfter(attemptTimeout.Value);
                    }

                    if (activity != null)
                    {
                        activity.OnActivity = () => ExtendIdle(attempt, idleTimeout!.Value);
                    }

                    try
                    {
                        var response = await base.SendAsync(request, attempt.Token).ConfigureAwait(false);

                        if (!IsRetryableStatus(response.StatusCode) || retryCount >= _config.MaxRetries)
                        {
                            return response;
                        }

                        // A server that no longer accepts this SDK version is never retried
                        if (await Exceptions.CapsaraException.IsSdkUpgradeRequiredAsync(response).ConfigureAwait(false))
                        {
                            return response;
                        }

                        delay = await DelayForResponseAsync(response, retryCount, _config).ConfigureAwait(false);
                        Log(retryCount, ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture), delay);
                        response.Dispose();
                    }
                    catch (Exception ex) when (retryCount < _config.MaxRetries && !cancellationToken.IsCancellationRequested && IsRetryableNetworkError(ex))
                    {
                        delay = Backoff(retryCount, _config);
                        Log(retryCount, "network error", delay);
                    }
                    catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && attempt.IsCancellationRequested)
                    {
                        if (request.Method == HttpMethod.Post || retryCount >= _config.MaxRetries)
                        {
                            throw new TaskCanceledException(
                                $"The request timed out after {attemptTimeout!.Value.TotalSeconds:F0} seconds.",
                                new TimeoutException(ex.Message, ex));
                        }

                        delay = Backoff(retryCount, _config);
                        Log(retryCount, "timeout", delay);
                    }
                    finally
                    {
                        if (activity != null)
                        {
                            activity.OnActivity = null;
                        }
                    }
                }

                retryCount++;
                await (_config.Sleeper ?? Task.Delay)(delay, cancellationToken).ConfigureAwait(false);
            }
        }

        private static void ExtendIdle(CancellationTokenSource attempt, TimeSpan idleTimeout)
        {
            try
            {
                if (!attempt.IsCancellationRequested)
                {
                    attempt.CancelAfter(idleTimeout);
                }
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private void Log(int retryCount, string failure, TimeSpan delay)
        {
            if (_config.EnableLogging)
            {
                _logger.Log(RetryMessage(retryCount + 1, _config.MaxRetries, failure, delay));
            }
        }

        /// <summary>The retry message every SDK emits, word for word.</summary>
        /// <param name="attempt">The retry about to be made, from 1.</param>
        /// <param name="maxRetries">The retry limit.</param>
        /// <param name="failure">The HTTP status, <c>timeout</c> or <c>network error</c>.</param>
        /// <param name="delay">The wait before the retry.</param>
        internal static string RetryMessage(int attempt, int maxRetries, string failure, TimeSpan delay) =>
            string.Format(
                CultureInfo.InvariantCulture,
                "[Capsara SDK] Retry {0}/{1} for {2} - waiting {3:F0}ms",
                attempt,
                maxRetries,
                failure,
                delay.TotalMilliseconds);

        private static readonly SocketError[] RetryableSocketErrors =
        {
            SocketError.ConnectionReset,
            SocketError.ConnectionRefused,
            SocketError.ConnectionAborted,
            SocketError.HostNotFound,
            SocketError.TryAgain,
            SocketError.NetworkUnreachable,
            SocketError.NetworkDown,
            SocketError.HostUnreachable,
            SocketError.Shutdown
        };

        /// <summary>True for a dropped, reset or refused connection or a failed host lookup; false for TLS and other errors.</summary>
        internal static bool IsRetryableNetworkError(Exception ex)
        {
            if (!(ex is HttpRequestException) && !(ex is IOException))
                return false;

            for (Exception? current = ex; current != null; current = current.InnerException)
            {
                if (current is AuthenticationException)
                    return false;

                if (current is SocketException socket)
                    return Array.IndexOf(RetryableSocketErrors, socket.SocketErrorCode) >= 0;

                if (current is IOException && current.InnerException == null)
                    return true;
            }

            return false;
        }

        internal static bool IsRetryableStatus(HttpStatusCode status)
        {
            return status == HttpStatusCode.ServiceUnavailable ||
                   status == (HttpStatusCode)429;
        }

        /// <summary>Wait before retry number retryIndex+1: the server hint capped at MaxDelay and 30s, else backoff.</summary>
        internal static async Task<TimeSpan> DelayForResponseAsync(HttpResponseMessage response, int retryIndex, RetryConfig config)
        {
            var hint = await ServerSuggestedDelayAsync(response).ConfigureAwait(false);
            if (hint.HasValue)
            {
                var cap = config.MaxDelay < MaxServerDelay ? config.MaxDelay : MaxServerDelay;
                return hint.Value > cap ? cap : hint.Value;
            }

            return Backoff(retryIndex, config);
        }

        /// <summary>BaseDelay * 2^retryIndex plus up to 30% jitter, capped at MaxDelay.</summary>
        internal static TimeSpan Backoff(int retryIndex, RetryConfig config)
        {
            var exponentialDelayMs = config.BaseDelay.TotalMilliseconds * Math.Pow(2, retryIndex);
            var jitter = RandomInstance.NextDouble() * 0.3 * exponentialDelayMs;
            var totalDelayMs = Math.Min(exponentialDelayMs + jitter, config.MaxDelay.TotalMilliseconds);
            return TimeSpan.FromMilliseconds(totalDelayMs);
        }

        private static async Task<TimeSpan?> ServerSuggestedDelayAsync(HttpResponseMessage response)
        {
            var body = await BodyRetryAfterAsync(response).ConfigureAwait(false);
            if (body.HasValue)
            {
                return body;
            }

            if (response.Headers.TryGetValues("Retry-After", out var values))
            {
                foreach (var value in values)
                {
                    if (!string.IsNullOrEmpty(value))
                    {
                        return ParseRetryAfterHeader(value);
                    }
                }
            }

            return null;
        }

        /// <summary>Seconds (fractional allowed) or an HTTP-date; a past date means no wait.</summary>
        internal static TimeSpan? ParseRetryAfterHeader(string value)
        {
            var trimmed = value.Trim();
            if (RetryAfterSeconds.IsMatch(trimmed) &&
                double.TryParse(trimmed, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var seconds))
            {
                return TimeSpan.FromTicks((long)(seconds * TimeSpan.TicksPerSecond));
            }

            if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            {
                var delay = date - DateTimeOffset.UtcNow;
                return delay > TimeSpan.Zero ? delay : TimeSpan.Zero;
            }

            return null;
        }

        private static readonly Regex RetryAfterSeconds = new Regex(@"^[0-9]+(\.[0-9]+)?$", RegexOptions.CultureInvariant);

        private static async Task<TimeSpan?> BodyRetryAfterAsync(HttpResponseMessage response)
        {
            if (response.Content == null)
                return null;

            try
            {
                var content = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (string.IsNullOrEmpty(content))
                    return null;

                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("error", out var errorElement) &&
                    errorElement.ValueKind == JsonValueKind.Object &&
                    errorElement.TryGetProperty("retryAfter", out var retryAfterElement) &&
                    retryAfterElement.ValueKind == JsonValueKind.Number &&
                    retryAfterElement.TryGetDouble(out var seconds) &&
                    seconds >= 0)
                {
                    return TimeSpan.FromSeconds(Math.Min(seconds, MaxServerDelay.TotalSeconds));
                }
            }
            catch (JsonException)
            {
            }

            return null;
        }
    }
}
