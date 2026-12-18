using System;
using System.Diagnostics;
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
    /// <summary>
    /// Retries 429, 503, requests that never reached the server, and for GET, DELETE, the token refresh and the audit
    /// entry dropped connections and attempt timeouts, with backoff. Each response body is
    /// read inside the attempt, under the attempt's timeout: the timeout is the longest wait for the response
    /// headers and then for each further piece of the body.
    /// </summary>
    internal sealed class RetryHandler : DelegatingHandler
    {
        private readonly RetryConfig _config;
        private readonly SdkLogger _logger;
        private readonly TimeSpan? _attemptTimeout;
        private readonly long? _maxBodyLength;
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

        /// <param name="innerHandler">The handler that sends each attempt.</param>
        /// <param name="config">The retry settings.</param>
        /// <param name="attemptTimeout">The timeout of each attempt, unless the request sets its own.</param>
        /// <param name="maxBodyLength">
        /// The largest response body accepted, in bytes, unless a successful request sets its own limit; null for
        /// none. A longer body is abandoned and fails the request with INVALID_RESPONSE.
        /// </param>
        public RetryHandler(HttpMessageHandler innerHandler, RetryConfig? config = null, TimeSpan? attemptTimeout = null, long? maxBodyLength = null)
            : base(innerHandler)
        {
            _config = config ?? RetryConfig.Default;
            _logger = SdkLogger.Create(_config.Logger);
            _attemptTimeout = Normalize(attemptTimeout);
            _maxBodyLength = maxBodyLength;
        }

        /// <summary>The message of the INVALID_RESPONSE for an API response body over the limit; the same text in every SDK.</summary>
        internal const string ResponseTooLargeMessage = "The server's response is larger than 4194304 bytes.";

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
            var repeatable = IsRepeatable(request);
            var refresh = RequestOptions.IsRefresh(request);
            var started = Stopwatch.StartNew();
#if NET6_0_OR_GREATER
            // The handler resends a request without content on its own, up to three times, when the connection
            // closes before the response. An empty content stops that: each attempt of this policy is one request.
            if (request.Content == null && (request.Method == HttpMethod.Get || request.Method == HttpMethod.Delete))
            {
                request.Content = new ByteArrayContent(Array.Empty<byte>());
            }
#endif

            while (true)
            {
                TimeSpan delay;
                using (var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                using (var watch = attemptTimeout.HasValue ? new IdleWatch(attempt, attemptTimeout.Value) : null)
                {
                    if (activity != null && watch != null)
                    {
                        activity.OnActivity = watch.Touch;
                    }

                    try
                    {
                        var response = await base.SendAsync(request, attempt.Token).ConfigureAwait(false);
                        await ReadBodyAsync(request, response, attempt, watch, _maxBodyLength, cancellationToken).ConfigureAwait(false);

                        var sent = response.RequestMessage ??= request;
                        if (!IsRetryableStatus(response.StatusCode))
                        {
                            RequestOptions.SetWaitHint(sent, null);
                            return response;
                        }

                        // A server that no longer accepts this SDK version is never retried
                        if (await Exceptions.CapsaraException.IsSdkUpgradeRequiredAsync(response).ConfigureAwait(false))
                        {
                            RequestOptions.SetWaitHint(sent, null);
                            return response;
                        }

                        // The wait the answer asks for is kept with it, so that the error it becomes can say so.
                        // A wait longer than the longest the settings allow is never waited out: the answer is final.
                        var hint = await WaitHintAsync(response).ConfigureAwait(false);
                        RequestOptions.SetWaitHint(sent, hint);
                        if (retryCount >= _config.MaxRetries || (hint.HasValue && hint.Value > _config.MaxDelay.TotalSeconds))
                        {
                            return response;
                        }

                        // A block that does not say when it ends would only be blocked again
                        if (await Exceptions.CapsaraException.IsUnendingBlockAsync(response, hint).ConfigureAwait(false))
                        {
                            return response;
                        }

                        delay = DelayFor(hint, retryCount, _config);
                        if (refresh && !RefreshResendInWindow(started.Elapsed, delay))
                        {
                            return response;
                        }

                        Log(retryCount, ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture), delay);
                        response.Dispose();
                    }
                    catch (Exception ex) when (retryCount < _config.MaxRetries && !cancellationToken.IsCancellationRequested && IsRetryableNetworkError(ex, repeatable))
                    {
                        delay = Backoff(retryCount, _config);
                        if (refresh && !RefreshResendInWindow(started.Elapsed, delay))
                        {
                            throw;
                        }

                        Log(retryCount, "network error", delay);
                    }
                    catch (Exception ex) when (!cancellationToken.IsCancellationRequested && !attempt.IsCancellationRequested && IsConnectTimeout(ex))
                    {
                        // A connection not made in time is a timeout: like an attempt timeout, it is retried only
                        // when the request is repeatable
                        delay = Backoff(retryCount, _config);
                        if (!repeatable || retryCount >= _config.MaxRetries
                            || (refresh && !RefreshResendInWindow(started.Elapsed, delay)))
                        {
                            throw;
                        }

                        Log(retryCount, "timeout", delay);
                    }
                    catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && attempt.IsCancellationRequested)
                    {
                        delay = Backoff(retryCount, _config);
                        if (!repeatable || retryCount >= _config.MaxRetries
                            || (refresh && !RefreshResendInWindow(started.Elapsed, delay)))
                        {
                            throw new AttemptTimeoutException(
                                $"The request timed out after {attemptTimeout!.Value.TotalSeconds:F0} seconds.",
                                new TimeoutException(ex.Message, ex));
                        }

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
                await (_config.Sleeper ?? Task.Delay)(Sleepable(delay), cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Reads the response body inside the attempt, so that a body that drops or stalls is retried and
        /// timed like the request itself, and a successful body over the request's limit is abandoned.
        /// </summary>
        private static async Task ReadBodyAsync(
            HttpRequestMessage request,
            HttpResponseMessage response,
            CancellationTokenSource attempt,
            IdleWatch? watch,
            long? handlerMaxLength,
            CancellationToken cancellationToken)
        {
            // A successful response may carry the request's own limit; every other body is read under the
            // handler's, and nothing is set aside for it in advance
            var requestMaxLength = response.IsSuccessStatusCode ? RequestOptions.GetMaxBodyLength(request) : null;
            var maxLength = requestMaxLength ?? handlerMaxLength;
            Action? onChunk = watch != null ? watch.Touch : (Action?)null;
            onChunk?.Invoke();

            // A read that does not watch its token ends when the response is disposed under it
            var abandon = attempt.Token.Register(response.Dispose);
            try
            {
                await BufferedBody.BufferAsync(response, maxLength, onChunk, attempt.Token).ConfigureAwait(false);
            }
            catch (BodyTooLongException) when (requestMaxLength == null)
            {
                response.Dispose();
                throw new Exceptions.CapsaraException(ResponseTooLargeMessage, Exceptions.CapsaraException.InvalidResponseCode, 0);
            }
            catch (Exception ex) when (!(ex is BodyTooLongException) && attempt.IsCancellationRequested)
            {
                response.Dispose();
                throw new OperationCanceledException(
                    "The response body was not read.",
                    ex,
                    cancellationToken.IsCancellationRequested ? cancellationToken : attempt.Token);
            }
            catch
            {
                response.Dispose();
                throw;
            }
            finally
            {
                abandon.Dispose();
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

        // The request never reached the server: no connection was made
        private static readonly SocketError[] UnsentSocketErrors =
        {
            SocketError.ConnectionRefused,
            SocketError.HostNotFound,
            SocketError.TryAgain,
            SocketError.NetworkUnreachable,
            SocketError.NetworkDown,
            SocketError.HostUnreachable,
        };

        // The connection broke after the request may have reached the server
        private static readonly SocketError[] DroppedSocketErrors =
        {
            SocketError.ConnectionReset,
            SocketError.ConnectionAborted,
            SocketError.Shutdown,
        };

        /// <summary>
        /// How long after a refresh's first attempt a resend of it may still start: the server answers a resend
        /// with its key for 60 seconds after the rotation, never earlier than the first attempt.
        /// </summary>
        internal static readonly TimeSpan RefreshRetryWindow = TimeSpan.FromSeconds(60);

        /// <summary>
        /// Whether a refresh resend that waits <paramref name="delay"/> first, <paramref name="elapsed"/> after the
        /// first attempt, still starts within <see cref="RefreshRetryWindow"/> of it.
        /// </summary>
        internal static bool RefreshResendInWindow(TimeSpan elapsed, TimeSpan delay) =>
            elapsed + delay <= RefreshRetryWindow;

        /// <summary>
        /// Whether the request is sent again after the server may have processed it: a GET; a DELETE, whose repeat
        /// answers the first delete's success; and the token refresh and the audit entry, whose resend carries the
        /// same Idempotency-Key and gets the first outcome. Any other POST creates or rotates something, so it is
        /// not repeated.
        /// </summary>
        internal static bool IsRepeatable(HttpRequestMessage request) =>
            IsRepeatableMethod(request.Method) || (request.Method == HttpMethod.Post && RequestOptions.IsResendable(request));

        /// <summary>True for the methods that are repeated whatever the request: GET and DELETE.</summary>
        private static bool IsRepeatableMethod(HttpMethod method) => method == HttpMethod.Get || method == HttpMethod.Delete;

        /// <summary>True for a failure the policy retries on a request of this method.</summary>
        internal static bool IsRetryableNetworkError(Exception ex, HttpMethod method) =>
            IsRetryableNetworkError(ex, IsRepeatableMethod(method));

        /// <summary>
        /// True for a failure the policy retries. A request that never reached the server (a refused connection,
        /// a host that cannot be found or reached) is retried always. One the server may have processed (a reset
        /// or closed connection) is retried only when the request is repeatable. TLS and other errors are never
        /// retried.
        /// </summary>
        internal static bool IsRetryableNetworkError(Exception ex, bool repeatable)
        {
            if (!(ex is HttpRequestException) && !(ex is IOException))
                return false;

            for (Exception? current = ex; current != null; current = current.InnerException)
            {
                if (current is AuthenticationException)
                    return false;

                // .NET Framework reports a broken connection as a WebException with a status and no socket error
                if (current is WebException web && current.InnerException == null)
                {
                    switch (web.Status)
                    {
                        case WebExceptionStatus.ConnectFailure:
                        case WebExceptionStatus.NameResolutionFailure:
                        case WebExceptionStatus.ProxyNameResolutionFailure:
                            return true;
                        case WebExceptionStatus.ConnectionClosed:
                        case WebExceptionStatus.ReceiveFailure:
                        case WebExceptionStatus.SendFailure:
                        case WebExceptionStatus.KeepAliveFailure:
                            return repeatable;
                        default:
                            return false;
                    }
                }

                if (current is SocketException socket)
                {
                    if (Array.IndexOf(UnsentSocketErrors, socket.SocketErrorCode) >= 0)
                        return true;
                    return repeatable && Array.IndexOf(DroppedSocketErrors, socket.SocketErrorCode) >= 0;
                }

                if (current is IOException && current.InnerException == null)
                    return repeatable;
            }

            return false;
        }

        /// <summary>
        /// True for the HTTP stack's connect timeout: a failure caused by a <see cref="TimeoutException"/>, either a
        /// cancellation (the .NET stack) or an <see cref="HttpRequestException"/> (the connect guard of the .NET
        /// Framework stack). The caller rules out the attempt's own timeout and the caller's cancellation.
        /// </summary>
        internal static bool IsConnectTimeout(Exception ex)
        {
            if (ex is AttemptTimeoutException || !(ex is HttpRequestException || ex is OperationCanceledException))
                return false;

            return ex.InnerException is TimeoutException;
        }

        internal static bool IsRetryableStatus(HttpStatusCode status)
        {
            return status == HttpStatusCode.ServiceUnavailable ||
                   status == (HttpStatusCode)429;
        }

        /// <summary>Wait before retry number retryIndex+1: the server's hint, which is within MaxDelay, else backoff.</summary>
        internal static TimeSpan DelayFor(double? hint, int retryIndex, RetryConfig config) =>
            hint.HasValue ? Span(hint.Value * 1000) : Backoff(retryIndex, config);

        // The longest wait Task.Delay takes on .NET Framework; a retry delay configured beyond it waits this long
        private static readonly TimeSpan MaxSleep = TimeSpan.FromMilliseconds(int.MaxValue);

        private static TimeSpan Sleepable(TimeSpan delay) => delay > MaxSleep ? MaxSleep : delay;

        // Milliseconds as a TimeSpan, TimeSpan.MaxValue for any more than it holds, where FromMilliseconds throws
        private static TimeSpan Span(double milliseconds) =>
            milliseconds >= TimeSpan.MaxValue.TotalMilliseconds ? TimeSpan.MaxValue : TimeSpan.FromMilliseconds(milliseconds);

        /// <summary>BaseDelay * 2^retryIndex plus up to 30% jitter, capped at MaxDelay.</summary>
        internal static TimeSpan Backoff(int retryIndex, RetryConfig config)
        {
            var exponentialDelayMs = config.BaseDelay.TotalMilliseconds * Math.Pow(2, retryIndex);
            var jitter = RandomInstance.NextDouble() * 0.3 * exponentialDelayMs;
            var totalDelayMs = Math.Min(exponentialDelayMs + jitter, config.MaxDelay.TotalMilliseconds);
            return Span(totalDelayMs);
        }

        /// <summary>
        /// The wait, in seconds, a 429 or 503 answer asks for: its Retry-After header first, otherwise the
        /// body's error.retryAfter. A negative wait is no wait; a value that is not a number is no hint; a
        /// value too large to hold is an infinite wait. Null when the answer asks for none.
        /// </summary>
        internal static async Task<double?> WaitHintAsync(HttpResponseMessage response)
        {
            if (response.Headers.TryGetValues("Retry-After", out var values))
            {
                foreach (var value in values)
                {
                    var header = ParseRetryAfterHeader(value);
                    if (header.HasValue)
                    {
                        return header;
                    }
                }
            }

            return await BodyRetryAfterAsync(response).ConfigureAwait(false);
        }

        /// <summary>
        /// A Retry-After value in seconds: a number of seconds (fractional allowed) or an HTTP-date. A
        /// negative number or a past date is no wait; a number too large to hold is an infinite wait.
        /// </summary>
        internal static double? ParseRetryAfterHeader(string value)
        {
            var trimmed = value.Trim();
            if (RetryAfterSeconds.IsMatch(trimmed))
            {
                if (trimmed.StartsWith("-", StringComparison.Ordinal))
                {
                    return 0;
                }

                // A run of digits this runtime cannot hold as a number is longer than any wait
                return double.TryParse(trimmed, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var seconds)
                    ? seconds
                    : double.PositiveInfinity;
            }

            if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            {
                var seconds = (date - DateTimeOffset.UtcNow).TotalSeconds;
                return seconds > 0 ? seconds : 0;
            }

            return null;
        }

        private static readonly Regex RetryAfterSeconds = new Regex(@"^-?[0-9]+(\.[0-9]+)?$", RegexOptions.CultureInvariant);

        private static async Task<double?> BodyRetryAfterAsync(HttpResponseMessage response)
        {
            if (response.Content == null)
                return null;

            try
            {
                var content = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
                if (string.IsNullOrEmpty(content))
                    return null;

                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("error", out var errorElement) &&
                    errorElement.ValueKind == JsonValueKind.Object &&
                    errorElement.TryGetProperty("retryAfter", out var retryAfterElement) &&
                    retryAfterElement.ValueKind == JsonValueKind.Number)
                {
                    // A number too large for a double is longer than any wait
                    if (!retryAfterElement.TryGetDouble(out var seconds) || double.IsInfinity(seconds))
                    {
                        return retryAfterElement.GetRawText().StartsWith("-", StringComparison.Ordinal) ? 0 : double.PositiveInfinity;
                    }

                    return seconds > 0 ? seconds : 0;
                }
            }
            catch (JsonException)
            {
            }

            return null;
        }
    }

    /// <summary>
    /// An attempt that sent or received nothing for its timeout. A cancellation of its own type, so that it is
    /// never taken for the HTTP stack's connect timeout, which is also a cancellation caused by a timeout.
    /// </summary>
    internal sealed class AttemptTimeoutException : TaskCanceledException
    {
        public AttemptTimeoutException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
