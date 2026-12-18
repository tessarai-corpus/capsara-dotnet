using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// A request observed by <see cref="StubHttpHandler"/>.
    /// </summary>
    public sealed class RecordedRequest
    {
        public HttpMethod Method { get; set; } = HttpMethod.Get;
        public Uri? Uri { get; set; }
        public string Path => Uri?.AbsolutePath ?? string.Empty;
        public string? BearerToken { get; set; }
        /// <summary>The Authorization header as sent (scheme and parameter), or null when absent.</summary>
        public string? Authorization { get; set; }
        public byte[]? Body { get; set; }
        public string? ContentType { get; set; }
        /// <summary>The User-Agent header as sent (product tokens joined by one space), or null when absent.</summary>
        public string? UserAgent { get; set; }
        /// <summary>The X-SDK-Version header, or null when absent.</summary>
        public string? SdkVersion { get; set; }
        /// <summary>The Accept header as sent, or null when absent.</summary>
        public string? Accept { get; set; }
        /// <summary>The Idempotency-Key header, or null when absent.</summary>
        public string? IdempotencyKey { get; set; }
    }

    /// <summary>
    /// Test transport whose first attempts hang until cancelled, then answer 200.
    /// </summary>
    public sealed class HangingHttpHandler : HttpMessageHandler
    {
        private readonly int _hangingAttempts;
        private int _attempts;

        public HangingHttpHandler(int hangingAttempts)
        {
            _hangingAttempts = hangingAttempts;
        }

        public int Attempts => Volatile.Read(ref _attempts);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _attempts) <= _hangingAttempts)
            {
                await TimeTestHelpers.UntilCancelledAsync(cancellationToken).ConfigureAwait(false);
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        }
    }

    /// <summary>
    /// Test transport that records every request and answers through a delegate.
    /// </summary>
    public sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<RecordedRequest, Task<HttpResponseMessage>> _respond;
        private readonly ConcurrentQueue<RecordedRequest> _requests = new();

        public StubHttpHandler(Func<RecordedRequest, Task<HttpResponseMessage>> respond)
        {
            _respond = respond;
        }

        public StubHttpHandler(Func<RecordedRequest, HttpResponseMessage> respond)
            : this(r => Task.FromResult(respond(r)))
        {
        }

        public IReadOnlyList<RecordedRequest> Requests => _requests.ToList();

        public int Count(string pathPrefix) => _requests.Count(r => r.Path.StartsWith(pathPrefix, StringComparison.Ordinal));

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var recorded = new RecordedRequest
            {
                Method = request.Method,
                Uri = request.RequestUri,
                BearerToken = request.Headers.Authorization?.Scheme == "Bearer" ? request.Headers.Authorization.Parameter : null,
                Authorization = request.Headers.Authorization?.ToString(),
                Body = request.Content == null ? null : await request.Content.ReadAsByteArrayAsync().ConfigureAwait(false),
                ContentType = request.Content?.Headers.ContentType?.ToString(),
                UserAgent = request.Headers.TryGetValues("User-Agent", out var agents) ? string.Join(" ", agents) : null,
                SdkVersion = request.Headers.TryGetValues("X-SDK-Version", out var versions) ? string.Join(",", versions) : null,
                Accept = request.Headers.TryGetValues("Accept", out var accepts) ? string.Join(", ", accepts) : null,
                IdempotencyKey = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? string.Join(",", keys) : null
            };
            _requests.Enqueue(recorded);

            var response = await _respond(recorded).ConfigureAwait(false);
            response.RequestMessage = request;
            return response;
        }

        public static HttpResponseMessage Json(HttpStatusCode status, string json)
        {
            return new HttpResponseMessage(status)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        }

        public static HttpResponseMessage Unauthorized()
        {
            return Json(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"Token expired\"}}");
        }

        public static HttpResponseMessage TokenResponse(string accessToken, string refreshToken)
        {
            return Json(HttpStatusCode.OK, $"{{\"accessToken\":\"{accessToken}\",\"refreshToken\":\"{refreshToken}\",\"expiresIn\":3600}}");
        }
    }
}
