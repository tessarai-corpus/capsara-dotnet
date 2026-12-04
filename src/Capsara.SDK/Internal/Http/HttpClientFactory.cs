using System;
using System.Net;
using System.Net.Http;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Creates configured HttpClient instances with shared connection pooling.</summary>
    internal static class HttpClientFactory
    {
        private static readonly Lazy<HttpMessageHandler> SharedHandler = new(() => CreateSharedHandler());

        private static HttpMessageHandler CreateSharedHandler()
        {
#if NET6_0_OR_GREATER
            return new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                PooledConnectionLifetime = TimeSpan.FromMinutes(15),
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
                MaxConnectionsPerServer = 10,
                EnableMultipleHttp2Connections = true,
                KeepAlivePingPolicy = HttpKeepAlivePingPolicy.WithActiveRequests,
                KeepAlivePingDelay = TimeSpan.FromSeconds(30),
                KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
                ConnectTimeout = TimeSpan.FromSeconds(30),
            };
#else
            return new HttpClientHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                MaxConnectionsPerServer = 10,
            };
#endif
        }

        public static HttpClient Create(
            string baseUrl,
            Func<string?>? getToken = null,
            HttpTimeoutConfig? timeoutConfig = null,
            RetryConfig? retryConfig = null,
            string? userAgent = null,
            ITokenRefresher? refresher = null,
            HttpMessageHandler? transport = null)
        {
            var timeout = timeoutConfig ?? HttpTimeoutConfig.Default;
            var retry = retryConfig ?? RetryConfig.Default;

            // Handler pipeline: RetryHandler -> AuthHandler -> SharedHandler
            HttpMessageHandler handler = transport ?? SharedHandler.Value;

            if (getToken != null)
            {
                handler = new AuthHandler(handler, getToken, refresher);
            }

            handler = new RetryHandler(handler, retry, timeout.ApiTimeout);

            var client = new HttpClient(handler, disposeHandler: false)
            {
                BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/"),
                Timeout = System.Threading.Timeout.InfiniteTimeSpan
            };

            // The SDK's own check (printable ASCII, SdkVersion.RequireValidUserAgent) is the one rule for
            // the User-Agent; HttpClient's product-token parser would refuse valid suffixes such as
            // "My App (beta) v2; x=1", so the header is added without its validation.
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", SdkVersion.BuildUserAgent(userAgent));
            client.DefaultRequestHeaders.Add("X-SDK-Version", SdkVersion.Version);

            return client;
        }

        /// <summary>For blob storage downloads: no auth (SAS URLs), same retry policy as the API, per-attempt download timeout.</summary>
        public static HttpClient CreateForBlob(
            HttpTimeoutConfig? timeoutConfig = null,
            HttpMessageHandler? transport = null,
            RetryConfig? retryConfig = null)
        {
            var timeout = timeoutConfig ?? HttpTimeoutConfig.Default;
            var handler = new RetryHandler(transport ?? SharedHandler.Value, retryConfig ?? RetryConfig.Default, timeout.DownloadTimeout);

            return new HttpClient(handler, disposeHandler: false)
            {
                Timeout = System.Threading.Timeout.InfiniteTimeSpan
            };
        }
    }
}
