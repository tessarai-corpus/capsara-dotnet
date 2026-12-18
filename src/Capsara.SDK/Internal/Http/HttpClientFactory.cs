using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Creates configured HttpClient instances with shared connection pooling.</summary>
    internal static class HttpClientFactory
    {
        /// <summary>The largest API response body accepted, in bytes, for success and error responses alike.</summary>
        internal const long ApiMaxBodyLength = 4194304;

        /// <summary>
        /// How long a connection may sit unused in the pool before the SDK closes it, the same in every SDK. The
        /// API server closes a connection after 72 seconds without a request; closing ours well before that means
        /// no request is written to a connection the server is about to close.
        /// </summary>
        internal static readonly TimeSpan IdleConnectionTimeout = TimeSpan.FromSeconds(60);

        // One connection pool for each connect timeout and proxy setting in use: both are settings of the
        // pool, so clients share a pool only when they connect under the same ones
        private static readonly ConcurrentDictionary<(TimeSpan, string), Lazy<HttpMessageHandler>> SharedHandlers = new();

        /// <summary>
        /// The shared connection pool whose connections are made under the given connect timeout, through the
        /// proxies the environment names when the pool is asked for.
        /// </summary>
        internal static HttpMessageHandler SharedHandlerFor(TimeSpan connectTimeout) =>
            SharedHandlerFor(connectTimeout, ProxySettings.FromEnvironment());

        /// <summary>The shared connection pool for the given connect timeout and proxy settings.</summary>
        internal static HttpMessageHandler SharedHandlerFor(TimeSpan connectTimeout, ProxySettings proxy)
        {
            return SharedHandlers
                .GetOrAdd((connectTimeout, proxy.Key), _ => new Lazy<HttpMessageHandler>(() => CreateSharedHandler(connectTimeout, proxy)))
                .Value;
        }

        /// <summary>
        /// A connection pool. No redirect is ever followed: a 3xx is an answer like any other. The only
        /// proxies are those of <paramref name="proxy"/>, never the system's.
        /// </summary>
        internal static HttpMessageHandler CreateSharedHandler(TimeSpan connectTimeout, ProxySettings proxy)
        {
#if NET6_0_OR_GREATER
            return new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = proxy.UsesProxy,
                Proxy = proxy.UsesProxy ? new EnvironmentProxy(proxy) : null,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                PooledConnectionLifetime = TimeSpan.FromMinutes(15),
                PooledConnectionIdleTimeout = IdleConnectionTimeout,
                MaxConnectionsPerServer = 10,
                EnableMultipleHttp2Connections = true,
                // An answer the server sends before it has read a whole upload is read even when it closes the
                // connection after it
                PlaintextStreamFilter = EarlyAnswerStream.Wrap,
                KeepAlivePingPolicy = HttpKeepAlivePingPolicy.WithActiveRequests,
                KeepAlivePingDelay = TimeSpan.FromSeconds(30),
                KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
                // The handler takes no timeout past int.MaxValue milliseconds; one that long is no limit
                ConnectTimeout = connectTimeout.TotalMilliseconds > int.MaxValue
                    ? System.Threading.Timeout.InfiniteTimeSpan
                    : connectTimeout,
            };
#else
            // This HTTP stack has no connect timeout of its own: the guard bounds the connection of a request
            // with a body, and the request's own timeout covers the rest. The guard also keeps the limit of
            // connections to one server, so this stack never queues a request under the guard's timer.
            var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseProxy = proxy.UsesProxy,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                MaxConnectionsPerServer = int.MaxValue,
            };
            if (proxy.UsesProxy)
            {
                handler.Proxy = new EnvironmentProxy(proxy);
            }

            return new ConnectGuardHandler(handler, connectTimeout, handler.Proxy);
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
            HttpMessageHandler handler = transport ?? SharedHandlerFor(timeout.ConnectTimeout);

            if (getToken != null)
            {
                handler = new AuthHandler(handler, getToken, refresher);
            }

            handler = new RetryHandler(handler, retry, timeout.ApiTimeout, ApiMaxBodyLength);

            var client = new HttpClient(handler, disposeHandler: false)
            {
                BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/"),
                Timeout = System.Threading.Timeout.InfiniteTimeSpan
            };
            SpeakHttp11(client);

            // The SDK's own check (printable ASCII, SdkVersion.RequireValidUserAgent) is the one rule for
            // the User-Agent; HttpClient's product-token parser would refuse valid suffixes such as
            // "My App (beta) v2; x=1", so the header is added without its validation.
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", SdkVersion.BuildUserAgent(userAgent));
            client.DefaultRequestHeaders.Add("X-SDK-Version", SdkVersion.Version);
            client.DefaultRequestHeaders.TryAddWithoutValidation("Accept", "application/json");

            return client;
        }

        /// <summary>
        /// For blob storage downloads: no auth (SAS URLs), same retry policy as the API, per-attempt download
        /// timeout, and the SDK's own User-Agent, as on every request of every SDK.
        /// </summary>
        public static HttpClient CreateForBlob(
            HttpTimeoutConfig? timeoutConfig = null,
            HttpMessageHandler? transport = null,
            RetryConfig? retryConfig = null,
            string? userAgent = null)
        {
            var timeout = timeoutConfig ?? HttpTimeoutConfig.Default;
            var handler = new RetryHandler(transport ?? SharedHandlerFor(timeout.ConnectTimeout), retryConfig ?? RetryConfig.Default, timeout.DownloadTimeout);

            var client = new HttpClient(handler, disposeHandler: false)
            {
                Timeout = System.Threading.Timeout.InfiniteTimeSpan
            };
            SpeakHttp11(client);
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", SdkVersion.BuildUserAgent(userAgent));
            return client;
        }

        /// <summary>
        /// Every SDK speaks HTTP/1.1 only, to the API and to blob storage. The .NET Framework stack has no
        /// other version to choose.
        /// </summary>
        private static void SpeakHttp11(HttpClient client)
        {
#if NET5_0_OR_GREATER
            client.DefaultRequestVersion = HttpVersion.Version11;
            client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
#endif
        }
    }
}
