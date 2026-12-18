using System;

namespace Capsara.SDK
{
    /// <summary>
    /// HTTP timeout configuration.
    /// SDK timeouts must exceed server timeouts to avoid connection reset errors.
    /// API server: 10 min request, 11 min keepAlive.
    /// </summary>
    public sealed class HttpTimeoutConfig
    {
        /// <summary>Idle timeout for general API requests: the longest wait between pieces of progress (default: 12 minutes).</summary>
        public TimeSpan ApiTimeout { get; set; } = TimeSpan.FromMinutes(12);
        /// <summary>Longest time a send request may go without writing request data or receiving the response (default: 15 minutes).</summary>
        public TimeSpan UploadTimeout { get; set; } = TimeSpan.FromMinutes(15);
        /// <summary>Idle timeout for file download requests: the longest wait between pieces of progress (default: 1 minute).</summary>
        public TimeSpan DownloadTimeout { get; set; } = TimeSpan.FromMinutes(1);
        /// <summary>
        /// Timeout for establishing a connection (default: 30 seconds). Clients with the same connect
        /// timeout share one connection pool. .NET Framework has no separate connect timeout, so there the
        /// request's own timeout covers the connection.
        /// </summary>
        public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>Default timeout configuration.</summary>
        public static HttpTimeoutConfig Default => new HttpTimeoutConfig();
    }
}
