using System;
using System.Collections.Generic;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Models;

namespace Capsara.SDK
{
    /// <summary>Configuration options for CapsaraClient.</summary>
    /// <remarks>
    /// Every request the client makes, to the API and to blob storage, uses the proxy the environment names,
    /// never the system proxy: HTTPS_PROXY for https URLs and HTTP_PROXY for http URLs (a value without a
    /// scheme is an http proxy). NO_PROXY is a comma-separated list of hosts and domain suffixes reached
    /// directly, with or without a leading dot; "*" sends every request directly. The lower-case names are
    /// read too; when both are set the upper-case one wins. The variables are read when a client is created.
    /// No redirect is ever followed: a 3xx answer fails the call like any other error status.
    /// </remarks>
    public sealed class CapsaraClientOptions
    {
        /// <summary>Pre-existing access token (skips login).</summary>
        public string? AccessToken { get; set; }
        /// <summary>Private key bundles (their text) held before a key rotation, for capsas wrapped to a key bundle since rotated.</summary>
        public IReadOnlyList<string>? PreviousPrivateKeys { get; set; }
        /// <summary>Expected JWT issuer for token validation.</summary>
        public string? ExpectedIssuer { get; set; }
        /// <summary>Expected JWT audience for token validation.</summary>
        public string? ExpectedAudience { get; set; }
        /// <summary>
        /// HTTP timeout configuration. A connect, API, download or upload timeout that is not above zero is
        /// refused at construction with <c>VALIDATION_ERROR</c>.
        /// </summary>
        public HttpTimeoutConfig? Timeout { get; set; }
        /// <summary>
        /// Retry policy configuration. A negative retry count, a base or maximum delay that is not above
        /// zero, or a maximum delay below the base delay is refused at construction with
        /// <c>VALIDATION_ERROR</c>.
        /// </summary>
        public RetryConfig? Retry { get; set; }
        /// <summary>
        /// The largest decompressed file this client accepts, in bytes. A compressed file whose signed
        /// original size is larger fails with DOWNLOAD_FAILED before anything is decompressed.
        /// Default: 1073741824 (1 GiB). Raise it knowingly if your application handles larger files.
        /// </summary>
        public long MaxDecompressedSize { get; set; } = 1_073_741_824;

        /// <summary>Maximum capsas per upload batch (default: 150).</summary>
        public int MaxBatchSize { get; set; } = 150;

        /// <summary>
        /// Appended to the default SDK user agent string,
        /// <c>Capsara-SDK-dotnet/&lt;version&gt; (&lt;framework&gt;; &lt;os&gt;)</c>.
        /// A value with any character outside printable ASCII (0x20-0x7E) is refused at construction
        /// with <c>VALIDATION_ERROR</c>.
        /// </summary>
        public string? UserAgent { get; set; }

        /// <summary>Time-to-live for cached master keys.</summary>
        public TimeSpan? CacheTTL { get; set; }
        /// <summary>
        /// Receives every message the SDK emits: retry attempts (only when logging is enabled), token refresh
        /// failures, JWT issuer/audience mismatches, and the system
        /// limits fallback. Also the retry
        /// logger for every request whose <see cref="RetryConfig.Logger"/> is unset. With no logger, the SDK
        /// writes nothing to stdout or stderr. A logger that throws is ignored; the SDK call carries on.
        /// </summary>
        public Action<string>? Logger { get; set; }

        /// <summary>Innermost HTTP handler for all requests; defaults to the shared connection pool.</summary>
        internal System.Net.Http.HttpMessageHandler? Transport { get; set; }
    }
}
