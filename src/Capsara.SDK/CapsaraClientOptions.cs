using System;
using System.Collections.Generic;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Models;

namespace Capsara.SDK
{
    /// <summary>Configuration options for CapsaraClient.</summary>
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
        /// <summary>HTTP timeout configuration.</summary>
        public HttpTimeoutConfig? Timeout { get; set; }
        /// <summary>Retry policy configuration.</summary>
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
        /// A value containing CR or LF is refused at construction with <c>VALIDATION_ERROR</c>.
        /// </summary>
        public string? UserAgent { get; set; }

        /// <summary>Time-to-live for cached master keys.</summary>
        public TimeSpan? CacheTTL { get; set; }
        /// <summary>
        /// Report each retry attempt through the logger (default: false). Applies to every request whose
        /// <see cref="RetryConfig.EnableLogging"/> is off. Warnings reach the logger whatever this is set to.
        /// </summary>
        public bool EnableLogging { get; set; }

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
