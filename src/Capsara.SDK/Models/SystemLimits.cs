using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Server-enforced limits for file and capsa operations.</summary>
    public sealed class SystemLimits
    {
        /// <summary>Maximum allowed size for a single file, in bytes.</summary>
        [JsonPropertyName("maxFileSize")]
        public long MaxFileSize { get; set; }

        /// <summary>Maximum number of files allowed per capsa.</summary>
        [JsonPropertyName("maxFilesPerCapsa")]
        public int MaxFilesPerCapsa { get; set; }

        /// <summary>Maximum total size of all files in a capsa, in bytes.</summary>
        [JsonPropertyName("maxTotalSize")]
        public long MaxTotalSize { get; set; }

        /// <summary>Maximum bytes in one upload request, which may batch several capsas.</summary>
        [JsonPropertyName("maxRequestSize")]
        public long MaxRequestSize { get; set; }

        /// <summary>Most days in the future a capsa or file may expire.</summary>
        [JsonPropertyName("maxExpirationDays")]
        public double MaxExpirationDays { get; set; }

        /// <summary>Maximum total UTF-8 bytes of the capsa JSON fields in one upload request.</summary>
        [JsonPropertyName("maxRequestFieldBytes")]
        public long MaxRequestFieldBytes { get; set; }

        /// <summary>Maximum number of files in one upload request, across all of its capsas.</summary>
        [JsonPropertyName("maxFilesPerRequest")]
        public int MaxFilesPerRequest { get; set; }

        /// <summary>Maximum number of capsas in one upload request.</summary>
        [JsonPropertyName("maxCapsasPerRequest")]
        public int MaxCapsasPerRequest { get; set; }

        /// <summary>
        /// True when any value here is the SDK's built-in fallback: the limits could not be read, or
        /// the server left a value out. False when every value came from the server.
        /// </summary>
        [JsonPropertyName("fromDefaults")]
        public bool FromDefaults { get; set; }

        /// <summary>
        /// Fallback limits, used when /api/limits cannot be reached.
        /// Matches the server defaults, so the builder refuses the same capsas the
        /// server would when the limits endpoint is unreachable.
        /// </summary>
        public static SystemLimits Default => new()
        {
            MaxFileSize = 50L * 1024 * 1024,          // 50 MB
            MaxFilesPerCapsa = 500,
            MaxTotalSize = 1024L * 1024 * 1024,       // 1 GB per capsa
            MaxRequestSize = 2L * 1024 * 1024 * 1024, // 2 GiB per request, the server's default
            MaxRequestFieldBytes = 64L * 1024 * 1024,
            MaxFilesPerRequest = 500,
            MaxCapsasPerRequest = 500,
            MaxExpirationDays = 3650,
            FromDefaults = true
        };
    }
}
