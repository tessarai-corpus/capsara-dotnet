using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Matches API response.</summary>
    public sealed class EncryptedFile
    {
        /// <summary>Server-assigned unique identifier for the file.</summary>
        [JsonPropertyName("fileId")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string FileId { get; set; } = string.Empty;

        /// <summary>Base64url.</summary>
        [JsonPropertyName("encryptedFilename")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string EncryptedFilename { get; set; } = string.Empty;

        /// <summary>Base64url.</summary>
        [JsonPropertyName("filenameIV")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string FilenameIV { get; set; } = string.Empty;

        /// <summary>Base64url.</summary>
        [JsonPropertyName("filenameAuthTag")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string FilenameAuthTag { get; set; } = string.Empty;

        /// <summary>Base64url.</summary>
        [JsonPropertyName("iv")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string IV { get; set; } = string.Empty;

        /// <summary>Base64url.</summary>
        [JsonPropertyName("authTag")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string AuthTag { get; set; } = string.Empty;

        /// <summary>MIME type of the original unencrypted file.</summary>
        [JsonPropertyName("mimetype")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Mimetype { get; set; } = string.Empty;

        /// <summary>Size of the encrypted file in bytes.</summary>
        [JsonPropertyName("size")]
        [JsonRequired]
        [JsonConverter(typeof(SizeConverter))]
        public long Size { get; set; }

        /// <summary>SHA-256 hex.</summary>
        [JsonPropertyName("hash")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Hash { get; set; } = string.Empty;

        /// <summary>Hash algorithm used for file integrity (always "SHA-256").</summary>
        [JsonPropertyName("hashAlgorithm")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string HashAlgorithm { get; set; } = "SHA-256";

        /// <summary>ISO 8601 UTC.</summary>
        [JsonPropertyName("expiresAt")]
        public string? ExpiresAt { get; set; }

        /// <summary>Whether the file was compressed before encryption.</summary>
        [JsonPropertyName("compressed")]
        public bool? Compressed { get; set; }

        /// <summary>Compression algorithm used (e.g., "gzip"), if compressed.</summary>
        [JsonPropertyName("compressionAlgorithm")]
        public string? CompressionAlgorithm { get; set; }

        /// <summary>Original uncompressed file size in bytes, if compressed.</summary>
        [JsonPropertyName("originalSize")]
        [JsonConverter(typeof(OptionalSizeConverter))]
        public long? OriginalSize { get; set; }

        /// <summary>One-way transform reference (URL or @partyId/id).</summary>
        [JsonPropertyName("transform")]
        public string? Transform { get; set; }
    }
}
