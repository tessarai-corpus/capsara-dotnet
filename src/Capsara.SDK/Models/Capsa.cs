using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Keychain containing encrypted master key copies for each authorized party.</summary>
    public sealed class CapsaKeychain
    {
        /// <summary>The caller's own entry (a received capsa), or every entry (a capsa just built).</summary>
        [JsonPropertyName("keys")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<KeychainEntry[]>))]
        public KeychainEntry[] Keys { get; set; } = Array.Empty<KeychainEntry>();

        /// <summary>
        /// The digest of every keychain entry, in keychain order (received capsas only). The
        /// signatures cover every entry through this list, without showing who the other entries are for.
        /// </summary>
        [JsonPropertyName("digests")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string[]? Digests { get; set; }
    }

    /// <summary>Access control settings for a capsa.</summary>
    public sealed class CapsaAccessControl
    {
        /// <summary>ISO 8601.</summary>
        [JsonPropertyName("expiresAt")]
        public string? ExpiresAt { get; set; }
    }

    /// <summary>
    /// Reads a capsa's totalSize: a number that is an integer from 0 to 2^53 - 1, however it was
    /// written. Any other value is refused, never read as a value the server did not send.
    /// </summary>
    internal sealed class StrictSizeConverter : JsonConverter<long>
    {
        public override bool HandleNull => true;

        public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Number)
            {
                // The value the number has as a double decides, as in every SDK
                var number = reader.GetDouble();
                if (number >= 0 && number <= 9007199254740991d && Math.Floor(number) == number)
                {
                    return (long)number;
                }
            }

            throw new JsonException("totalSize must be an integer from 0 to 9007199254740991");
        }

        public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options)
        {
            writer.WriteNumberValue(value);
        }
    }

    /// <summary>Matches API GET /capsas/:id response.</summary>
    public sealed class Capsa
    {
        /// <summary>Unique identifier for the capsa.</summary>
        [JsonPropertyName("id")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Id { get; set; } = string.Empty;

        /// <summary>ISO 8601.</summary>
        [JsonPropertyName("createdAt")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string CreatedAt { get; set; } = string.Empty;

        /// <summary>ISO 8601.</summary>
        [JsonPropertyName("updatedAt")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string UpdatedAt { get; set; } = string.Empty;

        /// <summary>Lifecycle status, or null when missing; a status this SDK does not know is <see cref="CapsaStatus.Unknown"/>.</summary>
        [JsonPropertyName("status")]
        [JsonConverter(typeof(CapsaStatusConverter))]
        public CapsaStatus? Status { get; set; }

        /// <summary>Party ID of the capsa creator.</summary>
        [JsonPropertyName("creator")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Creator { get; set; } = string.Empty;

        /// <summary>The creator's signing keys and the hash of its encryption keys: what both signatures are verified against.</summary>
        [JsonPropertyName("creatorSigningKeys")]
        public CreatorSigningKeys? CreatorSigningKeys { get; set; }

        /// <summary>Capsa format version: "3.0.0".</summary>
        [JsonPropertyName("version")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Version { get; set; } = string.Empty;

        /// <summary>Cryptographic suite: "CAPSARA-PQ1".</summary>
        [JsonPropertyName("suite")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Suite { get; set; } = string.Empty;

        /// <summary>Commitment to the master key, 64 lowercase hex characters.</summary>
        [JsonPropertyName("keyCommitment")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string KeyCommitment { get; set; } = string.Empty;

        /// <summary>The creator's two signatures: ML-DSA-87, then ECDSA-P384-SHA384. Both must verify.</summary>
        [JsonPropertyName("signatures")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<CapsaSignature[]>))]
        public CapsaSignature[] Signatures { get; set; } = Array.Empty<CapsaSignature>();

        /// <summary>Keychain with encrypted master key copies for each authorized party.</summary>
        [JsonPropertyName("keychain")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<CapsaKeychain>))]
        public CapsaKeychain Keychain { get; set; } = new();

        /// <summary>Array of encrypted file records in this capsa.</summary>
        [JsonPropertyName("files")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<EncryptedFile[]>))]
        public EncryptedFile[] Files { get; set; } = Array.Empty<EncryptedFile>();

        /// <summary>Base64url.</summary>
        [JsonPropertyName("encryptedStructured")]
        public string? EncryptedStructured { get; set; }

        /// <summary>Base64url initialization vector for structured data encryption.</summary>
        [JsonPropertyName("structuredIV")]
        public string? StructuredIV { get; set; }

        /// <summary>Base64url GCM authentication tag for structured data.</summary>
        [JsonPropertyName("structuredAuthTag")]
        public string? StructuredAuthTag { get; set; }

        /// <summary>Base64url.</summary>
        [JsonPropertyName("encryptedSubject")]
        public string? EncryptedSubject { get; set; }

        /// <summary>Base64url initialization vector for subject encryption.</summary>
        [JsonPropertyName("subjectIV")]
        public string? SubjectIV { get; set; }

        /// <summary>Base64url GCM authentication tag for the subject.</summary>
        [JsonPropertyName("subjectAuthTag")]
        public string? SubjectAuthTag { get; set; }

        /// <summary>Base64url.</summary>
        [JsonPropertyName("encryptedBody")]
        public string? EncryptedBody { get; set; }

        /// <summary>Base64url initialization vector for body encryption.</summary>
        [JsonPropertyName("bodyIV")]
        public string? BodyIV { get; set; }

        /// <summary>Base64url GCM authentication tag for the body.</summary>
        [JsonPropertyName("bodyAuthTag")]
        public string? BodyAuthTag { get; set; }

        /// <summary>Access control settings including expiration.</summary>
        [JsonPropertyName("accessControl")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<CapsaAccessControl>))]
        public CapsaAccessControl AccessControl { get; set; } = new();

        /// <summary>Unencrypted metadata (non-sensitive).</summary>
        [JsonPropertyName("metadata")]
        public CapsaMetadata? Metadata { get; set; }

        /// <summary>Total size of all files in the capsa, in bytes.</summary>
        [JsonPropertyName("totalSize")]
        [JsonRequired]
        [JsonConverter(typeof(StrictSizeConverter))]
        public long TotalSize { get; set; }

        /// <summary>
        /// The JSON text the server sent for this capsa, on a capsa that GetCapsaRawAsync returned; null
        /// on any other capsa. Store it to keep the capsa, and pass it to CapsaraClient.VerifyCapsa to
        /// verify it later. It is not written when the capsa itself is turned into JSON.
        /// </summary>
        [JsonIgnore]
        public string? Json { get; internal set; }

    }
}
