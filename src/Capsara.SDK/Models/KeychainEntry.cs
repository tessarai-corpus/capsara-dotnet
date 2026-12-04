using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Single entry in a capsa keychain, holding an encrypted master key copy for one party.</summary>
    public sealed class KeychainEntry
    {
        /// <summary>Party ID this keychain entry belongs to.</summary>
        [JsonPropertyName("party")]
        public string Party { get; set; } = string.Empty;

        /// <summary>The wrapped master key (48 bytes, base64url), or empty for a delegated recipient.</summary>
        [JsonPropertyName("encryptedKey")]
        public string EncryptedKey { get; set; } = string.Empty;

        /// <summary>The hybrid KEM ciphertext (1665 bytes, base64url), or empty for a delegated recipient.</summary>
        [JsonPropertyName("kemCiphertext")]
        public string KemCiphertext { get; set; } = string.Empty;

        /// <summary>Base64url-encoded.</summary>
        [JsonPropertyName("iv")]
        public string IV { get; set; } = string.Empty;

        /// <summary>16 random bytes, base64url; an input of the signed entry digest.</summary>
        [JsonPropertyName("salt")]
        public string Salt { get; set; } = string.Empty;

        /// <summary>Fingerprint of the key bundle the entry was wrapped to, 64 lowercase hex characters.</summary>
        [JsonPropertyName("fingerprint")]
        public string Fingerprint { get; set; } = string.Empty;

        /// <summary>Permissions granted to this party (e.g., "read", "delegate").</summary>
        [JsonPropertyName("permissions")]
        public string[] Permissions { get; set; } = System.Array.Empty<string>();

        /// <summary>Party IDs this delegate acts for (null if not a delegate).</summary>
        [JsonPropertyName("actingFor")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string[]? ActingFor { get; set; }

        /// <summary>Whether this party's access has been revoked.</summary>
        [JsonPropertyName("revoked")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? Revoked { get; set; }
    }
}
