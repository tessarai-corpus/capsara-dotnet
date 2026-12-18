using System;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Capsara.SDK.Models
{
    /// <summary>Public key information from the server.</summary>
    public sealed class PublicKeyInfo
    {
        /// <summary>The public key bundle.</summary>
        [JsonPropertyName("publicKeyBundle")]
        public PublicKeyBundle? PublicKeyBundle { get; set; }

        /// <summary>Fingerprint of the public key bundle, 64 lowercase hex characters.</summary>
        [JsonPropertyName("keyFingerprint")]
        public string KeyFingerprint { get; set; } = string.Empty;

        /// <summary>ISO 8601 timestamp when the key was created.</summary>
        [JsonPropertyName("createdAt")]
        public string CreatedAt { get; set; } = string.Empty;

        /// <summary>Whether this key is the currently active key.</summary>
        [JsonPropertyName("isActive")]
        public bool IsActive { get; set; }
    }

    /// <summary>A key the party rotated out of use, from the key history.</summary>
    public sealed class KeyHistoryEntry
    {
        /// <summary>Fingerprint (lowercase hex) of the retired public key bundle.</summary>
        [JsonPropertyName("keyFingerprint")]
        public string KeyFingerprint { get; set; } = string.Empty;

        /// <summary>ISO 8601 timestamp when the key was rotated out.</summary>
        [JsonPropertyName("rotatedAt")]
        public string RotatedAt { get; set; } = string.Empty;

        /// <summary>The login that performed the rotation, by its user ID; entries written before 3.2 may hold the party ID or "system".</summary>
        [JsonPropertyName("rotatedBy")]
        public string RotatedBy { get; set; } = string.Empty;

        /// <summary>Reason given for the rotation, if any.</summary>
        [JsonPropertyName("reason")]
        public string? Reason { get; set; }

        /// <summary>Number of capsas encrypted to this key at rotation time, or null when the server did not report it.</summary>
        [JsonPropertyName("envelopesAffected")]
        public int? EnvelopesAffected { get; set; }
    }

    /// <summary>Result of key rotation operation.</summary>
    public sealed class KeyRotationResult
    {
        /// <summary>The generated key bundle: public bundle, private bundle text and fingerprint.</summary>
        public GeneratedKeyBundle KeyBundle { get; set; } = null!;

        /// <summary>Updated public key information from the server.</summary>
        public PublicKeyInfo ServerInfo { get; set; } = null!;
    }

    /// <summary>Options for key rotation.</summary>
    public sealed class RotateKeyOptions
    {
        /// <summary>Receives the new key bundle before its public bundle is registered; if it throws, nothing is registered.</summary>
        public Func<GeneratedKeyBundle, Task>? OnKeyBundleGenerated { get; set; }

        /// <summary>Reason recorded with the rotation.</summary>
        public string? Reason { get; set; }
    }
}
