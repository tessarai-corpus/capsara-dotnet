using System;
using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Result of sending capsas.</summary>
    public sealed class SendResult
    {
        /// <summary>Batch identifier for tracking the send operation.</summary>
        [JsonPropertyName("batchId")]
        public string BatchId { get; set; } = string.Empty;

        /// <summary>Number of capsas successfully sent.</summary>
        [JsonPropertyName("successful")]
        public int Successful { get; set; }

        /// <summary>Number of capsas that failed to send.</summary>
        [JsonPropertyName("failed")]
        public int Failed { get; set; }

        /// <summary>Array of successfully created capsas.</summary>
        [JsonPropertyName("created")]
        public CreatedCapsa[] Created { get; set; } = Array.Empty<CreatedCapsa>();

        /// <summary>Array of errors for capsas that failed to send.</summary>
        [JsonPropertyName("errors")]
        public SendError[]? Errors { get; set; }
    }

    /// <summary>Created capsa result.</summary>
    public sealed class CreatedCapsa
    {
        /// <summary>Server-assigned package identifier.</summary>
        [JsonPropertyName("packageId")]
        public string PackageId { get; set; } = string.Empty;

        /// <summary>Position of this capsa's builder in the array passed to SendCapsasAsync.</summary>
        [JsonPropertyName("index")]
        public int Index { get; set; }

        /// <summary>ISO 8601 creation time; the original time when an identical resend is replayed.</summary>
        [JsonPropertyName("createdAt")]
        public string CreatedAt { get; set; } = string.Empty;

        /// <summary>
        /// One element per keychain entry of the capsa, in keychain order: the party and the
        /// fingerprint computed from the key bundle that entry was built for.
        /// </summary>
        [JsonPropertyName("recipientKeyFingerprints")]
        public RecipientKeyFingerprint[] RecipientKeyFingerprints { get; set; } = Array.Empty<RecipientKeyFingerprint>();
    }

    /// <summary>Error for a failed capsa.</summary>
    public sealed class SendError
    {
        /// <summary>Position of the failed capsa's builder in the array passed to SendCapsasAsync.</summary>
        [JsonPropertyName("index")]
        public int Index { get; set; }

        /// <summary>Server-assigned package identifier, if available.</summary>
        [JsonPropertyName("packageId")]
        public string PackageId { get; set; } = string.Empty;

        /// <summary>Server code verbatim, or RECIPIENT_KEY_NOT_FOUND, BUILD_FAILED, NETWORK_ERROR, UPLOAD_TIMEOUT, INVALID_RESPONSE, UPLOAD_FAILED or UNKNOWN_ERROR.</summary>
        [JsonPropertyName("code")]
        public string Code { get; set; } = string.Empty;

        /// <summary>Error message describing the failure.</summary>
        [JsonPropertyName("message")]
        public string Error { get; set; } = string.Empty;
    }
}
