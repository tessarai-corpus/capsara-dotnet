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
        public SendFailure[]? Errors { get; set; }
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
    public sealed class SendFailure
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

        /// <summary>
        /// The server's error details for a whole-request failure, or the SDK's own details for its own codes;
        /// null when there are none. A per-capsa failure from the server has them only when it carries them.
        /// </summary>
        [JsonPropertyName("details")]
        public System.Text.Json.JsonElement? Details { get; set; }

        /// <summary>
        /// The wait the server asked for, in whole seconds rounded up, when it gave one (its Retry-After header
        /// first, otherwise the retryAfter of its body); otherwise null.
        /// </summary>
        [JsonPropertyName("retryAfter")]
        public int? RetryAfter { get; set; }

        /// <summary>The server's request ID, when its answer carried one; otherwise null.</summary>
        [JsonPropertyName("requestId")]
        public string? RequestId { get; set; }
    }
}
