using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>One of the two signatures a capsa's creator makes over the capsa.</summary>
    public sealed class CapsaSignature
    {
        /// <summary>Signature algorithm: "ML-DSA-87" or "ECDSA-P384-SHA384".</summary>
        [JsonPropertyName("algorithm")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Algorithm { get; set; } = string.Empty;

        /// <summary>Base64url-encoded signature.</summary>
        [JsonPropertyName("signature")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string Signature { get; set; } = string.Empty;
    }
}
