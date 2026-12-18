using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>Lifecycle states for a capsa.</summary>
    public enum CapsaStatus
    {
        /// <summary>Active capsa lifecycle state.</summary>
        Active,

        /// <summary>Soft-deleted capsa, billable until billing cycle ends.</summary>
        SoftDeleted,

        /// <summary>Expired capsa, past its expiration date.</summary>
        Expired,

        /// <summary>A status this SDK does not know.</summary>
        Unknown
    }

    /// <summary>Extension methods for converting between <see cref="CapsaStatus"/> and API string values.</summary>
    public static class CapsaStatusExtensions
    {
        /// <summary>Converts a <see cref="CapsaStatus"/> enum value to its API string representation.</summary>
        /// <param name="status">The status to convert.</param>
        /// <returns>API string such as "active", "soft_deleted", or "expired".</returns>
        public static string ToApiString(this CapsaStatus status)
        {
            return status switch
            {
                CapsaStatus.Active => "active",
                CapsaStatus.SoftDeleted => "soft_deleted",
                CapsaStatus.Expired => "expired",
                _ => "unknown"
            };
        }

        /// <summary>Parses an API status string into a <see cref="CapsaStatus"/> enum value.</summary>
        /// <param name="value">API string such as "active", "soft_deleted", or "expired".</param>
        /// <returns>The corresponding <see cref="CapsaStatus"/> value; null when the value is null, and <see cref="CapsaStatus.Unknown"/> for any other text.</returns>
        public static CapsaStatus? FromApiString(string? value)
        {
            return value switch
            {
                null => null,
                "active" => CapsaStatus.Active,
                "soft_deleted" => CapsaStatus.SoftDeleted,
                "expired" => CapsaStatus.Expired,
                _ => CapsaStatus.Unknown
            };
        }
    }

    /// <summary>Reads and writes a capsa status as the API's text; an unknown text is <see cref="CapsaStatus.Unknown"/>.</summary>
    internal sealed class CapsaStatusConverter : JsonConverter<CapsaStatus?>
    {
        public override bool HandleNull => true;

        public override CapsaStatus? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            return reader.TokenType switch
            {
                JsonTokenType.Null => null,
                JsonTokenType.String => CapsaStatusExtensions.FromApiString(reader.GetString()),
                _ => SkipAsUnknown(ref reader)
            };
        }

        public override void Write(Utf8JsonWriter writer, CapsaStatus? value, JsonSerializerOptions options)
        {
            if (value == null)
            {
                writer.WriteNullValue();
            }
            else
            {
                writer.WriteStringValue(value.Value.ToApiString());
            }
        }

        private static CapsaStatus? SkipAsUnknown(ref Utf8JsonReader reader)
        {
            reader.Skip();
            return CapsaStatus.Unknown;
        }
    }
}
