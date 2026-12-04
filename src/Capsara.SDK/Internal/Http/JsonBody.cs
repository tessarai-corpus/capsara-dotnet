using System.Text.Json;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Reads response bodies that must be a JSON object.</summary>
    internal static class JsonBody
    {
        /// <summary>True when the body parses as a JSON object.</summary>
        public static bool IsObject(string? body)
        {
            if (string.IsNullOrWhiteSpace(body))
                return false;

            try
            {
                using var doc = JsonDocument.Parse(body!);
                return doc.RootElement.ValueKind == JsonValueKind.Object;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        /// <summary>Deserialize a JSON object body, or return null when the body is not a JSON object or does not fit the type.</summary>
        public static T? ReadObject<T>(string? body, JsonSerializerOptions options)
            where T : class
        {
            if (!IsObject(body))
                return null;

            try
            {
                return JsonSerializer.Deserialize<T>(body!, options);
            }
            catch (JsonException)
            {
                return null;
            }
        }
    }
}
