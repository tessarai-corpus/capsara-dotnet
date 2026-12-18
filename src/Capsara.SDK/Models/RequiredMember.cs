using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// Reads a member the server always sends: the value as it would be read anyway, except that a JSON
    /// null is refused instead of being kept.
    /// </summary>
    internal sealed class RequiredConverter<T> : JsonConverter<T>
        where T : class
    {
        public override bool HandleNull => true;

        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null) throw new JsonException("a member the server always sends is null");
            return JsonSerializer.Deserialize<T>(ref reader, options)
                ?? throw new JsonException("a member the server always sends is null");
        }

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            JsonSerializer.Serialize(writer, value, options);
    }
}
