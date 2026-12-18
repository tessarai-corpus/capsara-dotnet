using System;
using System.IO;
using System.Text.Json;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// Loads the shared parity vectors from Fixtures/parity-vectors.json.
    /// </summary>
    public static class ParityVectors
    {
        /// <summary>
        /// Read and parse the shared parity vectors. The caller disposes the document.
        /// </summary>
        /// <returns>The parsed document.</returns>
        public static JsonDocument Load()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "parity-vectors.json");
            return JsonDocument.Parse(File.ReadAllText(path));
        }

        /// <summary>The payload a gzip vector describes.</summary>
        /// <param name="root">The root of the parsed document.</param>
        /// <param name="vectorCase">One case of its gzip group.</param>
        /// <returns>The bytes.</returns>
        public static byte[] GzipCaseData(JsonElement root, JsonElement vectorCase)
        {
            var kind = vectorCase.GetProperty("kind").GetString();
            switch (kind)
            {
                case "repeat":
                    return Repeated(vectorCase.GetProperty("byte").GetInt32(), vectorCase.GetProperty("length").GetInt32());
                case "base64":
                    return Convert.FromBase64String(vectorCase.GetProperty("data").GetString()!);
                case "parts":
                    using (var joined = new MemoryStream())
                    {
                        foreach (var part in vectorCase.GetProperty("parts").EnumerateArray())
                        {
                            var bytes = GzipPartBytes(root, part);
                            joined.Write(bytes, 0, bytes.Length);
                        }

                        return joined.ToArray();
                    }

                default:
                    throw new InvalidDataException("Unknown gzip case kind: " + kind);
            }
        }

        /// <summary>The payload of the gzip vector of that name.</summary>
        /// <param name="name">The name of a case of the gzip group.</param>
        /// <returns>The bytes.</returns>
        public static byte[] GzipCaseNamed(string name)
        {
            using var vectors = Load();
            foreach (var vectorCase in vectors.RootElement.GetProperty("gzip").GetProperty("cases").EnumerateArray())
            {
                if (vectorCase.GetProperty("name").GetString() == name)
                {
                    return GzipCaseData(vectors.RootElement, vectorCase);
                }
            }

            throw new InvalidDataException("Unknown gzip case: " + name);
        }

        /// <summary>The bytes a set of 256 byte counts stands for: each value repeated its count, in order.</summary>
        /// <param name="counts">The count of each byte value.</param>
        /// <returns>The bytes.</returns>
        public static byte[] WindowBytes(JsonElement counts)
        {
            using var bytes = new MemoryStream();
            var value = 0;
            foreach (var count in counts.EnumerateArray())
            {
                for (var n = count.GetInt32(); n > 0; n--)
                {
                    bytes.WriteByte((byte)value);
                }

                value++;
            }

            return bytes.ToArray();
        }

        private static byte[] GzipPartBytes(JsonElement root, JsonElement part)
        {
            if (part.TryGetProperty("window", out var window))
            {
                var counts = root.GetProperty("gzip").GetProperty("entropy").GetProperty("windows").GetProperty(window.GetString()!);
                var bytes = WindowBytes(counts);
                if (part.TryGetProperty("length", out var length))
                {
                    Array.Resize(ref bytes, length.GetInt32());
                }

                return bytes;
            }

            if (part.TryGetProperty("repeat", out var repeat))
            {
                return Repeated(repeat.GetInt32(), part.GetProperty("length").GetInt32());
            }

            if (part.TryGetProperty("lcg", out var seed))
            {
                var bytes = new byte[part.GetProperty("length").GetInt32()];
                var x = seed.GetUInt32();
                for (var at = 0; at < bytes.Length; at++)
                {
                    x = unchecked(x * 1664525u + 1013904223u);
                    bytes[at] = (byte)(x >> 24);
                }

                return bytes;
            }

            throw new InvalidDataException("Unknown gzip part: " + part.GetRawText());
        }

        private static byte[] Repeated(int value, int length)
        {
            var bytes = new byte[length];
            for (var at = 0; at < length; at++)
            {
                bytes[at] = (byte)value;
            }

            return bytes;
        }
    }
}
