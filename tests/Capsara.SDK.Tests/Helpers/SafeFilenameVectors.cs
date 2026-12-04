using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// Loads the shared safe file name vectors from Fixtures/safe-filename-vectors.json.
    /// </summary>
    public static class SafeFilenameVectors
    {
        /// <summary>One vector: an input name, its safe name, and whether a sender rejects it.</summary>
        public sealed class Vector
        {
            /// <summary>Description of the case.</summary>
            public string Name { get; set; } = string.Empty;

            /// <summary>Input file name.</summary>
            public string Input { get; set; } = string.Empty;

            /// <summary>Expected safe file name.</summary>
            public string Expected { get; set; } = string.Empty;

            /// <summary>Whether a sending builder refuses the input.</summary>
            public bool RejectOnSend { get; set; }

            /// <inheritdoc />
            public override string ToString() => Name;
        }

        private sealed class Document
        {
            public List<Vector> Vectors { get; set; } = new List<Vector>();
        }

        /// <summary>All vectors in the fixture.</summary>
        public static IReadOnlyList<Vector> All { get; } = Load();

        /// <summary>Vectors as xUnit member data: name, input, expected.</summary>
        public static IEnumerable<object[]> SafeNames()
        {
            foreach (var vector in All)
            {
                yield return new object[] { vector.Name, vector.Input, vector.Expected };
            }
        }

        /// <summary>Vectors as xUnit member data: name, input, rejectOnSend.</summary>
        public static IEnumerable<object[]> SendCases()
        {
            foreach (var vector in All)
            {
                yield return new object[] { vector.Name, vector.Input, vector.RejectOnSend };
            }
        }

        private static IReadOnlyList<Vector> Load()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "safe-filename-vectors.json");
            var json = File.ReadAllText(path);
            var document = JsonSerializer.Deserialize<Document>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            return document?.Vectors ?? new List<Vector>();
        }
    }
}
