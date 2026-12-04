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
    }
}
