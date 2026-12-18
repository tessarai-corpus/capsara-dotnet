// The message a capsa refusal carries, for decrypt-capsa vectors of negative.json (parity-vectors.json,
// capsaMessages): through the decrypt path with the vector's own inputs and through VerifyCapsa with the
// vector's capsa as text.

using System;
using System.Linq;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        [Fact]
        public void Refusals_carry_the_message_of_the_row_through_GetCapsa_and_through_VerifyCapsa()
        {
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var rows = parity.RootElement.GetProperty("capsaMessages").GetProperty("rows").EnumerateArray().ToArray();
            Assert.Equal(3, rows.Length);
            var failures = new System.Collections.Generic.List<string>();
            foreach (var row in rows)
            {
                var vector = Negative.First(v => Id(v) == Str(row, "vector"));
                var input = Member(vector, "input");
                var requestedId = Str(input, "requestedId");
                var text = Has(input, "capsaText") ? TextOf(input, "capsaText") : Member(input, "capsa").GetRawText();
                var code = Str(vector, "expectedCode");
                var message = Str(row, "message");

                Check(Str(row, "vector"), "getCapsa", () => DecryptInput(input).Dispose(), code, message, failures);
                Check(Str(row, "vector"), "verifyCapsa", () => CapsaraClient.VerifyCapsa(text, requestedId), code, message, failures);
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }

        private static void Check(string vector, string path, Action call, string code, string message, System.Collections.Generic.List<string> failures)
        {
            try
            {
                call();
                failures.Add(vector + " through " + path + ": accepted");
            }
            catch (CapsaraException error)
            {
                if (error.Code != code || error.Message != message) failures.Add(vector + " through " + path + ": " + error.Code + ", " + error.Message);
            }
        }
    }
}
