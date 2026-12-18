// What ListCapsasAsync makes of the entries of a list response, from the shared vectors (parity-vectors.json,
// listEntries): an entry member the server always writes must be present with its type, and a refusal names the
// first member at fault.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        private static JsonDocument ListEntriesDocument()
        {
            using var parity = ParityVectors.Load();
            return JsonDocument.Parse(parity.RootElement.GetProperty("listEntries").GetRawText());
        }

        /// <summary>What the real client's ListCapsasAsync gives when the server answers with this body.</summary>
        private static async Task<CapsaListResponse> ListedWith(JsonElement body)
        {
            var text = body.GetRawText();
            var options = new CapsaraClientOptions { AccessToken = "token", Retry = new RetryConfig { MaxRetries = 0 } };
            options.Transport = new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.OK, text));
            using var client = new CapsaraClient("http://127.0.0.1:1", options);
            return await client.ListCapsasAsync();
        }

        [Fact]
        public async Task ListCapsas_refuses_every_malformed_list_naming_the_member()
        {
            using var document = ListEntriesDocument();
            var section = document.RootElement;
            var rejected = Member(section, "rejected").EnumerateArray().ToArray();
            Assert.Equal(24, rejected.Length);
            var failures = new List<string>();
            foreach (var vector in rejected)
            {
                try
                {
                    await ListedWith(Member(vector, "body"));
                    failures.Add(Id(vector) + ": the call returned");
                }
                catch (CapsaraException error)
                {
                    var members = error.Details is JsonElement details && details.ValueKind == JsonValueKind.Object
                        ? details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString())
                        : new Dictionary<string, string?>();
                    if (error.Code != Str(section, "code")
                        || error.Message != Str(section, "message")
                        || members.Count != 2
                        || !members.TryGetValue("reason", out var reason) || reason != Str(section, "reason")
                        || !members.TryGetValue("member", out var member) || member != Str(vector, "member"))
                    {
                        failures.Add(Id(vector) + ": " + error.Code + ", " + error.Message + ", " + string.Join(",", members));
                    }
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " of 24 rejected lists failed:\n" + string.Join("\n", failures));
        }

        private static bool ListMemberIs(JsonElement want, string name, string? got) =>
            !want.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null
                ? got == null
                : value.GetString() == got;

        [Fact]
        public async Task ListCapsas_returns_the_entries_of_every_accepted_list_with_an_absent_member_as_null()
        {
            using var document = ListEntriesDocument();
            var accepted = Member(document.RootElement, "accepted").EnumerateArray().ToArray();
            Assert.Equal(8, accepted.Length);
            var failures = new List<string>();
            foreach (var vector in accepted)
            {
                var got = (await ListedWith(Member(vector, "body"))).Capsas;
                var expected = Member(vector, "expected").EnumerateArray().ToArray();
                if (got.Length != expected.Length)
                {
                    failures.Add(Id(vector) + ": " + got.Length + " entries, expected " + expected.Length);
                    continue;
                }
                for (var i = 0; i < got.Length; i++)
                {
                    var status = got[i].Status?.ToApiString();
                    if (!ListMemberIs(expected[i], "id", got[i].Id)
                        || !ListMemberIs(expected[i], "createdAt", got[i].CreatedAt)
                        || !ListMemberIs(expected[i], "creator", got[i].Creator)
                        || !ListMemberIs(expected[i], "status", status)
                        || !ListMemberIs(expected[i], "expiresAt", got[i].ExpiresAt))
                    {
                        failures.Add(Id(vector) + ": entry " + i + " is " + got[i].Id + ", " + status + ", " + got[i].ExpiresAt);
                    }
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " of 8 accepted lists failed:\n" + string.Join("\n", failures));
        }
    }
}
