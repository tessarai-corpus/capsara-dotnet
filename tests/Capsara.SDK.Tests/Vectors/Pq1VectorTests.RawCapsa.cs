// The shape GetCapsaRaw requires of a capsa response, from the shared vectors (parity-vectors.json, rawCapsa):
// a member the server always writes must be present with its type; one it may leave out reads as absent.
// Every vector is served as the body of a 200 response to the real client.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        /// <summary>A complete capsa response: the first response of the first shared capsa vector.</summary>
        internal static JsonObject CompleteCapsaResponse()
        {
            var response = Member(Vectors("capsa.json", "capsa")[0], "responses")[0];
            return JsonNode.Parse(Member(response, "capsa").GetRawText())!.AsObject();
        }

        private static JsonDocument RawCapsaDocument()
        {
            using var parity = ParityVectors.Load();
            return JsonDocument.Parse(parity.RootElement.GetProperty("rawCapsa").GetRawText());
        }

        /// <summary>The capsa ID the section's base response is requested by, and the base response.</summary>
        private static (string CapsaId, JsonNode Base) RawCapsaBase(JsonElement section)
        {
            var baseRef = Member(section, "base");
            var source = Vectors("capsa.json", "capsa").First(v => Id(v) == Str(baseRef, "id"));
            var response = Member(source, "responses")[Member(baseRef, "response").GetInt32()];
            return (Str(source, "requestedId"), JsonNode.Parse(Member(response, "capsa").GetRawText())!);
        }

        /// <summary>The base response with one member taken away or set.</summary>
        private static JsonNode RawCapsaMutated(JsonNode baseResponse, JsonElement mutate)
        {
            var copy = JsonNode.Parse(baseResponse.ToJsonString())!;
            var remove = mutate.TryGetProperty("remove", out var removePath);
            var path = (remove ? removePath : Member(mutate, "set")).EnumerateArray().ToArray();
            var holder = copy;
            for (var i = 0; i < path.Length - 1; i++) holder = RawStep(holder, path[i])!;
            var last = path[path.Length - 1];
            JsonNode? value = remove ? null : JsonNode.Parse(Member(mutate, "value").GetRawText());
            if (holder is JsonObject holderObject)
            {
                if (remove) holderObject.Remove(last.GetString()!);
                else holderObject[last.GetString()!] = value;
            }
            else
            {
                var items = (JsonArray)holder;
                if (remove) items.RemoveAt(last.GetInt32());
                else items[last.GetInt32()] = value;
            }
            return copy;
        }

        private static JsonNode? RawStep(JsonNode holder, JsonElement name) =>
            holder is JsonObject holderObject ? holderObject[name.GetString()!] : ((JsonArray)holder)[name.GetInt32()];

        /// <summary>Whether the refusal's details are exactly the capsa ID.</summary>
        private static bool DetailsAreJust(CapsaraException error, string capsaId) =>
            error.Details is JsonElement details
            && details.ValueKind == JsonValueKind.Object
            && details.EnumerateObject().Count() == 1
            && details.TryGetProperty("capsaId", out var carried)
            && carried.GetString() == capsaId;

        /// <summary>What the real client's GetCapsaRaw gives when the server answers with this response.</summary>
        private static Task<Capsa> RawCapsaFetched(string capsaId, JsonNode response) => RawCapsaFetchedText(capsaId, response.ToJsonString());

        /// <summary>As RawCapsaFetched, for a response given as the text the server writes.</summary>
        private static async Task<Capsa> RawCapsaFetchedText(string capsaId, string body)
        {
            var options = new CapsaraClientOptions { AccessToken = "token", Retry = new RetryConfig { MaxRetries = 0 } };
            options.Transport = new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.OK, body));
            using var client = new CapsaraClient("http://127.0.0.1:1", options);
            return await client.GetCapsaRawAsync(capsaId);
        }

        private static KeychainEntry? RawEntry(Capsa capsa) => capsa.Keychain?.Keys?.FirstOrDefault();

        private static EncryptedFile? RawFile(Capsa capsa) => capsa.Files?.FirstOrDefault();

        /// <summary>The model member each absent path of the section names.</summary>
        private static readonly Dictionary<string, Func<Capsa, object?>> RawCapsaAccessors = new Dictionary<string, Func<Capsa, object?>>
        {
            ["status"] = c => c.Status,
            ["creatorSigningKeys"] = c => c.CreatorSigningKeys,
            ["keychain.keys.0.actingFor"] = c => RawEntry(c)?.ActingFor,
            ["keychain.keys.0.revoked"] = c => RawEntry(c)?.Revoked,
            ["keychain.digests"] = c => c.Keychain?.Digests,
            ["files.0.expiresAt"] = c => RawFile(c)?.ExpiresAt,
            ["files.0.compressed"] = c => RawFile(c)?.Compressed,
            ["files.0.compressionAlgorithm"] = c => RawFile(c)?.CompressionAlgorithm,
            ["files.0.originalSize"] = c => RawFile(c)?.OriginalSize,
            ["files.0.transform"] = c => RawFile(c)?.Transform,
            ["encryptedStructured"] = c => c.EncryptedStructured,
            ["structuredIV"] = c => c.StructuredIV,
            ["structuredAuthTag"] = c => c.StructuredAuthTag,
            ["encryptedSubject"] = c => c.EncryptedSubject,
            ["subjectIV"] = c => c.SubjectIV,
            ["subjectAuthTag"] = c => c.SubjectAuthTag,
            ["encryptedBody"] = c => c.EncryptedBody,
            ["bodyIV"] = c => c.BodyIV,
            ["bodyAuthTag"] = c => c.BodyAuthTag,
            ["accessControl.expiresAt"] = c => c.AccessControl?.ExpiresAt,
            ["metadata"] = c => c.Metadata,
            ["metadata.label"] = c => c.Metadata?.Label,
            ["metadata.tags"] = c => c.Metadata?.Tags,
            ["metadata.notes"] = c => c.Metadata?.Notes,
            ["metadata.relatedPackages"] = c => c.Metadata?.RelatedPackages,
        };

        [Fact]
        public async Task GetCapsaRaw_returns_the_unchanged_response()
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);

            var capsa = await RawCapsaFetched(capsaId, baseResponse);

            var written = JsonNode.Parse(JsonSerializer.Serialize(
                capsa,
                new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull }));
            Assert.True(JsonNode.DeepEquals(baseResponse, written), "the capsa written back is not the response");
        }

        [Fact]
        public async Task GetCapsaRaw_refuses_every_malformed_response_naming_the_member()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var rejected = Member(section, "rejected").EnumerateArray().ToArray();
            Assert.Equal(146, rejected.Length);
            var message = Str(section, "message").Replace("{capsaId}", capsaId);
            var failures = new List<string>();
            foreach (var vector in rejected)
            {
                var vid = Id(vector);
                try
                {
                    await RawCapsaFetched(capsaId, RawCapsaMutated(baseResponse, Member(vector, "mutate")));
                    failures.Add(vid + ": the call returned");
                }
                catch (CapsaraException error)
                {
                    var members = error.Details is JsonElement details && details.ValueKind == JsonValueKind.Object
                        ? details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString())
                        : new Dictionary<string, string?>();
                    var wanted = new Dictionary<string, string?>
                    {
                        ["capsaId"] = capsaId,
                        ["reason"] = Str(section, "reason"),
                        ["member"] = Str(vector, "member"),
                    };
                    if (error.Code != Str(section, "code")
                        || error.Message != message
                        || members.Count != wanted.Count
                        || wanted.Any(pair => !members.TryGetValue(pair.Key, out var got) || got != pair.Value))
                    {
                        failures.Add(vid + ": " + error.Code + ", " + error.Message + ", " + string.Join(",", members));
                    }
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " of 146 rejected vectors failed:\n" + string.Join("\n", failures));
        }

        [Fact]
        public async Task GetCapsaRaw_returns_every_response_with_an_absent_optional_member_as_absent()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var accepted = Member(section, "accepted").EnumerateArray().ToArray();
            Assert.Equal(50, accepted.Length);
            var failures = new List<string>();
            foreach (var vector in accepted)
            {
                var path = Str(vector, "absent");
                Assert.True(RawCapsaAccessors.TryGetValue(path, out var read), "no model member for the path " + path);
                try
                {
                    var capsa = await RawCapsaFetched(capsaId, RawCapsaMutated(baseResponse, Member(vector, "mutate")));
                    var value = read!(capsa);
                    if (value != null)
                    {
                        failures.Add(Id(vector) + ": " + path + " reads as " + (value is Array array ? "[" + string.Join(",", array.Cast<object>()) + "]" : value.ToString()));
                    }
                }
                catch (Exception error)
                {
                    failures.Add(Id(vector) + ": the call failed with " + error.GetType().Name + ": " + error.Message);
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " of 50 accepted vectors failed:\n" + string.Join("\n", failures));
        }

        [Fact]
        public async Task GetCapsaRaw_returns_the_sizes_at_their_limits_as_the_server_sent_them()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var kept = Member(section, "kept").EnumerateArray().ToArray();
            Assert.Equal(6, kept.Length);
            var members = new Dictionary<string, Func<Capsa, long?>>
            {
                ["totalSize"] = c => c.TotalSize,
                ["files.0.size"] = c => c.Files[0].Size,
                ["files.0.originalSize"] = c => c.Files[0].OriginalSize,
            };
            foreach (var vector in kept)
            {
                Assert.True(members.TryGetValue(Str(vector, "member"), out var read), "no model member for " + Str(vector, "member"));

                var capsa = await RawCapsaFetched(capsaId, RawCapsaMutated(baseResponse, Member(vector, "mutate")));

                Assert.Equal(Member(vector, "value").GetInt64(), read!(capsa));
            }
        }

        [Fact]
        public async Task GetCapsaRaw_returns_a_response_with_a_member_no_capsa_has_without_that_member_and_keeps_it_in_the_text()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var unknown = Member(section, "unknown").EnumerateArray().ToArray();
            Assert.Equal(8, unknown.Length);
            var failures = new List<string>();
            foreach (var vector in unknown)
            {
                var capsa = await RawCapsaFetched(capsaId, RawCapsaMutated(baseResponse, Member(vector, "mutate")));
                var written = JsonNode.Parse(JsonSerializer.Serialize(
                    capsa,
                    new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull }))!;
                var path = Member(Member(vector, "mutate"), "set").EnumerateArray().ToArray();
                JsonNode? holder = written;
                for (var i = 0; i < path.Length - 1 && holder != null; i++)
                {
                    holder = path[i].ValueKind == JsonValueKind.Number ? holder[path[i].GetInt32()] : holder[path[i].GetString()!];
                }
                if (holder is not JsonObject holderObject || holderObject.ContainsKey(path[path.Length - 1].GetString()!))
                {
                    failures.Add(Id(vector) + ": the member is in the returned capsa");
                }
                if (capsa.Json == null || !capsa.Json.Contains("somethingNew"))
                {
                    failures.Add(Id(vector) + ": the text lost the member");
                }
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }

        [Fact]
        public void GetCapsa_hands_out_nothing_it_does_not_know_or_refuses_with_the_code_of_the_row()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var (partyId, privateKey) = RawCapsaParty(section);
            var failures = new List<string>();
            foreach (var vector in Member(section, "unknown").EnumerateArray())
            {
                var response = RawCapsaMutated(baseResponse, Member(vector, "mutate"));
                var code = Member(vector, "getCapsa");
                try
                {
                    var received = CapsaDecryptor.ParseCapsaText(response.ToJsonString(), capsaId);
                    using var opened = CapsaDecryptor.Decrypt(received, capsaId, new[] { privateKey }, partyId, false);
                    if (code.ValueKind != JsonValueKind.Null)
                    {
                        failures.Add(Id(vector) + ": the capsa opened, expected " + code.GetString());
                        continue;
                    }
                    var parts = new object?[] { opened.Files, opened.Keychain, opened.Signatures, opened.Metadata, opened.AccessControl, opened.EncryptedCapsa };
                    foreach (var part in parts)
                    {
                        if (JsonSerializer.Serialize(part).Contains("somethingNew")) failures.Add(Id(vector) + ": a part still holds the member");
                    }
                }
                catch (CapsaraException error)
                {
                    if (code.ValueKind == JsonValueKind.Null || code.GetString() != error.Code
                        || error.Message != Str(vector, "getCapsaMessage") || !DetailsAreJust(error, capsaId))
                    {
                        failures.Add(Id(vector) + ": " + error.Code + ", " + error.Message + ", expected " + code);
                    }
                }
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }

        [Fact]
        public async Task A_size_written_with_a_fraction_beyond_its_precision_reads_as_its_rounded_value()
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);
            var response = JsonNode.Parse(baseResponse.ToJsonString())!.AsObject();
            response["files"]![0]!["size"] = JsonNode.Parse("4503599627370496.5");
            response["totalSize"] = JsonNode.Parse("4503599627370496.5");

            var capsa = await RawCapsaFetched(capsaId, response);

            Assert.Equal(4503599627370496L, capsa.Files[0].Size);
            Assert.Equal(4503599627370496L, capsa.TotalSize);
            var model = JsonSerializer.Deserialize<Capsa>(response.ToJsonString())!;
            Assert.Equal(4503599627370496L, model.TotalSize);
        }

        [Fact]
        public async Task GetCapsaRaw_refuses_a_response_of_another_format_with_its_code_and_the_capsa_id()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var format = Member(section, "format").EnumerateArray().ToArray();
            Assert.Equal(9, format.Length);
            var failures = new List<string>();
            foreach (var vector in format)
            {
                var response = RawCapsaMutated(baseResponse, Member(vector, "mutate"));
                if (Has(vector, "alsoRemove"))
                {
                    foreach (var member in Member(vector, "alsoRemove").EnumerateArray()) response.AsObject().Remove(member.GetString()!);
                }
                try
                {
                    await RawCapsaFetched(capsaId, response);
                    failures.Add(Id(vector) + ": the call returned");
                }
                catch (CapsaraException error)
                {
                    var members = error.Details is JsonElement details && details.ValueKind == JsonValueKind.Object
                        ? details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString())
                        : new Dictionary<string, string?>();
                    if (error.Code != Str(vector, "code") || members.Count != 1 || !members.TryGetValue("capsaId", out var got) || got != capsaId)
                    {
                        failures.Add(Id(vector) + ": " + error.Code + ", " + string.Join(",", members));
                    }
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " of 9 format vectors failed:\n" + string.Join("\n", failures));
        }

        /// <summary>The base response's party and its private key bundle text.</summary>
        private static (string PartyId, string PrivateKey) RawCapsaParty(JsonElement section)
        {
            var baseRef = Member(section, "base");
            var source = Vectors("capsa.json", "capsa").First(v => Id(v) == Str(baseRef, "id"));
            var partyId = Str(Member(source, "responses")[Member(baseRef, "response").GetInt32()], "partyId");
            var party = Member(source, "parties").EnumerateArray().First(p => Str(p, "partyId") == partyId);
            return (partyId, Str(party, "privateKeyBundle"));
        }

        /// <summary>What decrypting a response with the base party's key gives: null when the capsa opens, else the refusal.</summary>
        private static CapsaraException? RawCapsaDecryptRefusal(string capsaId, string partyId, string privateKey, JsonNode response)
        {
            try
            {
                var received = CapsaDecryptor.ParseCapsaText(response.ToJsonString(), capsaId);
                using var decrypted = CapsaDecryptor.Decrypt(received, capsaId, new[] { privateKey }, partyId, false);
                return null;
            }
            catch (CapsaraException error)
            {
                return error;
            }
        }

        [Fact]
        public void GetCapsa_opens_the_unchanged_response()
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);
            var (partyId, privateKey) = RawCapsaParty(document.RootElement);

            Assert.Null(RawCapsaDecryptRefusal(capsaId, partyId, privateKey, baseResponse));
        }

        [Fact]
        public void GetCapsa_refuses_every_malformed_response_with_the_code_of_its_row()
        {
            using var document = RawCapsaDocument();
            var section = document.RootElement;
            var (capsaId, baseResponse) = RawCapsaBase(section);
            var (partyId, privateKey) = RawCapsaParty(section);
            var message = Str(section, "message").Replace("{capsaId}", capsaId);
            var failures = new List<string>();
            foreach (var vector in Member(section, "rejected").EnumerateArray())
            {
                var error = RawCapsaDecryptRefusal(capsaId, partyId, privateKey, RawCapsaMutated(baseResponse, Member(vector, "mutate")));
                var code = Str(vector, "getCapsa");
                if (error == null)
                {
                    failures.Add(Id(vector) + ": the capsa was opened");
                }
                else if (error.Code != code)
                {
                    failures.Add(Id(vector) + ": " + error.Code + ", expected " + code);
                }
                else if (code == "INVALID_RESPONSE")
                {
                    var members = error.Details is JsonElement details && details.ValueKind == JsonValueKind.Object
                        ? details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString())
                        : new Dictionary<string, string?>();
                    if (error.Message != message
                        || members.Count != 3
                        || (members.TryGetValue("capsaId", out var capsaIdGot) ? capsaIdGot : null) != capsaId
                        || (members.TryGetValue("reason", out var reasonGot) ? reasonGot : null) != Str(section, "reason")
                        || (members.TryGetValue("member", out var memberGot) ? memberGot : null) != Str(vector, "member"))
                    {
                        failures.Add(Id(vector) + ": " + error.Message + ", " + string.Join(",", members));
                    }
                }
                else if (error.Message != Str(vector, "getCapsaMessage") || !DetailsAreJust(error, capsaId))
                {
                    failures.Add(Id(vector) + ": " + error.Message + ", " + error.Details);
                }
            }
            Assert.True(failures.Count == 0, failures.Count + " rejected vectors failed through getCapsa:\n" + string.Join("\n", failures));
        }

        [Fact]
        public void GetCapsa_through_the_private_key_ring_opens_the_base_and_runs_the_shape_check_too()
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);
            var (partyId, privateKey) = RawCapsaParty(document.RootElement);

            CapsaraException? Through(JsonNode response)
            {
                var ring = new Capsara.SDK.Internal.Crypto.PrivateKeyRing();
                try
                {
                    ring.SetCurrent(privateKey);
                    using var decrypted = CapsaDecryptor.Decrypt(CapsaDecryptor.ParseCapsaText(response.ToJsonString(), capsaId), capsaId, ring, partyId, false);
                    return null;
                }
                catch (CapsaraException error)
                {
                    return error;
                }
                finally
                {
                    ring.Clear();
                }
            }

            Assert.Null(Through(baseResponse));
            var without = JsonNode.Parse(baseResponse.ToJsonString())!.AsObject();
            without.Remove("totalSize");
            var refused = Through(without);

            Assert.NotNull(refused);
            Assert.Equal("INVALID_RESPONSE", refused!.Code);
            var details = Assert.IsType<JsonElement>(refused.Details);
            Assert.Equal("totalSize", details.GetProperty("member").GetString());
        }

        [Fact]
        public async Task A_text_with_its_faults_in_order_is_refused_through_GetCapsaRaw_GetCapsa_and_VerifyCapsa()
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);
            var (partyId, privateKey) = RawCapsaParty(document.RootElement);
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var order = parity.RootElement.GetProperty("capsaMessages").GetProperty("order").EnumerateArray().ToArray();
            Assert.Equal(4, order.Length);
            var failures = new List<string>();
            foreach (var row in order)
            {
                // The insert holds a backslash-u escape and goes into the text as it is
                var text = "{" + Str(row, "insert") + baseResponse.ToJsonString().Substring(1);
                var refusals = new CapsaraException?[3];
                try
                {
                    await RawCapsaFetchedText(capsaId, text);
                }
                catch (CapsaraException error)
                {
                    refusals[0] = error;
                }
                try
                {
                    using var opened = CapsaDecryptor.Decrypt(CapsaDecryptor.ParseCapsaText(text, capsaId), capsaId, new[] { privateKey }, partyId, false);
                }
                catch (CapsaraException error)
                {
                    refusals[1] = error;
                }
                try
                {
                    CapsaraClient.VerifyCapsa(text, capsaId);
                }
                catch (CapsaraException error)
                {
                    refusals[2] = error;
                }
                for (var i = 0; i < refusals.Length; i++)
                {
                    var error = refusals[i];
                    if (error == null || error.Code != Str(row, "code") || error.Message != Str(row, "message") || !DetailsAreJust(error, capsaId))
                    {
                        failures.Add(Id(row) + " path " + i + ": " + (error == null ? "accepted" : error.Code + ", " + error.Message));
                    }
                }
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }
    }
}
