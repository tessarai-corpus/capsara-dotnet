// verify-capsa.json: each vector names a capsa of capsa.json or negative.json and states what
// CapsaraClient.VerifyCapsa gives for it: the code it is refused with, or the creator it establishes.
// No private key is used anywhere in this file.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        private const int VerifyCapsaVectorTotal = 212;

        private const int MutatedVectorTotal = 34;

        /// <summary>The capsa a vector names as JSON text, and the ID it was requested by.</summary>
        private static (string Text, string RequestedId) VerifySourceOf(JsonElement vector)
        {
            var source = Member(vector, "source");
            var file = Str(source, "file");
            if (file == "capsa.json")
            {
                var capsaVector = Vectors("capsa.json", "capsa").First(v => Id(v) == Str(source, "id"));
                var response = Member(capsaVector, "responses").EnumerateArray().First(r => Str(r, "partyId") == Str(source, "partyId"));
                return (Mutated(Member(response, "capsa"), vector), Str(capsaVector, "requestedId"));
            }
            var input = Member(Negative.First(v => Id(v) == Str(source, "id")), "input");
            var requestedId = Str(input, "requestedId");
            if (Has(input, "capsaText") || Has(input, "capsaTextParts")) return (TextOf(input, "capsaText"), requestedId);
            return (Member(input, "capsa").GetRawText(), requestedId);
        }

        /// <summary>The capsa as JSON text, with one member taken away or set when the vector's mutate says so.</summary>
        private static string Mutated(JsonElement capsa, JsonElement vector)
        {
            if (!vector.TryGetProperty("mutate", out var mutate)) return capsa.GetRawText();
            var remove = mutate.TryGetProperty("remove", out var removePath);
            var path = (remove ? removePath : Member(mutate, "set")).EnumerateArray().ToArray();
            var root = JsonNode.Parse(capsa.GetRawText())!;
            var holder = root;
            for (var i = 0; i < path.Length - 1; i++) holder = Step(holder, path[i])!;
            var last = path[path.Length - 1];
            if (holder is JsonObject holderObject)
            {
                if (remove) holderObject.Remove(last.GetString()!);
                else holderObject[last.GetString()!] = JsonNode.Parse(Member(mutate, "value").GetRawText());
            }
            else
            {
                var items = (JsonArray)holder;
                if (remove) items.RemoveAt(last.GetInt32());
                else items[last.GetInt32()] = JsonNode.Parse(Member(mutate, "value").GetRawText());
            }
            return root.ToJsonString();
        }

        private static JsonNode? Step(JsonNode holder, JsonElement name) =>
            holder is JsonObject holderObject ? holderObject[name.GetString()!] : ((JsonArray)holder)[name.GetInt32()];

        /// <summary>The options a vector gives: a string is a fingerprint, an object is a public key bundle.</summary>
        private static VerifyCapsaOptions? VerifyOptionsOf(JsonElement vector)
        {
            if (!vector.TryGetProperty("expectedCreatorKey", out var key)) return null;
            var expected = key.ValueKind == JsonValueKind.String
                ? ExpectedCreatorKey.FromFingerprint(key.GetString()!)
                : ExpectedCreatorKey.FromBundle(new PublicKeyBundle(key));
            return new VerifyCapsaOptions { ExpectedCreatorKey = expected };
        }

        private static string VerifyIdOf(JsonElement vector, string sourceId) => OptStr(vector, "requestedId") ?? sourceId;

        /// <summary>Runs a verification and states how it ended with the vector's expectations, or null when it holds.</summary>
        private static string? VerifyJudge(JsonElement vector, Func<CapsaVerification> run)
        {
            var vid = Id(vector);
            string? code = null;
            string? reason = null;
            CapsaVerification? value = null;
            string? message = null;
            JsonElement? details = null;
            try
            {
                value = run();
            }
            catch (CapsaraException error)
            {
                code = error.Code;
                reason = ReasonOf(error);
                message = error.Message;
                details = error.Details as JsonElement?;
            }
            var wantCode = OptStr(vector, "expectedCode");
            if (code != wantCode) return vid + ": code " + (code ?? "none") + ", expected " + (wantCode ?? "none");
            var wantReason = OptStr(vector, "expectedReason");
            if (reason != wantReason) return vid + ": reason " + (reason ?? "none") + ", expected " + (wantReason ?? "none");
            if (wantCode != null)
            {
                // The refusal carries the vector's message and details, exactly; null details are none
                if (message != OptStr(vector, "expectedMessage")) return vid + ": message " + message + ", expected " + OptStr(vector, "expectedMessage");
                var got = details is JsonElement actual && actual.ValueKind == JsonValueKind.Object
                    ? actual.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetRawText())
                    : new Dictionary<string, string>();
                var wanted = vector.TryGetProperty("expectedDetails", out var wantDetails) && wantDetails.ValueKind == JsonValueKind.Object
                    ? wantDetails.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetRawText())
                    : new Dictionary<string, string>();
                if (got.Count != wanted.Count || wanted.Any(pair => !got.TryGetValue(pair.Key, out var value2) || value2 != pair.Value))
                {
                    return vid + ": details " + string.Join(",", got) + ", expected " + string.Join(",", wanted);
                }
                return null;
            }

            var expected = Member(vector, "expected");
            if (value == null
                || !value.Verified
                || string.Join(",", value.Algorithms) != "ML-DSA-87,ECDSA-P384-SHA384"
                || value.CapsaId != Str(expected, "capsaId")
                || value.Suite != Str(expected, "suite")
                || value.Creator != Str(expected, "creator")
                || value.CreatorKeyFingerprint != Str(expected, "creatorKeyFingerprint"))
            {
                return vid + ": the verification is not the expected one";
            }
            return null;
        }

        [Fact]
        public void Verify_capsa_vectors_give_their_codes()
        {
            var vectors = Vectors("verify-capsa.json", "verify-capsa");
            Assert.Equal(VerifyCapsaVectorTotal, vectors.Length);
            var failures = new List<string>();
            foreach (var vector in vectors)
            {
                try
                {
                    var source = VerifySourceOf(vector);
                    var failure = VerifyJudge(vector, () => CapsaraClient.VerifyCapsa(source.Text, VerifyIdOf(vector, source.RequestedId), VerifyOptionsOf(vector)));
                    if (failure != null) failures.Add(failure);
                }
                catch (Exception other)
                {
                    failures.Add(Id(vector) + ": unexpected " + other.GetType().Name + ": " + other.Message);
                }
            }
            Assert.True(
                failures.Count == 0,
                failures.Count + " of " + vectors.Length + " verify-capsa vectors failed:\n" + string.Join("\n", failures));
        }

        [Fact]
        public void A_capsa_that_is_not_given_as_text_is_a_missing_argument()
        {
            var error = Assert.Throws<CapsaraException>(() => CapsaraClient.VerifyCapsa((string)null!, "capsa_AAAAAAAAAAAAAAAAAAAAAA"));
            Assert.Equal("VALIDATION_ERROR", error.Code);
        }

        [Fact]
        public async Task GetCapsaRaw_gives_the_text_the_server_sent_which_verifies_and_stays_out_of_the_capsa_written_to_json()
        {
            var vector = Vectors("verify-capsa.json", "verify-capsa").First(v => Id(v) == "V-pin-01");
            var source = VerifySourceOf(vector);
            // The body as a server writes it need not be the text a JSON library would write
            var body = "  " + source.Text + "\n";
            var options = new CapsaraClientOptions { AccessToken = "token", Retry = new RetryConfig { MaxRetries = 0 } };
            options.Transport = new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.OK, body));
            using var client = new CapsaraClient("http://127.0.0.1:1", options);

            var capsa = await client.GetCapsaRawAsync(source.RequestedId);

            Assert.Equal(body, capsa.Json);
            var written = JsonNode.Parse(JsonSerializer.Serialize(capsa, new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull }))!.AsObject();
            Assert.False(written.ContainsKey("json") || written.ContainsKey("Json"));
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(source.Text), written));
            var failure = VerifyJudge(vector, () => CapsaraClient.VerifyCapsa(capsa.Json!, source.RequestedId));
            Assert.Null(failure);
        }

        [Fact]
        public void Both_fingerprints_are_named_when_the_creator_key_is_not_the_expected_one()
        {
            var all = Vectors("verify-capsa.json", "verify-capsa");
            var vector = all.First(v => Id(v) == "V-pin-02");
            var actual = Str(Member(all.First(v => Id(v) == "V-pin-01"), "expected"), "creatorKeyFingerprint");
            var source = VerifySourceOf(vector);

            var error = Assert.Throws<CapsaraCapsaException>(
                () => CapsaraClient.VerifyCapsa(source.Text, VerifyIdOf(vector, source.RequestedId), VerifyOptionsOf(vector)));

            Assert.Equal("FINGERPRINT_MISMATCH", error.Code);
            var details = Assert.IsType<JsonElement>(error.Details);
            var members = details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString());
            Assert.Equal(
                new Dictionary<string, string?>
                {
                    ["capsaId"] = source.RequestedId,
                    ["reason"] = "CREATOR_KEY_NOT_EXPECTED",
                    ["expected"] = Str(vector, "expectedCreatorKey"),
                    ["actual"] = actual,
                },
                members);
        }

        [Fact]
        public void A_result_cannot_be_changed()
        {
            // No public property has a setter, and the algorithm list is a read-only collection that is not an array
            foreach (var property in typeof(CapsaVerification).GetProperties())
            {
                Assert.True(property.SetMethod == null || !property.SetMethod.IsPublic, property.Name + " has a public setter");
            }
            var vector = Vectors("verify-capsa.json", "verify-capsa").First(v => Id(v) == "V-pin-01");
            var source = VerifySourceOf(vector);
            var result = CapsaraClient.VerifyCapsa(source.Text, source.RequestedId);

            Assert.False(result.Algorithms is string[]);
            var list = Assert.IsAssignableFrom<IList<string>>(result.Algorithms);
            Assert.Throws<NotSupportedException>(() => list.Add("other"));
            Assert.Throws<NotSupportedException>(() => list[0] = "other");
        }

        [Fact]
        public void The_capsa_is_named_when_the_expected_public_key_bundle_is_not_a_valid_one()
        {
            var vector = Vectors("verify-capsa.json", "verify-capsa").First(v => Id(v) == "V-pin-05");
            var source = VerifySourceOf(vector);

            var error = Assert.Throws<CapsaraCapsaException>(
                () => CapsaraClient.VerifyCapsa(source.Text, VerifyIdOf(vector, source.RequestedId), VerifyOptionsOf(vector)));

            Assert.Equal("INVALID_PUBLIC_KEY", error.Code);
            var details = Assert.IsType<JsonElement>(error.Details);
            Assert.Equal(
                new Dictionary<string, string?> { ["capsaId"] = source.RequestedId },
                details.EnumerateObject().ToDictionary(m => m.Name, m => m.Value.GetString()));
        }

        [Fact]
        public void PublicKeyBundle_FromJson_OnlyReads_AndAnInvalidBundleIsRefusedWhereItIsUsed()
        {
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var section = parity.RootElement.GetProperty("publicKeyBundleFromJson");
            foreach (var row in section.GetProperty("rows").EnumerateArray())
            {
                var value = row.GetProperty("value");
                var bundle = PublicKeyBundle.FromJson(value.GetRawText());
                var read = new[] { bundle.Suite, bundle.MlKem1024PublicKey, bundle.EcdhP384PublicKey, bundle.MlDsa87PublicKey, bundle.EcdsaP384PublicKey };
                var names = new[] { "suite", "mlKem1024PublicKey", "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey" };
                for (var i = 0; i < names.Length; i++)
                {
                    var want = value.TryGetProperty(names[i], out var member) && member.ValueKind == JsonValueKind.String ? member.GetString() : null;
                    Assert.True(read[i] == want, Id(row) + " " + names[i] + " reads as " + (read[i] ?? "null"));
                }
                var refused = Assert.ThrowsAny<CapsaraException>(() => bundle.Fingerprint());
                Assert.Equal("INVALID_PUBLIC_KEY", refused.Code);
                Assert.Equal(section.GetProperty("usedMessage").GetString(), refused.Message);
            }
            var all = Vectors("verify-capsa.json", "verify-capsa");
            foreach (var used in section.GetProperty("used").EnumerateArray())
            {
                var vector = all.First(v => Id(v) == used.GetString());
                var source = VerifySourceOf(vector);
                var bundle = PublicKeyBundle.FromJson(Member(vector, "expectedCreatorKey").GetRawText());
                var options = new VerifyCapsaOptions { ExpectedCreatorKey = ExpectedCreatorKey.FromBundle(bundle) };

                var failure = VerifyJudge(vector, () => CapsaraClient.VerifyCapsa(source.Text, VerifyIdOf(vector, source.RequestedId), options));

                Assert.Null(failure);
            }
        }

        /// <summary>The refusal verifyCapsa gives for the rawCapsa base capsa when the expected creator key is this bundle.</summary>
        private static void AssertRefusedAsTheExpectedKey(PublicKeyBundle bundle, string usedMessage, string what)
        {
            using var document = RawCapsaDocument();
            var (capsaId, baseResponse) = RawCapsaBase(document.RootElement);
            var options = new VerifyCapsaOptions { ExpectedCreatorKey = ExpectedCreatorKey.FromBundle(bundle) };

            var error = Assert.ThrowsAny<CapsaraException>(() => CapsaraClient.VerifyCapsa(baseResponse.ToJsonString(), capsaId, options));

            Assert.True(error.Code == "INVALID_PUBLIC_KEY", what + ": " + error.Code);
            Assert.True(error.Message == usedMessage, what + ": " + error.Message);
            Assert.True(DetailsAreJust(error, capsaId), what + ": " + error.Details);
        }

        [Fact]
        public void PublicKeyBundle_FromJson_ReadsAValueThatIsNotAnObject_AndTheUseRefusesIt()
        {
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var section = parity.RootElement.GetProperty("publicKeyBundleFromJson");
            var usedMessage = section.GetProperty("usedMessage").GetString()!;
            var notObjects = section.GetProperty("notObjects").EnumerateArray().ToArray();
            Assert.Equal(6, notObjects.Length);
            foreach (var value in notObjects)
            {
                var bundle = PublicKeyBundle.FromJson(value.GetRawText());

                Assert.Null(bundle.Suite);
                Assert.Null(bundle.MlKem1024PublicKey);
                Assert.Null(bundle.EcdhP384PublicKey);
                Assert.Null(bundle.MlDsa87PublicKey);
                Assert.Null(bundle.EcdsaP384PublicKey);
                AssertRefusedAsTheExpectedKey(bundle, usedMessage, value.GetRawText());
                var refused = Assert.ThrowsAny<CapsaraException>(() => bundle.Fingerprint());
                Assert.Equal("INVALID_PUBLIC_KEY", refused.Code);
                Assert.Equal(usedMessage, refused.Message);
            }
        }

        [Fact]
        public void PublicKeyBundle_FromJson_ReadsAValidBundle_AndItsFingerprintIsTheOneTheVectorStates()
        {
            var source = Vectors("capsa.json", "capsa").First(v => Id(v) == "capsa-001");
            var party = Member(source, "parties")[0];
            var bundleJson = Member(party, "publicKeyBundle");
            var text = bundleJson.ValueKind == JsonValueKind.String ? bundleJson.GetString()! : bundleJson.GetRawText();

            Assert.Equal(Str(party, "fingerprint"), PublicKeyBundle.FromJson(text).Fingerprint());
        }

        [Fact]
        public void PublicKeyBundle_FromJson_ReadsAPrivateKeyBundle_AndTheUseAndTheFingerprintRefuseIt()
        {
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var section = parity.RootElement.GetProperty("publicKeyBundleFromJson");
            var reference = section.GetProperty("privateBundle");
            var source = Vectors("capsa.json", "capsa").First(v => Id(v) == reference.GetProperty("id").GetString());
            var party = Member(source, "parties")[reference.GetProperty("party").GetInt32()];

            var bundle = PublicKeyBundle.FromJson(Str(party, "privateKeyBundle"));

            AssertRefusedAsTheExpectedKey(bundle, section.GetProperty("usedMessage").GetString()!, "the private key bundle");
            var refused = Assert.ThrowsAny<CapsaraException>(() => bundle.Fingerprint());
            Assert.Equal("INVALID_PUBLIC_KEY", refused.Code);
            Assert.Equal(section.GetProperty("usedMessage").GetString(), refused.Message);
        }

        [Fact]
        public void PublicKeyBundle_FromJson_RefusesTextThatIsNotOneJsonValue()
        {
            using var parity = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var rows = parity.RootElement.GetProperty("publicKeyBundleFromJson").GetProperty("text").EnumerateArray().ToArray();
            Assert.Equal(4, rows.Length);
            foreach (var row in rows)
            {
                var error = Assert.ThrowsAny<CapsaraException>(() => PublicKeyBundle.FromJson(Str(row, "text")));

                Assert.True(error.Code == Str(row, "code"), Id(row) + ": " + error.Code);
            }
        }
    }
}
