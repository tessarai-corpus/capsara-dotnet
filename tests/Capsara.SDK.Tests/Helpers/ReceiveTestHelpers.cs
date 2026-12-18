using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// One real capsa for the receiving tests: the creator sends it to a recipient that has a delegate,
    /// with a subject, a body, structured data and two files. Every response is written fresh from it,
    /// so a test can change one member without touching another test's copy.
    /// </summary>
    internal sealed class ReceiveScenario
    {
        public const string CreatorId = "party_creator";
        public const string RecipientId = "party_recipient";
        public const string DelegateId = "party_delegate";

        public const string Subject = "Test subject";
        public const string Body = "Test body";

        /// <summary>600 bytes that compress well: the first file, sent gzip-compressed.</summary>
        public static readonly byte[] CompressibleContent = Enumerable.Repeat((byte)'a', 600).ToArray();

        /// <summary>The second file, sent as it is.</summary>
        public static readonly byte[] RawContent = Encoding.UTF8.GetBytes("raw file bytes, sent without compression");

        private static readonly Lazy<TestKey> OtherKeyOnce = new(() => TestKeys.Generate());
        private static readonly Lazy<ReceiveScenario> BaseOnce = new(() => CreateAsync().GetAwaiter().GetResult());

        /// <summary>A scenario around a capsa built by the test.</summary>
        public ReceiveScenario(BuiltCapsa built)
        {
            Built = built;
        }

        /// <summary>The scenario every test shares; read it, never change it.</summary>
        public static ReceiveScenario Base => BaseOnce.Value;

        public static TestKey CreatorKey => TestKeys.Primary;

        public static TestKey RecipientKey => TestKeys.Secondary;

        public static TestKey DelegateKey => TestKeys.Tertiary;

        /// <summary>A valid key bundle that no capsa of the scenario was built for.</summary>
        public static TestKey OtherKey => OtherKeyOnce.Value;

        public BuiltCapsa Built { get; }

        public string CapsaId => Built.Capsa.PackageId;

        /// <summary>The private key bundle of a party of the scenario.</summary>
        public static TestKey KeyOf(string partyId) =>
            partyId == CreatorId ? CreatorKey : partyId == DelegateId ? DelegateKey : RecipientKey;

        /// <summary>The structured data of the capsa.</summary>
        public static IDictionary<string, object> StructuredData() => new Dictionary<string, object>
        {
            ["claimId"] = "CLM-1",
            ["note"] = "hello",
        };

        public static async Task<ReceiveScenario> CreateAsync()
        {
            var built = await TestHelpers.BuildCapsaAsync(
                CreatorId,
                CreatorKey,
                RecipientId,
                RecipientKey,
                subject: Subject,
                body: Body,
                structured: StructuredData(),
                files: new[]
                {
                    new FileInput { Filename = "notes.txt", Data = CompressibleContent, Mimetype = "text/plain", Compress = true },
                    new FileInput { Filename = "raw.bin", Data = RawContent, Mimetype = "application/octet-stream", Compress = false },
                },
                extraPartyKeys: new[] { DelegateKey.ForParty(DelegateId, new[] { RecipientId }) }).ConfigureAwait(false);
            return new ReceiveScenario(built);
        }

        /// <summary>A fresh response as the server gives it to a party: that party's own entry only.</summary>
        public JsonObject Response(string partyId = RecipientId) =>
            TestHelpers.ResponseObjectFor(Built, CreatorId, CreatorKey, partyId);

        /// <summary>A fresh response whose keychain holds every entry of the capsa, with its digests.</summary>
        public JsonObject CompleteResponse(string partyId = RecipientId)
        {
            var response = Response(partyId);
            response["keychain"]!.AsObject()["keys"] = AllEntries();
            return response;
        }

        /// <summary>Every keychain entry of the built capsa, as the server stores it.</summary>
        public JsonArray AllEntries()
        {
            var entries = new JsonArray();
            foreach (var entry in Built.Capsa.Keychain.Keys)
            {
                entries.Add(ReceiveTestHelpers.ToNode(entry));
            }
            return entries;
        }

        /// <summary>The 32-byte master key, taken from the recipient's own decryption.</summary>
        public byte[] MasterKey()
        {
            using var opened = ReceiveTestHelpers.Open(this, Response(), RecipientId);
            return (byte[])opened.GetMasterKey().Clone();
        }

        /// <summary>The uploaded blob of a file, as it stands in blob storage.</summary>
        public byte[] Blob(int index) => (byte[])Built.Files[index].Data.Clone();
    }

    /// <summary>Helpers for tests that open, tamper with and refuse capsas.</summary>
    internal static class ReceiveTestHelpers
    {
        private static readonly JsonSerializerOptions NodeOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        };

        public static JsonNode ToNode<T>(T value) => JsonSerializer.SerializeToNode(value, NodeOptions)!;

        public static JsonObject Clone(JsonObject value) => JsonNode.Parse(value.ToJsonString())!.AsObject();

        public static JsonElement Element(JsonObject value)
        {
            using var document = JsonDocument.Parse(value.ToJsonString());
            return document.RootElement.Clone();
        }

        public static JsonObject Entry(JsonObject response, int index = 0) => response["keychain"]!["keys"]![index]!.AsObject();

        public static JsonObject File(JsonObject response, int index = 0) => response["files"]![index]!.AsObject();

        public static JsonObject Signature(JsonObject response, int index) => response["signatures"]![index]!.AsObject();

        public static string Text(JsonNode? node) => node!.GetValue<string>();

        /// <summary>Another valid base64url value of the same length: one bit of the first byte is changed.</summary>
        public static string OtherValue(string base64url)
        {
            var bytes = SuiteBytes.TryB64u(base64url)!;
            bytes[0] ^= 0x01;
            return SuiteBytes.B64u(bytes);
        }

        /// <summary>A valid base64url value of this many bytes, all the same.</summary>
        public static string Filled(int length, byte value) => SuiteBytes.B64u(Enumerable.Repeat(value, length).ToArray());

        public static IReadOnlyList<string> Digests(JsonObject response) =>
            response["keychain"]!["digests"]!.AsArray().Select(item => item!.GetValue<string>()).ToList();

        public static void SetDigests(JsonObject response, IEnumerable<string> digests)
        {
            var array = new JsonArray();
            foreach (var digest in digests) array.Add(digest);
            response["keychain"]!.AsObject()["digests"] = array;
        }

        /// <summary>Opens a response as a party, with that party's own private key bundle (or the given one).</summary>
        public static DecryptedCapsa Open(ReceiveScenario scenario, JsonObject response, string partyId = ReceiveScenario.RecipientId, TestKey? key = null)
        {
            var ring = PrivateKeyRing.FromCurrent((key ?? ReceiveScenario.KeyOf(partyId)).PrivateKeyBundle);
            return CapsaDecryptor.Decrypt(Element(response), scenario.CapsaId, ring, partyId);
        }

        /// <summary>The refusal of a response for a party, which must be a capsa error.</summary>
        public static CapsaraCapsaException Refusal(
            ReceiveScenario scenario,
            JsonObject response,
            string partyId = ReceiveScenario.RecipientId,
            PrivateKeyRing? ring = null,
            string? requestedId = null,
            bool localKeychain = false)
        {
            ring ??= PrivateKeyRing.FromCurrent(ReceiveScenario.KeyOf(partyId).PrivateKeyBundle);
            var element = Element(response);
            var id = requestedId ?? scenario.CapsaId;
            return Assert.Throws<CapsaraCapsaException>(() =>
            {
                using var opened = CapsaDecryptor.Decrypt(element, id, ring, partyId, localKeychain);
            });
        }

        /// <summary>One code, status 0, only the capsa ID in the details, and the message of the code (or the stated one).</summary>
        public static void ExpectRefusal(CapsaraCapsaException error, string code, string capsaId, string? message = null, string? fingerprint = null)
        {
            error.Code.Should().Be(code);
            error.StatusCode.Should().Be(0);
            error.Message.Should().Be(message ?? SuiteCodes.MessageFor(code));
            error.Details.Should().NotBeNull();
            var expectedDetails = "{\"capsaId\":" + JsonSerializer.Serialize(capsaId)
                + (fingerprint == null ? string.Empty : ",\"fingerprint\":" + JsonSerializer.Serialize(fingerprint)) + "}";
            error.Details!.Value.GetRawText().Should().Be(expectedDetails);
        }

        /// <summary>The encrypted text members of one of the three text fields: ciphertext, IV and tag.</summary>
        public static string[] FieldMembers(string field)
        {
            foreach (var names in CapsaShape.TextFields)
            {
                if (names[0] == field) return new[] { names[1], names[2], names[3] };
            }
            throw new ArgumentException("Not a text field: " + field);
        }

        /// <summary>
        /// Replaces the encrypted content of a text field ("subject", "body" or "structured") with the
        /// encryption of chosen bytes under the capsa's master key, keeping the field's IV, and signs the
        /// response again with the creator's key. It is how a capsa is made whose signatures are good and
        /// whose content is not what a receiver can accept.
        /// </summary>
        public static void ReplaceContentAndSign(ReceiveScenario scenario, JsonObject response, string field, byte[] plaintext)
        {
            var members = FieldMembers(field);
            var iv = SuiteBytes.TryB64u(Text(response[members[1]]))!;
            using var aes = AesGcmProviderFactory.Create();
            var encrypted = aes.Encrypt(plaintext, scenario.MasterKey(), iv);
            response[members[0]] = encrypted.EncryptedData;
            response[members[2]] = encrypted.AuthTag;
            Sign(scenario, response);
        }

        /// <summary>Signs a response again, as its creator, over the canonical string of what it now holds.</summary>
        public static void Sign(ReceiveScenario scenario, JsonObject response)
        {
            using var creator = KeyBundles.LoadPrivateBundle(ReceiveScenario.CreatorKey.PrivateKeyBundle);
            var canonical = CapsaDigests.CanonicalString(
                Element(response),
                scenario.CapsaId,
                ReceiveScenario.CreatorId,
                creator.Fingerprint,
                Digests(response));
            DualSignature.Sign(creator, SuiteBytes.Utf8(canonical), out var mlDsa, out var ecdsa);
            response["signatures"] = new JsonArray
            {
                new JsonObject { ["algorithm"] = Suite.MlDsaAlgorithm, ["signature"] = SuiteBytes.B64u(mlDsa) },
                new JsonObject { ["algorithm"] = Suite.EcdsaAlgorithm, ["signature"] = SuiteBytes.B64u(ecdsa) },
            };
        }

        /// <summary>The members of a verified file that a download needs, from a decrypted capsa's file entry.</summary>
        public static VerifiedFile VerifiedFileOf(EncryptedFile file) => new()
        {
            Size = file.Size,
            Hash = file.Hash,
            IV = file.IV,
            AuthTag = file.AuthTag,
            Compressed = file.Compressed == true,
            OriginalSize = file.OriginalSize,
            EncryptedFilename = file.EncryptedFilename,
            FilenameIV = file.FilenameIV,
            FilenameAuthTag = file.FilenameAuthTag,
        };
    }
}
