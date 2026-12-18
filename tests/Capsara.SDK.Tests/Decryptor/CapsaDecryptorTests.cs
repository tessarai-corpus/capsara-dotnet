using System;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;
using static Capsara.SDK.Tests.Helpers.ReceiveTestHelpers;

namespace Capsara.SDK.Tests.Decryptor
{
    /// <summary>
    /// Tests for CapsaDecryptor on real capsas: who can open one, what the result holds, which key is
    /// used, and how files and file names are opened. The order of the checks and the code of each
    /// refusal are in ReceiverOrderTests.
    /// </summary>
    [Collection("SharedKeys")]
    public class CapsaDecryptorTests
    {
        private static ReceiveScenario Scenario => ReceiveScenario.Base;

        private static string CapsaId => Scenario.CapsaId;

        private static DecryptedCapsa OpenAs(string partyId) => Open(Scenario, Scenario.Response(partyId), partyId);

        // ---- opening ----

        /// <summary>The structured data of an opened capsa as JSON.</summary>
        private static JsonElement StructuredElement(DecryptedCapsa result) => JsonSerializer.SerializeToElement(result.Structured);

        [Fact]
        public void Decrypt_RecipientView_ReturnsDecryptedCapsa()
        {
            using var result = OpenAs(ReceiveScenario.RecipientId);

            result.Id.Should().Be(CapsaId);
            result.Creator.Should().Be(ReceiveScenario.CreatorId);
            result.Subject.Should().Be("Test subject");
            result.Body.Should().Be("Test body");
            result.Structured.Should().ContainKey("claimId");
            StructuredElement(result).GetProperty("claimId").GetString().Should().Be("CLM-1");
            result.CreatorKeyFingerprint.Should().Be(ReceiveScenario.CreatorKey.Fingerprint);
            result.GetMasterKey().Length.Should().Be(32);
        }

        [Theory]
        [InlineData("party_recipient")]
        [InlineData("party_creator")]
        [InlineData("party_delegate")]
        public void Decrypt_EveryPartyOpensItsOwnEntryWithItsOwnPrivateKeyBundle(string partyId)
        {
            using var result = OpenAs(partyId);

            result.Subject.Should().Be("Test subject");
            result.Body.Should().Be("Test body");
            // The caller's own entry, and for the recipient also the entry of the delegate that acts for it
            result.Keychain.Keys.Select(entry => entry.Party).Should().Contain(partyId);
            result.Keychain.Keys.Length.Should().Be(partyId == ReceiveScenario.RecipientId ? 2 : 1);
        }

        [Fact]
        public void Decrypt_EveryPartyGetsTheSameMasterKey()
        {
            using var recipient = OpenAs(ReceiveScenario.RecipientId);
            using var creator = OpenAs(ReceiveScenario.CreatorId);
            using var delegated = OpenAs(ReceiveScenario.DelegateId);

            recipient.GetMasterKey().Should().HaveCount(32);
            creator.GetMasterKey().Should().Equal(recipient.GetMasterKey());
            delegated.GetMasterKey().Should().Equal(recipient.GetMasterKey());
        }

        [Fact]
        public void Decrypt_DelegateOpensThroughItsEntryForThePartyItActsFor()
        {
            // The response holds the delegate's entry; the caller names the party the delegate acts for
            var response = Scenario.Response(ReceiveScenario.DelegateId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.DelegateKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), CapsaId, ring, ReceiveScenario.RecipientId);

            result.Subject.Should().Be("Test subject");
            result.Keychain.Keys[0].Party.Should().Be(ReceiveScenario.DelegateId);
            result.Keychain.Keys[0].Permissions.Should().Equal("delegate");
            result.Keychain.Keys[0].ActingFor.Should().Equal(ReceiveScenario.RecipientId);
        }

        [Fact]
        public void Decrypt_OnlyEntryWithoutPartyId_IsUsed()
        {
            // The delegate's response holds one entry: its own
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.DelegateKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(Scenario.Response(ReceiveScenario.DelegateId)), CapsaId, ring, null);

            result.Subject.Should().Be("Test subject");
            result.Keychain.Keys.Should().HaveCount(1);
        }

        [Fact]
        public void Decrypt_SeveralEntriesWithoutPartyId_ThrowsPrivateKeyNotAvailable()
        {
            // The recipient's response holds its own entry and its delegate's: there is nothing to choose by
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(Scenario.Response()), CapsaId, ring, null));

            ExpectRefusal(ex, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId);
        }

        [Fact]
        public void Decrypt_CompleteKeychainWithPartyId_UsesThatEntry()
        {
            foreach (var partyId in new[] { ReceiveScenario.RecipientId, ReceiveScenario.CreatorId, ReceiveScenario.DelegateId })
            {
                using var result = Open(Scenario, Scenario.CompleteResponse(), partyId);

                result.Subject.Should().Be("Test subject");
                result.Keychain.Keys.Length.Should().BeGreaterThan(1);
            }
        }

        [Fact]
        public void Decrypt_PartyIdNotFirstEntry_UsesItsOwnEntry()
        {
            var response = Scenario.CompleteResponse();
            var entries = response["keychain"]!["keys"]!.AsArray();
            var recipient = entries.First(entry => Text(entry!["party"]) == ReceiveScenario.RecipientId)!.DeepClone();
            var reordered = new JsonArray();
            foreach (var entry in entries.Where(entry => Text(entry!["party"]) != ReceiveScenario.RecipientId)) reordered.Add(entry!.DeepClone());
            reordered.Add(recipient);
            response["keychain"]!.AsObject()["keys"] = reordered;
            Text(Entry(response)["party"]).Should().NotBe(ReceiveScenario.RecipientId);

            using var result = Open(Scenario, response, ReceiveScenario.RecipientId);

            result.GetMasterKey().Length.Should().Be(32);
        }

        [Fact]
        public void Decrypt_OwnEntryAndAnEntryActingForTheSameParty_PrefersTheOwnEntry()
        {
            var response = Scenario.CompleteResponse();
            var entries = response["keychain"]!["keys"]!.AsArray();
            var delegateEntry = entries.First(entry => Text(entry!["party"]) == ReceiveScenario.DelegateId)!.DeepClone();
            var recipientEntry = entries.First(entry => Text(entry!["party"]) == ReceiveScenario.RecipientId)!.DeepClone();
            // The delegate's entry comes first and acts for the recipient; the recipient's own entry still wins
            response["keychain"]!.AsObject()["keys"] = new JsonArray { delegateEntry, recipientEntry };

            using var result = Open(Scenario, response, ReceiveScenario.RecipientId);

            result.GetMasterKey().Length.Should().Be(32);
        }

        [Fact]
        public async Task Decrypt_ResponseWithoutAnyText_LeavesSubjectBodyAndStructuredNull()
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                subject: null,
                body: null,
                files: new[] { new FileInput { Filename = "only.txt", Data = Encoding.UTF8.GetBytes("only a file") } });
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId);

            result.Subject.Should().BeNull();
            result.Body.Should().BeNull();
            result.Structured.Should().BeNull();
            result.Files.Should().HaveCount(1);
        }

        [Fact]
        public async Task Decrypt_EmptyTextMembers_AreTreatedLikeMissingOnes()
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                body: null);
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            response.ContainsKey("encryptedBody").Should().BeFalse();
            response["encryptedBody"] = string.Empty;
            response["bodyIV"] = string.Empty;
            response["bodyAuthTag"] = string.Empty;
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId);

            result.Subject.Should().Be("Test subject");
            result.Body.Should().BeNull();
        }

        // ---- the result ----

        [Fact]
        public void Decrypt_Result_HoldsTheFieldsOfTheCapsa()
        {
            var response = Scenario.Response();

            using var result = Open(Scenario, response);

            result.Id.Should().Be(CapsaId);
            result.CreatedAt.Should().Be(TestHelpers.ResponseTimestamp);
            result.UpdatedAt.Should().Be(TestHelpers.ResponseTimestamp);
            result.Status.Should().Be(CapsaStatus.Active);
            result.Version.Should().Be("3.0.0");
            result.Suite.Should().Be("CAPSARA-PQ1");
            result.Files.Select(file => file.FileId).Should().Equal(Scenario.Built.Capsa.Files.Select(file => file.FileId));
            result.Signatures.Select(signature => signature.Algorithm).Should().Equal("ML-DSA-87", "ECDSA-P384-SHA384");
            result.Stats.FileCount.Should().Be(2);
            result.EncryptedCapsa.Id.Should().Be(CapsaId);
        }

        [Fact]
        public void Decrypt_TotalSize_IsTheSumOfTheSignedFileSizes()
        {
            var sum = Scenario.Built.Capsa.Files.Sum(file => file.Size);

            using var result = OpenAs(ReceiveScenario.RecipientId);

            result.Stats.TotalSize.Should().Be(sum);
            sum.Should().Be(Scenario.Built.Files[0].Data.Length + ReceiveScenario.RawContent.Length);
        }

        [Fact]
        public void Decrypt_TotalSizeMember_IsNeverUsedForTheStatsButMustBeASize()
        {
            var sum = Scenario.Built.Capsa.Files.Sum(file => file.Size);
            var changed = Scenario.Response();
            changed["totalSize"] = sum + 1_000_000;
            var missing = Scenario.Response();
            missing.Remove("totalSize");
            var text = Scenario.Response();
            text["totalSize"] = "twelve";

            using var one = Open(Scenario, changed);
            Action openMissing = () => Open(Scenario, missing).Dispose();
            Action openText = () => Open(Scenario, text).Dispose();

            one.Stats.TotalSize.Should().Be(sum);
            openMissing.Should().Throw<CapsaraException>().Which.Code.Should().Be("INVALID_RESPONSE");
            openText.Should().Throw<CapsaraException>().Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task Decrypt_Metadata_IsPassedThrough()
        {
            var related = new[] { "capsa_" + new string('r', 22) };
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                configure: builder => builder.EditMetadata(m => m.RelatedPackages = related));
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId);

            result.Metadata!.RelatedPackages.Should().Equal(related);
        }

        [Fact]
        public void Decrypt_MasterKey_IsZeroedWhenTheResultIsDisposed()
        {
            var result = OpenAs(ReceiveScenario.RecipientId);
            var key = result.GetMasterKey();
            key.Any(b => b != 0).Should().BeTrue();

            result.Dispose();

            key.All(b => b == 0).Should().BeTrue();
            Assert.Throws<ObjectDisposedException>(() => result.GetMasterKey());
        }

        [Fact]
        public void ClearMasterKey_ZeroesTheKeyAndCanBeCalledAgain()
        {
            using var result = OpenAs(ReceiveScenario.RecipientId);
            var key = result.GetMasterKey();

            result.ClearMasterKey();
            result.ClearMasterKey();

            key.All(b => b == 0).Should().BeTrue();
            Assert.Throws<InvalidOperationException>(() => result.GetMasterKey());
        }

        [Fact]
        public void Decrypt_CopyWithOwnKey_KeepsItsKeyWhenTheOriginalIsDisposed()
        {
            var result = OpenAs(ReceiveScenario.RecipientId);
            var copy = result.CopyWithOwnKey();

            result.Dispose();

            copy.GetMasterKey().Any(b => b != 0).Should().BeTrue();
            copy.Dispose();
        }

        // ---- status ----

        [Theory]
        [InlineData("active", CapsaStatus.Active)]
        [InlineData("soft_deleted", CapsaStatus.SoftDeleted)]
        [InlineData("expired", CapsaStatus.Expired)]
        public void Decrypt_KnownStatus_IsParsed(string status, CapsaStatus parsed)
        {
            // The status is the server's own statement and is not signed
            var response = Scenario.Response();
            response["status"] = status;

            using var result = Open(Scenario, response);

            result.Status.Should().Be(parsed);
        }

        [Theory]
        [InlineData("archived")]
        [InlineData("ACTIVE")]
        [InlineData("")]
        public void Decrypt_UnknownStatus_IsUnknownNotActive(string status)
        {
            var response = Scenario.Response();
            response["status"] = status;

            using var result = Open(Scenario, response);

            result.Status.Should().Be(CapsaStatus.Unknown);
        }

        [Fact]
        public void Decrypt_MissingOrNullStatus_StaysNull()
        {
            var missing = Scenario.Response();
            missing.Remove("status");
            var nothing = Scenario.Response();
            nothing["status"] = null;

            using var one = Open(Scenario, missing);
            using var two = Open(Scenario, nothing);

            one.Status.Should().BeNull();
            two.Status.Should().BeNull();
        }

        /// <summary>A complete capsa response (the first response of the shared capsa vector) with the given status member.</summary>
        private static System.Text.Json.Nodes.JsonObject CompleteCapsaWithStatus(System.Text.Json.Nodes.JsonNode? status, bool nullStatus = false)
        {
            var capsa = Capsara.SDK.Tests.Vectors.Pq1VectorTests.CompleteCapsaResponse();
            capsa.Remove("status");
            if (status != null || nullStatus) capsa["status"] = status;
            return capsa;
        }

        [Fact]
        public void CapsaModels_StatusMissingFromJson_IsNull()
        {
            var capsa = JsonSerializer.Deserialize<Capsa>(CompleteCapsaWithStatus(null).ToJsonString())!;
            var summary = JsonSerializer.Deserialize<CapsaSummary>("{\"id\":\"c\"}")!;
            var summaryWithStatus = JsonSerializer.Deserialize<CapsaSummary>("{\"id\":\"c\",\"status\":\"soft_deleted\"}")!;

            capsa.Status.Should().BeNull();
            summary.Status.Should().BeNull();
            summaryWithStatus.Status.Should().Be(CapsaStatus.SoftDeleted);
        }

        [Theory]
        [InlineData("archived")]
        [InlineData("ACTIVE")]
        [InlineData("")]
        [InlineData("deleted")]
        public void CapsaModels_UnknownStatusText_IsReadAsUnknown(string text)
        {
            var capsa = JsonSerializer.Deserialize<Capsa>(CompleteCapsaWithStatus(JsonValue.Create(text)).ToJsonString())!;
            var summary = JsonSerializer.Deserialize<CapsaSummary>("{\"id\":\"c\",\"status\":\"" + text + "\"}")!;

            capsa.Status.Should().Be(CapsaStatus.Unknown);
            summary.Status.Should().Be(CapsaStatus.Unknown);
        }

        [Fact]
        public void CapsaModels_NullStatusAndStatusThatIsNotText_AreNullAndUnknown()
        {
            var nothing = JsonSerializer.Deserialize<Capsa>(CompleteCapsaWithStatus(null, true).ToJsonString())!;
            var number = JsonSerializer.Deserialize<Capsa>(CompleteCapsaWithStatus(JsonValue.Create(7)).ToJsonString())!;

            nothing.Status.Should().BeNull();
            number.Status.Should().Be(CapsaStatus.Unknown);
        }

        [Fact]
        public void CapsaStatusExtensions_FromApiString_GivesUnknownForUnknownTextAndNullForNull()
        {
            CapsaStatusExtensions.FromApiString("active").Should().Be(CapsaStatus.Active);
            CapsaStatusExtensions.FromApiString("soft_deleted").Should().Be(CapsaStatus.SoftDeleted);
            CapsaStatusExtensions.FromApiString("expired").Should().Be(CapsaStatus.Expired);
            CapsaStatusExtensions.FromApiString("archived").Should().Be(CapsaStatus.Unknown);
            CapsaStatusExtensions.FromApiString(string.Empty).Should().Be(CapsaStatus.Unknown);
            CapsaStatusExtensions.FromApiString(null).Should().BeNull();
        }

        [Fact]
        public void CapsaStatusExtensions_ToApiString_Unknown_IsUnknown()
        {
            CapsaStatus.Unknown.ToApiString().Should().Be("unknown");
            CapsaStatus.Active.ToApiString().Should().Be("active");
            CapsaStatus.SoftDeleted.ToApiString().Should().Be("soft_deleted");
            CapsaStatus.Expired.ToApiString().Should().Be("expired");
        }

        // ---- content ----

        [Fact]
        public void Decrypt_ObjectStructured_IsRead()
        {
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "structured", Encoding.UTF8.GetBytes("{\"claim\":\"c-1\",\"n\":2}"));

            using var result = Open(Scenario, response);

            result.Structured.Should().ContainKey("claim");
            StructuredElement(result).ValueKind.Should().Be(JsonValueKind.Object);
            StructuredElement(result).GetProperty("n").GetInt32().Should().Be(2);
        }

        [Theory]
        [InlineData("[1,2]")]
        [InlineData("\"text\"")]
        [InlineData("5")]
        [InlineData("null")]
        [InlineData("true")]
        [InlineData("not json")]
        public void Decrypt_StructuredThatIsNotAnObject_ThrowsContentDecryptionFailed(string json)
        {
            // Signed by the creator, so every signature is good; every SDK refuses it the same way
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "structured", Encoding.UTF8.GetBytes(json));

            var ex = Refusal(Scenario, response);

            ExpectRefusal(ex, "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Theory]
        [InlineData("{\"\\ud800\":1}")]
        [InlineData("{\"a\":\"\\ud800\"}")]
        [InlineData("{\"a\":\"\\udc00x\"}")]
        [InlineData("{\"a\":1,\"a\":2}")]
        [InlineData("{\"a\":1} {\"b\":2}")]
        [InlineData("{\"a\":1}x")]
        [InlineData("{\"a\":1e400}")]
        [InlineData("{\"a\":[1e999]}")]
        public void Decrypt_StructuredThatTheStrictRulesRefuse_ThrowsContentDecryptionFailed(string json)
        {
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "structured", Encoding.UTF8.GetBytes(json));

            var ex = Refusal(Scenario, response);

            ExpectRefusal(ex, "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Fact]
        public void Decrypt_StructuredNestedPastDepth64_ThrowsContentDecryptionFailed()
        {
            var json = string.Concat(Enumerable.Repeat("{\"a\":", 65)) + "1" + new string('}', 65);
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "structured", Encoding.UTF8.GetBytes(json));

            ExpectRefusal(Refusal(Scenario, response), "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Fact]
        public void Decrypt_StructuredWithAPairedSurrogateAndBinary64Numbers_Opens()
        {
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "structured", Encoding.UTF8.GetBytes("{\"s\":\"\\ud83d\\ude00\",\"n\":1.5e300}"));

            using var result = Open(Scenario, response);

            StructuredElement(result).GetProperty("s").GetString().Should().Be("\ud83d\ude00");
            result.Structured.Should().ContainKey("n");
        }

        [Fact]
        public void Decrypt_SubjectEncryptedWithAnotherTag_ThrowsContentDecryptionFailed()
        {
            // The creator signed a tag that does not belong to the ciphertext
            var response = Scenario.Response();
            response["subjectAuthTag"] = OtherValue(Text(response["subjectAuthTag"]));
            Sign(Scenario, response);

            ExpectRefusal(Refusal(Scenario, response), "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Fact]
        public void Decrypt_NothingIsReleasedWhenOneFieldFails()
        {
            // The subject opens, the body does not: the caller gets an error and no capsa
            var response = Scenario.Response();
            response["bodyAuthTag"] = OtherValue(Text(response["bodyAuthTag"]));
            Sign(Scenario, response);

            var ex = Refusal(Scenario, response);

            ExpectRefusal(ex, "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Fact]
        public void Decrypt_FileNameThatDoesNotOpen_ThrowsContentDecryptionFailed()
        {
            var response = Scenario.Response();
            File(response)["filenameAuthTag"] = OtherValue(Text(File(response)["filenameAuthTag"]));
            Sign(Scenario, response);

            ExpectRefusal(Refusal(Scenario, response), "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        // ---- private key selection ----

        private static async Task<(JsonObject Response, string Id)> ResponseWrappedTo(TestKey recipientKey)
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId, recipientKey);
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            return (response, built.Capsa.PackageId);
        }

        [Fact]
        public async Task Decrypt_EncryptedToPreviousKey_UsesPreviousKey()
        {
            // The recipient's entry was wrapped to the key it held before rotating
            var (response, id) = await ResponseWrappedTo(ReceiveScenario.OtherKey);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            ring.AddPrevious(ReceiveScenario.OtherKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), id, ring, ReceiveScenario.RecipientId);

            result.GetMasterKey().Length.Should().Be(32);
            result.Subject.Should().Be("Test subject");
        }

        [Fact]
        public async Task Decrypt_AfterRotation_OpensCapsasOfBothKeys()
        {
            var (oldResponse, oldId) = await ResponseWrappedTo(ReceiveScenario.OtherKey);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.OtherKey.PrivateKeyBundle);
            ring.Rotate(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            using var oldCapsa = CapsaDecryptor.Decrypt(Element(oldResponse), oldId, ring, ReceiveScenario.RecipientId);
            using var newCapsa = CapsaDecryptor.Decrypt(Element(Scenario.Response()), CapsaId, ring, ReceiveScenario.RecipientId);

            oldCapsa.Subject.Should().Be("Test subject");
            newCapsa.Subject.Should().Be("Test subject");
        }

        [Fact]
        public async Task Decrypt_EncryptedToUnknownKey_ThrowsPrivateKeyNotAvailable()
        {
            var (response, id) = await ResponseWrappedTo(ReceiveScenario.OtherKey);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), id, ring, ReceiveScenario.RecipientId));

            ExpectRefusal(ex, "PRIVATE_KEY_NOT_AVAILABLE", id, fingerprint: ReceiveScenario.OtherKey.Fingerprint);
            ex.Message.Should().Contain("AddPreviousPrivateKey()");
        }

        [Fact]
        public void Decrypt_RecipientEntryWithTheCreatorsKey_ThrowsPrivateKeyNotAvailable()
        {
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.CreatorKey.PrivateKeyBundle);

            var ex = Refusal(Scenario, Scenario.Response(), ReceiveScenario.RecipientId, ring);

            ExpectRefusal(ex, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId, fingerprint: ReceiveScenario.RecipientKey.Fingerprint);
        }

        [Fact]
        public void Decrypt_UsesTheCurrentKeyWhateverThePreviousOnesAre()
        {
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            ring.AddPrevious(ReceiveScenario.OtherKey.PrivateKeyBundle);
            ring.AddPrevious(ReceiveScenario.CreatorKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(Scenario.Response()), CapsaId, ring, ReceiveScenario.RecipientId);

            result.Subject.Should().Be("Test subject");
        }

        [Fact]
        public void Decrypt_WithoutAnyKeyInTheRing_ThrowsPrivateKeyNotAvailable()
        {
            var ex = Refusal(Scenario, Scenario.Response(), ReceiveScenario.RecipientId, new PrivateKeyRing());

            ExpectRefusal(ex, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId, fingerprint: ReceiveScenario.RecipientKey.Fingerprint);
        }

        [Fact]
        public void Decrypt_NullRing_Throws()
        {
            Assert.Throws<ArgumentNullException>(() =>
                CapsaDecryptor.Decrypt(Element(Scenario.Response()), CapsaId, (PrivateKeyRing)null!, ReceiveScenario.RecipientId));
        }

        // ---- keychain entry lookup ----

        [Fact]
        public void Decrypt_CompleteKeychainWithoutPartyId_ThrowsPrivateKeyNotAvailable()
        {
            var response = Scenario.CompleteResponse();
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var withNull = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(response), CapsaId, ring, null));
            var withEmpty = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(response), CapsaId, ring, string.Empty));

            ExpectRefusal(withNull, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId);
            ExpectRefusal(withEmpty, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId);
            withNull.Message.Should().Contain("AddPreviousPrivateKey()");
        }

        [Fact]
        public void Decrypt_PartyNotInKeychain_ThrowsNotInKeychain()
        {
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.OtherKey.PrivateKeyBundle);

            var ex = Refusal(Scenario, Scenario.Response(), "party_unknown", ring);

            ExpectRefusal(ex, "NOT_IN_KEYCHAIN", CapsaId);
        }

        [Fact]
        public void Decrypt_EmptyKeychain_ThrowsNotInKeychainWithOrWithoutPartyId()
        {
            var response = Scenario.Response();
            response["keychain"]!.AsObject()["keys"] = new JsonArray();
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var named = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(response), CapsaId, ring, ReceiveScenario.RecipientId));
            var unnamed = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(response), CapsaId, ring, null));

            ExpectRefusal(named, "NOT_IN_KEYCHAIN", CapsaId);
            ExpectRefusal(unnamed, "NOT_IN_KEYCHAIN", CapsaId);
        }

        // ---- verifying a capsa without opening it ----

        [Theory]
        [InlineData("party_recipient")]
        [InlineData("party_creator")]
        [InlineData("party_delegate")]
        public void VerifyCreatorSignature_ReturnsTheFingerprintOfTheCreatorKeyBundle(string partyId)
        {
            CapsaDecryptor.VerifyCreatorSignature(Element(Scenario.Response(partyId)), CapsaId)
                .Should().Be(ReceiveScenario.CreatorKey.Fingerprint);
        }

        [Fact]
        public void VerifyCreatorSignature_NeedsNoKeychainEntryOfTheCaller()
        {
            var response = Scenario.Response();
            response["keychain"]!.AsObject()["keys"] = new JsonArray();

            CapsaDecryptor.VerifyCreatorSignature(Element(response), CapsaId).Should().Be(ReceiveScenario.CreatorKey.Fingerprint);
        }

        [Fact]
        public void VerifyCreatorSignature_ChangedBody_IsRefused()
        {
            var response = Scenario.Response();
            response["encryptedBody"] = OtherValue(Text(response["encryptedBody"]));

            var ex = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.VerifyCreatorSignature(Element(response), CapsaId));

            ExpectRefusal(ex, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
        }

        // ---- file names ----

        [Fact]
        public void DecryptFilename_ReturnsTheOriginalFilenames()
        {
            using var decrypted = OpenAs(ReceiveScenario.RecipientId);

            var names = decrypted.Files
                .Select(file => CapsaDecryptor.DecryptFilename(file.EncryptedFilename, decrypted.GetMasterKey(), file.FilenameIV, file.FilenameAuthTag))
                .ToArray();

            names.Should().Equal("notes.txt", "raw.bin");
        }

        [Fact]
        public async Task DecryptFilename_NameThatIsNotAscii_IsDecrypted()
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                files: new[] { new FileInput { Filename = "Schadensmeldung für Zoë.pdf", Data = Encoding.UTF8.GetBytes("pdf") } });
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            using var decrypted = CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId);
            var file = decrypted.Files[0];

            CapsaDecryptor.DecryptFilename(file.EncryptedFilename, decrypted.GetMasterKey(), file.FilenameIV, file.FilenameAuthTag)
                .Should().Be("Schadensmeldung für Zoë.pdf");
        }

        [Fact]
        public void DecryptFilename_AnotherKeyOrChangedValues_Throw()
        {
            using var decrypted = OpenAs(ReceiveScenario.RecipientId);
            var file = decrypted.Files[0];
            var key = decrypted.GetMasterKey();

            Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(file.EncryptedFilename, new byte[32], file.FilenameIV, file.FilenameAuthTag));
            Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(OtherValue(file.EncryptedFilename), key, file.FilenameIV, file.FilenameAuthTag));
            Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, OtherValue(file.FilenameIV), file.FilenameAuthTag));
            Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, file.FilenameIV, OtherValue(file.FilenameAuthTag)));
        }

        [Fact]
        public void DecryptFilename_MissingTagOrBadEncoding_Throws()
        {
            using var decrypted = OpenAs(ReceiveScenario.RecipientId);
            var file = decrypted.Files[0];
            var key = decrypted.GetMasterKey();

            Assert.Throws<InvalidOperationException>(() => CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, file.FilenameIV, string.Empty));
            Assert.Throws<InvalidOperationException>(() => CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, file.FilenameIV, null!));
            Assert.Throws<InvalidOperationException>(() => CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, file.FilenameIV, "   "));
            Assert.Throws<InvalidOperationException>(() => CapsaDecryptor.DecryptFilename(string.Empty, key, file.FilenameIV, file.FilenameAuthTag));
            Assert.Throws<InvalidOperationException>(() => CapsaDecryptor.DecryptFilename(file.EncryptedFilename + "=", key, file.FilenameIV, file.FilenameAuthTag));
        }

        [Fact]
        public void DecryptFilename_NameThatIsNotUtf8_Throws()
        {
            var key = TestHelpers.GenerateTestMasterKey();
            using var aes = AesGcmProviderFactory.Create();
            var encrypted = aes.Encrypt(new byte[] { 0xff, 0xfe, 0x41 }, key, TestHelpers.GenerateTestIV());

            var ex = Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(encrypted.EncryptedData, key, encrypted.Iv, encrypted.AuthTag));

            ex.Message.Should().Contain("not valid UTF-8");
        }

        // ---- the file blobs ----

        [Fact]
        public void DecryptFileBlob_CompressedFile_IsDecryptedAndDecompressed()
        {
            using var decrypted = OpenAs(ReceiveScenario.RecipientId);
            var file = decrypted.Files[0];

            var content = CapsaDecryptor.DecryptFileBlob(
                decrypted.GetMasterKey(),
                VerifiedFileOf(file),
                Scenario.Blob(0),
                CapsaId,
                file.FileId,
                CapsaDecryptor.DefaultMaxDecompressedSize);

            file.Compressed.Should().BeTrue();
            content.Should().Equal(ReceiveScenario.CompressibleContent);
        }

        [Fact]
        public void DecryptFileBlob_FileSentWithoutCompression_IsDecrypted()
        {
            using var decrypted = OpenAs(ReceiveScenario.RecipientId);
            var file = decrypted.Files[1];

            var content = CapsaDecryptor.DecryptFileBlob(
                decrypted.GetMasterKey(),
                VerifiedFileOf(file),
                Scenario.Blob(1),
                CapsaId,
                file.FileId,
                CapsaDecryptor.DefaultMaxDecompressedSize);

            file.Compressed.Should().NotBe(true);
            content.Should().Equal(ReceiveScenario.RawContent);
        }

        [Fact]
        public void DecryptFileBlob_DefaultLimitIsOneGibibyte()
        {
            CapsaDecryptor.DefaultMaxDecompressedSize.Should().Be(1024L * 1024 * 1024);
        }

        [Fact]
        public void DecryptFileBlob_BuiltFileMetadata_HasTheRequiredMembers()
        {
            var file = Scenario.Built.Capsa.Files[0];

            file.FileId.Should().MatchRegex("^file_[A-Za-z0-9_-]+\\.enc$");
            file.EncryptedFilename.Should().NotBeNullOrEmpty();
            file.FilenameIV.Should().NotBeNullOrEmpty();
            file.FilenameAuthTag.Should().NotBeNullOrEmpty();
            file.IV.Should().NotBeNullOrEmpty();
            file.AuthTag.Should().NotBeNullOrEmpty();
            file.Hash.Should().MatchRegex("^[0-9a-f]{64}$");
            file.Mimetype.Should().Be("text/plain");
            file.Compressed.Should().BeTrue();
            file.CompressionAlgorithm.Should().Be("gzip");
            file.OriginalSize.Should().Be(ReceiveScenario.CompressibleContent.Length);
            file.Size.Should().Be(Scenario.Built.Files[0].Data.Length);
        }
    }
}
