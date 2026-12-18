using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Builder
{
    /// <summary>
    /// Tests for CapsaBuilder fluent envelope construction.
    /// Uses the shared key fixture so key bundles are generated once per test run.
    /// </summary>
    [Collection("SharedKeys")]
    public class CapsaBuilderTests
    {
        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;
        private readonly TestKey _thirdKey;
        private readonly string _creatorId;

        public CapsaBuilderTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
            _thirdKey = fixture.TertiaryKey;
            _creatorId = TestHelpers.GeneratePartyId();
        }

        #region Constructor Tests

        [Fact]
        public void Constructor_WithValidParams_CreatesBuilder()
        {
            // Act
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Assert
            builder.Should().NotBeNull();
        }

        [Fact]
        public void Constructor_NullCreatorId_Throws()
        {
            // Act & Assert
            Assert.Throws<ArgumentNullException>(() =>
                new CapsaBuilder(null!, _creatorKey.PrivateKeyBundle));
        }

        [Fact]
        public void Constructor_NullPrivateKey_Throws()
        {
            // Act & Assert
            Assert.Throws<ArgumentNullException>(() =>
                new CapsaBuilder(_creatorId, (string)null!));
        }

        [Fact]
        public void Constructor_WithCustomLimits_UsesLimits()
        {
            // Arrange
            var limits = new SystemLimits
            {
                MaxFilesPerCapsa = 5,
                MaxFileSize = 1000,
                MaxTotalSize = 5000
            };

            // Act
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);

            // Assert - Add 5 files should work
            for (int i = 0; i < 5; i++)
            {
                builder.AddFile(new FileInput
                {
                    Filename = $"file{i}.txt",
                    Data = new byte[100]
                });
            }

            // Adding 6th file should throw
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput
                {
                    Filename = "file6.txt",
                    Data = new byte[100]
                }));
        }

        #endregion

        #region AddRecipient Tests

        [Fact]
        public void AddRecipient_ReturnsBuilder()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var recipientId = TestHelpers.GeneratePartyId();

            // Act
            var result = builder.AddRecipient(recipientId);

            // Assert
            result.Should().BeSameAs(builder);
        }

        [Fact]
        public void AddRecipient_SecondRecipient_IsAdded()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var recipientId1 = TestHelpers.GeneratePartyId();
            var recipientId2 = TestHelpers.GeneratePartyId();
            builder.AddRecipient(recipientId1).AddRecipient(recipientId2);

            builder.GetRecipientIds().Should().Equal(recipientId1, recipientId2);
        }

        [Fact]
        public void AddRecipient_SameRecipientTwice_CountsOnce()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var recipientId = TestHelpers.GeneratePartyId();
            builder.AddRecipient(recipientId);
            builder.AddRecipient(recipientId);

            builder.GetRecipientIds().Should().Equal(recipientId);
        }

        [Fact]
        public void AddRecipients_AddsInOrderAndIgnoresRepeats()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipients("party_b", "party_a", "party_b");
            builder.AddRecipients(new List<string> { "party_c", "party_a" });

            builder.GetRecipientIds().Should().Equal("party_b", "party_a", "party_c");
        }

        [Fact]
        public void AddRecipients_AddsNothingWhenOneIdIsInvalid()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddRecipients("party_a", string.Empty, "party_b"));
            AssertRefusal(ex, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            ex.Message.Should().Be("Party ID cannot be empty.");
            var tooLong = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddRecipients("party_a", new string('x', 101)));
            AssertRefusal(tooLong, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            builder.GetRecipientIds().Should().BeEmpty();
        }

        public static IEnumerable<object[]> BlankPartyIds()
        {
            yield return new object[] { string.Empty };
            yield return new object[] { " " };
            yield return new object[] { "  \t " };
            yield return new object[] { "\r\n" };
            yield return new object[] { new string((char)0xA0, 1) };
            yield return new object[] { new string((char)0x3000, 1) };
        }

        [Theory]
        [MemberData(nameof(BlankPartyIds))]
        public void AddRecipient_RefusesAnIdThatIsEmptyOrOnlyWhiteSpace(string partyId)
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var one = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(partyId));
            AssertRefusal(one, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            one.Message.Should().Be("Party ID cannot be empty.");
            var several = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipients("party_a", partyId));
            AssertRefusal(several, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            several.Message.Should().Be("Party ID cannot be empty.");
            builder.GetRecipientIds().Should().BeEmpty();
        }

        public static IEnumerable<object[]> PartyIdsWithAForbiddenCharacter()
        {
            yield return new object[] { " party_a " };
            yield return new object[] { "party a" };
            yield return new object[] { "party.a" };
            yield return new object[] { "party@a" };
            yield return new object[] { "part" + (char)0xE9 + "_a" };
            yield return new object[] { "party_a\n" };
        }

        [Theory]
        [MemberData(nameof(PartyIdsWithAForbiddenCharacter))]
        public void AddRecipient_RefusesAnIdWithACharacterOtherThanLettersDigitsUnderscoreAndHyphen(string partyId)
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            const string message = "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";

            var one = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(partyId));
            AssertRefusal(one, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            one.Message.Should().Be(message);
            var several = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipients("party_a", partyId));
            AssertRefusal(several, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            several.Message.Should().Be(message);
            builder.GetRecipientIds().Should().BeEmpty();
        }

        [Fact]
        public void AddRecipient_RefusesAnIdOver100Characters_AndAcceptsOneOf100()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var one = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(new string('x', 101)));
            AssertRefusal(one, "VALIDATION_ERROR", "INVALID_PARTY_ID");
            one.Message.Should().Be("Party ID (101 chars) exceeds server limit of 100 chars.");
            var several = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipients("party_a", new string('x', 101)));
            several.Message.Should().Be("Party ID (101 chars) exceeds server limit of 100 chars.");
            builder.GetRecipientIds().Should().BeEmpty();

            builder.AddRecipient(new string('x', 100)).GetRecipientIds().Should().Equal(new string('x', 100));
        }

        [Fact]
        public void AddRecipient_AcceptsLettersDigitsUnderscoreAndHyphen()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            builder.AddRecipient("Party_A-9");

            builder.GetRecipientIds().Should().Equal("Party_A-9");
        }

        #endregion

        #region One Principal Per Capsa Tests

        private PartyKey DelegateKey(string id, params string[] actsFor)
        {
            var key = TestHelpers.CreateMockPartyKey(id, _thirdKey);
            key.IsDelegate = actsFor;
            return key;
        }

        private CapsaBuilder BuildableBuilder(string recipientId)
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });
            return builder;
        }

        [Fact]
        public async Task BuildAsync_NoRecipient_Throws()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            // Act & Assert
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));
            ex.Message.Should().Be("Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.");
        }

        [Fact]
        public async Task BuildAsync_EmptyCreatorId_CannotBeSigned()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(string.Empty, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            // Only a login answer gives a builder its creator ID, so no caller can do this. The failure has no code
            // of its own: a send reports it as BUILD_FAILED with no reason
            await Assert.ThrowsAsync<CanonicalException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(recipientId, _recipientKey) }));
        }

        [Fact]
        public async Task BuildAsync_RecipientWithoutKey_ThrowsRecipientKeyNotFound()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey), DelegateKey(TestHelpers.GeneratePartyId(), recipientId) }));

            ex.Code.Should().Be(CapsaBuilder.RecipientKeyNotFoundCode);
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Contain(recipientId);
        }

        [Fact]
        public async Task BuildAsync_RecipientKeyPresent_AddsRecipientEntry()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            var built = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            });

            built.Capsa.Keychain.Keys.Should().Contain(k => k.Party == recipientId && k.EncryptedKey.Length > 0);
        }

        [Fact]
        public async Task BuildAsync_UploadJson_UsesTheSharedWireForm()
        {
            using var vectors = ParityVectors.Load();
            var wire = vectors.RootElement.GetProperty("wire");
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithExpiration(DateTimeOffset.Parse(
                wire.GetProperty("expiration").GetProperty("instant").GetString()!,
                System.Globalization.CultureInfo.InvariantCulture));

            var built = await builder.BuildAsync(KeysFor(recipientId).Concat(new[] { DelegateKey("party_ams", recipientId) }).ToArray());
            using var upload = System.Text.Json.JsonDocument.Parse(BuilderTestHelpers.UploadJson(built));

            upload.RootElement.GetProperty("accessControl").GetProperty("expiresAt").GetString()
                .Should().Be(wire.GetProperty("expiration").GetProperty("uploadText").GetString());
            var allowed = wire.GetProperty("keychainEntryKeys").EnumerateArray().Select(e => e.GetString()!).ToList();
            var entries = upload.RootElement.GetProperty("keychain").GetProperty("keys").EnumerateArray().ToList();
            entries.Should().HaveCount(3);
            foreach (var entry in entries)
            {
                var members = entry.EnumerateObject().Select(p => p.Name).ToList();
                members.Should().BeSubsetOf(allowed);
                // actingFor is written only for a delegate; every other member is always written
                var expected = entry.GetProperty("party").GetString() == "party_ams"
                    ? allowed
                    : allowed.Where(name => name != "actingFor").ToList();
                members.Should().BeEquivalentTo(expected);
            }
        }

        [Fact]
        public async Task BuildAsync_EmptyFileData_Throws()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.AddFile(new FileInput { Filename = "blank.txt", Data = Array.Empty<byte>() });

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey), TestHelpers.CreateMockPartyKey(recipientId, _recipientKey) }));

            ex.Message.Should().Contain("\"blank.txt\" is empty");
        }

        [Fact]
        public async Task BuildAsync_StructuredJsonOverLimit_Throws()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithStructured("payload", new string('s', 786_400));

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey), TestHelpers.CreateMockPartyKey(recipientId, _recipientKey) }));

            ex.Message.Should().Contain($"server limit of {ServerLimits.MaxJsonField} bytes");
        }

        [Theory]
        [InlineData("array")]
        [InlineData("string")]
        [InlineData("number")]
        [InlineData("boolean")]
        public void WithStructured_ValueThatIsNotAnObject_IsRefusedAsValidationError(string kind)
        {
            // Structured data is a JSON object on the wire and every receiver refuses anything else
            object? data = kind switch
            {
                "array" => new[] { 1, 2 },
                "string" => "text",
                "number" => 5,
                _ => true,
            };
            var builder = BuildableBuilder(TestHelpers.GeneratePartyId());
            builder.WithStructured("kept", 1);

            var ex = Assert.Throws<CapsaraException>(() => builder.WithStructured(data!));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(CapsaBuilder.StructuredNotObjectMessage);
            builder.Structured.Keys.Should().Equal("kept");
        }

        [Theory]
        [InlineData("mlKem1024PublicKey")]
        [InlineData("ecdhP384PublicKey")]
        [InlineData("mlDsa87PublicKey")]
        [InlineData("ecdsaP384PublicKey")]
        public async Task BuildAsync_RecipientBundleWithATruncatedKey_FailsWithInvalidPublicKey(string member)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].PublicKeyBundle = BuilderTestHelpers.TruncatedBundle(_recipientKey.PublicKeyBundle, member);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PUBLIC_KEY", recipientId);
        }

        [Theory]
        [InlineData("a string")]
        [InlineData("a bundle with a member missing")]
        [InlineData("a bundle of another suite")]
        [InlineData("a bundle with an extra member")]
        [InlineData("not an object")]
        public async Task BuildAsync_RecipientBundleThatIsNotABundle_FailsWithInvalidPublicKey(string kind)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            var valid = System.Text.Json.Nodes.JsonNode.Parse(_recipientKey.PublicKeyBundle.ToJson())!.AsObject();
            System.Text.Json.Nodes.JsonNode broken = kind switch
            {
                "a string" => "not a bundle",
                "a bundle with a member missing" => new System.Text.Json.Nodes.JsonObject { ["suite"] = "CAPSARA-PQ1", ["mlKem1024PublicKey"] = "AAAA" },
                "a bundle of another suite" => WithMember(valid, "suite", "OTHER"),
                "a bundle with an extra member" => WithMember(valid, "extra", "x"),
                _ => System.Text.Json.Nodes.JsonValue.Create(42)!,
            };
            partyKeys[1].PublicKeyBundle = System.Text.Json.JsonSerializer.Deserialize<PublicKeyBundle>(broken.ToJsonString())!;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PUBLIC_KEY", recipientId);
        }

        private static System.Text.Json.Nodes.JsonObject WithMember(System.Text.Json.Nodes.JsonObject source, string name, string value)
        {
            var copy = System.Text.Json.Nodes.JsonNode.Parse(source.ToJsonString())!.AsObject();
            copy[name] = value;
            return copy;
        }

        [Fact]
        public async Task BuildAsync_PartyRecordWithAFingerprintItsBundleDoesNotHave_FailsWithFingerprintMismatch()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "FINGERPRINT_MISMATCH", recipientId);
        }

        [Theory]
        [InlineData("AAAA")]
        [InlineData("ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789")]
        [InlineData("not a fingerprint")]
        public async Task BuildAsync_StatedFingerprintThatIsNotLowercaseHex64_FailsWithFingerprintMismatch(string stated)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].Fingerprint = stated;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "FINGERPRINT_MISMATCH", recipientId);
        }

        [Fact]
        public async Task BuildAsync_UppercaseFormOfTheRightFingerprint_FailsWithFingerprintMismatch()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].Fingerprint = _recipientKey.Fingerprint.ToUpperInvariant();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "FINGERPRINT_MISMATCH", recipientId);
        }

        [Fact]
        public async Task BuildAsync_UnusableBundleIsReportedBeforeAWrongStatedFingerprint()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].PublicKeyBundle = BuilderTestHelpers.TruncatedBundle(_recipientKey.PublicKeyBundle, "mlDsa87PublicKey");
            partyKeys[1].Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PUBLIC_KEY", recipientId);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        public async Task BuildAsync_RecordWithAMissingOrEmptyFingerprint_FailsWithInvalidResponse(string? stated)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].Fingerprint = stated!;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(recipientId);
        }

        [Fact]
        public async Task BuildAsync_CreatorRecordWithAnEmptyFingerprint_FailsWithInvalidResponse()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[0].Fingerprint = string.Empty;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(_creatorId);
        }

        [Fact]
        public async Task BuildAsync_NoRecordForTheCreator_BuildsTheCreatorEntryFirstFromTheCreatorsOwnKeys()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("Creator subject");

            var built = await builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(recipientId, _recipientKey) });

            BuilderTestHelpers.Parties(built).Should().Equal(_creatorId, recipientId);
            built.Capsa.Keychain.Keys[0].Fingerprint.Should().Be(_creatorKey.Fingerprint);
            built.Capsa.Keychain.Keys[0].EncryptedKey.Should().NotBeNullOrEmpty();
            built.RecipientKeyFingerprints[0].Party.Should().Be(_creatorId);
            built.RecipientKeyFingerprints[0].Fingerprint.Should().Be(_creatorKey.Fingerprint);
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, _creatorId, _creatorKey);
            opened.Subject.Should().Be("Creator subject");
        }

        [Fact]
        public async Task BuildAsync_CreatorRecordAfterTheRecipient_KeepsItsPlaceInTheKeychain()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            var built = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
            });

            BuilderTestHelpers.Parties(built).Should().Equal(recipientId, _creatorId);
        }

        [Fact]
        public async Task BuildAsync_CreatorRecordWithAnotherValidBundle_FailsWithFingerprintMismatch()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[0] = _thirdKey.ForParty(_creatorId);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "FINGERPRINT_MISMATCH", _creatorId);
        }

        [Fact]
        public async Task BuildAsync_CreatorRecordWithTheRightBundleAndAWrongFingerprint_FailsWithFingerprintMismatch()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[0].Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "FINGERPRINT_MISMATCH", _creatorId);
        }

        [Fact]
        public async Task BuildAsync_CreatorRecordWithAnInvalidBundle_FailsWithInvalidPublicKey()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var partyKeys = KeysFor(recipientId);
            partyKeys[0].PublicKeyBundle = BuilderTestHelpers.TruncatedBundle(_creatorKey.PublicKeyBundle, "ecdsaP384PublicKey");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PUBLIC_KEY", _creatorId);
        }

        [Theory]
        [InlineData("plain text")]
        [InlineData("empty")]
        [InlineData("a public key bundle")]
        [InlineData("a pem block")]
        [InlineData("a private key bundle with a member removed")]
        public async Task BuildAsync_CreatorPrivateKeyBundleThatIsNotValid_FailsWithInvalidPrivateKey(string kind)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var text = kind switch
            {
                "plain text" => TestHelpers.NotAPrivateKeyBundle,
                "empty" => string.Empty,
                "a public key bundle" => _creatorKey.PublicKeyBundle.ToJson(),
                "a pem block" => TestHelpers.PemShapedPrivateKey,
                _ => RemoveMember(_creatorKey.PrivateKeyBundle, "mlDsa87Seed"),
            };
            var builder = new CapsaBuilder(_creatorId, text);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.WithSubject("s");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PRIVATE_KEY", _creatorId);
        }

        private static string RemoveMember(string json, string member)
        {
            var node = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
            node.Remove(member).Should().BeTrue();
            return node.ToJsonString();
        }

        [Fact]
        public async Task BuildAsync_InvalidPrivateKeyIsReportedBeforeAnyPartyBundle()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, TestHelpers.NotAPrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.WithSubject("s");
            var partyKeys = KeysFor(recipientId);
            partyKeys[1].Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(partyKeys));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PRIVATE_KEY", _creatorId);
        }

        [Fact]
        public async Task BuildAsync_DelegateBundleThatIsInvalid_FailsWithInvalidPublicKeyForTheDelegate()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var delegateKey = DelegateKey("party_ams", recipientId);
            delegateKey.PublicKeyBundle = BuilderTestHelpers.TruncatedBundle(_thirdKey.PublicKeyBundle, "mlKem1024PublicKey");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId).Concat(new[] { delegateKey }).ToArray()));

            BuilderTestHelpers.AssertKeyFailure(ex, "INVALID_PUBLIC_KEY", "party_ams");
        }

        [Fact]
        public async Task BuildAsync_RepeatedIvIsRefusedBeforeTheJsonSizeIsChecked()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var fixedIv = SecureMemory.GenerateIv();
            Func<byte[]> repeatedIv = () => (byte[])fixedIv.Clone();

            // Control: the repeated IV alone is caught as DUPLICATE_IV.
            var small = BuildableBuilder(recipientId);
            small.IvSource = repeatedIv;
            AssertRefusal(
                await Assert.ThrowsAsync<CapsaraException>(() => small.BuildAsync(KeysFor(recipientId))), "DUPLICATE_IV", null);

            // The same repeated IV on a capsa that is also over the JSON size limit is still DUPLICATE_IV
            var builder = BuildableBuilder(recipientId);
            builder.IvSource = repeatedIv;
            builder.WithBody(new string('b', 700_000));
            builder.WithStructured("s", new string('x', 700_000));
            AssertRefusal(
                await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "DUPLICATE_IV", null);

            // With fresh IVs the size is what refuses it
            var oversize = BuildableBuilder(recipientId);
            oversize.WithBody(new string('b', 700_000));
            oversize.WithStructured("s", new string('x', 700_000));
            AssertRefusal(
                await Assert.ThrowsAsync<CapsaraException>(() => oversize.BuildAsync(KeysFor(recipientId))),
                "FIELD_TOO_LARGE",
                "CAPSA_JSON_TOO_LARGE");
        }

        [Fact]
        public async Task BuildAsync_DelegatesScopedToPrincipal()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            // Act
            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
                DelegateKey("party_shared_delegate", "party_other", recipientId),
                DelegateKey("party_other_delegate", "party_other"),
                DelegateKey("party_creator_delegate", _creatorId),
            });

            // Assert
            var keys = result.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().BeEquivalentTo(new[] { _creatorId, recipientId, "party_shared_delegate" });
            keys.Single(k => k.Party == "party_shared_delegate").ActingFor.Should().Equal(recipientId);
        }

        [Fact]
        public async Task BuildAsync_PrincipalThatIsADelegateOfAnotherParty_StaysPrincipal()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var recipientKey = TestHelpers.CreateMockPartyKey(recipientId, _recipientKey);
            recipientKey.IsDelegate = new[] { "party_other" };

            // Act
            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                recipientKey,
            });

            // Assert
            var entry = result.Capsa.Keychain.Keys.Single(k => k.Party == recipientId);
            entry.Permissions.Should().Equal("read");
            entry.ActingFor.Should().BeNull();
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_PrincipalAndItsDelegates_BuildsValidKeychain()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            // Act
            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
                DelegateKey("party_ams", recipientId),
                DelegateKey("party_rater", recipientId),
            });

            // Assert
            var keys = result.Capsa.Keychain.Keys;
            keys.Should().HaveCount(4);
            keys.Select(k => k.Party).Should().OnlyHaveUniqueItems();

            var principal = keys.Single(k => k.Party == recipientId);
            principal.EncryptedKey.Should().NotBeNullOrEmpty();
            principal.ActingFor.Should().BeNull();

            var delegates = keys.Where(k => k.ActingFor != null).ToList();
            delegates.Select(k => k.Party).Should().BeEquivalentTo(new[] { "party_ams", "party_rater" });
            foreach (var d in delegates)
            {
                d.Permissions.Should().Equal("delegate");
                d.ActingFor.Should().Equal(recipientId);
                d.EncryptedKey.Should().NotBeNullOrEmpty();
            }
        }

        [Fact]
        public async Task BuildAsync_SeveralRecipients_EachGetsAnEntryAndASharedDelegateActsForAll()
        {
            var first = TestHelpers.GeneratePartyId();
            var second = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(first);
            builder.AddRecipient(second);

            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(first, _recipientKey),
                TestHelpers.CreateMockPartyKey(second, _recipientKey),
                DelegateKey("party_shared", second, first),
                DelegateKey("party_first_only", first),
            });

            var keys = result.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().Equal(_creatorId, first, second, "party_shared", "party_first_only");
            keys.Single(k => k.Party == first).Permissions.Should().Equal("read");
            keys.Single(k => k.Party == second).Permissions.Should().Equal("read");
            // The delegate acts for the recipients in the order they were added, however its record lists them
            keys.Single(k => k.Party == "party_shared").ActingFor.Should().Equal(first, second);
            keys.Single(k => k.Party == "party_first_only").ActingFor.Should().Equal(first);
        }

        [Fact]
        public async Task BuildAsync_RecipientThatIsADelegateOfAnotherRecipient_StaysARecipient()
        {
            var first = TestHelpers.GeneratePartyId();
            var second = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(first);
            builder.AddRecipient(second);
            var secondKey = TestHelpers.CreateMockPartyKey(second, _recipientKey);
            secondKey.IsDelegate = new[] { first };

            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(first, _recipientKey),
                secondKey,
            });

            var entry = result.Capsa.Keychain.Keys.Single(k => k.Party == second);
            entry.Permissions.Should().Equal("read");
            entry.ActingFor.Should().BeNull();
        }

        [Fact]
        public async Task BuildAsync_CreatorAmongSeveralRecipients_LeavesItsDelegatesOut()
        {
            var other = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(_creatorId);
            builder.AddRecipient(other);

            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(other, _recipientKey),
                DelegateKey("party_creator_ams", _creatorId),
                DelegateKey("party_other_ams", other),
            });

            var keys = result.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().Equal(_creatorId, other, "party_other_ams");
            keys.Single(k => k.Party == _creatorId).ActingFor.Should().BeNull();
        }

        [Fact]
        public async Task BuildAsync_SeveralRecipients_FirstOneWithoutARecordIsNamed()
        {
            var first = TestHelpers.GeneratePartyId();
            var second = TestHelpers.GeneratePartyId();
            var third = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(first);
            builder.AddRecipients(second, third);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(first, _recipientKey),
            }));

            ex.Code.Should().Be("RECIPIENT_KEY_NOT_FOUND");
            ex.Details.Should().NotBeNull();
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(second);
        }

        [Fact]
        public async Task BuildAsync_WithoutCreatorAccess_RefusedWhenCreatorIsOneOfSeveralRecipients()
        {
            var other = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(other);
            builder.AddRecipient(_creatorId);
            builder.WithoutCreatorAccess();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(other, _recipientKey),
            }));

            AssertRefusal(ex, "VALIDATION_ERROR", "CREATOR_IS_RECIPIENT");
        }

        [Fact]
        public async Task BuildAsync_SelfSend_CreatorIsPrincipalWithItsDelegates()
        {
            // Arrange
            var otherId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(_creatorId);

            // Act
            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(otherId, _recipientKey),
                DelegateKey("party_creator_ams", _creatorId),
                DelegateKey("party_other_ams", otherId),
            });

            // Assert
            var keys = result.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().BeEquivalentTo(new[] { _creatorId, "party_creator_ams" });

            var creator = keys.Single(k => k.Party == _creatorId);
            creator.EncryptedKey.Should().NotBeNullOrEmpty();
            creator.ActingFor.Should().BeNull();

            var delegateEntry = keys.Single(k => k.Party == "party_creator_ams");
            delegateEntry.Permissions.Should().Equal("delegate");
            delegateEntry.ActingFor.Should().Equal(_creatorId);
            delegateEntry.EncryptedKey.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_SelfSendWithoutDelegates_HasOnlyCreator()
        {
            // Arrange
            var builder = BuildableBuilder(_creatorId);

            // Act
            var result = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(TestHelpers.GeneratePartyId(), _recipientKey),
            });

            // Assert
            var entry = result.Capsa.Keychain.Keys.Should().ContainSingle().Subject;
            entry.Party.Should().Be(_creatorId);
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
            entry.ActingFor.Should().BeNull();
        }

        [Fact]
        public async Task BuildAsync_CreatorAsDelegateOfPrincipal_IsAllowed()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var creatorKey = TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey);
            creatorKey.IsDelegate = new[] { recipientId };

            // Act
            var result = await builder.BuildAsync(new[]
            {
                creatorKey,
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
            });

            // Assert
            var creator = result.Capsa.Keychain.Keys.Single(k => k.Party == _creatorId);
            creator.Permissions.Should().Equal("delegate");
            creator.ActingFor.Should().Equal(recipientId);
        }

        [Fact]
        public async Task BuildAsync_BuildersSharingPartyKeys_EachKeepsItsOwnPrincipal()
        {
            // SendCapsasAsync fetches keys once for a whole batch, so each builder sees
            // the other capsas' recipients and delegates too
            var agentId = TestHelpers.GeneratePartyId();
            var vendorId = TestHelpers.GeneratePartyId();
            var shared = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(agentId, _recipientKey),
                TestHelpers.CreateMockPartyKey(vendorId, _recipientKey),
                DelegateKey("party_ams", agentId),
                DelegateKey("party_vendor_system", vendorId),
                DelegateKey("party_shared", agentId, vendorId),
            };

            // Act
            var agentCapsa = await BuildableBuilder(agentId).BuildAsync(shared);
            var vendorCapsa = await BuildableBuilder(vendorId).BuildAsync(shared);

            // Assert
            var agentKeys = agentCapsa.Capsa.Keychain.Keys;
            agentKeys.Select(k => k.Party).Should().BeEquivalentTo(new[] { _creatorId, agentId, "party_ams", "party_shared" });
            agentKeys.Single(k => k.Party == "party_shared").ActingFor.Should().Equal(agentId);

            var vendorKeys = vendorCapsa.Capsa.Keychain.Keys;
            vendorKeys.Select(k => k.Party).Should().BeEquivalentTo(new[] { _creatorId, vendorId, "party_vendor_system", "party_shared" });
            vendorKeys.Single(k => k.Party == "party_shared").ActingFor.Should().Equal(vendorId);
        }

        #endregion

        #region AddFile Tests

        [Fact]
        public void AddFile_WithByteArray_ReturnsBuilder()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var fileInput = new FileInput
            {
                Filename = "test.txt",
                Data = Encoding.UTF8.GetBytes("Hello, World!")
            };

            // Act
            var result = builder.AddFile(fileInput);

            // Assert
            result.Should().BeSameAs(builder);
            builder.GetFileCount().Should().Be(1);
        }

        [Fact]
        public void AddFile_WithStream_AddsFile()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes("Stream content"));
            var fileInput = new FileInput
            {
                Filename = "stream.txt",
                Stream = stream
            };

            // Act
            builder.AddFile(fileInput);

            // Assert
            builder.GetFileCount().Should().Be(1);
        }

        [Fact]
        public void AddFile_ExceedsMaxFiles_Throws()
        {
            // Arrange - must set all limits, not just MaxFilesPerCapsa
            var limits = new SystemLimits
            {
                MaxFilesPerCapsa = 2,
                MaxFileSize = 1024 * 1024, // 1MB
                MaxTotalSize = 10L * 1024 * 1024 // 10MB
            };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);

            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[10] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[10] });

            // Act & Assert
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "file3.txt", Data = new byte[10] }));
            AssertRefusal(ex, "TOO_MANY_FILES", null);
            ex.Message.Should().Be("Cannot add file: capsa already has 2 files (max: 2)");
        }

        [Fact]
        public void Constructor_CreatorIdOver100Characters_IsValidationError()
        {
            // The server refuses a party id over 100 characters; the builder refuses it before anything is encrypted
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                new CapsaBuilder(new string('p', 101), _creatorKey.PrivateKeyBundle));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Contain("Party ID (101 chars)");
            new CapsaBuilder(new string('p', 100), _creatorKey.PrivateKeyBundle).Should().NotBeNull();
        }

        [Fact]
        public void AddFile_MimetypeOver255Characters_IsValidationError()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[1], Mimetype = "text/" + new string('x', 251) }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Contain("MIME type (256 chars)");
            builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[1], Mimetype = "text/" + new string('x', 250) });
            builder.GetFileCount().Should().Be(1);
        }

        [Theory]
        [InlineData("not-a-reference")]
        [InlineData("@party_x")]
        [InlineData("@party x/id")]
        [InlineData("ftp://example.com/x")]
        public void AddFile_TransformNeitherUrlNorReference_IsValidationError(string transform)
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[1], Transform = transform }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Contain("Transform must be");
        }

        [Fact]
        public void AddFile_TransformUrlOrReference_IsAccepted_AndOver2048IsRefused()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[1], Transform = "https://example.com/transform?x=1" });
            builder.AddFile(new FileInput { Filename = "b.txt", Data = new byte[1], Transform = "@party_abc-1/tr_9" });
            builder.GetFileCount().Should().Be(2);

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "c.txt", Data = new byte[1], Transform = "https://example.com/" + new string('x', 2029) }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Contain("Transform (2049 chars)");
        }

        [Fact]
        public void AddFile_ExceedsMaxFileSize_Throws()
        {
            // Arrange
            var limits = new SystemLimits { MaxFilesPerCapsa = 5, MaxFileSize = 100, MaxTotalSize = 5000 };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);

            // Act & Assert
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "big.txt", Data = new byte[200] }));
            AssertRefusal(ex, "FILE_TOO_LARGE", null);
            ex.Message.Should().Be("File \"big.txt\" exceeds maximum size of 0MB (200 bytes)");
        }

        [Fact]
        public void AddFile_NoDataOrPathOrStream_Throws()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act & Assert
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "empty.txt" }));
        }

        [Fact]
        public void AddFile_MultipleFiles_AddsAll()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[10] })
                   .AddFile(new FileInput { Filename = "file2.txt", Data = new byte[20] })
                   .AddFile(new FileInput { Filename = "file3.txt", Data = new byte[30] });

            // Assert
            builder.GetFileCount().Should().Be(3);
        }

        #endregion

        #region Subject/Body/Structured Tests

        [Fact]
        public void Subject_CanBeSet()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.WithSubject("Test Subject");

            // Assert
            builder.Subject.Should().Be("Test Subject");
        }

        [Fact]
        public void Body_CanBeSet()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.WithBody("Test body content");

            // Assert
            builder.Body.Should().Be("Test body content");
        }

        [Fact]
        public void Structured_CanAddData()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.WithStructured("key1", "value1");
            builder.WithStructured("key2", 123);

            // Assert
            builder.Structured.Should().HaveCount(2);
            builder.Structured["key1"].Should().Be("value1");
            builder.Structured["key2"].Should().Be(123);
        }

        #endregion

        #region Metadata Tests

        [Fact]
        public void Metadata_CanSetLabel()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.EditMetadata(m => m.Label = "Test Label");

            // Assert
            builder.Metadata.Label.Should().Be("Test Label");
        }

        [Fact]
        public void Metadata_CanSetTags()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.EditMetadata(m => m.Tags = new[] { "tag1", "tag2", "tag3" });

            // Assert
            builder.Metadata.Tags.Should().HaveCount(3);
        }

        [Fact]
        public void Metadata_CanSetNotes()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.EditMetadata(m => m.Notes = "Some notes about this capsa");

            // Assert
            builder.Metadata.Notes.Should().Be("Some notes about this capsa");
        }


        [Fact]
        public void WithMetadata_SetsTheMetadataAndReturnsTheBuilder()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var returned = builder.WithMetadata(new CapsaMetadata { Label = "Claim 7", Tags = new[] { "urgent" }, Notes = "Please review" });

            returned.Should().BeSameAs(builder);
            builder.Metadata.Label.Should().Be("Claim 7");
            builder.Metadata.Tags.Should().Equal("urgent");
            builder.Metadata.Notes.Should().Be("Please review");
        }

        [Fact]
        public void WithMetadata_ReplacesTheMetadataSetBefore()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithMetadata(new CapsaMetadata { Label = "first", Tags = new[] { "one" } });

            builder.WithMetadata(new CapsaMetadata { Notes = "second" });

            builder.Metadata.Label.Should().BeNull();
            builder.Metadata.Tags.Should().BeNull();
            builder.Metadata.Notes.Should().Be("second");
        }

        [Fact]
        public void WithMetadata_CopiesWhatItIsGiven_ListsIncluded()
        {
            var given = new CapsaMetadata
            {
                Label = "L",
                Tags = new[] { "one" },
                RelatedPackages = new[] { "capsa_AAAAAAAAAAAAAAAAAAAAAA" }
            };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithMetadata(given);

            given.Label = "changed";
            given.Tags![0] = "changed";
            given.RelatedPackages![0] = "changed";

            builder.Metadata.Label.Should().Be("L");
            builder.Metadata.Tags.Should().Equal("one");
            builder.Metadata.RelatedPackages.Should().Equal("capsa_AAAAAAAAAAAAAAAAAAAAAA");
        }

        [Fact]
        public void Metadata_ReturnsACopy_SoChangingItChangesNothing()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithMetadata(new CapsaMetadata { Label = "L", Tags = new[] { "one" } });

            var read = builder.Metadata;
            read.Label = "changed";
            read.Tags![0] = "changed";
            read.Notes = "added";

            builder.Metadata.Label.Should().Be("L");
            builder.Metadata.Tags.Should().Equal("one");
            builder.Metadata.Notes.Should().BeNull();
        }

        [Fact]
        public void WithMetadata_Null_IsRefused()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            Action act = () => builder.WithMetadata(null!);

            act.Should().Throw<CapsaraException>().Which.Message.Should().Be("Missing required argument: metadata");
        }

        [Fact]
        public async Task WithMetadata_DoesNotCheckTheLimitsUntilTheCapsaIsBuilt()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            Action set = () => builder.WithMetadata(new CapsaMetadata { Label = new string('x', 513) });

            set.Should().NotThrow();
            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "VALIDATION_ERROR", "METADATA_LABEL_TOO_LONG");
        }

        [Fact]
        public async Task WithMetadata_ItsMetadataIsWhatTheBuiltCapsaCarries()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId).WithMetadata(new CapsaMetadata { Label = "Carried", Notes = "n" });

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Metadata!.Label.Should().Be("Carried");
            built.Capsa.Metadata.Notes.Should().Be("n");
        }

        [Fact]
        public void WithExpiration_RefusesADateInThePastAtTheCall_AndKeepsTheOneItHad()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle) { Clock = () => FixedNow };
            builder.WithExpiration(FixedNow.AddDays(5));

            var ex = Assert.Throws<CapsaraException>(() => builder.WithExpiration(FixedNow.AddMinutes(-5)));

            AssertRefusal(ex, "INVALID_EXPIRATION", "EXPIRATION_IN_PAST");
            builder.ExpiresAt.Should().Be(new DateTimeOffset(2026, 11, 14, 12, 0, 0, TimeSpan.Zero));
        }

        [Fact]
        public void WithExpiration_RefusesADateBeyondTheLimitAtTheCall()
        {
            var limits = SystemLimits.Default;
            limits.MaxExpirationDays = 30;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits) { Clock = () => FixedNow };

            AssertRefusal(Assert.Throws<CapsaraException>(() => builder.WithExpiration(FixedNow.AddDays(31))), "EXPIRATION_TOO_FAR", null);
            builder.Invoking(b => b.WithExpiration(FixedNow.AddDays(29))).Should().NotThrow();
        }

        [Fact]
        public async Task BuildAsync_ChecksTheExpirationAgain_WhenTheClockHasMovedPastIt()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle) { Clock = () => FixedNow };
            builder.WithExpiration(FixedNow.AddDays(1)).WithSubject("s");
            builder.AddRecipient(recipientId);
            builder.Clock = () => FixedNow.AddDays(2);

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "INVALID_EXPIRATION", "EXPIRATION_IN_PAST");
        }

        [Fact]
        public async Task BuildAsync_ChecksTheExpirationAgain_WhenTheClockHasMovedBackSoItIsTooFarAhead()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var limits = SystemLimits.Default;
            limits.MaxExpirationDays = 30;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits) { Clock = () => FixedNow };
            builder.WithExpiration(FixedNow.AddDays(30)).WithSubject("s");
            builder.AddRecipient(recipientId);
            builder.Clock = () => FixedNow.AddDays(-2);

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "EXPIRATION_TOO_FAR", null);
        }

        [Fact]
        public async Task FileInput_WithoutCompression_SendsTheFileUncompressed()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var content = Enumerable.Repeat((byte)'a', 4000).ToArray();
            var builder = BuildableBuilder(recipientId);
            builder.AddFile(FileInput.FromBytes(content, "squeezed.txt"));
            builder.AddFile(FileInput.FromBytes(content, "plain.txt").WithoutCompression());

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Files[1].Compressed.Should().BeTrue();
            built.Capsa.Files[2].Compressed.Should().BeNull();
            built.Files[2].Data.Length.Should().Be(content.Length);
            built.Files[1].Data.Length.Should().BeLessThan(content.Length);
        }

        [Fact]
        public void FileInput_WithoutCompression_SetsCompressToFalseAndReturnsTheSameInput()
        {
            var input = FileInput.FromBytes(new byte[3], "a.bin");
            input.Compress.Should().BeNull();

            var returned = input.WithoutCompression();

            returned.Should().BeSameAs(input);
            input.Compress.Should().BeFalse();
        }

        #endregion

        #region ExpiresAt Tests

        [Fact]
        public void ExpiresAt_CanBeSet()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var expiresAt = DateTimeOffset.UtcNow.AddDays(30);

            // Act
            builder.WithExpiration(expiresAt);

            // Assert
            builder.ExpiresAt.Should().NotBeNull();
        }

        [Fact]
        public void ExpiresAt_RoundsToMinute()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var expiresAt = new DateTimeOffset(2030, 6, 15, 10, 30, 45, TimeSpan.Zero); // 10:30:45

            // Act
            builder.WithExpiration(expiresAt);

            // Assert
            builder.ExpiresAt!.Value.Second.Should().Be(0);
            builder.ExpiresAt!.Value.Minute.Should().Be(30);
        }

        #endregion

        #region BuildAsync Tests

        [Fact]
        public async Task BuildAsync_WithValidData_ReturnsBuiltCapsa()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            var recipientId = TestHelpers.GeneratePartyId();

            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput
            {
                Filename = "test.txt",
                Data = Encoding.UTF8.GetBytes("Hello, World!")
            });
            builder.WithSubject("Test Subject");

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            };

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Should().NotBeNull();
            result.Capsa.Should().NotBeNull();
            result.Capsa.PackageId.Should().StartWith("capsa_");
            result.Files.Should().HaveCount(1);
        }

        [Fact]
        public async Task BuildAsync_EncryptsSubject()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(TestHelpers.GeneratePartyId());
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });
            builder.WithSubject("Secret Subject");

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
            result.Capsa.SubjectIV.Should().NotBeNullOrEmpty();
            result.Capsa.SubjectAuthTag.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_EncryptsBody()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(TestHelpers.GeneratePartyId());
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });
            builder.WithBody("Secret body content");

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.EncryptedBody.Should().NotBeNullOrEmpty();
            result.Capsa.BodyIV.Should().NotBeNullOrEmpty();
            result.Capsa.BodyAuthTag.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_EncryptsStructuredData()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(TestHelpers.GeneratePartyId());
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });
            builder.WithStructured("claimNumber", "CLM-12345");
            builder.WithStructured("amount", 1000.50);

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.EncryptedStructured.Should().NotBeNullOrEmpty();
            result.Capsa.StructuredIV.Should().NotBeNullOrEmpty();
            result.Capsa.StructuredAuthTag.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_CreatesKeychainEntries()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            var recipientId = TestHelpers.GeneratePartyId();

            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            };

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.Keychain.Keys.Should().HaveCount(2);
            result.Capsa.Keychain.Keys.Should().Contain(k => k.Party == _creatorId);
            result.Capsa.Keychain.Keys.Should().Contain(k => k.Party == recipientId);
        }

        [Fact]
        public async Task BuildAsync_CreatesTwoSignaturesOfTheSuite()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.Signatures.Select(s => s.Algorithm).Should().Equal("ML-DSA-87", "ECDSA-P384-SHA384");
            Base64Url.Decode(result.Capsa.Signatures[0].Signature).Should().HaveCount(4627);
            Base64Url.Decode(result.Capsa.Signatures[1].Signature).Should().HaveCount(96);
            BuilderTestHelpers.VerifySignatures(result, _creatorId, _creatorKey.Fingerprint, _creatorKey, out var mlDsaValid, out var ecdsaValid);
            mlDsaValid.Should().BeTrue();
            ecdsaValid.Should().BeTrue();
        }

        [Fact]
        public async Task BuildAsync_SignaturesDoNotVerifyWithAnotherKey()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });
            var result = await builder.BuildAsync(TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey));

            BuilderTestHelpers.VerifySignatures(result, _creatorId, _creatorKey.Fingerprint, _recipientKey, out var mlDsaValid, out var ecdsaValid);

            mlDsaValid.Should().BeFalse();
            ecdsaValid.Should().BeFalse();
        }

        [Fact]
        public async Task BuildAsync_EncryptsFilenames()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "secret-document.pdf", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            var file = result.Capsa.Files[0];
            file.EncryptedFilename.Should().NotBeNullOrEmpty();
            file.FilenameIV.Should().NotBeNullOrEmpty();
            file.FilenameAuthTag.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_HashesFileContent()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = Encoding.UTF8.GetBytes("Test content") });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            var file = result.Capsa.Files[0];
            file.Hash.Should().NotBeNullOrEmpty();
            file.HashAlgorithm.Should().Be("SHA-256");
        }

        [Fact]
        public async Task BuildAsync_ExceedsTotalSize_Throws()
        {
            // Arrange
            var limits = new SystemLimits { MaxTotalSize = 100, MaxFileSize = 1000, MaxFilesPerCapsa = 10 };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[60] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[60] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act & Assert
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => builder.BuildAsync(partyKeys));
            AssertRefusal(ex, "ENVELOPE_TOO_LARGE", null);
            ex.Message.Should().StartWith("Total capsa size ").And.EndWith(" bytes exceeds maximum of 0MB");
        }

        [Fact]
        public async Task BuildAsync_MoreThan100KeychainEntries_IsValidationErrorWithItsReason()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle) { Clock = () => FixedNow };
            builder.WithExpiration(FixedNow.AddDays(5)).WithSubject("s");
            var ids = Enumerable.Range(0, 100).Select(i => "party_" + i).ToArray();
            builder.AddRecipients(ids);
            var keys = new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }
                .Concat(ids.Select(id => TestHelpers.CreateMockPartyKey(id, _thirdKey))).ToArray();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(keys));

            AssertRefusal(ex, "VALIDATION_ERROR", "TOO_MANY_KEYCHAIN_ENTRIES");
            ex.Message.Should().StartWith("Keychain has 101 entries");
        }

        [Fact]
        public async Task BuildAsync_DetectsMimeType()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "document.pdf", Data = new byte[10] });
            builder.AddFile(new FileInput { Filename = "image.jpg", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            // Byte input is never looked up from its name
            result.Capsa.Files[0].Mimetype.Should().Be("application/octet-stream");
            result.Capsa.Files[1].Mimetype.Should().Be("application/octet-stream");
        }

        [Fact]
        public async Task BuildAsync_WithExplicitMimeType_UsesExplicitType()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput
            {
                Filename = "unknown.xyz",
                Data = new byte[10],
                Mimetype = "application/custom"
            });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.Files[0].Mimetype.Should().Be("application/custom");
        }

        #endregion

        #region Fluent API Tests

        [Fact]
        public async Task FluentApi_BuildsCompleteCapsaAsync()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();

            // Act
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle)
                .WithSubject("Important Document")
                .WithBody("Please review the attached files.")
                .WithExpiration(DateTimeOffset.UtcNow.AddDays(7));

            builder.AddRecipient(recipientId)
                   .AddFile(new FileInput { Filename = "report.pdf", Data = new byte[100] })
                   .AddFile(new FileInput { Filename = "appendix.xlsx", Data = new byte[50] });

            builder.EditMetadata(m => m.Label = "Q4 Report");
            builder.EditMetadata(m => m.Tags = new[] { "finance", "quarterly" });
            builder.WithStructured("quarter", "Q4");
            builder.WithStructured("year", 2024);

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            };

            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.PackageId.Should().StartWith("capsa_");
            result.Files.Should().HaveCount(2);
            result.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
            result.Capsa.EncryptedBody.Should().NotBeNullOrEmpty();
            result.Capsa.EncryptedStructured.Should().NotBeNullOrEmpty();
            result.Capsa.AccessControl.ExpiresAt.Should().NotBeNullOrEmpty();
            result.Capsa.Metadata!.Label.Should().Be("Q4 Report");
        }

        #endregion

        #region File expiry on the wire

        private async Task<string?> BuiltFileExpiryAsync(DateTimeOffset capsaExpiry, DateTimeOffset? fileExpiry)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(capsaExpiry);
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[10], ExpiresAt = fileExpiry });
            var built = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            });
            return built.Files[0].Metadata.ExpiresAt;
        }

        [Fact]
        public async Task FileExpiry_SecondsPastCapsaExpiry_SendsTheRoundedValueThatWasChecked()
        {
            var capsaExpiry = new DateTimeOffset(2030, 1, 1, 10, 0, 0, TimeSpan.Zero);

            var sent = await BuiltFileExpiryAsync(capsaExpiry, capsaExpiry.AddSeconds(30));

            sent.Should().Be("2030-01-01T10:00:00.000Z");
        }

        [Fact]
        public async Task FileExpiry_WithOffset_IsSentAsRoundedUtc()
        {
            var capsaExpiry = new DateTimeOffset(2030, 1, 2, 0, 0, 0, TimeSpan.Zero);
            var fileExpiry = new DateTimeOffset(2030, 1, 1, 12, 34, 56, 789, TimeSpan.FromHours(2));

            var sent = await BuiltFileExpiryAsync(capsaExpiry, fileExpiry);

            sent.Should().Be("2030-01-01T10:34:00.000Z");
        }

        [Fact]
        public async Task FileExpiry_None_IsNotSent()
        {
            var sent = await BuiltFileExpiryAsync(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero), null);

            sent.Should().BeNull();
        }

        [Fact]
        public async Task FileExpiry_AMinuteAfterCapsaExpiry_IsRejected()
        {
            var capsaExpiry = new DateTimeOffset(2030, 1, 1, 10, 0, 0, TimeSpan.Zero);

            Func<Task> act = () => BuiltFileExpiryAsync(capsaExpiry, capsaExpiry.AddMinutes(1));

            // A file expiry later than the capsa's is INVALID_FILE_EXPIRATION, the server's code for it
            var ex = (await act.Should().ThrowAsync<CapsaraException>().WithMessage("*cannot outlive*")).Which;
            AssertRefusal(ex, "INVALID_FILE_EXPIRATION", null);
        }

        #endregion

        #region Build refusal reasons

        private static void AssertBuildFailed(CapsaraException ex, string reason)
        {
            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("BUILD_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
        }

        /// <summary>A refusal with its own code, status 0, and the reason in the details when one is expected.</summary>
        private static void AssertRefusal(CapsaraException ex, string code, string? reason)
        {
            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be(code);
            ex.StatusCode.Should().Be(0);
            if (reason == null)
            {
                ex.Details.Should().BeNull();
            }
            else
            {
                ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
            }
        }

        private PartyKey[] KeysFor(string recipientId) => new[]
        {
            TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
            TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
        };

        [Fact]
        public async Task Build_NoRecipient_ReasonNoRecipient()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1)).WithSubject("s");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor("x")));

            AssertBuildFailed(ex, "NO_RECIPIENT");
        }

        [Fact]
        public async Task Build_NoContent_ReasonNoContent()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "NO_CONTENT", null);
        }

        [Fact]
        public async Task Build_NoExpiration_ReasonExpirationRequired()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithSubject("s");
            builder.AddRecipient(recipientId);

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "VALIDATION_ERROR", "EXPIRATION_REQUIRED");
        }

        [Fact]
        public async Task Build_EmptyFile_ReasonEmptyFile()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "e.txt", Data = Array.Empty<byte>() });

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "VALIDATION_ERROR", "EMPTY_FILE");
        }

        [Fact]
        public async Task Build_FileDeletedAfterAdd_ReasonFileReadFailed()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var path = System.IO.Path.GetTempFileName();
            System.IO.File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "gone.bin", Path = path });
            System.IO.File.Delete(path);

            AssertBuildFailed(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "FILE_READ_FAILED");
        }

        public static IEnumerable<object[]> StreamFailures()
        {
            yield return new object[] { new IOException("disk gone") };
            yield return new object[] { new System.Net.Http.HttpRequestException("network stream broke") };
            yield return new object[] { new InvalidOperationException("caller bug") };
            yield return new object[] { new CapsaraException("caller's own SDK error", "SOMETHING_ELSE", 0) };
        }

        [Theory]
        [MemberData(nameof(StreamFailures))]
        public async Task Build_StreamFailsWithAnyError_ReasonFileReadFailedWithTheFixedText(Exception failure)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FailingReadStream(failure), "broken.bin");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertBuildFailed(ex, "FILE_READ_FAILED");
            ex.Message.Should().Be("Cannot read the stream for \"broken.bin\".");
        }

        [Fact]
        public async Task Build_StreamOverTheFileSizeLimit_IsStillFileTooLarge()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var limits = SystemLimits.Default;
            limits.MaxFileSize = 10;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddFile(new UnseekableStream(new byte[11]), "big.bin");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            ex.Code.Should().Be("FILE_TOO_LARGE");
        }

        [Fact]
        public async Task Build_StructuredValueThatStoppedSerializing_IsTheFixedValidationError()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var value = new ChangingValue();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.WithStructured("k", value);
            value.Broken = true;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", null);
            ex.Message.Should().Be("Cannot serialize structured data.");
            ex.InnerException.Should().BeNull();
        }

        public static IEnumerable<object[]> StructuredSetters()
        {
            yield return new object[] { "object" };
            yield return new object[] { "keyValue" };
            yield return new object[] { "dictionary" };
        }

        [Theory]
        [MemberData(nameof(StructuredSetters))]
        public void WithStructured_AValueThatCannotBeWritten_IsRefusedAtTheCall(string setter)
        {
            var loop = new SelfReference();
            loop.Self = loop;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            Action act = setter switch
            {
                "object" => () => builder.WithStructured((object)new { a = loop }),
                "keyValue" => () => builder.WithStructured("a", loop),
                _ => () => builder.WithStructured(new Dictionary<string, object> { ["a"] = loop }),
            };

            var ex = act.Should().Throw<CapsaraException>().Which;
            AssertRefusal(ex, "VALIDATION_ERROR", null);
            ex.Message.Should().Be("Cannot serialize structured data.");
        }

        [Theory]
        [MemberData(nameof(StructuredSetters))]
        public void WithStructured_FarTooDeep_IsTheDepthErrorBeforeAnySerialization(string setter)
        {
            object nested = "leaf";
            for (var i = 0; i < 2000; i++)
            {
                nested = new Dictionary<string, object> { ["n"] = nested };
            }

            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            Action act = setter switch
            {
                "object" => () => builder.WithStructured(nested),
                "keyValue" => () => builder.WithStructured("a", nested),
                _ => () => builder.WithStructured(new Dictionary<string, object> { ["a"] = nested }),
            };

            var ex = act.Should().Throw<CapsaraException>().Which;
            AssertRefusal(ex, "VALIDATION_ERROR", "STRUCTURED_TOO_DEEP");
        }

        [Theory]
        [MemberData(nameof(StructuredSetters))]
        public void WithStructured_ACollectionThatHoldsItself_IsNotSerializableNotTooDeep(string setter)
        {
            var cycle = new Dictionary<string, object>();
            cycle["self"] = new List<object> { cycle };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            Action act = setter switch
            {
                "object" => () => builder.WithStructured((object)cycle),
                "keyValue" => () => builder.WithStructured("a", cycle),
                _ => () => builder.WithStructured(cycle),
            };

            var ex = act.Should().Throw<CapsaraException>().Which;
            AssertRefusal(ex, "VALIDATION_ERROR", null);
            ex.Message.Should().Be("Cannot serialize structured data.");
        }

        /// <summary>A map that holds itself, or a list that holds itself, and the value to set that contains it.</summary>
        private static object SelfHolding(string shape)
        {
            if (shape == "map")
            {
                var map = new Dictionary<string, object>();
                map["self"] = map;
                return map;
            }

            var list = new List<object>();
            list.Add(list);
            return list;
        }

        [Theory]
        [InlineData("map", "keyValue")]
        [InlineData("map", "dictionary")]
        [InlineData("map", "object")]
        [InlineData("list", "keyValue")]
        [InlineData("list", "dictionary")]
        public void WithStructured_SelfHoldingMapOrList_IsNotSerializableAtTheCall(string shape, string setter)
        {
            var value = SelfHolding(shape);
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            Action act = setter switch
            {
                "object" => () => builder.WithStructured(value),
                "keyValue" => () => builder.WithStructured("a", value),
                _ => () => builder.WithStructured(new Dictionary<string, object> { ["a"] = value }),
            };

            var ex = act.Should().Throw<CapsaraException>().Which;
            AssertRefusal(ex, "VALIDATION_ERROR", null);
            ex.Message.Should().Be("Cannot serialize structured data.");
        }

        [Theory]
        [InlineData("map")]
        [InlineData("list")]
        public async Task Build_ValueThatCameToHoldItself_IsNotSerializable(string shape)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            var map = new Dictionary<string, object>();
            var list = new List<object>();
            builder.WithStructured("a", shape == "map" ? (object)map : list);

            // The value is changed after the call: only the build can see it now holds itself
            if (shape == "map")
            {
                map["self"] = map;
            }
            else
            {
                list.Add(list);
            }

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", null);
            ex.Message.Should().Be("Cannot serialize structured data.");
        }

        [Theory]
        [InlineData(2, null)]
        [InlineData(100, "STRUCTURED_TOO_DEEP")]
        public void WithStructured_Ring_IsWhicheverTheWalkMeetsFirst(int length, string? reason)
        {
            // A ring of maps: a short one comes back to itself first, a long one passes 64 levels first
            var first = new Dictionary<string, object>();
            var current = first;
            for (var i = 1; i < length; i++)
            {
                var next = new Dictionary<string, object>();
                current["n"] = next;
                current = next;
            }

            current["n"] = first;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = ((Action)(() => builder.WithStructured("a", first))).Should().Throw<CapsaraException>().Which;

            AssertRefusal(ex, "VALIDATION_ERROR", reason);
            ex.Message.Should().Be(reason == null ? "Cannot serialize structured data." : "Structured data is nested deeper than 64 levels.");
        }

        [Fact]
        public async Task Build_ValueThatCameToBeFarTooDeep_IsTheDepthError()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            var root = new Dictionary<string, object>();
            builder.WithStructured("a", root);
            var current = root;
            for (var i = 0; i < 2000; i++)
            {
                var next = new Dictionary<string, object>();
                current["n"] = next;
                current = next;
            }

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "STRUCTURED_TOO_DEEP");
        }

        // The bytes the other SDKs send for the same data: property names in camelCase, dictionary keys and
        // explicitly named properties exactly as given
        private const string SampleJson = "{\"firstName\":\"Ann\",\"ageYears\":3,\"extraData\":{\"Inner Key\":1},\"zip_code\":\"x\"}";

        [Fact]
        public async Task WithStructuredObject_WritesPropertyNamesInCamelCase()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.WithStructured(new CamelSample());

            var built = await builder.BuildAsync(KeysFor(recipientId));
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);

            System.Text.Json.JsonSerializer.Serialize(opened.Structured).Should().Be(SampleJson);
        }

        [Fact]
        public async Task WithStructuredKeyValue_WritesTheValuesPropertyNamesInCamelCase()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.WithStructured("Case File", new CamelSample());

            var built = await builder.BuildAsync(KeysFor(recipientId));
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);

            System.Text.Json.JsonSerializer.Serialize(opened.Structured).Should().Be("{\"Case File\":" + SampleJson + "}");
        }

        [Fact]
        public async Task AddJsonFile_WritesPropertyNamesInCamelCase()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddJsonFile("sample.json", new CamelSample());

            var built = await builder.BuildAsync(KeysFor(recipientId));
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);

            Encoding.UTF8.GetString(BuilderTestHelpers.DecryptFile(built, opened, 0)).Should().Be(SampleJson);
        }

        /// <summary>Data whose property names are written in camelCase, except a dictionary's keys and an explicit name.</summary>
        public sealed class CamelSample
        {
            public string FirstName { get; set; } = "Ann";

            public int AgeYears { get; set; } = 3;

            public Dictionary<string, int> ExtraData { get; set; } = new Dictionary<string, int> { ["Inner Key"] = 1 };

            [System.Text.Json.Serialization.JsonPropertyName("zip_code")]
            public string ZipCode { get; set; } = "x";
        }

        /// <summary>An object that refers to itself.</summary>
        public sealed class SelfReference
        {
            public SelfReference? Self { get; set; }
        }

        /// <summary>A value whose property serializes until it is marked broken.</summary>
        public sealed class ChangingValue
        {
            [System.Text.Json.Serialization.JsonIgnore]
            public bool Broken { get; set; }

            public string Value => Broken ? throw new NotSupportedException("serializer detail") : "ok";
        }

        /// <summary>A stream that fails on its first read with the given exception.</summary>
        private sealed class FailingReadStream : MemoryStream
        {
            private readonly Exception _failure;

            public FailingReadStream(Exception failure)
                : base(new byte[] { 1, 2, 3 })
            {
                _failure = failure;
            }

            public override int Read(byte[] buffer, int offset, int count) => throw _failure;

            public override System.Threading.Tasks.Task<int> ReadAsync(byte[] buffer, int offset, int count, System.Threading.CancellationToken cancellationToken) => throw _failure;
        }

        /// <summary>A stream of the given bytes that cannot seek, so its length is found only by reading it.</summary>
        private sealed class UnseekableStream : MemoryStream
        {
            public UnseekableStream(byte[] bytes)
                : base(bytes)
            {
            }

            public override bool CanSeek => false;
        }

        [Fact]
        public async Task Build_TooManyTags_ReasonTooManyTags()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1)).WithSubject("s");
            builder.AddRecipient(recipientId);
            builder.EditMetadata(m => m.Tags = Enumerable.Range(0, 101).Select(i => "t" + i).ToArray());

            AssertRefusal(await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId))), "VALIDATION_ERROR", "TOO_MANY_TAGS");
        }

        private static readonly DateTimeOffset FixedNow = new DateTimeOffset(2026, 11, 9, 12, 0, 30, TimeSpan.Zero);

        private async Task<BuiltCapsa> BuildAtFixedNowAsync(DateTimeOffset capsaExpiry, double? maxExpirationDays = null, DateTimeOffset? fileExpiry = null, DateTimeOffset? now = null)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var limits = SystemLimits.Default;
            if (maxExpirationDays is double days)
            {
                limits.MaxExpirationDays = days;
            }

            var clock = now ?? FixedNow;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits) { Clock = () => clock };
            builder.WithExpiration(capsaExpiry);
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[] { 1 }, ExpiresAt = fileExpiry });
            return await builder.BuildAsync(KeysFor(recipientId));
        }

        private async Task AssertExpiryRejectedAsync(string reason, DateTimeOffset capsaExpiry, double? maxExpirationDays = null, DateTimeOffset? fileExpiry = null)
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(capsaExpiry, maxExpirationDays, fileExpiry));
            if (reason == "FILE_EXPIRATION_TOO_FAR") AssertRefusal(ex, "INVALID_FILE_EXPIRATION", reason);
            else if (reason == "INVALID_FILE_EXPIRATION") AssertRefusal(ex, reason, null);
            else if (reason == "EXPIRATION_IN_PAST") AssertRefusal(ex, "INVALID_EXPIRATION", reason);
            else AssertRefusal(ex, reason, null);
        }

        [Fact]
        public async Task Expiry_InsideTheCurrentMinute_IsInThePast()
        {
            await AssertExpiryRejectedAsync("EXPIRATION_IN_PAST", new DateTimeOffset(2026, 11, 9, 12, 0, 45, TimeSpan.Zero));
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(new DateTimeOffset(2026, 11, 9, 12, 0, 45, TimeSpan.Zero)));
            ex.Message.Should().Be("Expiration 2026-11-09T12:00:00.000Z is in the past. Set an expiration after the current time.");
        }

        [Fact]
        public async Task Expiry_NextMinute_IsAccepted()
        {
            var built = await BuildAtFixedNowAsync(new DateTimeOffset(2026, 11, 9, 12, 1, 0, TimeSpan.Zero));
            built.Capsa.PackageId.Should().StartWith("capsa_");
        }

        [Fact]
        public async Task Expiry_OneDayPastTheDefaultMaximum_IsTooFar()
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(FixedNow.AddDays(3651)));
            AssertRefusal(ex, "EXPIRATION_TOO_FAR", null);
            ex.Message.Should().Contain("more than 3650 days in the future").And.Contain("3650 days from now");
        }

        [Fact]
        public async Task Expiry_ExactlyAtTheDefaultMaximum_IsAccepted()
        {
            await BuildAtFixedNowAsync(FixedNow.AddDays(3650));
        }

        [Fact]
        public async Task Expiry_ServerMaximum_IsApplied()
        {
            await AssertExpiryRejectedAsync("EXPIRATION_TOO_FAR", FixedNow.AddDays(31), 30);
            await BuildAtFixedNowAsync(FixedNow.AddDays(29), 30);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-5)]
        public async Task Expiry_NonPositiveServerMaximum_FallsBack(int days)
        {
            await BuildAtFixedNowAsync(FixedNow.AddDays(3650), days);
            await AssertExpiryRejectedAsync("EXPIRATION_TOO_FAR", FixedNow.AddDays(3651), days);
        }

        [Theory]
        [InlineData(double.PositiveInfinity)]
        [InlineData(double.NegativeInfinity)]
        [InlineData(double.NaN)]
        public async Task Expiry_NonFiniteServerMaximum_FallsBack(double days)
        {
            await BuildAtFixedNowAsync(FixedNow.AddDays(3650), days);
            await AssertExpiryRejectedAsync("EXPIRATION_TOO_FAR", FixedNow.AddDays(3651), days);
        }

        [Fact]
        public async Task Expiry_FractionalServerMaximum_IsUsedAsSent()
        {
            await BuildAtFixedNowAsync(FixedNow.AddHours(36), 1.5);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(FixedNow.AddHours(37), 1.5));

            AssertRefusal(ex, "EXPIRATION_TOO_FAR", null);
            ex.Message.Should().Be("Expiration 2026-11-11T01:00:00.000Z is more than 1.5 days in the future. The latest allowed expiration is 1.5 days from now.");
        }

        [Fact]
        public async Task FileExpiry_FractionalServerMaximum_MessageUsesTheSentNumber()
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(FixedNow.AddDays(1), 1.25, FixedNow.AddHours(31)));

            AssertRefusal(ex, "INVALID_FILE_EXPIRATION", "FILE_EXPIRATION_TOO_FAR");
            ex.Message.Should().EndWith("is more than 1.25 days in the future. The latest allowed expiration is 1.25 days from now.");
        }

        [Theory]
        [InlineData(3_000_000d)]
        [InlineData(1e9)]
        [InlineData(1e300)]
        [InlineData(double.MaxValue)]
        public async Task Expiry_HugeServerMaximum_DoesNotOverflow(double days)
        {
            await BuildAtFixedNowAsync(FixedNow.AddYears(7000), days);
            await BuildAtFixedNowAsync(DateTimeOffset.MaxValue, days, now: new DateTimeOffset(2026, 11, 9, 12, 0, 30, TimeSpan.FromHours(5)));
        }

        [Fact]
        public async Task Expiry_TinyServerMaximum_MessageUsesJavaScriptNumberText()
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(FixedNow.AddMinutes(2), 1e-7));

            AssertRefusal(ex, "EXPIRATION_TOO_FAR", null);
            ex.Message.Should().Contain("more than 1e-7 days in the future").And.EndWith("1e-7 days from now.");
        }

        [Theory]
        [InlineData(3650d, "3650")]
        [InlineData(1.5, "1.5")]
        [InlineData(123.456, "123.456")]
        [InlineData(0.0001, "0.0001")]
        [InlineData(0.00001, "0.00001")]
        [InlineData(0.000001, "0.000001")]
        [InlineData(1e-7, "1e-7")]
        [InlineData(2.5e-7, "2.5e-7")]
        [InlineData(1e15, "1000000000000000")]
        [InlineData(1.2345e15, "1234500000000000")]
        [InlineData(1e20, "100000000000000000000")]
        [InlineData(1e21, "1e+21")]
        [InlineData(1.5e300, "1.5e+300")]
        public void FormatNumber_MatchesJavaScript(double value, string expected)
        {
            CapsaBuilder.FormatNumber(value).Should().Be(expected);
        }

        [Fact]
        public async Task FileExpiry_InThePast_IsRejected()
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => BuildAtFixedNowAsync(FixedNow.AddDays(10), null, FixedNow.AddDays(-1)));
            AssertRefusal(ex, "INVALID_FILE_EXPIRATION", null);
            ex.Message.Should().Be("Expiration for \"f.txt\" (2026-11-08T12:00:00.000Z) is in the past. Set an expiration after the current time.");
        }

        [Fact]
        public async Task FileExpiry_PastTheServerMaximum_IsTooFarBeforeOutlivesCapsa()
        {
            await AssertExpiryRejectedAsync("FILE_EXPIRATION_TOO_FAR", FixedNow.AddDays(10), 30, FixedNow.AddDays(40));
        }

        [Fact]
        public async Task FileExpiry_WithinMaximumButAfterCapsa_OutlivesCapsa()
        {
            await AssertExpiryRejectedAsync("INVALID_FILE_EXPIRATION", FixedNow.AddDays(10), 30, FixedNow.AddDays(20));
        }

        [Fact]
        public async Task PastExpiry_IsCheckedBeforeMissingRecipientKey()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle) { Clock = () => FixedNow };
            builder.WithExpiration(FixedNow.AddMinutes(10)).WithSubject("s");
            builder.Clock = () => FixedNow.AddMinutes(20);
            builder.AddRecipient(recipientId);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            AssertRefusal(ex, "INVALID_EXPIRATION", "EXPIRATION_IN_PAST");
        }

        [Fact]
        public async Task Build_RecipientWithoutKey_NamesTheRecipient()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1)).WithSubject("s");
            builder.AddRecipient(recipientId);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            ex.Code.Should().Be("RECIPIENT_KEY_NOT_FOUND");
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(recipientId);
        }

        #endregion

        #region Shape of the built capsa

        private static readonly System.Text.RegularExpressions.Regex Hex64 = new("\\A[0-9a-f]{64}\\z");
        private static readonly System.Text.RegularExpressions.Regex Base64UrlText = new("\\A[A-Za-z0-9_-]+\\z");

        private async Task<BuiltCapsa> BuildWithDelegateAsync(string recipientId, string delegateId)
        {
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("subject");
            return await builder.BuildAsync(KeysFor(recipientId).Concat(new[] { DelegateKey(delegateId, recipientId) }).ToArray());
        }

        [Fact]
        public async Task BuildAsync_UploadCapsa_HasTheSuiteVersionAndNoEarlierFormatMembers()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var built = await BuildableBuilder(recipientId).BuildAsync(KeysFor(recipientId));

            built.Capsa.Version.Should().Be("3.0.0");
            built.Capsa.Suite.Should().Be("CAPSARA-PQ1");
            built.Capsa.KeyCommitment.Should().MatchRegex(Hex64);
            built.Capsa.Signatures.Should().HaveCount(2);
            foreach (var signature in built.Capsa.Signatures)
            {
                signature.Signature.Should().MatchRegex(Base64UrlText);
            }

            using var upload = System.Text.Json.JsonDocument.Parse(BuilderTestHelpers.UploadJson(built));
            var root = upload.RootElement;
            root.TryGetProperty("signature", out _).Should().BeFalse();
            root.TryGetProperty("deliveryPriority", out _).Should().BeFalse();
            root.GetProperty("keychain").TryGetProperty("algorithm", out _).Should().BeFalse();
            root.GetProperty("keychain").EnumerateObject().Select(p => p.Name).Should().Equal("keys");
            root.GetProperty("signatures").EnumerateArray()
                .Select(e => e.EnumerateObject().Select(p => p.Name).ToArray())
                .Should().AllSatisfy(names => names.Should().Equal("algorithm", "signature"));
        }

        [Fact]
        public async Task BuildAsync_EveryKeychainEntry_HasASaltAnIvAndAFingerprint()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var built = await BuildWithDelegateAsync(recipientId, "party_ams");

            built.Capsa.Keychain.Keys.Should().HaveCount(3);
            foreach (var entry in built.Capsa.Keychain.Keys)
            {
                Base64Url.Decode(entry.Salt).Should().HaveCount(16);
                Base64Url.Decode(entry.IV).Should().HaveCount(12);
                entry.Fingerprint.Should().MatchRegex(Hex64);
                Base64Url.Decode(entry.EncryptedKey).Should().HaveCount(48);
                Base64Url.Decode(entry.KemCiphertext).Should().HaveCount(1665);
            }
        }

        [Fact]
        public async Task BuildAsync_EntriesCarryTheFingerprintOfTheirOwnBundle()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var built = await BuildWithDelegateAsync(recipientId, "party_ams");

            var keys = built.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().Equal(_creatorId, recipientId, "party_ams");
            keys[0].Fingerprint.Should().Be(_creatorKey.Fingerprint);
            keys[1].Fingerprint.Should().Be(_recipientKey.Fingerprint);
            keys[2].Fingerprint.Should().Be(_thirdKey.Fingerprint);
            keys[0].Permissions.Should().BeEmpty();
            keys[1].Permissions.Should().Equal("read");
        }

        [Fact]
        public async Task BuildAsync_StructuredData_FollowsTheSharedStructuredGroup()
        {
            using var vectors = ParityVectors.Load();
            var structured = vectors.RootElement.GetProperty("structured");
            var recipientId = TestHelpers.GeneratePartyId();
            var message = structured.GetProperty("senderMessage").GetString();
            message.Should().Be(CapsaBuilder.StructuredNotObjectMessage);
            var builder = BuildableBuilder(recipientId);

            foreach (var json in structured.GetProperty("nonObjectJson").EnumerateArray())
            {
                object? value = System.Text.Json.JsonSerializer.Deserialize<object>(json.GetString()!);

                // A null is a missing argument, not structured data
                if (value == null)
                {
                    continue;
                }

                var ex = Assert.Throws<CapsaraException>(() => builder.WithStructured(value));
                ex.Message.Should().Be(message);
            }

            builder.WithStructured(new Dictionary<string, object> { ["claim"] = "CLM-1", ["amount"] = 12 });
            var built = await builder.BuildAsync(KeysFor(recipientId));
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);
            opened.Structured!["claim"].ToString().Should().Be("CLM-1");
        }

        #endregion

        #region A built capsa opens with the receiver

        [Fact]
        public async Task BuiltCapsa_IsOpenedByTheCreatorTheRecipientAndADelegate()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var structured = new Dictionary<string, object> { ["claimId"] = "CLM-1" };
            var built = await TestHelpers.BuildCapsaAsync(
                _creatorId,
                _creatorKey,
                recipientId,
                _recipientKey,
                subject: "Original subject",
                body: "Original body",
                structured: structured,
                extraPartyKeys: new[] { DelegateKey("party_ams", recipientId) });

            using var asCreator = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, _creatorId, _creatorKey);
            using var asRecipient = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);
            using var asDelegate = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, "party_ams", _thirdKey);

            foreach (var opened in new[] { asCreator, asRecipient, asDelegate })
            {
                opened.Subject.Should().Be("Original subject");
                opened.Body.Should().Be("Original body");
                opened.Structured!["claimId"].ToString().Should().Be("CLM-1");
                opened.CreatorKeyFingerprint.Should().Be(_creatorKey.Fingerprint);
            }
            asCreator.GetMasterKey().Should().Equal(asRecipient.GetMasterKey());
            asCreator.GetMasterKey().Should().Equal(asDelegate.GetMasterKey());
        }

        [Fact]
        public async Task BuiltCapsa_FilesDecryptToTheirOriginalContent_CompressedOrNot()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var compressible = Encoding.UTF8.GetBytes(new string('a', 600));
            var plain = Encoding.UTF8.GetBytes("raw bytes");
            var built = await TestHelpers.BuildCapsaAsync(
                _creatorId,
                _creatorKey,
                recipientId,
                _recipientKey,
                files: new[]
                {
                    new FileInput { Filename = "notes.txt", Data = compressible },
                    new FileInput { Filename = "raw.bin", Data = plain, Compress = false },
                });

            built.Capsa.Files[0].Compressed.Should().BeTrue();
            built.Capsa.Files[1].Compressed.Should().BeNull();
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey);

            BuilderTestHelpers.DecryptFile(built, opened, 0).Should().Equal(compressible);
            BuilderTestHelpers.DecryptFile(built, opened, 1).Should().Equal(plain);
        }

        [Fact]
        public async Task BuiltCapsa_SelfSend_IsOpenedWithTheCreatorBundle()
        {
            var built = await TestHelpers.BuildCapsaAsync(_creatorId, _creatorKey, _creatorId, _creatorKey);

            BuilderTestHelpers.Parties(built).Should().Equal(_creatorId);
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, _creatorId, _creatorKey);
            opened.Subject.Should().Be("Test subject");
        }

        [Fact]
        public async Task BuildAsync_EachBuildUsesANewMasterKey()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var first = await TestHelpers.BuildCapsaAsync(_creatorId, _creatorKey, recipientId, _recipientKey);
            var second = await TestHelpers.BuildCapsaAsync(_creatorId, _creatorKey, recipientId, _recipientKey);

            using var openedFirst = TestHelpers.DecryptFor(first, _creatorId, _creatorKey, recipientId, _recipientKey);
            using var openedSecond = TestHelpers.DecryptFor(second, _creatorId, _creatorKey, recipientId, _recipientKey);

            openedFirst.GetMasterKey().Should().NotEqual(openedSecond.GetMasterKey());
            first.Capsa.KeyCommitment.Should().NotBe(second.Capsa.KeyCommitment);
        }

        [Fact]
        public async Task BuildAsync_EachBuildAndEachEntryHasItsOwnSaltAndEncapsulation()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var first = await BuildWithDelegateAsync(recipientId, "party_ams");
            var second = await BuildWithDelegateAsync(recipientId, "party_ams");

            var all = first.Capsa.Keychain.Keys.Concat(second.Capsa.Keychain.Keys).ToList();
            all.Select(k => k.Salt).Should().OnlyHaveUniqueItems();
            all.Select(k => k.KemCiphertext).Should().OnlyHaveUniqueItems();
            all.Select(k => k.EncryptedKey).Should().OnlyHaveUniqueItems();
            // The ephemeral part of the encapsulation is never shared between two entries either
            var ephemeral = all.Select(k => Convert.ToBase64String(Base64Url.Decode(k.KemCiphertext), 1568, 97)).ToList();
            ephemeral.Should().OnlyHaveUniqueItems();
        }

        #endregion

        #region Key fingerprints of a built capsa

        [Fact]
        public async Task BuiltCapsa_RecipientKeyFingerprints_MirrorTheKeychainInOrder()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var built = await BuildWithDelegateAsync(recipientId, "party_ams");

            built.RecipientKeyFingerprints.Should().HaveCount(3);
            built.RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint)).Should().Equal(
                (_creatorId, _creatorKey.Fingerprint),
                (recipientId, _recipientKey.Fingerprint),
                ("party_ams", _thirdKey.Fingerprint));
            built.RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint))
                .Should().Equal(built.Capsa.Keychain.Keys.Select(k => (k.Party, k.Fingerprint)));
        }

        #endregion

        #region Delegation

        [Fact]
        public async Task BuildAsync_RecipientWithNoPermissions_IsADelegatedRecipientWithItsDelegate()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.SetRecipient(new RecipientConfig(recipientId, "read") { Permissions = Array.Empty<string>() });

            var built = await builder.BuildAsync(KeysFor(recipientId).Concat(new[] { DelegateKey("party_ams", recipientId) }).ToArray());

            var recipient = built.Capsa.Keychain.Keys.Single(k => k.Party == recipientId);
            recipient.EncryptedKey.Should().BeEmpty();
            recipient.KemCiphertext.Should().BeEmpty();
            Base64Url.Decode(recipient.Salt).Should().HaveCount(16);
            Base64Url.Decode(recipient.IV).Should().HaveCount(12);
            recipient.Fingerprint.Should().Be(_recipientKey.Fingerprint);
            recipient.Permissions.Should().BeEmpty();

            var delegateEntry = built.Capsa.Keychain.Keys.Single(k => k.Party == "party_ams");
            delegateEntry.Permissions.Should().Equal("delegate");
            delegateEntry.ActingFor.Should().Equal(recipientId);
            delegateEntry.EncryptedKey.Should().NotBeEmpty();

            built.RecipientKeyFingerprints.Single(f => f.Party == recipientId).Fingerprint.Should().Be(_recipientKey.Fingerprint);
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, "party_ams", _thirdKey);
            opened.Subject.Should().BeNull();
        }

        [Fact]
        public async Task BuildAsync_DuplicatePermissions_AreAValidationError()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.SetRecipient(new RecipientConfig { PartyId = recipientId, Permissions = new[] { "read", "read" } });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be(ValidationMessages.DuplicateValue);
        }

        [Fact]
        public async Task BuildAsync_DelegateListingTheRecipientTwice_ActsForTheRecipientOnce()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var delegateKey = DelegateKey("party_ams", recipientId, recipientId);

            var built = await builder.BuildAsync(KeysFor(recipientId).Concat(new[] { delegateKey }).ToArray());

            var delegateEntry = built.Capsa.Keychain.Keys.Single(k => k.Party == "party_ams");
            delegateEntry.ActingFor.Should().Equal(recipientId);
            delegateEntry.Permissions.Should().Equal("delegate");
        }

        [Fact]
        public async Task BuildAsync_SelfSendWithNoRecordForTheCreator_BuildsWithTheCreatorFirst()
        {
            var builder = BuildableBuilder(_creatorId);

            var built = await builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey("party_unrelated", _thirdKey) });

            var entry = built.Capsa.Keychain.Keys.Should().ContainSingle().Subject;
            entry.Party.Should().Be(_creatorId);
            entry.Fingerprint.Should().Be(_creatorKey.Fingerprint);
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
            entry.Permissions.Should().BeEmpty();
            entry.ActingFor.Should().BeNull();
        }

        [Fact]
        public async Task BuildAsync_SelfSendWithAnEmptyPartyList_Builds()
        {
            var builder = BuildableBuilder(_creatorId);

            var built = await builder.BuildAsync(Array.Empty<PartyKey>());

            built.Capsa.Keychain.Keys.Should().ContainSingle().Which.Party.Should().Be(_creatorId);
        }

        [Fact]
        public async Task BuildAsync_SelfSendWithNoRecordForTheCreator_PutsTheCreatorBeforeItsDelegates()
        {
            var builder = BuildableBuilder(_creatorId);

            var built = await builder.BuildAsync(new[] { DelegateKey("party_ams", _creatorId) });

            built.Capsa.Keychain.Keys.Select(k => k.Party).Should().Equal(_creatorId, "party_ams");
        }

        [Theory]
        [InlineData("admin")]
        [InlineData("read", "delegate")]
        public async Task BuildAsync_SelfSend_InvalidStatedPermissions_AreRefused(params string[] stated)
        {
            var builder = BuildableBuilder(_creatorId);
            builder.SetRecipient(new RecipientConfig { PartyId = _creatorId, Permissions = stated });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            AssertRefusal(ex, "INVALID_PERMISSIONS", null);
        }

        [Theory]
        [InlineData("read")]
        public async Task BuildAsync_SelfSend_CreatorEntryHasNoPermissionsWhateverValidSetTheRecipientStates(params string[] stated)
        {
            var builder = BuildableBuilder(_creatorId);
            builder.SetRecipient(new RecipientConfig { PartyId = _creatorId, Permissions = stated });

            var built = await builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) });

            var entry = built.Capsa.Keychain.Keys.Should().ContainSingle().Subject;
            entry.Permissions.Should().BeEmpty();
            entry.ActingFor.Should().BeNull();
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_CreatorThatIsTheRecipientsDelegate_HasOneEntryBuiltFromItsOwnKeys()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var creatorRecord = TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey);
            creatorRecord.IsDelegate = new[] { recipientId, recipientId };

            var built = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
                creatorRecord,
                DelegateKey("party_ams", recipientId),
            });

            var keys = built.Capsa.Keychain.Keys;
            keys.Select(k => k.Party).Should().Equal(recipientId, _creatorId, "party_ams");
            var creator = keys.Single(k => k.Party == _creatorId);
            creator.Permissions.Should().Equal("delegate");
            creator.ActingFor.Should().Equal(recipientId);
            creator.Fingerprint.Should().Be(_creatorKey.Fingerprint);
            creator.EncryptedKey.Should().NotBeNullOrEmpty();
        }

        #endregion

        #region Order of refusals

        private static CapsaBuilder FaultyBuilder(string creatorId, string privateKey, string recipientId, params FileInput[] files)
        {
            var builder = new CapsaBuilder(creatorId, privateKey).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            foreach (var file in files) builder.AddFile(file);
            return builder;
        }

        [Fact]
        public async Task Build_EmptyFileIsRefusedBeforeABadMediaType()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = FaultyBuilder(
                _creatorId,
                _creatorKey.PrivateKeyBundle,
                recipientId,
                new FileInput { Filename = "e.txt", Data = Array.Empty<byte>(), Mimetype = "not a type" });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "EMPTY_FILE");
        }

        [Fact]
        public async Task Build_BadMediaTypeIsRefusedBeforeTheKeys()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = FaultyBuilder(
                _creatorId,
                TestHelpers.NotAPrivateKeyBundle,
                recipientId,
                new FileInput { Filename = "a.txt", Data = new byte[1], Mimetype = "not a type" });
            var keys = KeysFor(recipientId);
            keys[1].Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(keys));

            AssertRefusal(ex, "VALIDATION_ERROR", "INVALID_MIMETYPE");
        }

        [Fact]
        public async Task Build_RepeatedIvAfterEncryption_IsDuplicateIvAndReturnsNoCapsa()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("subject");
            var fixedIv = new byte[12];
            builder.IvSource = () => (byte[])fixedIv.Clone();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "DUPLICATE_IV", null);
        }

        [Fact]
        public async Task Build_IvSourceThatNeverRepeats_Builds()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("subject");
            var counter = 0;
            builder.IvSource = () =>
            {
                var iv = new byte[12];
                iv[11] = (byte)(++counter);
                return iv;
            };

            var built = await builder.BuildAsync(KeysFor(recipientId));

            // File content, file name, subject and two keychain entries
            counter.Should().Be(5);
            built.Capsa.Files[0].IV.Should().Be(Base64Url.Encode(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }));
        }

        #endregion

        #region Media types, empty text and related packages

        [Theory]
        [InlineData("Text/Plain; charset=UTF-8", "text/plain")]
        [InlineData("  APPLICATION/JSON  ", "application/json")]
        [InlineData("\timage/PNG\t;x=1", "image/png")]
        [InlineData("text/plain", "text/plain")]
        public async Task BuildAsync_MediaType_IsWrittenNormalized(string stated, string written)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = FaultyBuilder(_creatorId, _creatorKey.PrivateKeyBundle, recipientId, new FileInput { Filename = "a.bin", Data = new byte[3], Mimetype = stated });

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Files[0].Mimetype.Should().Be(written);
        }

        [Theory]
        [InlineData("not a type")]
        [InlineData("text")]
        [InlineData("text/")]
        [InlineData("/plain")]
        [InlineData("; charset=utf-8")]
        public async Task BuildAsync_MediaTypeThatIsNotATypeAndSubtype_IsRefused(string stated)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = FaultyBuilder(_creatorId, _creatorKey.PrivateKeyBundle, recipientId, new FileInput { Filename = "a.bin", Data = new byte[3], Mimetype = stated });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "INVALID_MIMETYPE");
        }

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        public async Task BuildAsync_UnspecifiedMediaTypeOnBytes_IsOctetStreamWhateverTheFileName(string? stated)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = FaultyBuilder(_creatorId, _creatorKey.PrivateKeyBundle, recipientId, new FileInput { Filename = "report.pdf", Data = new byte[3], Mimetype = stated });

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Files[0].Mimetype.Should().Be("application/octet-stream");
        }

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        public async Task BuildAsync_UnspecifiedMediaTypeOnAPath_IsLookedUpFromThePath(string? stated)
        {
            var path = Path.Combine(Path.GetTempPath(), $"mime-{Guid.NewGuid():N}.pdf");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            try
            {
                var recipientId = TestHelpers.GeneratePartyId();
                var builder = FaultyBuilder(_creatorId, _creatorKey.PrivateKeyBundle, recipientId, new FileInput { Path = path, Filename = "x.bin", Mimetype = stated });

                var built = await builder.BuildAsync(KeysFor(recipientId));

                built.Capsa.Files[0].Mimetype.Should().Be("application/pdf");
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task BuildAsync_UnspecifiedMediaTypeOnAPath_UsesOnlyTheLastSegment()
        {
            var directory = Path.Combine(Path.GetTempPath(), $"mime.pdf-{Guid.NewGuid():N}");
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, "noextension");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            try
            {
                var recipientId = TestHelpers.GeneratePartyId();
                var builder = FaultyBuilder(_creatorId, _creatorKey.PrivateKeyBundle, recipientId, new FileInput { Path = path, Filename = "x.pdf" });

                var built = await builder.BuildAsync(KeysFor(recipientId));

                built.Capsa.Files[0].Mimetype.Should().Be("application/octet-stream");
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public async Task BuildAsync_RelatedPackageLongerThanACapsaId_IsAValidationErrorWithItsReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.EditMetadata(m => m.RelatedPackages = new[] { "capsa_AAAAAAAAAAAAAAAAAAAAAAA" });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "RELATED_PACKAGE_TOO_LONG");
        }

        [Fact]
        public async Task BuildAsync_MoreThan50RelatedPackages_IsAValidationErrorWithItsReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.EditMetadata(m => m.RelatedPackages = Enumerable.Range(0, 51).Select(i => "capsa_" + i.ToString("D22")).ToArray());

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "TOO_MANY_RELATED_PACKAGES");
        }

        private static object NestedStructured(int arrays)
        {
            object value = new List<object>();
            for (var i = 1; i < arrays; i++) value = new List<object> { value };
            return value;
        }

        [Fact]
        public async Task BuildAsync_StructuredWith64OpenLevels_Builds()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            // The root object and 63 arrays are 64 open at once
            builder.WithStructured("x", NestedStructured(63));

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.EncryptedStructured.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_StructuredWith65OpenLevels_IsAValidationError()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            // Refused at the call that sets it
            var ex = Assert.Throws<CapsaraException>(() => builder.WithStructured("x", NestedStructured(64)));

            AssertRefusal(ex, "VALIDATION_ERROR", "STRUCTURED_TOO_DEEP");
            await Task.CompletedTask;
        }

        [Fact]
        public async Task BuildAsync_SubjectOverTheEncryptedCap_IsAValidationErrorWithItsReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject(new string('s', 49153));

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "SUBJECT_TOO_LARGE");
        }

        [Fact]
        public async Task BuildAsync_FileNameOverTheEncryptedCap_IsAValidationErrorWithItsReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = new string('f', 1537), Data = new byte[3] });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "VALIDATION_ERROR", "FILENAME_TOO_LONG");
        }

        [Fact]
        public async Task BuildAsync_BodyOverTheEncryptedCap_IsFieldTooLargeWithTheCapsaJsonReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithBody(new string('b', 786_433));

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "FIELD_TOO_LARGE", "CAPSA_JSON_TOO_LARGE");
        }

        [Fact]
        public async Task BuildAsync_StructuredOverTheEncryptedCap_IsFieldTooLargeWithTheCapsaJsonReason()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithStructured("x", new string('c', 786_433));

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "FIELD_TOO_LARGE", "CAPSA_JSON_TOO_LARGE");
        }

        [Fact]
        public async Task BuildAsync_WithoutCreatorAccess_TheRecipientOpensItAndTheSenderCannot()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("For the recipient only");
            builder.WithoutCreatorAccess();

            var built = await builder.BuildAsync(KeysFor(recipientId));

            BuilderTestHelpers.Parties(built).Should().Equal(recipientId);
            var entry = built.Capsa.Keychain.Keys.Should().ContainSingle().Subject;
            entry.Permissions.Should().Equal("read");
            entry.ActingFor.Should().BeNull();
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
            using (var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, recipientId, _recipientKey))
            {
                opened.Subject.Should().Be("For the recipient only");
            }

            Action sender = () =>
            {
                using var unexpected = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, _creatorId, _creatorKey);
            };
            sender.Should().Throw<CapsaraCapsaException>();
        }

        [Fact]
        public async Task BuildAsync_WithoutCreatorAccess_IgnoresTheServicesRecordForTheCreator()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithoutCreatorAccess();
            var creatorRecord = TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey);
            creatorRecord.IsDelegate = new[] { recipientId };
            // A record that would be refused if it were used: its stated fingerprint is not the creator's
            creatorRecord.Fingerprint = BuilderTestHelpers.OtherFingerprint;

            var built = await builder.BuildAsync(new[] { creatorRecord, TestHelpers.CreateMockPartyKey(recipientId, _recipientKey) });

            BuilderTestHelpers.Parties(built).Should().Equal(recipientId);
        }

        [Theory]
        [InlineData("read", "CREATOR_IS_RECIPIENT")]
        [InlineData("admin", null)]
        public async Task BuildAsync_WithoutCreatorAccessOnASelfSend_IsRefused(string stated, string? reason)
        {
            var builder = BuildableBuilder(_creatorId);
            builder.SetRecipient(new RecipientConfig { PartyId = _creatorId, Permissions = new[] { stated } });
            builder.WithoutCreatorAccess();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            // Row 1a (the stated permissions) comes before row 1b (the option on a self-send)
            if (reason == null) AssertRefusal(ex, "INVALID_PERMISSIONS", null);
            else AssertRefusal(ex, "VALIDATION_ERROR", reason);
        }

        [Theory]
        [InlineData("admin")]
        [InlineData("delegate")]
        public async Task BuildAsync_SelfSendWithPermissionsThatAreNotRead_IsInvalidPermissions(string stated)
        {
            var builder = BuildableBuilder(_creatorId);
            builder.SetRecipient(new RecipientConfig { PartyId = _creatorId, Permissions = new[] { stated } });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            AssertRefusal(ex, "INVALID_PERMISSIONS", null);
        }

        [Fact]
        public async Task BuildAsync_SelfSendWithNoStatedPermissions_IsInvalidPermissions()
        {
            var builder = BuildableBuilder(_creatorId);
            builder.SetRecipient(new RecipientConfig { PartyId = _creatorId, Permissions = Array.Empty<string>() });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));

            AssertRefusal(ex, "INVALID_PERMISSIONS", null);
        }

        [Fact]
        public async Task BuildAsync_OnlyStructuredData_IsContent()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle).WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.AddRecipient(recipientId);
            builder.WithStructured("claim", "c-1");

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.EncryptedStructured.Should().NotBeNullOrEmpty();
            built.Capsa.EncryptedSubject.Should().BeNull();
        }

        [Theory]
        [InlineData("admin")]
        [InlineData("read,delegate")]
        [InlineData("delegate")]
        public async Task BuildAsync_RecipientPermissionsOutsideTheRole_IsInvalidPermissions(string permissions)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.SetRecipient(new RecipientConfig { PartyId = recipientId, Permissions = permissions.Split(',') });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            AssertRefusal(ex, "INVALID_PERMISSIONS", null);
        }

        [Fact]
        public async Task BuildAsync_RecipientWithNoPermissions_IsADelegatedRecipient()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.SetRecipient(new RecipientConfig { PartyId = recipientId, Permissions = Array.Empty<string>() });

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Keychain.Keys.Single(k => k.Party == recipientId).EncryptedKey.Should().BeEmpty();
        }

        [Fact]
        public async Task BuildAsync_TwoRecordsForOneParty_IsInvalidResponseWithThePartyId()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var keys = KeysFor(recipientId).Append(TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)).ToArray();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(keys));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(recipientId);
        }

        [Fact]
        public async Task BuildAsync_TwoRecordsForTheCreator_IsInvalidResponse()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var keys = KeysFor(recipientId).Append(TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey)).ToArray();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(keys));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(_creatorId);
        }

        [Fact]
        public async Task BuildAsync_RecordWithANullId_IsInvalidResponse()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var nullId = TestHelpers.CreateMockPartyKey(TestHelpers.GeneratePartyId(), _thirdKey);
            nullId.Id = null!;
            var keys = KeysFor(recipientId).Append(nullId).ToArray();

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(keys));

            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        [Theory]
        [InlineData("subject")]
        [InlineData("body")]
        public async Task BuildAsync_TextWithAnUnpairedSurrogate_IsAValidationError(string field)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);

            // Refused at the call that sets the text, before anything is built
            var ex = Assert.Throws<CapsaraException>(() =>
            {
                if (field == "subject") builder.WithSubject("bad \ud800 subject");
                else builder.WithBody("bad \udc00 body");
            });

            ex.Code.Should().Be("VALIDATION_ERROR");
            await Task.CompletedTask;
        }

        [Fact]
        public async Task BuildAsync_TextWithAPairedSurrogate_Builds()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject("pair \ud83d\ude00");

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public void AddFile_FileNameWithAnUnpairedSurrogate_IsAValidationError()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "a\ud800.txt", Data = new byte[1] }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            builder.GetFileCount().Should().Be(0);
        }

        [Fact]
        public async Task BuildAsync_EmptySubject_IsOmittedWithAllThreeMembers()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithSubject(string.Empty).WithBody("Body only");

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.EncryptedSubject.Should().BeNull();
            built.Capsa.SubjectIV.Should().BeNull();
            built.Capsa.SubjectAuthTag.Should().BeNull();
            using var upload = System.Text.Json.JsonDocument.Parse(BuilderTestHelpers.UploadJson(built));
            upload.RootElement.TryGetProperty("encryptedSubject", out _).Should().BeFalse();
            upload.RootElement.TryGetProperty("subjectIV", out _).Should().BeFalse();
            upload.RootElement.TryGetProperty("subjectAuthTag", out _).Should().BeFalse();
            built.Capsa.EncryptedBody.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_EmptyBody_IsOmittedWithAllThreeMembers()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.WithBody(string.Empty).WithSubject("Subject only");

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.EncryptedBody.Should().BeNull();
            built.Capsa.BodyIV.Should().BeNull();
            built.Capsa.BodyAuthTag.Should().BeNull();
        }

        [Theory]
        [InlineData("a b.txt", "https://example.com/a b")]
        [InlineData("a.txt", "https://example.com/caf\u00e9")]
        [InlineData("a.txt", "@party_x/id with space")]
        public void AddFile_TransformWithASpaceOrANonAsciiCharacter_IsRefusedWhenTheFileIsAdded(string filename, string transform)
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = filename, Data = new byte[1], Transform = transform }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            builder.GetFileCount().Should().Be(0);
        }

        [Theory]
        [InlineData("pkg_123")]
        [InlineData("capsa_short")]
        [InlineData("Capsa_AAAAAAAAAAAAAAAAAAAAAA")]
        [InlineData("capsa_AAAAAAAAAAAAAAAAAAAAA|")]
        public async Task BuildAsync_RelatedPackageThatIsNotACapsaId_IsAValidationError(string related)
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            builder.EditMetadata(m => m.RelatedPackages = new[] { "capsa_AAAAAAAAAAAAAAAAAAAAAA", related });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => builder.BuildAsync(KeysFor(recipientId)));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Contain("is not a capsa ID");
        }

        [Fact]
        public async Task BuildAsync_RelatedPackagesThatAreCapsaIds_KeepTheirOrder()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = BuildableBuilder(recipientId);
            var first = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
            var second = "capsa_" + new string('b', 20) + "_-";
            builder.EditMetadata(m => m.RelatedPackages = new[] { first, second });

            var built = await builder.BuildAsync(KeysFor(recipientId));

            built.Capsa.Metadata!.RelatedPackages.Should().Equal(first, second);
        }

        #endregion
    }
}
