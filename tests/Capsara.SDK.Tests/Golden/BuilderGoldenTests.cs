using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for CapsaBuilder with real cryptographic operations.
    /// Tests IV uniqueness, file size/count validation, expiration, signature, and delegation.
    /// </summary>
    [Collection("SharedKeys")]
    public class BuilderGoldenTests
    {
        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;
        private readonly TestKey _thirdKey;
        private readonly string _creatorId;

        public BuilderGoldenTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
            _thirdKey = fixture.TertiaryKey;
            _creatorId = TestHelpers.GeneratePartyId();
        }

        #region IV Uniqueness Tests

        [Fact]
        public async Task BuildAsync_GeneratesUniqueIVsPerFile()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[100] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[100] });
            builder.AddFile(new FileInput { Filename = "file3.txt", Data = new byte[100] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            var ivs = result.Capsa.Files.Select(f => f.IV).ToList();
            ivs.Distinct().Count().Should().Be(3, "Each file should have a unique IV");
        }

        [Fact]
        public async Task BuildAsync_GeneratesUniqueFilenameIVsPerFile()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[100] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[100] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            var filenameIVs = result.Capsa.Files.Select(f => f.FilenameIV).ToList();
            filenameIVs.Distinct().Count().Should().Be(2, "Each filename should have a unique IV");
        }

        [Fact]
        public async Task BuildAsync_SubjectAndBodyIVsAreDifferent()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.WithSubject("Test Subject");
            builder.WithBody("Test Body");
            builder.AddFile(new FileInput { Filename = "file.txt", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.SubjectIV.Should().NotBe(result.Capsa.BodyIV);
        }

        [Fact]
        public async Task BuildAsync_TwoBuilds_ProduceDifferentIVs()
        {
            // Arrange
            var builder1 = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder1.AddRecipient("party_recipient");
            builder1.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder1.AddFile(new FileInput { Filename = "file.txt", Data = new byte[10] });
            builder1.WithSubject("Same subject");
            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder1, _creatorId, _creatorKey);

            var builder2 = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder2.AddRecipient("party_recipient");
            builder2.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder2.AddFile(new FileInput { Filename = "file.txt", Data = new byte[10] });
            builder2.WithSubject("Same subject");

            // Act
            var result1 = await builder1.BuildAsync(partyKeys);
            var result2 = await builder2.BuildAsync(partyKeys);

            // Assert - IVs should differ even with identical input
            result1.Capsa.SubjectIV.Should().NotBe(result2.Capsa.SubjectIV);
        }

        #endregion

        #region File Size/Count Validation Tests

        [Fact]
        public void AddFile_ExceedsMaxFilesPerCapsa_Throws()
        {
            // Arrange
            var limits = new SystemLimits
            {
                MaxFilesPerCapsa = 3,
                MaxFileSize = 1024 * 1024,
                MaxTotalSize = 10L * 1024 * 1024
            };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);

            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[10] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[10] });
            builder.AddFile(new FileInput { Filename = "file3.txt", Data = new byte[10] });

            // Act & Assert
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "file4.txt", Data = new byte[10] }));
        }

        [Fact]
        public void AddFile_ExceedsMaxFileSize_Throws()
        {
            // Arrange
            var limits = new SystemLimits { MaxFileSize = 50 };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);

            // Act & Assert
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "big.txt", Data = new byte[100] }));
        }

        [Fact]
        public async Task BuildAsync_ExceedsTotalSize_Throws()
        {
            // Arrange
            var limits = new SystemLimits { MaxTotalSize = 50, MaxFileSize = 1000, MaxFilesPerCapsa = 10 };
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle, limits);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "file1.txt", Data = new byte[30] });
            builder.AddFile(new FileInput { Filename = "file2.txt", Data = new byte[30] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act & Assert
            await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => builder.BuildAsync(partyKeys));
        }

        [Fact]
        public void AddFile_NoDataNoStreamNoPath_Throws()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act & Assert
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput { Filename = "empty.txt" }));
        }

        [Fact]
        public void AddFile_WithStream_Succeeds()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes("Stream content"));

            // Act
            builder.AddFile(new FileInput { Filename = "stream.txt", Stream = stream });

            // Assert
            builder.GetFileCount().Should().Be(1);
        }

        [Fact]
        public void GetFileCount_InitiallyZero()
        {
            // Arrange & Act
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Assert
            builder.GetFileCount().Should().Be(0);
        }

        #endregion

        #region Expiration Tests

        [Fact]
        public void ExpiresAt_DefaultsToNull()
        {
            // Arrange & Act
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Assert
            builder.ExpiresAt.Should().BeNull();
        }

        [Fact]
        public void ExpiresAt_RoundsSecondsToZero()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var expiresAt = new DateTimeOffset(2030, 6, 15, 10, 30, 59, TimeSpan.Zero);

            // Act
            builder.WithExpiration(expiresAt);

            // Assert
            builder.ExpiresAt!.Value.Second.Should().Be(0);
        }

        [Fact]
        public async Task BuildAsync_WithExpiration_SetsAccessControl()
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
            result.Capsa.AccessControl.ExpiresAt.Should().NotBeNullOrEmpty();
        }

        #endregion

        #region Signature Tests

        [Fact]
        public async Task BuildAsync_ProducesTwoValidSignatures()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = Encoding.UTF8.GetBytes("content") });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.Signatures.Should().HaveCount(2);
            result.Capsa.Signatures[0].Algorithm.Should().Be("ML-DSA-87");
            result.Capsa.Signatures[1].Algorithm.Should().Be("ECDSA-P384-SHA384");

            // Both verify with the creator's own signing keys
            BuilderTestHelpers.VerifySignatures(result, _creatorId, _creatorKey.Fingerprint, _creatorKey, out var mlDsaValid, out var ecdsaValid);
            mlDsaValid.Should().BeTrue();
            ecdsaValid.Should().BeTrue();
        }

        [Fact]
        public async Task BuildAsync_SignaturesDoNotVerifyWithAnotherPartysKey()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "doc.pdf", Data = new byte[50] });
            builder.WithSubject("Signed subject");

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert - should NOT verify with a different key
            BuilderTestHelpers.VerifySignatures(result, _creatorId, _creatorKey.Fingerprint, _recipientKey, out var mlDsaValid, out var ecdsaValid);
            mlDsaValid.Should().BeFalse();
            ecdsaValid.Should().BeFalse();
        }

        #endregion

        #region Delegation Tests

        [Fact]
        public async Task BuildAsync_WithDelegate_CreatesKeychainEntries()
        {
            // Arrange
            var recipientId = TestHelpers.GeneratePartyId();
            var delegateId = TestHelpers.GeneratePartyId();

            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
                // Acts for the recipient and for a party not on this capsa
                _thirdKey.ForParty(delegateId, new[] { "other_principal", recipientId })
            };

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert - delegate has its own key and acts for exactly the recipient
            result.Capsa.Keychain.Keys.Should().Contain(k => k.Party == _creatorId);
            var delegateEntry = result.Capsa.Keychain.Keys.Single(k => k.Party == delegateId);
            delegateEntry.EncryptedKey.Should().NotBeNullOrEmpty();
            delegateEntry.Permissions.Should().Equal("delegate");
            delegateEntry.ActingFor.Should().Equal(recipientId);
        }

        [Fact]
        public void AddRecipient_AcceptsSecondRecipient()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient(TestHelpers.GeneratePartyId());
            builder.AddRecipient(TestHelpers.GeneratePartyId());

            builder.GetRecipientIds().Should().HaveCount(2);
        }

        [Fact]
        public async Task BuildAsync_RejectsNoRecipient()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            // Deliberately no AddRecipient()
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.BuildAsync(new[] { TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey) }));
            ex.Message.Should().Contain("no recipient");
        }

        #endregion

        #region Metadata and Content Tests

        [Fact]
        public async Task BuildAsync_EncryptsAllContentFields()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.WithSubject("Test Subject");
            builder.WithBody("Test Body");
            builder.WithStructured("key", "value");
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
            result.Capsa.SubjectIV.Should().NotBeNullOrEmpty();
            result.Capsa.SubjectAuthTag.Should().NotBeNullOrEmpty();

            result.Capsa.EncryptedBody.Should().NotBeNullOrEmpty();
            result.Capsa.BodyIV.Should().NotBeNullOrEmpty();
            result.Capsa.BodyAuthTag.Should().NotBeNullOrEmpty();

            result.Capsa.EncryptedStructured.Should().NotBeNullOrEmpty();
            result.Capsa.StructuredIV.Should().NotBeNullOrEmpty();
            result.Capsa.StructuredAuthTag.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_PackageIdStartsWithCapsa()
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
            result.Capsa.PackageId.Should().StartWith("capsa_");
        }

        [Fact]
        public async Task BuildAsync_FileHashUsesShA256()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "test.txt", Data = Encoding.UTF8.GetBytes("test content") });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);

            // Act
            var result = await builder.BuildAsync(partyKeys);

            // Assert
            result.Capsa.Files[0].Hash.Should().NotBeNullOrEmpty();
            result.Capsa.Files[0].HashAlgorithm.Should().Be("SHA-256");
        }

        [Fact]
        public void Metadata_CanSetAndGetLabel()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            // Act
            builder.EditMetadata(m => m.Label = "Test Label");

            // Assert
            builder.Metadata.Label.Should().Be("Test Label");
        }

        [Fact]
        public void FluentApi_ChainsCorrectly()
        {
            // Arrange
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var recipientId = TestHelpers.GeneratePartyId();

            // Act
            var returned = builder
                .AddRecipient(recipientId)
                .AddFile(new FileInput { Filename = "file1.txt", Data = new byte[10] })
                .AddFile(new FileInput { Filename = "file2.txt", Data = new byte[10] });

            // Assert
            returned.Should().BeSameAs(builder);
            builder.GetFileCount().Should().Be(2);
            builder.GetRecipientIds().Should().Contain(recipientId);
        }

        #endregion

        #region Defense-in-Depth: Server-Aligned Pre-Flight Validations

        [Fact]
        public async Task BuildAsync_RejectsKeychainOverLimit()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "test.txt", Data = new byte[10] });

            // creator + recipient + 99 delegates = 101 entries
            var partyKeys = new List<PartyKey>
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            };
            for (int i = 0; i < 99; i++)
            {
                var delegateKey = TestHelpers.CreateMockPartyKey($"delegate_{i}", _thirdKey);
                delegateKey.IsDelegate = new[] { recipientId };
                partyKeys.Add(delegateKey);
            }

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys.ToArray()));
            ex.Message.Should().Contain("exceeding the server limit of 100");
        }

        [Fact]
        public async Task BuildAsync_RejectsFileExpiringAfterCapsa()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(new DateTimeOffset(2027, 6, 30, 12, 0, 0, TimeSpan.Zero));
            builder.AddFile(new FileInput
            {
                Filename = "outlives.txt",
                Data = new byte[10],
                ExpiresAt = new DateTimeOffset(2027, 7, 1, 12, 0, 0, TimeSpan.Zero)
            });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("outlives.txt").And.Contain("after the capsa expires");
        }

        [Fact]
        public async Task BuildAsync_AcceptsFileExpiringWithCapsa()
        {
            var expires = new DateTimeOffset(2027, 6, 30, 12, 0, 0, TimeSpan.Zero);
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(expires);
            builder.AddFile(new FileInput
            {
                Filename = "same.txt",
                Data = new byte[10],
                ExpiresAt = expires
            });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var result = await builder.BuildAsync(partyKeys);

            result.Capsa.Files[0].ExpiresAt.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_RejectsMissingExpiration()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("Expiration is required").And.Contain("WithExpiration()");
        }

        [Fact]
        public async Task BuildAsync_RejectsClearedExpiration()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });


            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("Expiration is required");
        }

        [Fact]
        public async Task BuildAsync_RejectsEncryptedSubjectExceeding64KB()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });

            // 60KB of text + base64url overhead will exceed 65536 chars
            builder.WithSubject(new string('x', 60_000));

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("subject").And.Contain("server limit");
        }

        [Fact]
        public async Task BuildAsync_AcceptsSubjectWithinLimit()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.WithSubject("Normal subject line");

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var result = await builder.BuildAsync(partyKeys);
            result.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task BuildAsync_RejectsEncryptedBodyExceeding1MB()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });

            builder.WithBody(new string('x', 900_000));

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("body").And.Contain("server limit");
        }

        [Fact]
        public async Task BuildAsync_RejectsEncryptedStructuredExceeding1MB()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });

            builder.WithStructured("bigField", new string('x', 900_000));

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("structured").And.Contain("server limit");
        }

        [Fact]
        public async Task BuildAsync_RejectsMetadataLabelExceeding512Chars()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.EditMetadata(m => m.Label = new string('x', 513));

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("label").And.Contain("512");
        }

        [Fact]
        public async Task BuildAsync_RejectsMoreThan100Tags()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.EditMetadata(m => m.Tags = Enumerable.Range(0, 101).Select(i => $"tag_{i}").ToArray());

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("tags count").And.Contain("100");
        }

        [Fact]
        public async Task BuildAsync_RejectsIndividualTagExceeding100Chars()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.EditMetadata(m => m.Tags = new[] { new string('x', 101) });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("tag").And.Contain("100 chars");
        }

        [Fact]
        public async Task BuildAsync_RejectsMetadataNotesExceeding10KB()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.EditMetadata(m => m.Notes = new string('x', 10_241));

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("notes").And.Contain("10240");
        }

        [Fact]
        public async Task BuildAsync_RejectsMoreThan50RelatedPackages()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddFile(new FileInput { Filename = "f.txt", Data = new byte[10] });
            builder.EditMetadata(m => m.RelatedPackages = Enumerable.Range(0, 51).Select(i => $"pkg_{i}").ToArray());

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("Related packages").And.Contain("50");
        }

        [Fact]
        public async Task BuildAsync_ProducesGloballyUniqueIVsAcrossAllFields()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.WithSubject("test");
            builder.WithBody("test body");
            builder.WithStructured("key", "val");
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "a.txt", Data = new byte[10] });
            builder.AddFile(new FileInput { Filename = "b.txt", Data = new byte[10] });

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey),
            };
            var result = await builder.BuildAsync(partyKeys);

            // Collect ALL IVs from the built capsa
            var allIVs = new List<string>();
            if (result.Capsa.SubjectIV != null) allIVs.Add(result.Capsa.SubjectIV);
            if (result.Capsa.BodyIV != null) allIVs.Add(result.Capsa.BodyIV);
            if (result.Capsa.StructuredIV != null) allIVs.Add(result.Capsa.StructuredIV);
            foreach (var key in result.Capsa.Keychain.Keys)
            {
                if (key.IV != null) allIVs.Add(key.IV);
            }
            foreach (var file in result.Capsa.Files)
            {
                allIVs.Add(file.IV);
                allIVs.Add(file.FilenameIV);
            }

            // All IVs must be globally unique
            allIVs.Distinct().Count().Should().Be(allIVs.Count);
            // 2 files * 2 IVs (content + filename) + 3 metadata + 2 keychain = 9 IVs
            allIVs.Count.Should().BeGreaterThanOrEqualTo(9);
        }

        [Fact]
        public void ServerLimitsConstants_MatchZodSchema()
        {
            ServerLimits.MaxKeychainKeys.Should().Be(100);
            ServerLimits.MaxEncryptedSubject.Should().Be(65_536);
            ServerLimits.MaxEncryptedBody.Should().Be(1_048_576);
            ServerLimits.MaxEncryptedStructured.Should().Be(1_048_576);
            ServerLimits.MaxMetadataLabel.Should().Be(512);
            ServerLimits.MaxMetadataTags.Should().Be(100);
            ServerLimits.MaxTagLength.Should().Be(100);
            ServerLimits.MaxMetadataNotes.Should().Be(10_240);
            ServerLimits.MaxRelatedPackages.Should().Be(50);
        }

        #endregion

        #region Defense-in-Depth: Additional Pre-Flight Validations

        // Party ID Validation

        [Fact]
        public void AddRecipient_RejectsEmptyPartyId()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(""));
        }

        [Fact]
        public void AddRecipient_RejectsNullPartyId()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(null!));
        }

        [Fact]
        public void AddRecipient_RejectsPartyIdExceeding100Chars()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            var longId = new string('x', 101);
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddRecipient(longId));
            ex.Message.Should().Be("Party ID (101 chars) exceeds server limit of 100 chars.");
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("INVALID_PARTY_ID");
        }

        [Fact]
        public void AddFile_UnreadablePath_ThrowsValidationError()
        {
            var builder = new CapsaBuilder(TestHelpers.GeneratePartyId(), _creatorKey.PrivateKeyBundle);
            var missing = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "capsara-missing-" + Guid.NewGuid().ToString("N") + ".bin");

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => builder.AddFile(new FileInput { Filename = "x.bin", Path = missing }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.InnerException.Should().BeOfType<System.IO.FileNotFoundException>();
        }

        // No-Content Guard

        [Fact]
        public async Task BuildAsync_RejectsEmptyCapsaWithNoFilesOrMessage()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            // No files, subject, body or structured data

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Code.Should().Be("NO_CONTENT");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task BuildAsync_AllowsSubjectOnlyWithNoFiles()
        {
            var recipientId = TestHelpers.GeneratePartyId();
            var recipientKeys = _recipientKey;
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            builder.AddRecipient(recipientId);
            builder.WithSubject("Just a message");

            var partyKeys = new[]
            {
                TestHelpers.CreateMockPartyKey(_creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, recipientKeys)
            };
            var result = await builder.BuildAsync(partyKeys);
            result.Should().NotBeNull();
            result.Capsa.EncryptedSubject.Should().NotBeNullOrEmpty();
            result.Capsa.Files.Should().BeEmpty();
        }

        // Encrypted Filename Length Limit

        [Fact]
        public async Task BuildAsync_RejectsLongFilenameExceedingEncryptedLimit()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            // 1540 + 4 (.txt) = 1544 bytes → AES-GCM → 1544 bytes → base64url → 2059 chars > 2048
            var longFilename = new string('a', 1540) + ".txt";
            builder.AddFile(new FileInput { Filename = longFilename, Data = new byte[10] });

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(() => builder.BuildAsync(partyKeys));
            ex.Message.Should().Contain("Encrypted filename").And.Contain("2048");
        }

        // Constants Verification

        [Fact]
        public void ServerLimitsConstants_IncludeValidationLimits()
        {
            ServerLimits.MaxPartyIdLength.Should().Be(100);
            ServerLimits.MaxEncryptedFilename.Should().Be(2048);
        }

        // Many files

        [Fact]
        public async Task BuildAsync_AcceptsFiveHundredFiles_WithinTheCapsaJsonLimit()
        {
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient("party_recipient");
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            for (var i = 0; i < 500; i++)
            {
                builder.AddFile(new FileInput { Filename = $"f{i}.bin", Data = new byte[] { 1 } });
            }

            var partyKeys = TestHelpers.CreatorAndRecipientKeys(builder, _creatorId, _creatorKey);
            var result = await builder.BuildAsync(partyKeys);

            result.Files.Length.Should().Be(500);
            var jsonBytes = Encoding.UTF8.GetByteCount(BuilderTestHelpers.UploadJson(result));
            jsonBytes.Should().BeGreaterThan(65536);
            jsonBytes.Should().BeLessThanOrEqualTo(ServerLimits.MaxJsonField);
            BuilderTestHelpers.VerifySignatures(result, _creatorId, _creatorKey.Fingerprint, _creatorKey, out var mlDsaValid, out var ecdsaValid);
            (mlDsaValid && ecdsaValid).Should().BeTrue();
        }

        #endregion
    }
}
