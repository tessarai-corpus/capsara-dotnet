using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for account operations: key bundle generation, fingerprint matching, format validation.
    /// </summary>
    public class AccountGoldenTests
    {
        #region Key Bundle Generation Tests

        [Fact]
        public void GenerateKeyBundle_ProducesValidKeyBundle()
        {
            // Act
            var key = TestHelpers.GenerateTestKey();

            // Assert
            key.Bundle.Should().NotBeNull();
            key.Bundle.Suite.Should().Be("CAPSARA-PQ1");
            key.PublicKeyBundle.Suite.Should().Be("CAPSARA-PQ1");
            key.PublicKeyBundle.MlKem1024PublicKey.Should().NotBeNullOrEmpty();
            key.PublicKeyBundle.EcdhP384PublicKey.Should().NotBeNullOrEmpty();
            key.PublicKeyBundle.MlDsa87PublicKey.Should().NotBeNullOrEmpty();
            key.PublicKeyBundle.EcdsaP384PublicKey.Should().NotBeNullOrEmpty();
            key.PrivateKeyBundle.Should().Contain("capsara-private-key-bundle");
            key.Fingerprint.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public void GenerateKeyBundle_TwoKeys_AreDifferent()
        {
            // Act
            var key1 = TestHelpers.GenerateTestKey();
            var key2 = TestHelpers.GenerateTestKey();

            // Assert
            key1.PublicKeyBundle.ToJson().Should().NotBe(key2.PublicKeyBundle.ToJson());
            key1.PrivateKeyBundle.Should().NotBe(key2.PrivateKeyBundle);
            key1.Fingerprint.Should().NotBe(key2.Fingerprint);
        }

        #endregion

        #region Fingerprint Matching Tests

        [Fact]
        public void Fingerprint_MatchesComputedFingerprint()
        {
            // Arrange
            var key = TestHelpers.GenerateTestKey();

            // Act - Recompute fingerprint from the public bundle
            var recomputed = key.PublicKeyBundle.Fingerprint();

            // Assert
            recomputed.Should().Be(key.Fingerprint);
        }

        [Fact]
        public void Fingerprint_MatchesTheOneThePrivateBundleDerives()
        {
            // Arrange
            var key = TestHelpers.GenerateTestKey();

            // Act
            var derived = PrivateKeyRing.FingerprintOf(key.PrivateKeyBundle);

            // Assert
            derived.Should().Be(key.Fingerprint);
        }

        [Fact]
        public void Fingerprint_Is64CharHexString()
        {
            // Arrange
            var key = TestHelpers.GenerateTestKey();

            // Assert - SHA-256 produces 32 bytes = 64 hex characters
            key.Fingerprint.Should().HaveLength(64);
            key.Fingerprint.Should().MatchRegex("^[0-9a-f]{64}$");
        }

        #endregion
    }
}
