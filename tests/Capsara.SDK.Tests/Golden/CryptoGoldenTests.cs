using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for cryptographic operations: AES-GCM roundtrip/errors, key wrap roundtrip/errors,
    /// key generation, signatures, IV uniqueness, and SHA-256 hashing.
    /// </summary>
    [Collection("SharedKeys")]
    public class CryptoGoldenTests : IDisposable
    {
        private readonly TestKey _key;
        private readonly TestKey _otherKey;
        private bool _disposed;

        public CryptoGoldenTests(SharedKeyFixture fixture)
        {
            _key = fixture.PrimaryKey;
            _otherKey = fixture.SecondaryKey;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
        }

        #region AES-GCM Roundtrip Tests

        [Fact]
        public void AesGcm_EncryptDecrypt_RoundTrip_SmallData()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = Encoding.UTF8.GetBytes("Hello, cryptography!");

            var result = provider.Encrypt(plaintext, key, iv);
            var decrypted = provider.Decrypt(result.Ciphertext, key, result.IvBytes, result.AuthTagBytes);

            decrypted.Should().Equal(plaintext);
        }

        [Fact]
        public void AesGcm_EncryptDecrypt_RoundTrip_LargeData()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = SecureMemory.GenerateRandomBytes(1024 * 50); // 50 KB

            var result = provider.Encrypt(plaintext, key, iv);
            var decrypted = provider.Decrypt(result.Ciphertext, key, result.IvBytes, result.AuthTagBytes);

            decrypted.Should().Equal(plaintext);
        }

        [Fact]
        public void AesGcm_EncryptDecrypt_EmptyData()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = Array.Empty<byte>();

            var result = provider.Encrypt(plaintext, key, iv);
            var decrypted = provider.Decrypt(result.Ciphertext, key, result.IvBytes, result.AuthTagBytes);

            decrypted.Should().BeEmpty();
        }

        #endregion

        #region AES-GCM Error Tests

        [Fact]
        public void AesGcm_Decrypt_WrongKey_Throws()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var wrongKey = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = Encoding.UTF8.GetBytes("Secret");

            var result = provider.Encrypt(plaintext, key, iv);

            Assert.ThrowsAny<Exception>(() =>
                provider.Decrypt(result.Ciphertext, wrongKey, result.IvBytes, result.AuthTagBytes));
        }

        [Fact]
        public void AesGcm_Decrypt_TamperedCiphertext_Throws()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = Encoding.UTF8.GetBytes("Secret data");

            var result = provider.Encrypt(plaintext, key, iv);
            var tampered = (byte[])result.Ciphertext.Clone();
            tampered[0] ^= 0xFF;

            Assert.ThrowsAny<Exception>(() =>
                provider.Decrypt(tampered, key, result.IvBytes, result.AuthTagBytes));
        }

        [Fact]
        public void AesGcm_Decrypt_TamperedAuthTag_Throws()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var plaintext = Encoding.UTF8.GetBytes("Secret data");

            var result = provider.Encrypt(plaintext, key, iv);
            var tamperedTag = (byte[])result.AuthTagBytes.Clone();
            tamperedTag[0] ^= 0xFF;

            Assert.ThrowsAny<Exception>(() =>
                provider.Decrypt(result.Ciphertext, key, result.IvBytes, tamperedTag));
        }

        [Fact]
        public void AesGcm_AuthTag_Is16Bytes()
        {
            using var provider = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);

            var result = provider.Encrypt(Encoding.UTF8.GetBytes("test"), key, iv);

            result.AuthTagBytes.Length.Should().Be(16, "AES-GCM auth tag should be 128 bits");
        }

        #endregion

        #region Key Wrap Roundtrip Tests

        private const string CapsaId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";

        private (byte[] Wrapped, byte[] Iv, byte[] KemCiphertext, byte[] Binding) Wrap(byte[] masterKey)
        {
            KeyWrap.Encapsulate(KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle), out var kem, out var secret);
            var binding = KeyWrap.Binding(CapsaId, "party_one", _key.Fingerprint);
            var iv = SecureMemory.GenerateIv();
            var wrapped = KeyWrap.Wrap(KeyWrap.DeriveWrapKey(secret, binding), iv, binding, masterKey);
            return (wrapped, iv, kem, binding);
        }

        private static byte[]? Unwrap(TestKey receiverKey, (byte[] Wrapped, byte[] Iv, byte[] KemCiphertext, byte[] Binding) wrap)
        {
            using var receiver = KeyBundles.LoadPrivateBundle(receiverKey.PrivateKeyBundle);
            var secret = KeyWrap.Decapsulate(receiver, wrap.KemCiphertext);
            return KeyWrap.Unwrap(KeyWrap.DeriveWrapKey(secret, wrap.Binding), wrap.Iv, wrap.Binding, wrap.Wrapped);
        }

        [Fact]
        public void KeyWrap_MasterKey_RoundTrip()
        {
            var masterKey = SecureMemory.GenerateRandomBytes(32);

            var wrap = Wrap(masterKey);

            Unwrap(_key, wrap).Should().Equal(masterKey);
        }

        [Fact]
        public void KeyWrap_EncryptedKey_Is48BytesAndKemCiphertext1665()
        {
            var wrap = Wrap(SecureMemory.GenerateRandomBytes(32));

            // 32 bytes of key and a 16-byte tag; a 1568-byte ML-KEM part and a 97-byte ephemeral point
            wrap.Wrapped.Length.Should().Be(48);
            wrap.KemCiphertext.Length.Should().Be(1665);
        }

        #endregion

        #region Key Wrap Error Tests

        [Fact]
        public void KeyWrap_Unwrap_WithTheKeyOfAnotherBundle_GivesNothing()
        {
            var wrap = Wrap(SecureMemory.GenerateRandomBytes(32));

            Unwrap(_otherKey, wrap).Should().BeNull();
        }

        [Fact]
        public void KeyWrap_Wrap_MasterKeyOfTheWrongSize_Throws()
        {
            var binding = KeyWrap.Binding(CapsaId, "party_one", _key.Fingerprint);

            Assert.Throws<ArgumentException>(() =>
                KeyWrap.Wrap(new byte[32], SecureMemory.GenerateIv(), binding, SecureMemory.GenerateRandomBytes(16)));
        }

        [Fact]
        public void KeyWrap_Unwrap_WrongEncryptedKeyLength_GivesNothing()
        {
            var wrap = Wrap(SecureMemory.GenerateRandomBytes(32));
            var wrapKey = new byte[32];

            KeyWrap.Unwrap(wrapKey, wrap.Iv, wrap.Binding, new byte[47]).Should().BeNull();
        }

        [Fact]
        public void KeyWrap_Decapsulate_WrongKemCiphertextLength_IsInvalidKemCiphertext()
        {
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            var ex = Assert.Throws<SuiteException>(() => KeyWrap.Decapsulate(receiver, new byte[1664]));

            ex.Code.Should().Be("INVALID_KEM_CIPHERTEXT");
        }

        #endregion

        #region Key Generation Tests

        [Fact]
        public void KeyGenerator_GeneratesAPostQuantumBundle()
        {
            var key = TestHelpers.GenerateTestKey();

            key.Bundle.Suite.Should().Be("CAPSARA-PQ1");
            SuiteBytes.TryB64u(key.PublicKeyBundle.MlKem1024PublicKey, 1568).Should().NotBeNull();
            SuiteBytes.TryB64u(key.PublicKeyBundle.MlDsa87PublicKey, 2592).Should().NotBeNull();
            key.Fingerprint.Should().MatchRegex("^[0-9a-f]{64}$");
        }

        [Fact]
        public void KeyGenerator_HasNoKeySizeParameter()
        {
            typeof(KeyGenerator).GetMethod(nameof(KeyGenerator.GenerateKeyBundle), new[] { typeof(int) }).Should().BeNull();
        }

        #endregion

        #region Signature Tests

        [Fact]
        public void Signature_CreateAndVerify_RoundTrip()
        {
            var message = Encoding.UTF8.GetBytes("capsa_123|3.0.0|1000|CAPSARA-PQ1|hash1|iv1|fniv1");
            using var creator = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);
            var keys = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);

            DualSignature.Sign(creator, message, out var mlDsa, out var ecdsa);

            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, message, mlDsa, ecdsa).Should().BeTrue();
        }

        [Fact]
        public void Signature_VerifyWithWrongKey_ReturnsFalse()
        {
            var message = Encoding.UTF8.GetBytes("capsa_123|3.0.0|500|CAPSARA-PQ1");
            using var creator = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);
            var other = KeyBundles.ValidatePublicBundle(_otherKey.PublicKeyBundle);

            DualSignature.Sign(creator, message, out var mlDsa, out var ecdsa);

            DualSignature.Verify(other.MlDsa, other.Ecdsa, message, mlDsa, ecdsa).Should().BeFalse();
        }

        #endregion

        #region IV Uniqueness Tests

        [Fact]
        public void GeneratedIVs_AreUnique()
        {
            // Arrange
            var ivs = new HashSet<string>();

            // Act
            for (int i = 0; i < 100; i++)
            {
                var iv = SecureMemory.GenerateRandomBytes(12);
                ivs.Add(Convert.ToBase64String(iv));
            }

            // Assert
            ivs.Count.Should().Be(100, "All generated IVs should be unique");
        }

        [Fact]
        public void GeneratedIV_Is12Bytes()
        {
            // Act
            var iv = SecureMemory.GenerateIv();

            // Assert
            iv.Length.Should().Be(12, "AES-GCM IV should be 96 bits (12 bytes)");
        }

        #endregion

        #region SHA-256 Tests

        [Fact]
        public void HashProvider_ComputeHash_ProducesConsistentResults()
        {
            // Arrange
            var data = Encoding.UTF8.GetBytes("test data");

            // Act
            var hash1 = HashProvider.ComputeHash(data);
            var hash2 = HashProvider.ComputeHash(data);

            // Assert
            hash1.Should().Be(hash2);
            hash1.Should().HaveLength(64); // SHA-256 = 64 hex chars
        }

        [Fact]
        public void HashProvider_VerifyHash_ValidData_ReturnsTrue()
        {
            // Arrange
            var data = Encoding.UTF8.GetBytes("verify me");
            var hash = HashProvider.ComputeHash(data);

            // Act
            var result = HashProvider.VerifyHash(data, hash);

            // Assert
            result.Should().BeTrue();
        }

        [Fact]
        public void HashProvider_VerifyHash_TamperedData_ReturnsFalse()
        {
            // Arrange
            var data = Encoding.UTF8.GetBytes("original");
            var hash = HashProvider.ComputeHash(data);
            var tampered = Encoding.UTF8.GetBytes("tampered");

            // Act
            var result = HashProvider.VerifyHash(tampered, hash);

            // Assert
            result.Should().BeFalse();
        }

        #endregion
    }
}
