using System;
using System.Text;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// The hybrid key encapsulation (ML-KEM-1024 with ECDH on P-384) and the master key wrap built
    /// on it. Every keychain entry with a key has its own encapsulation, a wrap key derived from
    /// the shared secret, and the master key sealed under that wrap key. The capsa, the party and
    /// the fingerprint of the party's bundle are bound into both the wrap key and the seal, so a
    /// wrapped key opens only for the bundle its entry names.
    /// </summary>
    internal static class KeyWrap
    {
        private static readonly byte[] KemLabel = Encoding.ASCII.GetBytes("MLKEM1024-P384");
        private static readonly byte[] WrapSalt = Encoding.ASCII.GetBytes("CAPSARA-PQ1-WRAP");
        private static readonly byte[] CommitSalt = Encoding.ASCII.GetBytes("CAPSARA-PQ1-COMMIT");
        private static readonly byte[] CommitLabel = Encoding.ASCII.GetBytes("CAPSARA-PQ1-KEY-COMMIT");

        private static ISuiteBackend Backend => SuiteBackend.Instance;

        /// <summary>
        /// The combiner: SHA3-256 over the ML-KEM secret, the ECDH secret, the ephemeral point, the
        /// recipient's ECDH key and a fixed label. Every field has a fixed length, so there are no
        /// length prefixes; the input is always 288 bytes.
        /// </summary>
        public static byte[] Combine(byte[] mlKemSecret, byte[] ecdhSecret, byte[] ephemeralPoint, byte[] recipientEcdhKey)
        {
            if (mlKemSecret.Length != 32 || ecdhSecret.Length != 48 || ephemeralPoint.Length != 97 || recipientEcdhKey.Length != 97)
            {
                throw new ArgumentException("Combiner field of the wrong length");
            }
            var input = SuiteBytes.Concat(mlKemSecret, ecdhSecret, ephemeralPoint, recipientEcdhKey, KemLabel);
            try
            {
                return Backend.Sha3_256(input);
            }
            finally
            {
                SecureMemory.Clear(input);
            }
        }

        /// <summary>
        /// Encapsulates to a validated recipient bundle. A fresh ephemeral P-384 key pair is made
        /// for this one encapsulation and never reused.
        /// </summary>
        public static void Encapsulate(RawPublicKeys recipient, out byte[] kemCiphertext, out byte[] sharedSecret)
        {
            Backend.MlKemEncapsulate(recipient.MlKem, out var mlKemCiphertext, out var mlKemSecret);
            byte[]? ephemeralScalar = null;
            byte[]? ecdhSecret = null;
            try
            {
                ephemeralScalar = Backend.P384GenerateScalar();
                var ephemeralPoint = Backend.P384PublicKey(ephemeralScalar);
                ecdhSecret = Backend.P384Ecdh(ephemeralScalar, recipient.Ecdh);
                kemCiphertext = SuiteBytes.Concat(mlKemCiphertext, ephemeralPoint);
                // The shared secret is made last, so that nothing after it can fail and leave it unzeroed
                sharedSecret = Combine(mlKemSecret, ecdhSecret, ephemeralPoint, recipient.Ecdh);
            }
            finally
            {
                SecureMemory.Clear(ephemeralScalar);
                SecureMemory.Clear(mlKemSecret);
                SecureMemory.Clear(ecdhSecret);
            }
        }

        /// <summary>
        /// Decapsulates with the receiver's private bundle. The ephemeral point is validated as a
        /// P-384 public key before any secret is used.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_KEM_CIPHERTEXT for a wrong length or an ephemeral point that is not valid.</exception>
        public static byte[] Decapsulate(LoadedPrivateKeyBundle receiver, byte[] kemCiphertext)
        {
            if (kemCiphertext.Length != Suite.KemCiphertextLength)
            {
                throw new SuiteException(SuiteCodes.InvalidKemCiphertext, "length");
            }
            var mlKemCiphertext = new byte[Suite.MlKemCiphertextLength];
            var ephemeralPoint = new byte[Suite.P384PublicLength];
            Array.Copy(kemCiphertext, 0, mlKemCiphertext, 0, mlKemCiphertext.Length);
            Array.Copy(kemCiphertext, Suite.MlKemCiphertextLength, ephemeralPoint, 0, ephemeralPoint.Length);
            if (!KeyBundles.IsValidP384Public(ephemeralPoint))
            {
                throw new SuiteException(SuiteCodes.InvalidKemCiphertext, "the ephemeral point is not a valid P-384 point");
            }

            var mlKemSecret = Backend.MlKemDecapsulate(receiver.MlKemSeed, mlKemCiphertext);
            byte[]? ecdhSecret = null;
            try
            {
                try
                {
                    ecdhSecret = Backend.P384Ecdh(receiver.EcdhScalar, ephemeralPoint);
                }
                catch (Exception)
                {
                    throw new SuiteException(SuiteCodes.InvalidKemCiphertext, "key agreement failed");
                }
                return Combine(mlKemSecret, ecdhSecret, ephemeralPoint, receiver.PublicKeys.Ecdh);
            }
            finally
            {
                SecureMemory.Clear(mlKemSecret);
                SecureMemory.Clear(ecdhSecret);
            }
        }

        /// <summary>
        /// The binding of a wrap: the suite, the capsa, the party the key is wrapped to and the 32
        /// raw bytes of that party's bundle fingerprint, each with its length prefix. The same
        /// bytes are the derivation context of the wrap key and the associated data of the seal.
        /// </summary>
        public static byte[] Binding(string capsaId, string partyId, string fingerprint)
        {
            var fingerprintBytes = SuiteBytes.TryUnhex(fingerprint);
            if (fingerprintBytes == null || fingerprintBytes.Length != Suite.FingerprintLength)
            {
                throw new ArgumentException("A fingerprint must be 64 lowercase hex characters", nameof(fingerprint));
            }
            return SuiteBytes.Concat(
                SuiteBytes.Lp16(SuiteBytes.Utf8(Suite.Id)),
                SuiteBytes.Lp16(SuiteBytes.Utf8(capsaId)),
                SuiteBytes.Lp16(SuiteBytes.Utf8(partyId)),
                SuiteBytes.Lp16(fingerprintBytes));
        }

        /// <summary>The wrap key: HKDF-SHA-256 over the shared secret with a fixed salt and the binding.</summary>
        public static byte[] DeriveWrapKey(byte[] sharedSecret, byte[] binding) =>
            Backend.HkdfSha256(sharedSecret, WrapSalt, binding, 32);

        /// <summary>The wrapped master key: AES-256-GCM ciphertext followed by its tag, 48 bytes.</summary>
        public static byte[] Wrap(byte[] wrapKey, byte[] iv, byte[] binding, byte[] masterKey)
        {
            if (masterKey.Length != Suite.MasterKeyLength) throw new ArgumentException("A master key is 32 bytes", nameof(masterKey));
            if (iv.Length != Suite.IvLength) throw new ArgumentException("An IV is 12 bytes", nameof(iv));
            return Backend.AesGcmSeal(wrapKey, iv, binding, masterKey);
        }

        /// <summary>The master key of a wrapped key, or null when the tag does not verify.</summary>
        public static byte[]? Unwrap(byte[] wrapKey, byte[] iv, byte[] binding, byte[] encryptedKey)
        {
            if (encryptedKey.Length != Suite.EncryptedKeyLength || iv.Length != Suite.IvLength) return null;
            var masterKey = Backend.AesGcmOpen(wrapKey, iv, binding, encryptedKey);
            if (masterKey != null && masterKey.Length != Suite.MasterKeyLength)
            {
                SecureMemory.Clear(masterKey);
                return null;
            }
            return masterKey;
        }

        /// <summary>
        /// The key commitment of a capsa: an HMAC, under a key derived from the master key and
        /// used for nothing else, over a fixed label and the capsa ID. AES-GCM does not commit to
        /// its key, so without this a creator could give two recipients different master keys
        /// under one signature.
        /// </summary>
        private static byte[] KeyCommitmentBytes(byte[] masterKey, string capsaId)
        {
            if (masterKey.Length != Suite.MasterKeyLength) throw new ArgumentException("A master key is 32 bytes", nameof(masterKey));
            var capsa = SuiteBytes.Lp16(SuiteBytes.Utf8(capsaId));
            var info = SuiteBytes.Concat(SuiteBytes.Lp16(SuiteBytes.Utf8(Suite.Id)), capsa);
            var commitKey = Backend.HkdfSha256(masterKey, CommitSalt, info, 32);
            try
            {
                return Backend.HmacSha256(commitKey, SuiteBytes.Concat(CommitLabel, capsa));
            }
            finally
            {
                SecureMemory.Clear(commitKey);
            }
        }

        /// <summary>The key commitment, 64 lowercase hex characters.</summary>
        public static string KeyCommitment(byte[] masterKey, string capsaId) => SuiteBytes.Hex(KeyCommitmentBytes(masterKey, capsaId));

        /// <summary>True when the commitment recomputed from the master key is the stated one, compared in constant time.</summary>
        public static bool KeyCommitmentMatches(byte[] masterKey, string capsaId, string? stated)
        {
            if (!Suite.Matches(Suite.Hex64Pattern, stated)) return false;
            return HashProvider.ConstantTimeEquals(KeyCommitmentBytes(masterKey, capsaId), SuiteBytes.TryUnhex(stated)!);
        }
    }

    /// <summary>
    /// The capsa signatures of the suite: ML-DSA-87 and ECDSA P-384 with SHA-384, both over the
    /// UTF-8 bytes of the canonical string. A capsa carries both and both must verify; the rest of
    /// the SDK signs and verifies through this class and never handles one signature without the other.
    /// </summary>
    internal static class DualSignature
    {
        private static ISuiteBackend Backend => SuiteBackend.Instance;

        /// <summary>Signs a message with both algorithms.</summary>
        public static void Sign(LoadedPrivateKeyBundle creator, byte[] message, out byte[] mlDsaSignature, out byte[] ecdsaSignature)
        {
            mlDsaSignature = Backend.MlDsaSign(creator.MlDsaSeed, message);
            ecdsaSignature = Backend.EcdsaSign(creator.EcdsaScalar, message);
            if (mlDsaSignature.Length != Suite.MlDsaSignatureLength || ecdsaSignature.Length != Suite.EcdsaSignatureLength)
            {
                throw new InvalidOperationException("A signature has an unexpected length");
            }
        }

        /// <summary>
        /// Verifies both signatures over a message. Both verifications always run, whatever the
        /// first one gives; the result is their AND. The set of algorithms is fixed here and is
        /// never read from the capsa.
        /// </summary>
        public static bool Verify(byte[] mlDsaPublicKey, byte[] ecdsaPublicKey, byte[] message, byte[] mlDsaSignature, byte[] ecdsaSignature)
        {
            return Verify(mlDsaPublicKey, ecdsaPublicKey, message, mlDsaSignature, ecdsaSignature, out _, out _);
        }

        /// <summary>As <see cref="Verify(byte[], byte[], byte[], byte[], byte[])"/>, also reporting each half.</summary>
        public static bool Verify(
            byte[] mlDsaPublicKey,
            byte[] ecdsaPublicKey,
            byte[] message,
            byte[] mlDsaSignature,
            byte[] ecdsaSignature,
            out bool mlDsaValid,
            out bool ecdsaValid)
        {
            mlDsaValid = mlDsaSignature.Length == Suite.MlDsaSignatureLength
                && Backend.MlDsaVerify(mlDsaPublicKey, message, mlDsaSignature);
            ecdsaValid = ecdsaSignature.Length == Suite.EcdsaSignatureLength
                && KeyBundles.IsValidP384Public(ecdsaPublicKey)
                && Backend.EcdsaVerify(ecdsaPublicKey, message, ecdsaSignature);
            return mlDsaValid & ecdsaValid;
        }
    }
}
