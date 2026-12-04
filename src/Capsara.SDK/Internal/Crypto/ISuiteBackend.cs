namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// The cryptographic primitives the post-quantum suite is composed from. One library supplies
    /// all of them on every target framework, so both targets compute the same bytes. Nothing
    /// behind this interface is written by hand, and nothing in front of it implements a primitive:
    /// the suite code only concatenates, length-prefixes and calls these in a fixed order.
    /// Keys cross the interface as raw bytes: public keys in their fixed-length encodings, lattice
    /// private keys as seeds and P-384 private keys as 48-byte big-endian scalars.
    /// </summary>
    internal interface ISuiteBackend
    {
        /// <summary>SHA-256.</summary>
        byte[] Sha256(byte[] data);

        /// <summary>SHA3-256.</summary>
        byte[] Sha3_256(byte[] data);

        /// <summary>HKDF with SHA-256: extract, then expand to <paramref name="length"/> bytes.</summary>
        byte[] HkdfSha256(byte[] inputKey, byte[] salt, byte[] info, int length);

        /// <summary>HMAC with SHA-256.</summary>
        byte[] HmacSha256(byte[] key, byte[] data);

        /// <summary>AES-256-GCM with associated data and a 16-byte tag. Returns ciphertext followed by the tag.</summary>
        byte[] AesGcmSeal(byte[] key, byte[] iv, byte[] associatedData, byte[] plaintext);

        /// <summary>AES-256-GCM decryption of ciphertext followed by its 16-byte tag. Null when the tag does not verify.</summary>
        byte[]? AesGcmOpen(byte[] key, byte[] iv, byte[] associatedData, byte[] ciphertextAndTag);

        /// <summary>True when the bytes are an ML-KEM-1024 encapsulation key that passes the standard's key check.</summary>
        bool IsMlKemPublicKey(byte[] publicKey);

        /// <summary>The ML-KEM-1024 encapsulation key of a 64-byte seed.</summary>
        byte[] MlKemPublicKey(byte[] seed);

        /// <summary>ML-KEM-1024 encapsulation with fresh randomness.</summary>
        void MlKemEncapsulate(byte[] publicKey, out byte[] ciphertext, out byte[] sharedSecret);

        /// <summary>ML-KEM-1024 decapsulation. A modified ciphertext gives a different secret, not an error.</summary>
        byte[] MlKemDecapsulate(byte[] seed, byte[] ciphertext);

        /// <summary>The ML-DSA-87 public key of a 32-byte seed.</summary>
        byte[] MlDsaPublicKey(byte[] seed);

        /// <summary>ML-DSA-87 signature: pure, hedged with fresh randomness, empty context.</summary>
        byte[] MlDsaSign(byte[] seed, byte[] message);

        /// <summary>ML-DSA-87 verification with the empty context. False for any failure.</summary>
        bool MlDsaVerify(byte[] publicKey, byte[] message, byte[] signature);

        /// <summary>True when the 97 bytes decode to a point on P-384 that is not the point at infinity.</summary>
        bool IsP384Point(byte[] uncompressedPoint);

        /// <summary>A fresh P-384 private scalar from the library's key generation, as 48 bytes.</summary>
        byte[] P384GenerateScalar();

        /// <summary>The uncompressed public point of a P-384 scalar, 97 bytes.</summary>
        byte[] P384PublicKey(byte[] scalar);

        /// <summary>P-384 ECDH: the x-coordinate of the shared point as exactly 48 bytes.</summary>
        byte[] P384Ecdh(byte[] scalar, byte[] peerPoint);

        /// <summary>ECDSA over P-384 with SHA-384. Returns r then s, 48 bytes each.</summary>
        byte[] EcdsaSign(byte[] scalar, byte[] message);

        /// <summary>ECDSA over P-384 with SHA-384 on a 96-byte r-then-s signature. False for any failure.</summary>
        bool EcdsaVerify(byte[] publicKey, byte[] message, byte[] signature);
    }
}
