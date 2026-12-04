using System;
using System.Text;
using System.Text.Json;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>The four raw public keys of a key bundle, decoded and validated.</summary>
    internal sealed class RawPublicKeys
    {
        public RawPublicKeys(byte[] mlKem, byte[] ecdh, byte[] mlDsa, byte[] ecdsa)
        {
            MlKem = mlKem;
            Ecdh = ecdh;
            MlDsa = mlDsa;
            Ecdsa = ecdsa;
        }

        /// <summary>ML-KEM-1024 encapsulation key, 1568 bytes.</summary>
        public byte[] MlKem { get; }

        /// <summary>P-384 key agreement point, 97 bytes.</summary>
        public byte[] Ecdh { get; }

        /// <summary>ML-DSA-87 public key, 2592 bytes.</summary>
        public byte[] MlDsa { get; }

        /// <summary>P-384 signature point, 97 bytes.</summary>
        public byte[] Ecdsa { get; }
    }

    /// <summary>What a received capsa carries of its creator's bundle: the two signing keys and the hash of the two encryption keys.</summary>
    internal sealed class RawSigningKeys
    {
        public RawSigningKeys(byte[] mlDsa, byte[] ecdsa, byte[] encryptionKeysHash)
        {
            MlDsa = mlDsa;
            Ecdsa = ecdsa;
            EncryptionKeysHash = encryptionKeysHash;
        }

        public byte[] MlDsa { get; }

        public byte[] Ecdsa { get; }

        /// <summary>The stated hash of the creator's encryption keys, 32 bytes.</summary>
        public byte[] EncryptionKeysHash { get; }
    }

    /// <summary>
    /// A private key bundle that has been validated and loaded: the decoded seeds and scalars, the
    /// public keys they derive and the fingerprint of those. It never holds the text it was loaded
    /// from, so that <see cref="Dispose"/> leaves no copy of the private values behind.
    /// </summary>
    internal sealed class LoadedPrivateKeyBundle : IDisposable
    {
        public LoadedPrivateKeyBundle(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed, byte[] ecdsaScalar, RawPublicKeys publicKeys, string fingerprint)
        {
            MlKemSeed = mlKemSeed;
            EcdhScalar = ecdhScalar;
            MlDsaSeed = mlDsaSeed;
            EcdsaScalar = ecdsaScalar;
            PublicKeys = publicKeys;
            Fingerprint = fingerprint;
        }

        public byte[] MlKemSeed { get; }

        public byte[] EcdhScalar { get; }

        public byte[] MlDsaSeed { get; }

        public byte[] EcdsaScalar { get; }

        /// <summary>The public keys the private values derive.</summary>
        public RawPublicKeys PublicKeys { get; }

        /// <summary>The fingerprint of the derived public bundle.</summary>
        public string Fingerprint { get; }

        /// <summary>A copy that owns its own private values, so it can outlive this bundle.</summary>
        public LoadedPrivateKeyBundle Copy() => new(
            (byte[])MlKemSeed.Clone(),
            (byte[])EcdhScalar.Clone(),
            (byte[])MlDsaSeed.Clone(),
            (byte[])EcdsaScalar.Clone(),
            PublicKeys,
            Fingerprint);

        /// <summary>Overwrites the seeds and scalars. The bundle cannot be used afterwards.</summary>
        public void Dispose()
        {
            SecureMemory.Clear(MlKemSeed);
            SecureMemory.Clear(EcdhScalar);
            SecureMemory.Clear(MlDsaSeed);
            SecureMemory.Clear(EcdsaScalar);
        }
    }

    /// <summary>
    /// Key bundles of the suite: validation of a public bundle, the bundle fingerprint, the creator
    /// signing keys a capsa carries, the private bundle text, and key generation.
    /// </summary>
    internal static class KeyBundles
    {
        private static readonly string[] PublicMembers =
        {
            "suite", "mlKem1024PublicKey", "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey",
        };

        private static readonly string[] PrivateMembers =
        {
            "type", "suite", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed", "ecdsaP384PrivateKey",
        };

        private static readonly string[] SigningMembers =
        {
            "mlDsa87PublicKey", "ecdsaP384PublicKey", "encryptionKeysHash",
        };

        // Each level of the fingerprint has its own label, so a hash made for one level can never
        // be taken for another or for a hash of another purpose
        private static readonly byte[] EncryptionKeysLabel = Encoding.ASCII.GetBytes("CAPSARA-PQ1-BUNDLE-ENC");
        private static readonly byte[] SigningKeysLabel = Encoding.ASCII.GetBytes("CAPSARA-PQ1-BUNDLE-SIG");
        private static readonly byte[] BundleLabel = Encoding.ASCII.GetBytes("CAPSARA-PQ1-BUNDLE");

        /// <summary>The P-384 group order.</summary>
        private static readonly byte[] P384Order = SuiteBytes.TryUnhex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")!;

        /// <summary>The P-384 field prime.</summary>
        private static readonly byte[] P384Prime = SuiteBytes.TryUnhex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")!;

        private static ISuiteBackend Backend => SuiteBackend.Instance;

        private static SuiteException InvalidPublicKey(string detail) => new(SuiteCodes.InvalidPublicKey, detail);

        private static SuiteException InvalidPrivateKey(string detail) => new(SuiteCodes.InvalidPrivateKey, detail);

        /// <summary>True when the object has exactly the named members and no other.</summary>
        internal static bool HasExactlyMembers(JsonElement value, string[] names)
        {
            if (MemberCount(value) != names.Length) return false;
            foreach (var name in names)
            {
                if (!value.TryGetProperty(name, out _)) return false;
            }
            return true;
        }

        private static int MemberCount(JsonElement value)
        {
            var count = 0;
            foreach (var member in value.EnumerateObject()) count++;
            return count;
        }

        /// <summary>The string value of a member, or null when it is missing or not a string.</summary>
        internal static string? StringMember(JsonElement value, string name) =>
            value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var member) && member.ValueKind == JsonValueKind.String
                ? member.GetString()
                : null;

        /// <summary>
        /// A private scalar is 48 bytes, not zero, and less than the group order, compared byte by
        /// byte here because libraries differ in what they import without complaint.
        /// </summary>
        public static bool IsValidP384Scalar(byte[] scalar)
        {
            if (scalar.Length != Suite.P384ScalarLength) return false;
            var zero = true;
            foreach (var b in scalar) zero &= b == 0;
            return !zero && SuiteBytes.CompareUnsigned(scalar, P384Order) < 0;
        }

        /// <summary>
        /// A P-384 public key is checked twice, in this order: first by this code (97 bytes, the
        /// uncompressed marker, both coordinates less than the field prime), then by the library's
        /// point decoder (on the curve, not the point at infinity). The first check is here
        /// because libraries differ in the encodings they accept.
        /// </summary>
        public static bool IsValidP384Public(byte[] point)
        {
            if (point.Length != Suite.P384PublicLength || point[0] != 0x04) return false;
            var x = new byte[48];
            var y = new byte[48];
            Array.Copy(point, 1, x, 0, 48);
            Array.Copy(point, 49, y, 0, 48);
            if (SuiteBytes.CompareUnsigned(x, P384Prime) >= 0 || SuiteBytes.CompareUnsigned(y, P384Prime) >= 0) return false;
            return Backend.IsP384Point(point);
        }

        /// <summary>
        /// Validates a public key bundle held as JSON: exactly its five string members, the suite
        /// name, every key decoding strictly to its exact length, the ML-KEM key check, both P-384
        /// points, and the two P-384 keys differing.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_PUBLIC_KEY.</exception>
        public static RawPublicKeys ValidatePublicBundle(JsonElement bundle)
        {
            if (bundle.ValueKind != JsonValueKind.Object) throw InvalidPublicKey("not an object");
            if (!HasExactlyMembers(bundle, PublicMembers)) throw InvalidPublicKey("members");
            if (!string.Equals(StringMember(bundle, "suite"), Suite.Id, StringComparison.Ordinal)) throw InvalidPublicKey("suite");
            var mlKem = SuiteBytes.TryB64u(StringMember(bundle, "mlKem1024PublicKey"), Suite.MlKemPublicLength);
            var ecdh = SuiteBytes.TryB64u(StringMember(bundle, "ecdhP384PublicKey"), Suite.P384PublicLength);
            var mlDsa = SuiteBytes.TryB64u(StringMember(bundle, "mlDsa87PublicKey"), Suite.MlDsaPublicLength);
            var ecdsa = SuiteBytes.TryB64u(StringMember(bundle, "ecdsaP384PublicKey"), Suite.P384PublicLength);
            if (mlKem == null) throw InvalidPublicKey("mlKem1024PublicKey encoding or length");
            if (ecdh == null) throw InvalidPublicKey("ecdhP384PublicKey encoding or length");
            if (mlDsa == null) throw InvalidPublicKey("mlDsa87PublicKey encoding or length");
            if (ecdsa == null) throw InvalidPublicKey("ecdsaP384PublicKey encoding or length");
            if (!Backend.IsMlKemPublicKey(mlKem)) throw InvalidPublicKey("mlKem1024PublicKey fails the encapsulation key check");
            if (!IsValidP384Public(ecdh)) throw InvalidPublicKey("ecdhP384PublicKey is not a valid uncompressed point");
            if (!IsValidP384Public(ecdsa)) throw InvalidPublicKey("ecdsaP384PublicKey is not a valid uncompressed point");
            if (SuiteBytes.AreEqual(ecdh, ecdsa)) throw InvalidPublicKey("the ECDH and ECDSA keys are the same point");
            return new RawPublicKeys(mlKem, ecdh, mlDsa, ecdsa);
        }

        /// <summary>Validates a public key bundle.</summary>
        /// <exception cref="SuiteException">INVALID_PUBLIC_KEY.</exception>
        public static RawPublicKeys ValidatePublicBundle(PublicKeyBundle? bundle)
        {
            if (bundle == null) throw InvalidPublicKey("no bundle");
            return ValidatePublicBundle(bundle.Json);
        }

        /// <summary>
        /// A validated public key bundle with its fingerprint, which is always computed and never
        /// taken from a record. When a fingerprint is stated it must be the computed one; the
        /// bundle is validated first, so an invalid bundle is never reported as a mismatch.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_PUBLIC_KEY, then FINGERPRINT_MISMATCH.</exception>
        public static RawPublicKeys CheckPublicBundle(PublicKeyBundle? bundle, string? statedFingerprint, out string fingerprint)
        {
            var keys = ValidatePublicBundle(bundle);
            fingerprint = FingerprintOf(keys);
            if (statedFingerprint != null && !string.Equals(statedFingerprint, fingerprint, StringComparison.Ordinal))
            {
                throw new SuiteException(SuiteCodes.FingerprintMismatch, "stated fingerprint is not the computed one");
            }
            return keys;
        }

        /// <summary>
        /// The JSON text of a key bundle read from a file or a string: one leading byte order mark
        /// is removed, then any run of the four JSON whitespace characters (space, tab, line feed,
        /// carriage return) at each end. Nothing else is trimmed. The platform's own trim is not
        /// used, because trims disagree between languages about what whitespace is; a no-break
        /// space or a second byte order mark stays in the text and makes it fail to parse.
        /// </summary>
        public static string BundleTextOf(string input)
        {
            var start = input.Length > 0 && input[0] == '﻿' ? 1 : 0;
            var end = input.Length;
            while (start < end && IsJsonWhitespace(input[start])) start++;
            while (end > start && IsJsonWhitespace(input[end - 1])) end--;
            return input.Substring(start, end - start);
        }

        private static bool IsJsonWhitespace(char c) => c == ' ' || c == '\t' || c == '\n' || c == '\r';

        /// <summary>A public key bundle given as JSON text. Any fault of the text is the bundle's own error.</summary>
        /// <exception cref="SuiteException">INVALID_PUBLIC_KEY.</exception>
        public static JsonElement ReadPublicBundleText(string? text)
        {
            if (text == null) throw InvalidPublicKey("not text");
            var read = StrictJson.Read(BundleTextOf(text));
            if (read.Outcome != StrictJsonOutcome.Value) throw InvalidPublicKey("text: " + read.Outcome);
            return read.Root;
        }

        /// <summary>The wire form of a set of public keys.</summary>
        public static PublicKeyBundle PublicBundleOf(RawPublicKeys keys) =>
            new(SuiteBytes.B64u(keys.MlKem), SuiteBytes.B64u(keys.Ecdh), SuiteBytes.B64u(keys.MlDsa), SuiteBytes.B64u(keys.Ecdsa));

        /// <summary>The input of the hash of the two encryption keys, 1693 bytes.</summary>
        public static byte[] EncryptionKeysInput(byte[] mlKem, byte[] ecdh) =>
            SuiteBytes.Concat(SuiteBytes.Lp16(EncryptionKeysLabel), SuiteBytes.Lp16(mlKem), SuiteBytes.Lp16(ecdh));

        /// <summary>The input of the hash of the two signing keys, 2717 bytes.</summary>
        public static byte[] SigningKeysInput(byte[] mlDsa, byte[] ecdsa) =>
            SuiteBytes.Concat(SuiteBytes.Lp16(SigningKeysLabel), SuiteBytes.Lp16(mlDsa), SuiteBytes.Lp16(ecdsa));

        /// <summary>The hash of the two encryption keys, 32 bytes.</summary>
        public static byte[] EncryptionKeysHash(RawPublicKeys keys) => Backend.Sha256(EncryptionKeysInput(keys.MlKem, keys.Ecdh));

        /// <summary>The hash of the two signing keys, 32 bytes.</summary>
        public static byte[] SigningKeysHash(byte[] mlDsa, byte[] ecdsa) => Backend.Sha256(SigningKeysInput(mlDsa, ecdsa));

        /// <summary>
        /// The 88-byte input of the outer hash. The two inner hashes enter as their raw 32 bytes,
        /// each with its length prefix, never as hex text.
        /// </summary>
        public static byte[] FingerprintInput(byte[] encryptionKeysHash, byte[] signingKeysHash)
        {
            if (encryptionKeysHash.Length != 32 || signingKeysHash.Length != 32) throw new ArgumentException("An inner hash must be 32 bytes");
            return SuiteBytes.Concat(SuiteBytes.Lp16(BundleLabel), SuiteBytes.Lp16(encryptionKeysHash), SuiteBytes.Lp16(signingKeysHash));
        }

        /// <summary>
        /// The bundle fingerprint, 64 lowercase hex characters: a hash over the hash of the two
        /// encryption keys and the hash of the two signing keys.
        /// </summary>
        public static string FingerprintOf(RawPublicKeys keys) =>
            SuiteBytes.Hex(Backend.Sha256(FingerprintInput(EncryptionKeysHash(keys), SigningKeysHash(keys.MlDsa, keys.Ecdsa))));

        /// <summary>
        /// The creator fingerprint as a receiver computes it: the signing keys hash from the two
        /// keys, the encryption keys hash taken as stated. It is the same value as the fingerprint
        /// of the whole bundle.
        /// </summary>
        public static string FingerprintOf(RawSigningKeys keys) =>
            SuiteBytes.Hex(Backend.Sha256(FingerprintInput(keys.EncryptionKeysHash, SigningKeysHash(keys.MlDsa, keys.Ecdsa))));

        /// <summary>What the server builds from a creator's registered bundle and returns with a capsa.</summary>
        public static CreatorSigningKeys CreatorSigningKeysOf(RawPublicKeys keys) => new()
        {
            MlDsa87PublicKey = SuiteBytes.B64u(keys.MlDsa),
            EcdsaP384PublicKey = SuiteBytes.B64u(keys.Ecdsa),
            EncryptionKeysHash = SuiteBytes.Hex(EncryptionKeysHash(keys)),
        };

        /// <summary>
        /// Validates the creator signing keys of a received capsa: an object with exactly three
        /// string members, an ML-DSA-87 key of its exact length, an ECDSA key that is a valid P-384
        /// point, and a hash of 64 lowercase hex characters. Any other member, the suite name
        /// included, is an extra member; a value that is not an object is invalid, not missing.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_PUBLIC_KEY.</exception>
        public static RawSigningKeys ValidateCreatorSigningKeys(JsonElement value)
        {
            if (value.ValueKind != JsonValueKind.Object) throw InvalidPublicKey("creatorSigningKeys is not an object");
            if (!HasExactlyMembers(value, SigningMembers)) throw InvalidPublicKey("creatorSigningKeys members");
            foreach (var member in SigningMembers)
            {
                if (StringMember(value, member) == null) throw InvalidPublicKey(member + " is not a string");
            }
            var mlDsa = SuiteBytes.TryB64u(StringMember(value, "mlDsa87PublicKey"), Suite.MlDsaPublicLength);
            var ecdsa = SuiteBytes.TryB64u(StringMember(value, "ecdsaP384PublicKey"), Suite.P384PublicLength);
            if (mlDsa == null) throw InvalidPublicKey("mlDsa87PublicKey encoding or length");
            if (ecdsa == null) throw InvalidPublicKey("ecdsaP384PublicKey encoding or length");
            if (!IsValidP384Public(ecdsa)) throw InvalidPublicKey("ecdsaP384PublicKey is not a valid uncompressed point");
            var stated = StringMember(value, "encryptionKeysHash");
            if (!Suite.Matches(Suite.Hex64Pattern, stated)) throw InvalidPublicKey("encryptionKeysHash format");
            return new RawSigningKeys(mlDsa, ecdsa, SuiteBytes.TryUnhex(stated)!);
        }

        /// <summary>The four public keys a private bundle's seeds and scalars derive.</summary>
        private static RawPublicKeys DerivePublic(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed, byte[] ecdsaScalar) =>
            new(Backend.MlKemPublicKey(mlKemSeed), Backend.P384PublicKey(ecdhScalar), Backend.MlDsaPublicKey(mlDsaSeed), Backend.P384PublicKey(ecdsaScalar));

        /// <summary>
        /// Writes a private key bundle as text: the members in their fixed order, two-space
        /// indentation, line feeds, one trailing newline and no byte order mark. The lattice keys
        /// are written as the seeds they were made from, never as expanded keys.
        /// </summary>
        public static string PrivateBundleText(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed, byte[] ecdsaScalar, string fingerprint)
        {
            // Every value is base64url, hex or a fixed ASCII literal, so no JSON escaping is needed
            var text = new StringBuilder();
            text.Append("{\n");
            text.Append("  \"type\": \"").Append(Suite.PrivateBundleType).Append("\",\n");
            text.Append("  \"suite\": \"").Append(Suite.Id).Append("\",\n");
            text.Append("  \"fingerprint\": \"").Append(fingerprint).Append("\",\n");
            text.Append("  \"mlKem1024Seed\": \"").Append(SuiteBytes.B64u(mlKemSeed)).Append("\",\n");
            text.Append("  \"ecdhP384PrivateKey\": \"").Append(SuiteBytes.B64u(ecdhScalar)).Append("\",\n");
            text.Append("  \"mlDsa87Seed\": \"").Append(SuiteBytes.B64u(mlDsaSeed)).Append("\",\n");
            text.Append("  \"ecdsaP384PrivateKey\": \"").Append(SuiteBytes.B64u(ecdsaScalar)).Append("\"\n");
            text.Append("}\n");
            return text.ToString();
        }

        /// <summary>Writes a public key bundle as text, under the same rules as the private bundle text.</summary>
        public static string PublicBundleText(PublicKeyBundle bundle)
        {
            var keys = ValidatePublicBundle(bundle);
            var text = new StringBuilder();
            text.Append("{\n");
            text.Append("  \"suite\": \"").Append(Suite.Id).Append("\",\n");
            text.Append("  \"mlKem1024PublicKey\": \"").Append(SuiteBytes.B64u(keys.MlKem)).Append("\",\n");
            text.Append("  \"ecdhP384PublicKey\": \"").Append(SuiteBytes.B64u(keys.Ecdh)).Append("\",\n");
            text.Append("  \"mlDsa87PublicKey\": \"").Append(SuiteBytes.B64u(keys.MlDsa)).Append("\",\n");
            text.Append("  \"ecdsaP384PublicKey\": \"").Append(SuiteBytes.B64u(keys.Ecdsa)).Append("\"\n");
            text.Append("}\n");
            return text.ToString();
        }

        /// <summary>
        /// Loads a private key bundle from its text. The text must be exactly the bundle object:
        /// its six required members and, optionally, the fingerprint of the public keys it derives.
        /// The public keys are derived from the seeds and scalars, and a stated fingerprint must be
        /// the one they give, so a corrupted or mis-edited file fails here instead of silently
        /// matching nothing later. Expanded lattice keys, PEM and DER are never accepted.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_PRIVATE_KEY.</exception>
        public static LoadedPrivateKeyBundle LoadPrivateBundle(string? input)
        {
            if (input == null) throw InvalidPrivateKey("not text");
            var read = StrictJson.Read(BundleTextOf(input));
            if (read.Outcome != StrictJsonOutcome.Value) throw InvalidPrivateKey("text: " + read.Outcome);
            var value = read.Root;
            if (value.ValueKind != JsonValueKind.Object) throw InvalidPrivateKey("not an object");
            var hasFingerprint = value.TryGetProperty("fingerprint", out _);
            if (MemberCount(value) != PrivateMembers.Length + (hasFingerprint ? 1 : 0)) throw InvalidPrivateKey("members");
            foreach (var member in PrivateMembers)
            {
                if (!value.TryGetProperty(member, out _)) throw InvalidPrivateKey("members");
            }
            if (!string.Equals(StringMember(value, "type"), Suite.PrivateBundleType, StringComparison.Ordinal)) throw InvalidPrivateKey("type");
            if (!string.Equals(StringMember(value, "suite"), Suite.Id, StringComparison.Ordinal)) throw InvalidPrivateKey("suite");

            var mlKemSeed = SuiteBytes.TryB64u(StringMember(value, "mlKem1024Seed"), Suite.MlKemSeedLength);
            var ecdhScalar = SuiteBytes.TryB64u(StringMember(value, "ecdhP384PrivateKey"), Suite.P384ScalarLength);
            var mlDsaSeed = SuiteBytes.TryB64u(StringMember(value, "mlDsa87Seed"), Suite.MlDsaSeedLength);
            var ecdsaScalar = SuiteBytes.TryB64u(StringMember(value, "ecdsaP384PrivateKey"), Suite.P384ScalarLength);
            var loaded = false;
            try
            {
                if (mlKemSeed == null) throw InvalidPrivateKey("mlKem1024Seed encoding or length");
                if (ecdhScalar == null) throw InvalidPrivateKey("ecdhP384PrivateKey encoding or length");
                if (mlDsaSeed == null) throw InvalidPrivateKey("mlDsa87Seed encoding or length");
                if (ecdsaScalar == null) throw InvalidPrivateKey("ecdsaP384PrivateKey encoding or length");
                if (!IsValidP384Scalar(ecdhScalar)) throw InvalidPrivateKey("ecdhP384PrivateKey out of range");
                if (!IsValidP384Scalar(ecdsaScalar)) throw InvalidPrivateKey("ecdsaP384PrivateKey out of range");
                if (HashProvider.ConstantTimeEquals(ecdhScalar, ecdsaScalar)) throw InvalidPrivateKey("the two scalars are equal");

                RawPublicKeys publicKeys;
                try
                {
                    publicKeys = DerivePublic(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar);
                }
                catch (Exception ex) when (!(ex is SuiteException))
                {
                    throw InvalidPrivateKey("the public keys cannot be derived");
                }

                var fingerprint = FingerprintOf(publicKeys);
                if (hasFingerprint)
                {
                    var stated = StringMember(value, "fingerprint");
                    if (!Suite.Matches(Suite.Hex64Pattern, stated)) throw InvalidPrivateKey("fingerprint format");
                    if (!string.Equals(stated, fingerprint, StringComparison.Ordinal)) throw InvalidPrivateKey("fingerprint is not the one these keys derive");
                }
                loaded = true;
                return new LoadedPrivateKeyBundle(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar, publicKeys, fingerprint);
            }
            finally
            {
                if (!loaded)
                {
                    SecureMemory.Clear(mlKemSeed);
                    SecureMemory.Clear(ecdhScalar);
                    SecureMemory.Clear(mlDsaSeed);
                    SecureMemory.Clear(ecdsaScalar);
                }
            }
        }

        /// <summary>
        /// Loads a private key bundle from the bytes of its text. Bytes that are not valid UTF-8
        /// are refused like any other text that is not the bundle.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_PRIVATE_KEY.</exception>
        internal static LoadedPrivateKeyBundle LoadPrivateBundle(byte[] utf8)
        {
            var text = SuiteBytes.TryDecodeUtf8(utf8);
            if (text == null) throw InvalidPrivateKey("not valid UTF-8");
            return LoadPrivateBundle(text);
        }

        /// <summary>
        /// Generates a key bundle: an ML-KEM-1024 seed and an ML-DSA-87 seed from the system random
        /// source, and two P-384 key pairs from the library's key generation. The four keys are
        /// independent of each other; every key is made for this bundle and must be used nowhere else.
        /// </summary>
        public static GeneratedKeyBundle Generate()
        {
            var mlKemSeed = SecureMemory.GenerateRandomBytes(Suite.MlKemSeedLength);
            var mlDsaSeed = SecureMemory.GenerateRandomBytes(Suite.MlDsaSeedLength);
            var ecdhScalar = Backend.P384GenerateScalar();
            var ecdsaScalar = Backend.P384GenerateScalar();
            try
            {
                // The two P-384 keys of a bundle must differ; two fresh scalars are equal only if the random source failed
                while (HashProvider.ConstantTimeEquals(ecdhScalar, ecdsaScalar))
                {
                    ecdsaScalar = Backend.P384GenerateScalar();
                }
                var publicKeys = DerivePublic(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar);
                var fingerprint = FingerprintOf(publicKeys);
                return new GeneratedKeyBundle(
                    PublicBundleOf(publicKeys),
                    PrivateBundleText(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar, fingerprint),
                    fingerprint);
            }
            finally
            {
                SecureMemory.Clear(mlKemSeed);
                SecureMemory.Clear(mlDsaSeed);
                SecureMemory.Clear(ecdhScalar);
                SecureMemory.Clear(ecdsaScalar);
            }
        }
    }
}
