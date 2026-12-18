using System;
using System.Collections.Generic;
using System.Text.Json;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>Whether a capsa is of this format, of an older one, or of one this SDK does not know.</summary>
    internal enum CapsaFormat
    {
        /// <summary>Version 3.0.0 of this suite.</summary>
        Current,

        /// <summary>An older shape: what the server answers with an upgrade notice.</summary>
        Old,

        /// <summary>The version or the suite is not a string.</summary>
        Malformed,

        /// <summary>A version or suite this SDK does not support.</summary>
        Unsupported,
    }

    /// <summary>One keychain entry that passed both validation passes, with its key material decoded.</summary>
    internal sealed class CheckedEntry
    {
        public CheckedEntry(JsonElement json, string party, string fingerprint, string[] actingFor, byte[] iv, byte[]? encryptedKey, byte[]? kemCiphertext)
        {
            Json = json;
            Party = party;
            Fingerprint = fingerprint;
            ActingFor = actingFor;
            Iv = iv;
            EncryptedKey = encryptedKey;
            KemCiphertext = kemCiphertext;
        }

        /// <summary>The entry as it stands in the capsa.</summary>
        public JsonElement Json { get; }

        public string Party { get; }

        public string Fingerprint { get; }

        /// <summary>The parties this entry acts for; empty when the entry names none.</summary>
        public string[] ActingFor { get; }

        public byte[] Iv { get; }

        /// <summary>Null when the entry has no key.</summary>
        public byte[]? EncryptedKey { get; }

        /// <summary>Null when the entry has no key.</summary>
        public byte[]? KemCiphertext { get; }

        public bool HasKey => EncryptedKey != null && KemCiphertext != null;
    }

    /// <summary>The two decoded signatures of a capsa.</summary>
    internal sealed class DecodedSignatures
    {
        public DecodedSignatures(byte[] mlDsa, byte[] ecdsa)
        {
            MlDsa = mlDsa;
            Ecdsa = ecdsa;
        }

        public byte[] MlDsa { get; }

        public byte[] Ecdsa { get; }
    }

    /// <summary>
    /// The shape rules of a capsa, read as parsed JSON because the rules are about what the JSON
    /// holds: a member of the wrong type, a missing member, a size written with an exponent.
    /// The order of the checks is fixed, so that a capsa with two faults gives the same code in
    /// every SDK and on the server.
    /// </summary>
    internal static class CapsaShape
    {
        /// <summary>The three text fields in canonical-string order, each with its three capsa members.</summary>
        public static readonly string[][] TextFields =
        {
            new[] { "structured", "encryptedStructured", "structuredIV", "structuredAuthTag" },
            new[] { "subject", "encryptedSubject", "subjectIV", "subjectAuthTag" },
            new[] { "body", "encryptedBody", "bodyIV", "bodyAuthTag" },
        };

        private const int MaxKeychainEntries = 100;
        private const int MaxFiles = 500;
        private const int MaxPermissions = 16;
        private const int MaxActingFor = 100;
        private const int MaxRelatedPackages = 50;
        private const int MaxFileIdLength = 100;
        private const int MaxMimetypeLength = 255;
        private const int MaxEncryptedFilenameLength = 2048;
        private const int MaxEncryptedSubjectLength = 65536;
        private const int MaxEncryptedTextLength = 1048576;

        /// <summary>
        /// Decides which format a capsa is, by the checks the server makes in the same order: the
        /// legacy signature member, then the version, then the suite. The first that applies decides.
        /// </summary>
        public static CapsaFormat FormatOf(JsonElement capsa)
        {
            if (capsa.TryGetProperty("signature", out _)) return CapsaFormat.Old;
            if (!capsa.TryGetProperty("version", out var version)) return CapsaFormat.Old;
            if (version.ValueKind != JsonValueKind.String) return CapsaFormat.Malformed;
            var versionText = version.GetString()!;
            var parsed = Suite.VersionPattern.Match(versionText);
            if (parsed.Success && int.Parse(parsed.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) < 3) return CapsaFormat.Old;
            // A newer version is never told to upgrade, whether or not it names a suite
            if (!string.Equals(versionText, Suite.CapsaVersion, StringComparison.Ordinal)) return CapsaFormat.Unsupported;
            if (!capsa.TryGetProperty("suite", out var suite)) return CapsaFormat.Old;
            if (suite.ValueKind != JsonValueKind.String) return CapsaFormat.Malformed;
            if (!string.Equals(suite.GetString(), Suite.Id, StringComparison.Ordinal)) return CapsaFormat.Unsupported;
            return CapsaFormat.Current;
        }

        /// <summary>
        /// Checks the signature set, then the encodings. The set is exactly two objects, each with
        /// exactly the two string members, the ML-DSA-87 one first and the ECDSA one second. That
        /// one rule covers a missing signature, a repeated or unknown algorithm, an extra element
        /// and a wrong order. A 96-byte ECDSA value is always read as r then s, never as DER.
        /// </summary>
        /// <exception cref="SuiteException">INVALID_SIGNATURE_SET, then INVALID_SIGNATURE_ENCODING.</exception>
        public static DecodedSignatures CheckSignatureSet(JsonElement capsa)
        {
            if (!capsa.TryGetProperty("signatures", out var signatures) || signatures.ValueKind != JsonValueKind.Array || signatures.GetArrayLength() != 2)
            {
                throw new SuiteException(SuiteCodes.InvalidSignatureSet, "not an array of two");
            }
            // Both elements are checked as a set before either encoding is looked at
            var mlDsaText = SignatureOf(signatures[0], Suite.MlDsaAlgorithm, 0);
            var ecdsaText = SignatureOf(signatures[1], Suite.EcdsaAlgorithm, 1);
            var mlDsa = SuiteBytes.TryB64u(mlDsaText, Suite.MlDsaSignatureLength);
            var ecdsa = SuiteBytes.TryB64u(ecdsaText, Suite.EcdsaSignatureLength);
            if (mlDsa == null || ecdsa == null)
            {
                throw new SuiteException(SuiteCodes.InvalidSignatureEncoding, mlDsa == null ? Suite.MlDsaAlgorithm : Suite.EcdsaAlgorithm);
            }
            return new DecodedSignatures(mlDsa, ecdsa);
        }

        private static readonly string[] SignatureMembers = { "algorithm", "signature" };

        private static string SignatureOf(JsonElement element, string algorithm, int index)
        {
            if (element.ValueKind != JsonValueKind.Object || !KeyBundles.HasExactlyMembers(element, SignatureMembers))
            {
                throw new SuiteException(SuiteCodes.InvalidSignatureSet, "element members");
            }
            var stated = KeyBundles.StringMember(element, "algorithm");
            var signature = KeyBundles.StringMember(element, "signature");
            if (stated == null || signature == null) throw new SuiteException(SuiteCodes.InvalidSignatureSet, "element types");
            if (!string.Equals(stated, algorithm, StringComparison.Ordinal))
            {
                throw new SuiteException(SuiteCodes.InvalidSignatureSet, "element " + index + " algorithm");
            }
            return signature;
        }

        /// <summary>
        /// The two validation passes over a whole capsa. The first pass checks the shape of the
        /// capsa and of every keychain entry, and every failure in it is VALIDATION_ERROR. The
        /// second pass then takes the entries in array order and checks their key material, and
        /// the first failure in the first failing entry is the result. Neither pass validates a
        /// curve point or touches a key.
        /// </summary>
        /// <param name="capsa">The capsa as parsed JSON.</param>
        /// <param name="requireEntry">Whether an empty keychain is refused here.</param>
        /// <param name="idMember">"id" for a received capsa, "packageId" for an upload body.</param>
        /// <exception cref="SuiteException">VALIDATION_ERROR, INVALID_ENCRYPTED_KEY, INVALID_KEM_CIPHERTEXT or INVALID_KEYCHAIN.</exception>
        public static CheckedEntry[] CheckCapsaShape(JsonElement capsa, bool requireEntry, string idMember)
        {
            if (capsa.ValueKind != JsonValueKind.Object) throw SuiteException.Shape("the capsa is not an object");
            if (!Suite.Matches(Suite.Hex64Pattern, KeyBundles.StringMember(capsa, "keyCommitment")))
            {
                throw SuiteException.Shape("keyCommitment", ValidationMessages.KeyCommitment);
            }
            if (!Suite.Matches(Suite.CapsaIdPattern, KeyBundles.StringMember(capsa, idMember))) throw SuiteException.Shape("the capsa ID is malformed");
            if (capsa.TryGetProperty("creator", out _) && !Suite.Matches(Suite.PartyIdPattern, KeyBundles.StringMember(capsa, "creator")))
            {
                throw SuiteException.Shape("the creator party ID is malformed");
            }

            if (capsa.TryGetProperty("files", out var files))
            {
                if (files.ValueKind != JsonValueKind.Array || files.GetArrayLength() > MaxFiles)
                {
                    throw SuiteException.Shape("files is not an array of at most 500");
                }
                long total = 0;
                foreach (var file in files.EnumerateArray())
                {
                    // Both values are at most 2^53 - 1, so the sum cannot wrap before it is checked
                    total += CheckFileShape(file);
                    if (total > Suite.MaxSize) throw SuiteException.Shape("total size", ValidationMessages.Size);
                }
            }

            // Each text member is a string or is missing. A missing member and the empty string
            // both mean "absent"; a field with only part of its three members passes here and is
            // refused where the signed string is built.
            foreach (var field in TextFields)
            {
                var cap = field[0] == "subject" ? MaxEncryptedSubjectLength : MaxEncryptedTextLength;
                for (var i = 1; i <= 3; i++)
                {
                    if (capsa.TryGetProperty(field[i], out var member) && member.ValueKind != JsonValueKind.String)
                    {
                        throw SuiteException.Shape(field[i] + " is not a string");
                    }
                }
                var ciphertext = KeyBundles.StringMember(capsa, field[1]);
                if (!string.IsNullOrEmpty(ciphertext) && (ciphertext!.Length > cap || SuiteBytes.TryB64uAtLeast(ciphertext, 1) == null))
                {
                    throw SuiteException.Shape(field[1] + " is malformed");
                }
                var iv = KeyBundles.StringMember(capsa, field[2]);
                if (!string.IsNullOrEmpty(iv) && SuiteBytes.TryB64u(iv, Suite.IvLength) == null) throw SuiteException.Shape(field[2] + " is malformed");
                var tag = KeyBundles.StringMember(capsa, field[3]);
                if (!string.IsNullOrEmpty(tag) && SuiteBytes.TryB64u(tag, Suite.TagLength) == null) throw SuiteException.Shape(field[3] + " is malformed");
            }

            if (capsa.TryGetProperty("metadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object
                && metadata.TryGetProperty("relatedPackages", out var related))
            {
                if (!IsPatternArray(related, Suite.CapsaIdPattern, MaxRelatedPackages)) throw SuiteException.Shape("metadata.relatedPackages is malformed");
            }

            capsa.TryGetProperty("keychain", out var keychain);
            return CheckKeychain(keychain, requireEntry);
        }

        /// <summary>Checks one file entry's shape and returns its size.</summary>
        private static long CheckFileShape(JsonElement file)
        {
            if (file.ValueKind != JsonValueKind.Object) throw SuiteException.Shape("a file entry is not an object");
            if (!file.TryGetProperty("size", out var sizeMember) || !SuiteNumbers.TryReadSize(sizeMember, out var size))
            {
                throw SuiteException.Shape("file size", ValidationMessages.Size);
            }
            var hasOriginalSize = file.TryGetProperty("originalSize", out var originalSize);
            if (hasOriginalSize && !SuiteNumbers.TryReadSize(originalSize, out _))
            {
                throw SuiteException.Shape("file originalSize", ValidationMessages.Size);
            }

            var fileId = KeyBundles.StringMember(file, "fileId");
            if (!Suite.Matches(Suite.FileIdPattern, fileId) || fileId!.Length > MaxFileIdLength) throw SuiteException.Shape("a file has a malformed fileId");
            var mimetype = KeyBundles.StringMember(file, "mimetype");
            if (!Suite.Matches(Suite.MimetypePattern, mimetype) || mimetype!.Length > MaxMimetypeLength) throw SuiteException.Shape("a file has a malformed mimetype");
            var hasAlgorithm = file.TryGetProperty("compressionAlgorithm", out _);
            if (hasAlgorithm && !string.Equals(KeyBundles.StringMember(file, "compressionAlgorithm"), "gzip", StringComparison.Ordinal))
            {
                throw SuiteException.Shape("a file has an unknown compressionAlgorithm");
            }
            if (file.TryGetProperty("transform", out _) && !Suite.Matches(Suite.TransformPattern, KeyBundles.StringMember(file, "transform")))
            {
                throw SuiteException.Shape("a file has a malformed transform");
            }

            // compressed, if present, is a boolean. A compressed file has both its algorithm and
            // its original size; a file that is not compressed has neither.
            var compressed = false;
            if (file.TryGetProperty("compressed", out var compressedMember))
            {
                if (compressedMember.ValueKind != JsonValueKind.True && compressedMember.ValueKind != JsonValueKind.False)
                {
                    throw SuiteException.Shape("a file has a compressed member that is not a boolean");
                }
                compressed = compressedMember.ValueKind == JsonValueKind.True;
            }
            if (compressed && (!hasAlgorithm || !hasOriginalSize)) throw SuiteException.Shape("a compressed file has no compressionAlgorithm or originalSize");
            if (!compressed && (hasAlgorithm || hasOriginalSize)) throw SuiteException.Shape("a file that is not compressed has compression members");

            if (SuiteBytes.TryB64u(KeyBundles.StringMember(file, "iv"), Suite.IvLength) == null) throw SuiteException.Shape("a file has a malformed iv");
            if (SuiteBytes.TryB64u(KeyBundles.StringMember(file, "filenameIV"), Suite.IvLength) == null) throw SuiteException.Shape("a file has a malformed filenameIV");
            if (SuiteBytes.TryB64u(KeyBundles.StringMember(file, "authTag"), Suite.TagLength) == null) throw SuiteException.Shape("a file has a malformed authTag");
            if (SuiteBytes.TryB64u(KeyBundles.StringMember(file, "filenameAuthTag"), Suite.TagLength) == null) throw SuiteException.Shape("a file has a malformed filenameAuthTag");
            if (!Suite.Matches(Suite.Hex64Pattern, KeyBundles.StringMember(file, "hash"))) throw SuiteException.Shape("a file has a malformed hash");
            var encryptedFilename = KeyBundles.StringMember(file, "encryptedFilename");
            if (encryptedFilename == null || encryptedFilename.Length > MaxEncryptedFilenameLength || SuiteBytes.TryB64uAtLeast(encryptedFilename, 1) == null)
            {
                throw SuiteException.Shape("a file has a malformed encryptedFilename");
            }
            return size;
        }

        /// <summary>The two passes over a keychain. See <see cref="CheckCapsaShape"/>.</summary>
        public static CheckedEntry[] CheckKeychain(JsonElement keychain, bool requireEntry)
        {
            // First pass: shape
            if (keychain.ValueKind != JsonValueKind.Object) throw SuiteException.Shape("keychain is not an object");
            if (!keychain.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() > MaxKeychainEntries)
            {
                throw SuiteException.Shape("keychain.keys is not an array of at most 100");
            }
            if (requireEntry && keys.GetArrayLength() == 0) throw SuiteException.Shape("keychain.keys is empty");

            var parties = new HashSet<string>(StringComparer.Ordinal);
            var shaped = new List<JsonElement>();
            foreach (var entry in keys.EnumerateArray())
            {
                if (entry.ValueKind != JsonValueKind.Object) throw SuiteException.Shape("a keychain entry is not an object");
                var party = KeyBundles.StringMember(entry, "party");
                if (!Suite.Matches(Suite.PartyIdPattern, party)) throw SuiteException.Shape("a keychain entry has a malformed party");
                if (!Suite.Matches(Suite.Hex64Pattern, KeyBundles.StringMember(entry, "fingerprint"))) throw SuiteException.Shape("a keychain entry has a malformed fingerprint");
                if (!entry.TryGetProperty("permissions", out var permissions) || !IsPatternArray(permissions, Suite.PermissionPattern, MaxPermissions))
                {
                    throw SuiteException.Shape("a keychain entry has malformed permissions");
                }
                var hasActingFor = entry.TryGetProperty("actingFor", out var actingFor);
                if (hasActingFor && !IsPatternArray(actingFor, Suite.PartyIdPattern, MaxActingFor))
                {
                    throw SuiteException.Shape("a keychain entry has a malformed actingFor");
                }
                if (HasDuplicate(permissions) || (hasActingFor && HasDuplicate(actingFor)))
                {
                    throw SuiteException.Shape("duplicate value in permissions or actingFor", ValidationMessages.DuplicateValue);
                }
                if (!parties.Add(party!)) throw SuiteException.Shape("a party appears twice in the keychain", ValidationMessages.PartyTwice);
                if (SuiteBytes.TryB64u(KeyBundles.StringMember(entry, "salt"), Suite.SaltLength) == null) throw SuiteException.Shape("salt", ValidationMessages.Salt);
                foreach (var member in new[] { "iv", "encryptedKey", "kemCiphertext" })
                {
                    if (KeyBundles.StringMember(entry, member) == null) throw SuiteException.Shape("a keychain entry has no " + member + " string");
                }
                shaped.Add(entry);
            }

            // Second pass: key material, entry by entry
            var result = new CheckedEntry[shaped.Count];
            for (var i = 0; i < shaped.Count; i++)
            {
                var entry = shaped[i];
                var iv = SuiteBytes.TryB64u(KeyBundles.StringMember(entry, "iv"), Suite.IvLength);
                if (iv == null) throw new SuiteException(SuiteCodes.InvalidEncryptedKey, "iv");
                byte[]? encryptedKey = null;
                var encryptedKeyText = KeyBundles.StringMember(entry, "encryptedKey")!;
                if (encryptedKeyText.Length != 0)
                {
                    encryptedKey = SuiteBytes.TryB64u(encryptedKeyText, Suite.EncryptedKeyLength);
                    if (encryptedKey == null) throw new SuiteException(SuiteCodes.InvalidEncryptedKey, "encryptedKey");
                }
                byte[]? kemCiphertext = null;
                var kemCiphertextText = KeyBundles.StringMember(entry, "kemCiphertext")!;
                if (kemCiphertextText.Length != 0)
                {
                    kemCiphertext = SuiteBytes.TryB64u(kemCiphertextText, Suite.KemCiphertextLength);
                    if (kemCiphertext == null) throw new SuiteException(SuiteCodes.InvalidKemCiphertext, "kemCiphertext");
                }
                if ((encryptedKey == null) != (kemCiphertext == null))
                {
                    throw new SuiteException(SuiteCodes.InvalidKeychain, "one of encryptedKey and kemCiphertext is empty");
                }
                result[i] = new CheckedEntry(
                    entry,
                    KeyBundles.StringMember(entry, "party")!,
                    KeyBundles.StringMember(entry, "fingerprint")!,
                    entry.TryGetProperty("actingFor", out var acting) ? Strings(acting) : Array.Empty<string>(),
                    iv,
                    encryptedKey,
                    kemCiphertext);
            }
            return result;
        }

        /// <summary>True when the value is an array of at most <paramref name="cap"/> strings that all match the pattern.</summary>
        private static bool IsPatternArray(JsonElement value, System.Text.RegularExpressions.Regex pattern, int cap)
        {
            if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > cap) return false;
            foreach (var item in value.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || !pattern.IsMatch(item.GetString()!)) return false;
            }
            return true;
        }

        /// <summary>True when an array of strings holds the same value twice, compared as exact strings.</summary>
        private static bool HasDuplicate(JsonElement strings)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in strings.EnumerateArray())
            {
                if (!seen.Add(item.GetString()!)) return true;
            }
            return false;
        }

        /// <summary>The items of an array already known to hold only strings.</summary>
        internal static string[] Strings(JsonElement array)
        {
            var items = new string[array.GetArrayLength()];
            var i = 0;
            foreach (var item in array.EnumerateArray()) items[i++] = item.GetString()!;
            return items;
        }

        /// <summary>True when a list of strings holds the same value twice, compared as exact strings.</summary>
        public static bool HasDuplicate(IEnumerable<string> values)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var value in values)
            {
                if (!seen.Add(value)) return true;
            }
            return false;
        }
    }
}
