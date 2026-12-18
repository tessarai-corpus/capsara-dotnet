using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>A part of the signed string cannot be built, or does not have its format.</summary>
    internal sealed class CanonicalException : Exception
    {
        public CanonicalException(string what)
            : base(what)
        {
        }
    }

    /// <summary>
    /// The digests a capsa's signatures cover and the canonical string that carries them. No
    /// value of variable length or count enters the string directly: each file, each text field,
    /// the related capsas and each keychain entry is first reduced to one SHA-256 digest over a
    /// length-prefixed encoding, and the string carries only those digests, each under a label.
    /// The same code builds the string for a capsa about to be uploaded and for one received.
    /// </summary>
    internal static class CapsaDigests
    {
        private static ISuiteBackend Backend => SuiteBackend.Instance;

        private static T Need<T>(T? value, string what)
            where T : class
        {
            return value ?? throw new CanonicalException(what);
        }

        /// <summary>UTF-8 bytes of a string that enters a digest; a string that is not well-formed Unicode is never encoded.</summary>
        private static byte[] Text(string value, string what)
        {
            try
            {
                return SuiteBytes.Utf8(value);
            }
            catch (ArgumentException)
            {
                throw new CanonicalException(what);
            }
        }

        private static byte[] LpText(string value, string what) => Lp(Text(value, what), what);

        private static byte[] Lp(byte[] bytes, string what)
        {
            if (bytes.Length > 0xffff) throw new CanonicalException(what);
            return SuiteBytes.Lp16(bytes);
        }

        /// <summary>A list of strings in the order-independent encoding of the entry digest.</summary>
        private static byte[] ListOf(JsonElement entry, string member)
        {
            if (!entry.TryGetProperty(member, out var array)) return SuiteBytes.List(Array.Empty<string>());
            if (array.ValueKind != JsonValueKind.Array) throw new CanonicalException("entry " + member);
            var items = new List<string>();
            foreach (var item in array.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) throw new CanonicalException("entry " + member);
                items.Add(item.GetString()!);
            }
            if (items.Count > 0xffff) throw new CanonicalException("entry " + member);
            try
            {
                return SuiteBytes.List(items);
            }
            catch (ArgumentException)
            {
                throw new CanonicalException("entry " + member);
            }
        }

        /// <summary>
        /// The digest of one keychain entry. It commits to everything about the entry its creator
        /// decides: the suite, the capsa, the creator, the entry's party, the bundle it was wrapped
        /// to, its salt, the exact KEM ciphertext, its permissions and whom it acts for. The lists
        /// are sorted, so their order in the JSON is free. An entry without a key hashes the empty
        /// byte string in place of a KEM ciphertext, and an absent actingFor is the empty list.
        /// The random salt keeps the digest from being tested against a guess.
        /// </summary>
        /// <exception cref="CanonicalException">A member is missing or malformed.</exception>
        public static string EntryDigest(string capsaId, string creatorPartyId, JsonElement entry)
        {
            if (entry.ValueKind != JsonValueKind.Object) throw new CanonicalException("entry is not an object");
            var party = Need(KeyBundles.StringMember(entry, "party"), "entry party");
            var fingerprintText = KeyBundles.StringMember(entry, "fingerprint");
            var fingerprint = Suite.Matches(Suite.Hex64Pattern, fingerprintText) ? SuiteBytes.TryUnhex(fingerprintText) : null;
            var salt = Need(SuiteBytes.TryB64u(KeyBundles.StringMember(entry, "salt"), Suite.SaltLength), "entry salt");
            var kemCiphertextText = Need(KeyBundles.StringMember(entry, "kemCiphertext"), "entry kemCiphertext");
            var kemCiphertext = kemCiphertextText.Length == 0
                ? Array.Empty<byte>()
                : Need(SuiteBytes.TryB64u(kemCiphertextText, Suite.KemCiphertextLength), "entry kemCiphertext");
            return SuiteBytes.Hex(Backend.Sha256(SuiteBytes.Concat(
                LpText(Suite.Id, "suite"),
                LpText(capsaId, "capsa ID"),
                LpText(creatorPartyId, "creator party ID"),
                LpText(party, "entry party"),
                SuiteBytes.Lp16(Need(fingerprint, "entry fingerprint")),
                SuiteBytes.Lp16(salt),
                SuiteBytes.Lp16(Backend.Sha256(kemCiphertext)),
                ListOf(entry, "permissions"),
                ListOf(entry, "actingFor"))));
        }

        /// <summary>A size that enters a digest: a whole number from 0 to 2^53 - 1.</summary>
        private static long SizeOf(JsonElement file, string member, bool optional)
        {
            if (!file.TryGetProperty(member, out var value))
            {
                if (optional) return 0;
                throw new CanonicalException(member);
            }
            if (!SuiteNumbers.TryReadSize(value, out var size)) throw new CanonicalException(member);
            return size;
        }

        private static string OptionalString(JsonElement file, string member)
        {
            if (!file.TryGetProperty(member, out var value)) return string.Empty;
            if (value.ValueKind != JsonValueKind.String) throw new CanonicalException(member);
            return value.GetString()!;
        }

        /// <summary>
        /// The digest of one file. It covers the blob that is downloaded (through its hash and its
        /// tag), both IVs, the encrypted filename with its tag, the size, and the plaintext fields
        /// that decide how the content is handled. Absent and default values encode the same, so a
        /// default may be added or dropped without breaking the signature.
        /// </summary>
        /// <exception cref="CanonicalException">A member is missing or malformed.</exception>
        public static string FileDigest(JsonElement file)
        {
            if (file.ValueKind != JsonValueKind.Object) throw new CanonicalException("file entry is not an object");
            var fileId = Need(KeyBundles.StringMember(file, "fileId"), "fileId");
            var mimetype = Need(KeyBundles.StringMember(file, "mimetype"), "mimetype");
            var compressed = false;
            if (file.TryGetProperty("compressed", out var compressedMember))
            {
                if (compressedMember.ValueKind != JsonValueKind.True && compressedMember.ValueKind != JsonValueKind.False)
                {
                    throw new CanonicalException("compressed");
                }
                compressed = compressedMember.ValueKind == JsonValueKind.True;
            }
            var hash = KeyBundles.StringMember(file, "hash");
            if (!Suite.Matches(Suite.Hex64Pattern, hash)) throw new CanonicalException("file hash");
            var filename = Need(SuiteBytes.TryB64uAtLeast(KeyBundles.StringMember(file, "encryptedFilename"), 1), "encryptedFilename");
            var filenameTag = Need(SuiteBytes.TryB64u(KeyBundles.StringMember(file, "filenameAuthTag"), Suite.TagLength), "filenameAuthTag");
            return SuiteBytes.Hex(Backend.Sha256(SuiteBytes.Concat(
                LpText(fileId, "fileId"),
                SuiteBytes.Lp16(SuiteBytes.TryUnhex(hash)!),
                SuiteBytes.Lp16(Need(SuiteBytes.TryB64u(KeyBundles.StringMember(file, "iv"), Suite.IvLength), "file iv")),
                SuiteBytes.Lp16(Need(SuiteBytes.TryB64u(KeyBundles.StringMember(file, "filenameIV"), Suite.IvLength), "filenameIV")),
                // The filename tag has a fixed length, so the two need no prefix between them
                SuiteBytes.Lp16(Backend.Sha256(SuiteBytes.Concat(filename, filenameTag))),
                SuiteBytes.Lp16(Need(SuiteBytes.TryB64u(KeyBundles.StringMember(file, "authTag"), Suite.TagLength), "authTag")),
                SuiteBytes.U64(SizeOf(file, "size", optional: false)),
                LpText(mimetype, "mimetype"),
                SuiteBytes.U8(compressed ? 1 : 0),
                LpText(OptionalString(file, "compressionAlgorithm"), "compressionAlgorithm"),
                SuiteBytes.U64(SizeOf(file, "originalSize", optional: true)),
                LpText(OptionalString(file, "transform"), "transform"))));
        }

        /// <summary>
        /// The digest of one text field: its name, its IV and a hash of its ciphertext with its
        /// tag. The ciphertext can be longer than a two-byte length can frame, so it is hashed
        /// first. The name is inside the digest, so a digest cannot be moved between fields.
        /// </summary>
        /// <exception cref="CanonicalException">A value is missing or malformed.</exception>
        public static string TextDigest(string field, string? iv, string? ciphertext, string? tag)
        {
            var data = Need(SuiteBytes.TryB64uAtLeast(ciphertext, 1), field + " ciphertext");
            var tagBytes = Need(SuiteBytes.TryB64u(tag, Suite.TagLength), field + " tag");
            var ivBytes = Need(SuiteBytes.TryB64u(iv, Suite.IvLength), field + " IV");
            return SuiteBytes.Hex(Backend.Sha256(SuiteBytes.Concat(
                LpText(field, "field name"),
                SuiteBytes.Lp16(ivBytes),
                SuiteBytes.Lp16(Backend.Sha256(SuiteBytes.Concat(data, tagBytes))))));
        }

        /// <summary>The digest of the related capsas, in array order: this list is the creator's and is not sorted.</summary>
        /// <exception cref="CanonicalException">An item is not a string.</exception>
        public static string RelatedDigest(JsonElement items)
        {
            if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > 0xffff) throw new CanonicalException("relatedPackages");
            var parts = new List<byte[]> { SuiteBytes.U16(items.GetArrayLength()) };
            foreach (var item in items.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) throw new CanonicalException("relatedPackages item");
                parts.Add(LpText(item.GetString()!, "relatedPackages item"));
            }
            return SuiteBytes.Hex(Backend.Sha256(SuiteBytes.Concat(parts.ToArray())));
        }

        /// <summary>A text member that is present: a missing member and the empty string are both absent.</summary>
        private static string? PresentText(JsonElement capsa, string name)
        {
            if (!capsa.TryGetProperty(name, out var value)) return null;
            if (value.ValueKind != JsonValueKind.String) throw new CanonicalException(name + " is not a string");
            var text = value.GetString()!;
            return text.Length == 0 ? null : text;
        }

        /// <summary>
        /// The digest of one text field of a capsa, or null when the field is absent. A field is
        /// present with its IV and its tag, or absent without them; any other combination cannot
        /// be signed or verified.
        /// </summary>
        private static string? TextDigestOf(JsonElement capsa, string[] names)
        {
            var ciphertext = PresentText(capsa, names[1]);
            var iv = PresentText(capsa, names[2]);
            var tag = PresentText(capsa, names[3]);
            if (ciphertext == null)
            {
                if (iv != null || tag != null) throw new CanonicalException(names[0] + ": an IV or a tag without the field");
                return null;
            }
            if (iv == null || tag == null) throw new CanonicalException(names[0] + ": present without its IV or its tag");
            return TextDigest(names[0], iv, ciphertext, tag);
        }

        /// <summary>
        /// The canonical string of a capsa in upload or response shape: the capsa ID, the format
        /// version, the total size, the suite, the creator, the creator's bundle fingerprint, then
        /// the key commitment, one digest per file, one per text field that is present, one for the
        /// related capsas when there are any, and one per keychain entry, each under its label and
        /// all joined with a vertical bar. The total size is always the checked sum of the file
        /// sizes; a totalSize member is never read. Files and entries keep their order.
        /// </summary>
        /// <param name="capsa">The capsa as parsed JSON.</param>
        /// <param name="capsaId">The capsa ID.</param>
        /// <param name="creatorPartyId">The creator's party ID.</param>
        /// <param name="creatorFingerprint">The creator's bundle fingerprint.</param>
        /// <param name="entryDigests">The entry digests in keychain order, without their label.</param>
        /// <exception cref="CanonicalException">A part cannot be built or does not have its format.</exception>
        public static string CanonicalString(
            JsonElement capsa,
            string capsaId,
            string creatorPartyId,
            string creatorFingerprint,
            IReadOnlyList<string> entryDigests)
        {
            if (capsa.ValueKind != JsonValueKind.Object) throw new CanonicalException("capsa is not an object");
            if (!Suite.Matches(Suite.CapsaIdPattern, capsaId)) throw new CanonicalException("capsa ID");
            if (!Suite.Matches(Suite.PartyIdPattern, creatorPartyId)) throw new CanonicalException("creator party ID");
            if (!Suite.Matches(Suite.Hex64Pattern, creatorFingerprint)) throw new CanonicalException("creator fingerprint");
            var commitment = KeyBundles.StringMember(capsa, "keyCommitment");
            if (!Suite.Matches(Suite.Hex64Pattern, commitment)) throw new CanonicalException("keyCommitment");

            long totalSize = 0;
            var fileParts = new List<string>();
            if (capsa.TryGetProperty("files", out var files) && files.ValueKind != JsonValueKind.Null)
            {
                if (files.ValueKind != JsonValueKind.Array) throw new CanonicalException("files");
                foreach (var file in files.EnumerateArray())
                {
                    fileParts.Add("file:" + FileDigest(file));
                    totalSize += SizeOf(file, "size", optional: false);
                    if (totalSize > Suite.MaxSize) throw new CanonicalException("total size");
                }
            }

            var parts = new List<string>
            {
                capsaId,
                Suite.CapsaVersion,
                totalSize.ToString(CultureInfo.InvariantCulture),
                Suite.Id,
                creatorPartyId,
                creatorFingerprint,
                "mk:" + commitment,
            };
            parts.AddRange(fileParts);

            foreach (var names in CapsaShape.TextFields)
            {
                var digest = TextDigestOf(capsa, names);
                if (digest != null) parts.Add(names[0] + ":" + digest);
            }

            if (capsa.TryGetProperty("metadata", out var metadata))
            {
                if (metadata.ValueKind != JsonValueKind.Object) throw new CanonicalException("metadata");
                if (metadata.TryGetProperty("relatedPackages", out var related))
                {
                    if (related.ValueKind != JsonValueKind.Array) throw new CanonicalException("relatedPackages");
                    if (related.GetArrayLength() > 0) parts.Add("related:" + RelatedDigest(related));
                }
            }

            if (entryDigests.Count < 1) throw new CanonicalException("no keychain entry digests");
            foreach (var digest in entryDigests)
            {
                if (!Suite.Matches(Suite.Hex64Pattern, digest)) throw new CanonicalException("entry digest");
                parts.Add("key:" + digest);
            }

            foreach (var part in parts)
            {
                if (part.IndexOf('|') >= 0) throw new CanonicalException("a part contains the separator");
            }
            return string.Join("|", parts);
        }

        /// <summary>
        /// Every IV of a capsa: each file's IV and filename IV, the three text IVs and each
        /// keychain entry's IV. A builder refuses a capsa in which two are equal.
        /// </summary>
        public static List<string> AllIvs(JsonElement capsa)
        {
            var ivs = new List<string>();
            void Add(JsonElement holder, string member)
            {
                var iv = KeyBundles.StringMember(holder, member);
                if (!string.IsNullOrEmpty(iv)) ivs.Add(iv!);
            }

            if (capsa.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
            {
                foreach (var file in files.EnumerateArray())
                {
                    Add(file, "iv");
                    Add(file, "filenameIV");
                }
            }
            Add(capsa, "structuredIV");
            Add(capsa, "subjectIV");
            Add(capsa, "bodyIV");
            if (capsa.TryGetProperty("keychain", out var keychain) && keychain.ValueKind == JsonValueKind.Object
                && keychain.TryGetProperty("keys", out var keys) && keys.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in keys.EnumerateArray()) Add(entry, "iv");
            }
            return ivs;
        }
    }
}
