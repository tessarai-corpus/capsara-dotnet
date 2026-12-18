using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Decryptor
{
    /// <summary>The members of a verified file entry that a download needs. They come from the capsa, never from the download response.</summary>
    internal sealed class VerifiedFile
    {
        /// <summary>The signed size of the encrypted blob in bytes.</summary>
        public long Size { get; set; }

        /// <summary>SHA-256 of the encrypted blob, lowercase hex.</summary>
        public string Hash { get; set; } = string.Empty;

        public string IV { get; set; } = string.Empty;

        public string AuthTag { get; set; } = string.Empty;

        public bool Compressed { get; set; }

        /// <summary>The signed size of the content before compression; set when the file is compressed.</summary>
        public long? OriginalSize { get; set; }

        public string EncryptedFilename { get; set; } = string.Empty;

        public string FilenameIV { get; set; } = string.Empty;

        public string FilenameAuthTag { get; set; } = string.Empty;
    }

    /// <summary>
    /// Verifies and decrypts a received capsa, and a downloaded file, in the fixed order every SDK
    /// uses. The order is what makes each failure produce exactly one code, the same code every
    /// SDK and the server give. Nothing is released when a step fails: not a field that decrypted
    /// before another one failed, and not the master key.
    ///
    /// The capsa is read as parsed JSON until its signatures have verified, because the rules are
    /// about what the JSON holds. Only a capsa that passed every step is turned into the typed
    /// <see cref="Capsa"/> the application sees.
    /// </summary>
    internal static class CapsaDecryptor
    {
        /// <summary>Default of the receiver's own decompression limit: 1 GiB.</summary>
        public const long DefaultMaxDecompressedSize = 1_073_741_824;

        private static readonly JsonSerializerOptions CapsaJsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            MaxDepth = StrictJson.MaxDepth * 2,
        };

        /// <summary>A capsa that passed verification: it is what its creator signed for the requested ID.</summary>
        private sealed class Verified
        {
            public Verified(JsonElement capsa, string creatorKeyFingerprint, CheckedEntry[] entries)
            {
                Capsa = capsa;
                CreatorKeyFingerprint = creatorKeyFingerprint;
                Entries = entries;
            }

            public JsonElement Capsa { get; }

            public string CreatorKeyFingerprint { get; }

            /// <summary>Every returned keychain entry, in array order, with its key material decoded.</summary>
            public CheckedEntry[] Entries { get; }
        }

        /// <summary>Turns a suite failure into the SDK's capsa error with the same code and message, with the capsa ID in details.</summary>
        internal static CapsaraCapsaException CapsaError(SuiteException error, string capsaId, string? fileId = null)
        {
            var details = new Dictionary<string, string> { ["capsaId"] = capsaId };
            if (fileId != null) details["fileId"] = fileId;
            if (error.Fingerprint != null) details["fingerprint"] = error.Fingerprint;
            if (error.Details != null)
            {
                foreach (var member in error.Details) details[member.Key] = member.Value;
            }
            return new CapsaraCapsaException(error.Message, error.Code, 0, JsonSerializer.SerializeToElement(details), null, error);
        }

        private static SuiteException Fail(string code, string detail) => new(code, detail);

        /// <summary>
        /// The code of a fault inside a capsa read as text. The nearest named object that contains
        /// the fault decides: an element of the signatures has the signature set's code, the
        /// creator signing keys have the public key code, and anywhere else it is a validation error.
        /// </summary>
        internal static string CapsaFaultCode(IReadOnlyList<object> holder)
        {
            if (holder.Count >= 2 && holder[0] is string first && first == "signatures" && holder[1] is int) return SuiteCodes.InvalidSignatureSet;
            if (holder.Count >= 1 && holder[0] is string name && name == "creatorSigningKeys") return SuiteCodes.InvalidPublicKey;
            return SuiteCodes.ValidationError;
        }

        /// <summary>
        /// Parses a capsa response from its bytes. The text must be valid UTF-8, then one JSON
        /// value; then a member name given twice or an unpaired surrogate is refused with the code
        /// of the object that holds it. A body that is not JSON at all is an unexpected response.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">The code of the JSON text fault, or INVALID_RESPONSE.</exception>
        public static JsonElement ParseCapsaBody(byte[] body, string capsaId) => Parsed(StrictJson.Read(body), capsaId);

        /// <summary>As <see cref="ParseCapsaBody"/>, for text already held as a string.</summary>
        /// <exception cref="CapsaraCapsaException">The code of the JSON text fault, or INVALID_RESPONSE.</exception>
        public static JsonElement ParseCapsaText(string text, string capsaId) => Parsed(StrictJson.Read(text), capsaId);

        private static JsonElement Parsed(StrictJsonResult read, string capsaId, bool anyValue = false)
        {
            switch (read.Outcome)
            {
                case StrictJsonOutcome.Value:
                    // A response must be an object; text given for verification is refused by the verification itself
                    if (!anyValue && read.Root.ValueKind != JsonValueKind.Object) throw CapsaraCapsaException.InvalidCapsaResponse(capsaId);
                    return read.Root;
                case StrictJsonOutcome.NotUnicode:
                    throw CapsaError(SuiteException.Shape("the text is not well-formed Unicode", ValidationMessages.NotUnicode), capsaId);
                case StrictJsonOutcome.Fault:
                    var code = CapsaFaultCode(read.FaultHolder!);
                    const string detail = "duplicate member name or unpaired surrogate";
                    throw CapsaError(
                        code == SuiteCodes.ValidationError
                            ? SuiteException.Shape(detail, read.FaultIsSurrogate ? ValidationMessages.NotUnicode : ValidationMessages.DuplicateMember)
                            : new SuiteException(code, detail),
                        capsaId);
                default:
                    throw CapsaraCapsaException.InvalidCapsaResponse(capsaId);
            }
        }

        /// <summary>
        /// Checks the list of entry digests and builds the string the creator signed, every part
        /// of which comes from the capsa.
        /// </summary>
        private static string SignedString(JsonElement capsa, string requestedId, CheckedEntry[] entries, string creatorKeyFingerprint, bool localKeychain)
        {
            SuiteException NotSigned(string detail) => Fail(SuiteCodes.SignatureVerificationFailed, detail);

            var creator = KeyBundles.StringMember(capsa, "creator") ?? throw NotSigned("creator");
            try
            {
                var computed = new List<string>();
                foreach (var entry in entries) computed.Add(CapsaDigests.EntryDigest(requestedId, creator, entry.Json));

                var hasListed = false;
                JsonElement listed = default;
                if (capsa.TryGetProperty("keychain", out var keychain) && keychain.ValueKind == JsonValueKind.Object)
                {
                    hasListed = keychain.TryGetProperty("digests", out listed);
                }

                List<string> digests;
                if (localKeychain)
                {
                    // A local capsa that holds its complete keychain: the digests are those of its
                    // entries. One that states the list is refused, so neither the stated digests
                    // nor the computed ones are silently ignored.
                    if (hasListed) throw NotSigned("a local capsa states keychain.digests");
                    digests = computed;
                }
                else
                {
                    // A capsa from the server: a list that is missing, not an array or empty is
                    // refused. The digests are never computed from the returned entries for such a
                    // capsa, even when the returned keychain happens to be complete; otherwise the
                    // server could choose which check runs by leaving the list out.
                    if (!hasListed || listed.ValueKind != JsonValueKind.Array || listed.GetArrayLength() < 1 || listed.GetArrayLength() > 100)
                    {
                        throw NotSigned("digests list");
                    }
                    digests = new List<string>();
                    foreach (var item in listed.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String || !Suite.Matches(Suite.Hex64Pattern, item.GetString())) throw NotSigned("digest format");
                        digests.Add(item.GetString()!);
                    }
                    if (CapsaShape.HasDuplicate(digests)) throw NotSigned("a digest is listed twice");
                    foreach (var digest in computed)
                    {
                        if (!digests.Contains(digest)) throw NotSigned("an entry digest is not in keychain.digests");
                    }
                }
                return CapsaDigests.CanonicalString(capsa, requestedId, creator, creatorKeyFingerprint, digests);
            }
            catch (CanonicalException ex)
            {
                throw NotSigned("a signed part cannot be built: " + ex.Message);
            }
        }

        /// <summary>Verifies the capsa. No key material is touched here.</summary>
        /// <exception cref="SuiteException">The code of the first check that fails.</exception>
        private static Verified Verify(JsonElement received, string requestedId, bool localKeychain)
        {
            // The response is the capsa that was asked for. The ID is inside the signed string, so
            // after this check and the signatures the content is the creator's for that capsa.
            if (received.ValueKind != JsonValueKind.Object || requestedId == null
                || !string.Equals(KeyBundles.StringMember(received, "id"), requestedId, StringComparison.Ordinal))
            {
                throw Fail(SuiteCodes.SignatureVerificationFailed, "the capsa is not the one requested");
            }

            // The format checks, in the server's order. Where the server would tell an old client
            // to upgrade, a receiver reports an unsupported suite; it never tries to verify or
            // decrypt such a capsa and never reports a decryption failure for it.
            switch (CapsaShape.FormatOf(received))
            {
                case CapsaFormat.Malformed:
                    throw SuiteException.Shape("version or suite is not a string", ValidationMessages.VersionType);
                case CapsaFormat.Old:
                    throw Fail(SuiteCodes.UnsupportedSuite, "old");
                case CapsaFormat.Unsupported:
                    throw Fail(SuiteCodes.UnsupportedSuite, "unsupported");
            }

            // A response that carries the whole creator bundle, the shape of an earlier revision,
            // is refused whether or not the signing keys are also present: creator keys are never
            // read from that member.
            if (received.TryGetProperty("creatorKeyBundle", out _))
            {
                throw Fail(SuiteCodes.InvalidPublicKey, "the capsa carries a creatorKeyBundle member");
            }

            // The member is present whatever its value: null, a string or any other value that is
            // not the object is refused below as invalid keys, never reported as missing ones.
            if (!received.TryGetProperty("creatorSigningKeys", out var creatorSigningKeys))
            {
                throw Fail(SuiteCodes.SignatureKeyMissing, "no creatorSigningKeys");
            }
            var creatorKeys = KeyBundles.ValidateCreatorSigningKeys(creatorSigningKeys);

            // The creator fingerprint, from the two signing keys and the stated hash of the
            // encryption keys. It is compared with the creator's own entry below and it is part of
            // the signed string, so a wrong signing key or a wrong hash fails one of the two.
            var creatorKeyFingerprint = KeyBundles.FingerprintOf(creatorKeys);

            // The signature set, then the signature encodings.
            var signatures = CapsaShape.CheckSignatureSet(received);

            // The shape pass over the capsa and every entry, then the key material pass in array order.
            var entries = CapsaShape.CheckCapsaShape(received, requireEntry: false, idMember: "id");

            // Only if the creator's entry is among the returned ones. It runs after the passes, so
            // the entry it reads has been validated.
            var creator = KeyBundles.StringMember(received, "creator");
            foreach (var entry in entries)
            {
                if (creator != null && string.Equals(entry.Party, creator, StringComparison.Ordinal)
                    && !string.Equals(entry.Fingerprint, creatorKeyFingerprint, StringComparison.Ordinal))
                {
                    throw Fail(SuiteCodes.FingerprintMismatch, "the creator entry does not carry the fingerprint computed from creatorSigningKeys");
                }
            }

            var canonical = SignedString(received, requestedId, entries, creatorKeyFingerprint, localKeychain);

            // Both signatures, always both, with the creator's two signing keys.
            if (!DualSignature.Verify(creatorKeys.MlDsa, creatorKeys.Ecdsa, SuiteBytes.Utf8(canonical), signatures.MlDsa, signatures.Ecdsa))
            {
                throw Fail(SuiteCodes.SignatureVerificationFailed, "the signatures do not verify");
            }
            return new Verified(received, creatorKeyFingerprint, entries);
        }

        /// <summary>
        /// The caller's entry. With a party ID: the entry whose party is the caller, else the first
        /// that acts for it; an entry matched by party always wins. Without one: the only entry.
        /// </summary>
        private static CheckedEntry FindCallerEntry(CheckedEntry[] entries, string? partyId)
        {
            if (!string.IsNullOrEmpty(partyId))
            {
                foreach (var entry in entries)
                {
                    if (string.Equals(entry.Party, partyId, StringComparison.Ordinal)) return entry;
                }
                foreach (var entry in entries)
                {
                    if (Array.IndexOf(entry.ActingFor, partyId) >= 0) return entry;
                }
                throw Fail(SuiteCodes.NotInKeychain, "no entry for the caller");
            }
            if (entries.Length == 0) throw Fail(SuiteCodes.NotInKeychain, "the keychain has no entries");
            if (entries.Length != 1) throw Fail(SuiteCodes.PrivateKeyNotAvailable, "several entries and no caller party ID");
            return entries[0];
        }

        /// <summary>
        /// Opens one keychain entry with a key: decapsulate, derive the wrap key and unwrap the
        /// master key. The binding is built from the entry's own party and fingerprint, not from
        /// the caller's ID.
        /// </summary>
        /// <exception cref="SuiteException">NO_ENCRYPTED_KEY, INVALID_KEM_CIPHERTEXT or KEY_DECRYPTION_FAILED.</exception>
        internal static byte[] UnwrapEntry(string capsaId, string party, string fingerprint, byte[] iv, byte[]? encryptedKey, byte[]? kemCiphertext, LoadedPrivateKeyBundle bundle)
        {
            if (encryptedKey == null || kemCiphertext == null) throw Fail(SuiteCodes.NoEncryptedKey, "the entry has no key");
            // The ephemeral point is validated before any secret is used
            var sharedSecret = KeyWrap.Decapsulate(bundle, kemCiphertext);
            byte[]? wrapKey = null;
            try
            {
                var binding = KeyWrap.Binding(capsaId, party, fingerprint);
                wrapKey = KeyWrap.DeriveWrapKey(sharedSecret, binding);
                // A tag failure has many causes that cannot be told apart, and they are not
                return KeyWrap.Unwrap(wrapKey, iv, binding, encryptedKey)
                    ?? throw Fail(SuiteCodes.KeyDecryptionFailed, "the wrapped key does not open");
            }
            catch (ArgumentException)
            {
                throw Fail(SuiteCodes.KeyDecryptionFailed, "the binding cannot be built");
            }
            finally
            {
                SecureMemory.Clear(sharedSecret);
                SecureMemory.Clear(wrapKey);
            }
        }

        /// <summary>One field under the master key: AES-256-GCM, a 12-byte IV, a 16-byte tag, no associated data.</summary>
        private static byte[]? OpenField(IAesGcmProvider aes, byte[] masterKey, string? data, string? iv, string? tag)
        {
            var dataBytes = SuiteBytes.TryB64uAtLeast(data, 1);
            var ivBytes = SuiteBytes.TryB64u(iv, Suite.IvLength);
            var tagBytes = SuiteBytes.TryB64u(tag, Suite.TagLength);
            if (dataBytes == null || ivBytes == null || tagBytes == null) return null;
            try
            {
                return aes.Decrypt(dataBytes, masterKey, ivBytes, tagBytes);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        private sealed class DecryptedContent
        {
            public string? Subject { get; set; }

            public string? Body { get; set; }

            public string? StructuredText { get; set; }

            public Dictionary<string, object>? Structured { get; set; }
        }

        /// <summary>
        /// Decrypts every text field that is present and every file's name before anything is
        /// returned, so that one bad tag yields nothing. Decrypted text is UTF-8 and is decoded
        /// strictly: bytes that are not valid UTF-8 are refused, never replaced, and a leading
        /// byte order mark is content. Structured data must then be a JSON object.
        /// </summary>
        private static DecryptedContent DecryptContent(JsonElement capsa, byte[] masterKey)
        {
            SuiteException Closed() => Fail(SuiteCodes.ContentDecryptionFailed, "a field does not open under the master key");
            SuiteException NotText() => Fail(SuiteCodes.ContentDecryptionFailed, "decrypted text is not valid UTF-8");

            using var aes = AesGcmProviderFactory.Create();
            var texts = new string?[3];
            for (var i = 0; i < CapsaShape.TextFields.Length; i++)
            {
                var names = CapsaShape.TextFields[i];
                // A missing member and the empty string are both absent
                var data = KeyBundles.StringMember(capsa, names[1]);
                if (string.IsNullOrEmpty(data)) continue;
                var plain = OpenField(aes, masterKey, data, KeyBundles.StringMember(capsa, names[2]), KeyBundles.StringMember(capsa, names[3]))
                    ?? throw Closed();
                texts[i] = SuiteBytes.TryDecodeUtf8(plain) ?? throw NotText();
            }

            if (capsa.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
            {
                foreach (var file in files.EnumerateArray())
                {
                    var plain = OpenField(
                        aes,
                        masterKey,
                        KeyBundles.StringMember(file, "encryptedFilename"),
                        KeyBundles.StringMember(file, "filenameIV"),
                        KeyBundles.StringMember(file, "filenameAuthTag")) ?? throw Closed();
                    if (SuiteBytes.TryDecodeUtf8(plain) == null) throw NotText();
                }
            }

            var content = new DecryptedContent { Subject = texts[1], Body = texts[2], StructuredText = texts[0] };
            if (texts[0] != null)
            {
                // Structured data is exactly one JSON object, read by the SDK's strict rules (well-formed
                // UTF-8, depth 64, no member named twice, no unpaired surrogate, numbers that fit a
                // binary64). Any other JSON value, and text that is not JSON, is a malformed capsa,
                // in every SDK alike. The whole parse, binding included, is done here, so that no
                // failure can come after the content has been decrypted.
                var read = StrictJson.Read(texts[0]!);
                if (read.Outcome != StrictJsonOutcome.Value)
                {
                    throw Fail(SuiteCodes.ContentDecryptionFailed, "structured data is not valid JSON");
                }
                if (read.Root.ValueKind != JsonValueKind.Object)
                {
                    throw Fail(SuiteCodes.ContentDecryptionFailed, "structured data is not a JSON object");
                }
                try
                {
                    content.Structured = read.Root.Deserialize<Dictionary<string, object>>();
                }
                catch (JsonException)
                {
                    throw Fail(SuiteCodes.ContentDecryptionFailed, "structured data is not valid JSON");
                }
            }
            return content;
        }

        /// <summary>Opens a verified capsa: the caller's entry, the master key, the key commitment and the content.</summary>
        private static byte[] Open(Verified verified, string requestedId, PrivateKeyRing ring, string? partyId, out DecryptedContent content)
        {
            // The caller's entry. Everything after this uses the entry that was found.
            var entry = FindCallerEntry(verified.Entries, partyId);
            if (!entry.HasKey) throw Fail(SuiteCodes.NoEncryptedKey, "the entry has no key");

            // The current bundle, then earlier ones in the order they were added
            var bundle = ring.FindByFingerprint(entry.Fingerprint)
                ?? throw new SuiteException(SuiteCodes.PrivateKeyNotAvailable, "no configured bundle has the entry fingerprint") { Fingerprint = entry.Fingerprint };

            var masterKey = UnwrapEntry(requestedId, entry.Party, entry.Fingerprint, entry.Iv, entry.EncryptedKey, entry.KemCiphertext, bundle);
            try
            {
                // No content is decrypted with a key that is not the committed one
                if (!KeyWrap.KeyCommitmentMatches(masterKey, requestedId, KeyBundles.StringMember(verified.Capsa, "keyCommitment")))
                {
                    throw Fail(SuiteCodes.KeyDecryptionFailed, "the master key is not the committed one");
                }
                content = DecryptContent(verified.Capsa, masterKey);
                return masterKey;
            }
            catch
            {
                // Nothing is released on failure, the master key included
                SecureMemory.Clear(masterKey);
                throw;
            }
        }

        /// <summary>The typed capsa and the result the application sees, from a capsa that passed every step.</summary>
        private static DecryptedCapsa Finish(JsonElement received, string requestedId, string creatorKeyFingerprint, byte[] masterKey, DecryptedContent content)
        {
            Capsa? capsa;
            try
            {
                capsa = received.Deserialize<Capsa>(CapsaJsonOptions);
            }
            catch (JsonException ex)
            {
                SecureMemory.Clear(masterKey);
                throw CapsaraCapsaException.InvalidCapsaResponse(requestedId, ex);
            }
            if (capsa == null)
            {
                SecureMemory.Clear(masterKey);
                throw CapsaraCapsaException.InvalidCapsaResponse(requestedId);
            }

            // The signed total: the sum of the file sizes. The capsa's own total is not signed and is not used.
            long totalSize = 0;
            foreach (var file in capsa.Files) totalSize += file.Size;

            var decrypted = new DecryptedCapsa
            {
                Id = capsa.Id,
                Creator = capsa.Creator,
                CreatorKeyFingerprint = creatorKeyFingerprint,
                Verification = new CapsaVerification(capsa.Id, capsa.Suite, capsa.Creator, creatorKeyFingerprint),
                Version = capsa.Version,
                Suite = capsa.Suite,
                CreatedAt = capsa.CreatedAt,
                UpdatedAt = capsa.UpdatedAt,
                Status = capsa.Status,
                Subject = content.Subject,
                Body = content.Body,
                Structured = content.Structured,
                Files = capsa.Files,
                AccessControl = capsa.AccessControl,
                Keychain = capsa.Keychain,
                Signatures = capsa.Signatures,
                Metadata = capsa.Metadata,
                Stats = new CapsaStats(totalSize, capsa.Files.Length, null),
                EncryptedCapsa = capsa,
            };
            decrypted.SetMasterKey(masterKey);
            return decrypted;
        }

        /// <summary>
        /// Verify, then decrypt, a capsa received from the server, with the bundles of a key ring.
        /// The requested ID is the ID the caller asked for: there is no form that accepts whatever
        /// ID the capsa states. Signature verification is never skipped.
        /// </summary>
        /// <param name="received">The capsa as parsed by <see cref="ParseCapsaBody"/>.</param>
        /// <param name="requestedId">The capsa ID that was asked for.</param>
        /// <param name="privateKeys">The caller's current and previous private key bundles.</param>
        /// <param name="partyId">The caller's party ID; without it the keychain must hold exactly one entry.</param>
        /// <exception cref="CapsaraCapsaException">The code of the first step that fails, with the capsa ID in details.</exception>
        public static DecryptedCapsa Decrypt(JsonElement received, string requestedId, PrivateKeyRing privateKeys, string? partyId)
        {
            return Decrypt(received, requestedId, privateKeys, partyId, localKeychain: false);
        }

        /// <summary>
        /// As <see cref="Decrypt(JsonElement, string, PrivateKeyRing, string?)"/>, with the keychain
        /// rule stated by the caller. A local capsa is one the caller states holds its complete
        /// keychain, such as one just built: its entry digests are computed from its entries and it
        /// must not state a digest list. The rule is never inferred from what the capsa leaves out,
        /// and no public path states it.
        /// </summary>
        internal static DecryptedCapsa Decrypt(JsonElement received, string requestedId, PrivateKeyRing privateKeys, string? partyId, bool localKeychain)
        {
            if (privateKeys == null) throw new ArgumentNullException(nameof(privateKeys));
            try
            {
                var verified = Verify(received, requestedId, localKeychain);
                // The members no signature covers must also be what the server writes
                RawCapsaShape.CheckMembers(received, requestedId);
                var masterKey = Open(verified, requestedId, privateKeys, partyId, out var content);
                return Finish(received, requestedId, verified.CreatorKeyFingerprint, masterKey, content);
            }
            catch (SuiteException ex)
            {
                throw CapsaError(ex, requestedId ?? string.Empty);
            }
        }

        /// <summary>
        /// The form that takes private key bundle texts with the capsa. Every supplied bundle is
        /// validated after both signatures verify and before the caller's entry is looked up, so a
        /// bad capsa is always reported before a bad private bundle.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">As <see cref="Decrypt(JsonElement, string, PrivateKeyRing, string?)"/>, and INVALID_PRIVATE_KEY.</exception>
        internal static DecryptedCapsa Decrypt(JsonElement received, string requestedId, IReadOnlyList<string> privateKeyBundles, string? partyId, bool localKeychain)
        {
            var ring = new PrivateKeyRing();
            try
            {
                var verified = Verify(received, requestedId, localKeychain);
                // The members no signature covers must also be what the server writes
                RawCapsaShape.CheckMembers(received, requestedId);
                for (var i = 0; i < privateKeyBundles.Count; i++)
                {
                    var loaded = KeyBundles.LoadPrivateBundle(privateKeyBundles[i]);
                    loaded.Dispose();
                    if (i == 0) ring.SetCurrent(privateKeyBundles[i]);
                    else ring.AddPrevious(privateKeyBundles[i]);
                }
                var masterKey = Open(verified, requestedId, ring, partyId, out var content);
                return Finish(received, requestedId, verified.CreatorKeyFingerprint, masterKey, content);
            }
            catch (SuiteException ex)
            {
                throw CapsaError(ex, requestedId ?? string.Empty);
            }
            finally
            {
                ring.Clear();
            }
        }

        /// <summary>
        /// Verifies a capsa without decrypting it and returns the fingerprint of the creator key
        /// bundle the signatures were verified against.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">The code of the first check that fails.</exception>
        internal static string VerifyCreatorSignature(JsonElement received, string requestedId, bool localKeychain = false)
        {
            try
            {
                return Verify(received, requestedId, localKeychain).CreatorKeyFingerprint;
            }
            catch (SuiteException ex)
            {
                throw CapsaError(ex, requestedId ?? string.Empty);
            }
        }

        /// <summary>Message of the VALIDATION_ERROR for an expected creator fingerprint that is not one.</summary>
        internal const string InvalidExpectedCreatorKeyMessage =
            "Invalid expected creator key: expected a fingerprint of 64 lowercase hex characters or a public key bundle.";

        /// <summary>
        /// Verifies a capsa a caller holds as its JSON text, without decrypting it. The text is read
        /// as strictly as a capsa from the server.
        /// </summary>
        /// <exception cref="CapsaraException">VALIDATION_ERROR for a capsa ID or an expected fingerprint that is not one.</exception>
        /// <exception cref="CapsaraCapsaException">The code of the first check that fails; INVALID_RESPONSE for text that is not JSON.</exception>
        internal static CapsaVerification VerifyCapsaJson(string capsaJson, string capsaId, ExpectedCreatorKey? expected)
        {
            var expectedFingerprint = ExpectedFingerprint(capsaId, expected);
            JsonElement parsed;
            try
            {
                if (capsaJson == null) throw NotJsonText(capsaId);
                parsed = Parsed(StrictJson.Read(capsaJson), capsaId, anyValue: true);
            }
            catch (CapsaraCapsaException ex) when (ex.Code == CapsaraException.InvalidResponseCode)
            {
                throw NotJsonText(capsaId);
            }
            return VerifyParsed(parsed, capsaId, expectedFingerprint);
        }

        /// <summary>
        /// Refuses a capsa of another version or suite with the code verification gives it, without
        /// verifying anything else.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">UNSUPPORTED_SUITE, or VALIDATION_ERROR for a version or suite that is not text.</exception>
        internal static void CheckFormat(JsonElement received, string capsaId)
        {
            if (received.ValueKind != JsonValueKind.Object) return;
            switch (CapsaShape.FormatOf(received))
            {
                case CapsaFormat.Malformed:
                    throw CapsaError(SuiteException.Shape("version or suite is not a string", ValidationMessages.VersionType), capsaId);
                case CapsaFormat.Old:
                    throw CapsaError(Fail(SuiteCodes.UnsupportedSuite, "old"), capsaId);
                case CapsaFormat.Unsupported:
                    throw CapsaError(Fail(SuiteCodes.UnsupportedSuite, "unsupported"), capsaId);
            }
        }

        /// <summary>Message of the INVALID_RESPONSE for capsa text that is not JSON; the same text in every SDK.</summary>
        internal const string CapsaTextNotJsonMessage = "The capsa text is not one well-formed JSON value.";

        private static CapsaraCapsaException NotJsonText(string capsaId)
        {
            var details = new Dictionary<string, string> { ["capsaId"] = capsaId };
            return new CapsaraCapsaException(CapsaTextNotJsonMessage, CapsaraException.InvalidResponseCode, 0, JsonSerializer.SerializeToElement(details), null, null);
        }

        /// <summary>The two arguments of a verification, checked before the capsa is read.</summary>
        private static string? ExpectedFingerprint(string capsaId, ExpectedCreatorKey? expected)
        {
            CapsaIds.RequireCapsaId(capsaId);
            if (expected == null) return null;
            if (expected.PublicKeyBundle != null)
            {
                try
                {
                    return KeyBundles.FingerprintOf(KeyBundles.ValidatePublicBundle(expected.PublicKeyBundle));
                }
                catch (SuiteException ex)
                {
                    throw CapsaError(ex, capsaId);
                }
            }
            if (!Suite.Matches(Suite.Hex64Pattern, expected.Fingerprint))
            {
                throw CapsaraException.ValidationError(InvalidExpectedCreatorKeyMessage);
            }
            return expected.Fingerprint;
        }

        private static CapsaVerification VerifyParsed(JsonElement received, string capsaId, string? expectedFingerprint)
        {
            try
            {
                var verified = Verify(received, capsaId, localKeychain: false);
                if (expectedFingerprint != null && expectedFingerprint != verified.CreatorKeyFingerprint)
                {
                    throw new SuiteException(SuiteCodes.FingerprintMismatch, "the creator key is not the expected one")
                    {
                        Details = new Dictionary<string, string>
                        {
                            ["reason"] = "CREATOR_KEY_NOT_EXPECTED",
                            ["expected"] = expectedFingerprint,
                            ["actual"] = verified.CreatorKeyFingerprint,
                        },
                    };
                }
                return new CapsaVerification(
                    capsaId,
                    KeyBundles.StringMember(verified.Capsa, "suite") ?? string.Empty,
                    KeyBundles.StringMember(verified.Capsa, "creator") ?? string.Empty,
                    verified.CreatorKeyFingerprint);
            }
            catch (SuiteException ex)
            {
                throw CapsaError(ex, capsaId);
            }
        }

        /// <summary>
        /// Checks and decrypts the complete downloaded bytes of one file. The whole blob is hashed
        /// and matched against the signed hash before a byte is decrypted: the tag alone only
        /// proves the blob was made by someone who holds the master key, and every keychain member
        /// does. A compressed file is then decompressed to exactly its signed original size, which
        /// must not be above the receiver's own maximum. Nothing is returned unless every step passes.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH when the bytes are not the signed ones; DOWNLOAD_FAILED when the file does not open or does not decompress to its signed size.</exception>
        public static byte[] DecryptFileBlob(byte[] masterKey, VerifiedFile file, byte[] blob, string capsaId, string fileId, long maxDecompressedSize)
        {
            CapsaraCapsaException Failure(string code, string detail) => CapsaError(new SuiteException(code, detail), capsaId, fileId);

            // A blob of another length cannot be the signed one, so it is refused before it is hashed
            if (blob.LongLength != file.Size) throw Failure(SuiteCodes.FileHashMismatch, "the blob does not have the signed size");
            if (!string.Equals(HashProvider.ComputeHash(blob), file.Hash, StringComparison.Ordinal))
            {
                throw Failure(SuiteCodes.FileHashMismatch, "the blob is not the signed one");
            }

            var iv = SuiteBytes.TryB64u(file.IV, Suite.IvLength);
            var tag = SuiteBytes.TryB64u(file.AuthTag, Suite.TagLength);
            byte[]? plain = null;
            if (iv != null && tag != null)
            {
                using var aes = AesGcmProviderFactory.Create();
                try
                {
                    plain = aes.Decrypt(blob, masterKey, iv, tag);
                }
                catch (CryptographicException)
                {
                    plain = null;
                }
            }
            if (plain == null) throw Failure(SuiteCodes.DownloadFailed, "the file does not open under the master key");
            if (!file.Compressed) return plain;

            var originalSize = file.OriginalSize;
            if (originalSize == null || originalSize.Value < 1)
            {
                throw Failure(SuiteCodes.DownloadFailed, "a compressed file has no signed originalSize");
            }
            // The receiver's own maximum is checked against the signed size before anything is
            // decompressed: the signature proves who made the capsa, not that the creator is harmless
            if (originalSize.Value > maxDecompressedSize)
            {
                throw Failure(SuiteCodes.DownloadFailed, "the signed originalSize is above the maximum decompressed size");
            }
            var content = CompressionProvider.DecompressExact(plain, originalSize.Value);
            if (content == null) throw Failure(SuiteCodes.DownloadFailed, "the decompressed output is not the signed originalSize");
            return content;
        }

        /// <summary>Decrypts a file name with the master key. The name is UTF-8 and is decoded strictly.</summary>
        /// <exception cref="InvalidOperationException">The name does not open or is not valid UTF-8.</exception>
        public static string DecryptFilename(string encryptedFilename, byte[] masterKey, string iv, string authTag)
        {
            using var aes = AesGcmProviderFactory.Create();
            var plain = OpenField(aes, masterKey, encryptedFilename, iv, authTag)
                ?? throw new InvalidOperationException("Failed to decrypt filename: authentication failed or corrupted ciphertext");
            return SuiteBytes.TryDecodeUtf8(plain)
                ?? throw new InvalidOperationException("Failed to decrypt filename: the name is not valid UTF-8");
        }
    }
}
