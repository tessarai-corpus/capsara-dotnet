// Digest, canonical string and capsa vectors: entry-digest.json, file-digest.json, text-digest.json,
// canonical-string.json and capsa.json.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        // ---- entry-digest.json, file-digest.json, text-digest.json ----

        [Fact]
        public void Entry_digest_vectors_give_the_listed_digest()
        {
            // The entry is digested as given, with no capsa validation around it, as the vector
            // README asks (some entries would be refused in a real capsa). The SDK exposes only the
            // digest, not digestInputHex or the hash of the KEM ciphertext; both are covered through
            // the digest, which depends on them.
            RunVectors("entry-digest.json", "entry-digest", vector =>
            {
                var digest = Step("EntryDigest", () => CapsaDigests.EntryDigest(
                    Str(vector, "capsaId"),
                    Str(vector, "creatorPartyId"),
                    Member(vector, "entry")));
                Same("entryDigest", digest, Str(vector, "entryDigest"));
            });
        }

        [Fact]
        public void File_digest_vectors_give_the_listed_digest_and_match_their_blobs()
        {
            // The hash of the file name and the digest input are not exposed by the SDK; they are
            // covered through the digest, which depends on both.
            RunVectors("file-digest.json", "file-digest", vector =>
            {
                var file = Member(vector, "file");
                var digest = Step("FileDigest", () => CapsaDigests.FileDigest(file));
                Same("fileDigest", digest, Str(vector, "fileDigest"));

                // The vectors that carry the stored bytes: hash is their SHA-256 and size their length.
                var blobPath = OptStr(vector, "blob");
                if (blobPath != null)
                {
                    var blob = ReadBlob(blobPath);
                    var blobHash = HashProvider.ComputeHash(blob);
                    Same("blobSha256Hex", blobHash, Str(vector, "blobSha256Hex"));
                    Same("file.hash vs the blob", Str(file, "hash"), blobHash);
                    Same("file.size vs the blob length", Member(file, "size").GetInt64(), (long)blob.Length);
                }
            });
        }

        [Fact]
        public void Text_digest_vectors_give_the_listed_digest_and_part()
        {
            // innerSha256Hex and digestInputHex are not exposed by the SDK; they are covered through
            // the digest, which depends on both.
            RunVectors("text-digest.json", "text-digest", vector =>
            {
                var field = Str(vector, "field");
                if (field == "related")
                {
                    var related = Member(vector, "relatedPackages");
                    var relatedDigest = Step("RelatedDigest", () => CapsaDigests.RelatedDigest(related));
                    Same("relatedDigest", relatedDigest, Str(vector, "relatedDigest"));
                    Same("part", "related:" + relatedDigest, Str(vector, "part"));
                    return;
                }

                var names = CapsaShape.TextFields.FirstOrDefault(known => known[0] == field);
                IsTrue("a known text field: " + field, names != null);
                // The vector carries the field's own wire members, so it is read like a capsa.
                var digest = Step("TextDigest", () => CapsaDigests.TextDigest(
                    field,
                    OptStr(vector, names![2]),
                    OptStr(vector, names[1]),
                    OptStr(vector, names[3])));
                Same("textDigest", digest, Str(vector, "textDigest"));
                Same("part", field + ":" + digest, Str(vector, "part"));
            });
        }

        // ---- canonical-string.json ----

        [Fact]
        public void Canonical_string_vectors_give_the_listed_digests_string_and_valid_signatures()
        {
            RunVectors("canonical-string.json", "canonical-string", vector =>
            {
                var capsa = Member(vector, "capsa");
                var capsaId = Str(capsa, "packageId");
                var creator = Str(vector, "creatorPartyId");
                var (creatorKeys, creatorFingerprint) = CheckBundle("CheckPublicBundle (creatorKeyBundle)", Member(vector, "creatorKeyBundle"), Str(vector, "creatorFingerprint"));

                // Entry digests, in keychain order.
                var entries = Step("CheckCapsaShape", () => CapsaShape.CheckCapsaShape(capsa, true, "packageId"));
                var entryDigests = entries
                    .Select(entry => Step("EntryDigest", () => CapsaDigests.EntryDigest(capsaId, creator, entry.Json)))
                    .ToList();
                SameStrings("entryDigests", entryDigests, StringArray(vector, "entryDigests"));

                // File digests, in file order.
                var fileDigests = new List<string>();
                if (capsa.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
                {
                    foreach (var file in files.EnumerateArray())
                    {
                        fileDigests.Add(Step("FileDigest", () => CapsaDigests.FileDigest(file)));
                    }
                }
                SameStrings("fileDigests", fileDigests, StringArray(vector, "fileDigests"));

                // Text digests, present fields only.
                var wantText = Member(vector, "textDigests");
                IsTrue("textDigests is an object", wantText.ValueKind == JsonValueKind.Object);
                var present = 0;
                foreach (var names in CapsaShape.TextFields)
                {
                    var ciphertext = OptStr(capsa, names[1]);
                    string? got = null;
                    if (!string.IsNullOrEmpty(ciphertext))
                    {
                        got = Step("TextDigest " + names[0], () => CapsaDigests.TextDigest(names[0], OptStr(capsa, names[2]), ciphertext, OptStr(capsa, names[3])));
                        present++;
                    }
                    Same("textDigests." + names[0], got, OptStr(wantText, names[0]));
                }
                Same("number of textDigests", wantText.EnumerateObject().Count(), present);

                // The related digest: an absent or empty array gives none.
                string? gotRelated = null;
                if (capsa.TryGetProperty("metadata", out var metadata)
                    && metadata.ValueKind == JsonValueKind.Object
                    && metadata.TryGetProperty("relatedPackages", out var related)
                    && related.ValueKind == JsonValueKind.Array
                    && related.GetArrayLength() > 0)
                {
                    gotRelated = Step("RelatedDigest", () => CapsaDigests.RelatedDigest(related));
                }
                Same("relatedDigest", gotRelated, OptStr(vector, "relatedDigest"));

                // The string. The SDK returns only the joined string, not the parts: they are compared
                // by splitting it at the separator.
                var canonical = Step("CanonicalString", () => CapsaDigests.CanonicalString(capsa, capsaId, creator, creatorFingerprint, entryDigests));
                Same("canonicalString", canonical, Str(vector, "canonicalString"));
                SameStrings("parts", canonical.Split('|'), StringArray(vector, "parts"));
                using (var sha = SHA256.Create())
                {
                    Same("canonicalStringSha256Hex", SuiteBytes.Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(canonical))), Str(vector, "canonicalStringSha256Hex"));
                }

                // Both signatures over the string verify against the creator's bundle.
                var signatures = Step("CheckSignatureSet", () => CapsaShape.CheckSignatureSet(capsa));
                var verified = DualSignature.Verify(
                    creatorKeys.MlDsa,
                    creatorKeys.Ecdsa,
                    SuiteBytes.Utf8(canonical),
                    signatures.MlDsa,
                    signatures.Ecdsa,
                    out var mlDsaValid,
                    out var ecdsaValid);
                IsTrue("signatures over the canonical string: ML-DSA-87 " + mlDsaValid + ", ECDSA " + ecdsaValid, verified && mlDsaValid && ecdsaValid);
            });
        }

        // ---- capsa.json ----

        /// <summary>A file entry as the receiver's download step reads it from the verified capsa.</summary>
        private static VerifiedFile VerifiedFileOf(EncryptedFile file) => new VerifiedFile
        {
            Size = file.Size,
            Hash = file.Hash,
            IV = file.IV,
            AuthTag = file.AuthTag,
            Compressed = file.Compressed == true,
            OriginalSize = file.OriginalSize,
            EncryptedFilename = file.EncryptedFilename,
            FilenameIV = file.FilenameIV,
            FilenameAuthTag = file.FilenameAuthTag,
        };

        private static JsonElement? ElementWith(JsonElement owner, string name, string party)
        {
            foreach (var item in owner.EnumerateArray())
            {
                if (OptStr(item, name) == party) return item;
            }
            return null;
        }

        [Fact]
        public void Capsa_vectors_decrypt_for_every_party_and_every_file()
        {
            RunVectors("capsa.json", "capsa", vector =>
            {
                var vid = Id(vector);
                var parties = Member(vector, "parties");
                var requestedId = Str(vector, "requestedId");
                var inputs = Member(vector, "inputs");
                var expected = Member(vector, "expected");
                var upload = Member(vector, "upload");
                Same("requestedId vs upload.packageId", requestedId, Str(upload, "packageId"));

                var creatorParty = parties.EnumerateArray().FirstOrDefault(p => OptStr(p, "role") == "creator");
                IsTrue("a creator party", creatorParty.ValueKind == JsonValueKind.Object);
                var creatorId = Str(creatorParty, "partyId");
                var creatorFingerprint = Str(creatorParty, "fingerprint");
                var masterKey = Bytes(inputs, "masterKeyHex");

                // The key commitment and the canonical string, from the upload body.
                var commitment = Step("KeyCommitment", () => KeyWrap.KeyCommitment(masterKey, requestedId));
                Same("expected.keyCommitment", commitment, Str(expected, "keyCommitment"));
                Same("upload.keyCommitment", commitment, Str(upload, "keyCommitment"));
                var uploadEntries = Step("CheckCapsaShape (upload)", () => CapsaShape.CheckCapsaShape(upload, true, "packageId"));
                var uploadDigests = uploadEntries
                    .Select(entry => Step("EntryDigest", () => CapsaDigests.EntryDigest(requestedId, creatorId, entry.Json)))
                    .ToList();
                var canonical = Step("CanonicalString (upload)", () => CapsaDigests.CanonicalString(upload, requestedId, creatorId, creatorFingerprint, uploadDigests));
                Same("expected.canonicalString", canonical, Str(expected, "canonicalString"));

                var responses = Member(vector, "responses");
                var perParty = Member(expected, "perParty");
                Same("responses vs perParty", responses.GetArrayLength(), perParty.GetArrayLength());
                foreach (var response in responses.EnumerateArray())
                {
                    var partyId = Str(response, "partyId");
                    var pvid = vid + "/" + partyId;
                    var capsa = Member(response, "capsa");
                    var party = ElementWith(parties, "partyId", partyId);
                    IsTrue(pvid + ": the party of a response", party.HasValue);
                    var privateText = Str(party!.Value, "privateKeyBundle");
                    var want = ElementWith(perParty, "partyId", partyId);
                    IsTrue(pvid + ": an expected.perParty entry", want.HasValue);

                    // The real receiver.
                    using var decrypted = Step(pvid + ": Decrypt", () => CapsaDecryptor.Decrypt(capsa, requestedId, new[] { privateText }, partyId, false));
                    Same(pvid + ": creatorKeyFingerprint", decrypted.CreatorKeyFingerprint, Str(expected, "creatorKeyFingerprint"));
                    Same(pvid + ": creatorKeyFingerprint vs the creator party", decrypted.CreatorKeyFingerprint, creatorFingerprint);
                    var verification = decrypted.Verification;
                    IsTrue(pvid + ": verification is given", verification != null);
                    IsTrue(pvid + ": verification.Verified", verification!.Verified);
                    Same(pvid + ": verification.CapsaId", verification.CapsaId, requestedId);
                    Same(pvid + ": verification.Suite", verification.Suite, "CAPSARA-PQ1");
                    Same(pvid + ": verification.Creator", verification.Creator, creatorId);
                    Same(pvid + ": verification.CreatorKeyFingerprint", verification.CreatorKeyFingerprint, creatorFingerprint);
                    Same(pvid + ": verification.Algorithms", string.Join(",", verification.Algorithms), "ML-DSA-87,ECDSA-P384-SHA384");
                    var key = decrypted.GetMasterKey();
                    SameBytes(pvid + ": masterKeyHex", key, Bytes(want!.Value, "masterKeyHex"));
                    SameBytes(pvid + ": inputs.masterKeyHex", key, masterKey);

                    // The shared secret and the wrap key, through the SDK's own steps for the party's entry.
                    var entries = Step(pvid + ": CheckCapsaShape (response)", () => CapsaShape.CheckCapsaShape(capsa, false, "id"));
                    var entry = entries.FirstOrDefault(e => e.Party == partyId);
                    IsTrue(pvid + ": the party's own entry", entry != null && entry.KemCiphertext != null && entry.EncryptedKey != null);
                    using var loaded = Step(pvid + ": LoadPrivateBundle", () => KeyBundles.LoadPrivateBundle(privateText));
                    var shared = Step(pvid + ": Decapsulate", () => KeyWrap.Decapsulate(loaded, entry!.KemCiphertext!));
                    SameBytes(pvid + ": sharedSecretHex", shared, Bytes(want.Value, "sharedSecretHex"));
                    var binding = Step(pvid + ": Binding", () => KeyWrap.Binding(requestedId, entry!.Party, entry.Fingerprint));
                    var wrapKey = Step(pvid + ": DeriveWrapKey", () => KeyWrap.DeriveWrapKey(shared, binding));
                    SameBytes(pvid + ": wrapKeyHex", wrapKey, Bytes(want.Value, "wrapKeyHex"));
                    var opened = KeyWrap.Unwrap(wrapKey, entry!.Iv, binding, entry.EncryptedKey!);
                    IsTrue(pvid + ": Unwrap refused the entry", opened != null);
                    SameBytes(pvid + ": Unwrap", opened!, masterKey);

                    // The content.
                    var wantSubject = Member(expected, "subject");
                    Same(pvid + ": subject", decrypted.Subject, wantSubject.ValueKind == JsonValueKind.String ? wantSubject.GetString() : null);
                    var wantBody = Member(expected, "body");
                    Same(pvid + ": body", decrypted.Body, wantBody.ValueKind == JsonValueKind.String ? wantBody.GetString() : null);
                    var wantStructured = Member(expected, "structured");
                    if (wantStructured.ValueKind == JsonValueKind.Null)
                    {
                        IsTrue(pvid + ": structured should be absent", decrypted.Structured == null);
                    }
                    else
                    {
                        IsTrue(pvid + ": structured is missing", decrypted.Structured != null);
                        var structuredElement = JsonSerializer.SerializeToElement(decrypted.Structured);
                        IsTrue(
                            pvid + ": structured is " + Show(structuredElement.GetRawText()) + ", want " + Show(wantStructured.GetRawText()),
                            JsonEqual(structuredElement, wantStructured));
                    }

                    // Every file: the name, then the blob from the vector's directory.
                    var wantFiles = Member(expected, "files").EnumerateArray().ToList();
                    Same(pvid + ": number of files", decrypted.Files.Length, wantFiles.Count);
                    for (var i = 0; i < wantFiles.Count; i++)
                    {
                        var file = decrypted.Files[i];
                        var wantFile = wantFiles[i];
                        var name = Step(pvid + ": DecryptFilename", () => CapsaDecryptor.DecryptFilename(file.EncryptedFilename, key, file.FilenameIV, file.FilenameAuthTag));
                        Same(pvid + ": filename", name, Str(wantFile, "filename"));
                        var blob = ReadBlob(vid + "/" + file.FileId);
                        var content = Step(pvid + ": DecryptFileBlob " + file.FileId, () => CapsaDecryptor.DecryptFileBlob(
                            key,
                            VerifiedFileOf(file),
                            blob,
                            requestedId,
                            file.FileId,
                            CapsaDecryptor.DefaultMaxDecompressedSize));
                        SameBytes(pvid + ": content of " + file.FileId, content, Bytes(wantFile, "contentHex"));
                    }
                }
            });
        }
    }
}
