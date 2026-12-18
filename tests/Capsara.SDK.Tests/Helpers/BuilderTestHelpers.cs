using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Upload;
using Capsara.SDK.Models;
using FluentAssertions;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// Helpers for the builder and send tests: the upload JSON of a built capsa, signature checks
    /// against a key bundle, and the shape of a refusal.
    /// </summary>
    public static class BuilderTestHelpers
    {
        /// <summary>
        /// Change the metadata of a builder the way the public API allows: read the copy, edit it and
        /// set it back with WithMetadata. The edit sees the metadata set so far.
        /// </summary>
        public static CapsaBuilder EditMetadata(this CapsaBuilder builder, Action<CapsaMetadata> edit)
        {
            var metadata = builder.Metadata;
            edit(metadata);
            return builder.WithMetadata(metadata);
        }

        /// <summary>The JSON text of a built capsa exactly as it is uploaded.</summary>
        public static string UploadJson(BuiltCapsa built) => MultipartBuilder.SerializeCapsa(built.Capsa);

        /// <summary>
        /// Verify both signatures of a built capsa against the signing keys of a key bundle, over the
        /// canonical string rebuilt from the capsa as it is uploaded.
        /// </summary>
        /// <param name="built">The built capsa.</param>
        /// <param name="creatorId">The creator's party ID.</param>
        /// <param name="creatorFingerprint">The creator fingerprint that goes into the canonical string.</param>
        /// <param name="signer">The key whose signing keys verify the signatures.</param>
        /// <param name="mlDsaValid">Whether the ML-DSA-87 signature verified.</param>
        /// <param name="ecdsaValid">Whether the ECDSA signature verified.</param>
        public static void VerifySignatures(
            BuiltCapsa built,
            string creatorId,
            string creatorFingerprint,
            TestKey signer,
            out bool mlDsaValid,
            out bool ecdsaValid)
        {
            var capsa = built.Capsa;
            using var upload = JsonDocument.Parse(UploadJson(built));
            var digests = new List<string>();
            foreach (var entry in upload.RootElement.GetProperty("keychain").GetProperty("keys").EnumerateArray())
            {
                digests.Add(CapsaDigests.EntryDigest(capsa.PackageId, creatorId, entry));
            }

            var canonical = CapsaDigests.CanonicalString(upload.RootElement, capsa.PackageId, creatorId, creatorFingerprint, digests);
            var keys = KeyBundles.ValidatePublicBundle(signer.PublicKeyBundle);
            DualSignature.Verify(
                keys.MlDsa,
                keys.Ecdsa,
                SuiteBytes.Utf8(canonical),
                Base64Url.Decode(capsa.Signatures[0].Signature),
                Base64Url.Decode(capsa.Signatures[1].Signature),
                out mlDsaValid,
                out ecdsaValid);
        }

        /// <summary>
        /// Decrypt one file of a built capsa the way a download does: the blob checked against the signed
        /// hash, opened with the master key of a capsa that was opened, and decompressed when it was compressed.
        /// </summary>
        public static byte[] DecryptFile(BuiltCapsa built, DecryptedCapsa opened, int index)
        {
            var file = built.Capsa.Files[index];
            var verified = new VerifiedFile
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
            return CapsaDecryptor.DecryptFileBlob(
                opened.GetMasterKey(),
                verified,
                built.Files[index].Data,
                built.Capsa.PackageId,
                file.FileId,
                CapsaDecryptor.DefaultMaxDecompressedSize);
        }

        /// <summary>Assert that a refusal is a plain CAPSA exception with the BUILD_FAILED code and the reason.</summary>
        public static void AssertBuildFailed(CapsaraException ex, string reason)
        {
            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("BUILD_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
        }

        /// <summary>
        /// Assert that a refusal is a key refusal: the code, the one message of that code, status 0
        /// and the party in the details.
        /// </summary>
        public static void AssertKeyFailure(CapsaraException ex, string code, string partyId)
        {
            ex.Code.Should().Be(code);
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(SuiteCodes.MessageFor(code));
            ex.Details!.Value.GetProperty("partyId").GetString().Should().Be(partyId);
        }

        /// <summary>The same public key bundle with one of its four keys cut short, so it is no longer valid.</summary>
        public static PublicKeyBundle TruncatedBundle(PublicKeyBundle bundle, string member)
        {
            var mlKem = bundle.MlKem1024PublicKey!;
            var ecdh = bundle.EcdhP384PublicKey!;
            var mlDsa = bundle.MlDsa87PublicKey!;
            var ecdsa = bundle.EcdsaP384PublicKey!;
            switch (member)
            {
                case "mlKem1024PublicKey": mlKem = mlKem.Substring(0, mlKem.Length - 4); break;
                case "ecdhP384PublicKey": ecdh = ecdh.Substring(0, ecdh.Length - 4); break;
                case "mlDsa87PublicKey": mlDsa = mlDsa.Substring(0, mlDsa.Length - 4); break;
                case "ecdsaP384PublicKey": ecdsa = ecdsa.Substring(0, ecdsa.Length - 4); break;
                default: throw new ArgumentException("Not a bundle member", nameof(member));
            }
            return new PublicKeyBundle(mlKem, ecdh, mlDsa, ecdsa);
        }

        /// <summary>A fingerprint that is well formed and belongs to no test key.</summary>
        public static readonly string OtherFingerprint = new string('a', 64);

        /// <summary>Entries of the keychain of a built capsa in order, by party ID.</summary>
        public static string[] Parties(BuiltCapsa built) => built.Capsa.Keychain.Keys.Select(k => k.Party).ToArray();
    }
}
