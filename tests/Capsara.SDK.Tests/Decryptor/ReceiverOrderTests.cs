using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;
using static Capsara.SDK.Tests.Helpers.ReceiveTestHelpers;

namespace Capsara.SDK.Tests.Decryptor
{
    /// <summary>
    /// The receiver's fixed order and its fixed codes. Every capsa here is a real one, built and signed by
    /// the SDK's builder and put in the shape the server returns; a refusal is reached by changing one
    /// member of it. Each refusal has one code, status 0, the capsa ID as its only detail, and the one
    /// message of its code (or the fixed message of its cause).
    /// </summary>
    [Collection("SharedKeys")]
    public class ReceiverOrderTests
    {
        private static readonly string OtherCapsaId = "capsa_" + new string('X', 22);

        private static ReceiveScenario Scenario => ReceiveScenario.Base;

        private static string CapsaId => Scenario.CapsaId;

        private static JsonObject Edited(Action<JsonObject> change, string partyId = ReceiveScenario.RecipientId)
        {
            var response = Scenario.Response(partyId);
            change(response);
            return response;
        }

        private static string Invalid(string what) => "Invalid capsa: " + what + ".";

        /// <summary>Checks that every change gives the same code and message, naming the change when one does not.</summary>
        private static void AssertAll(string code, string? message, string partyId, params (string Label, Action<JsonObject> Change)[] cases)
        {
            foreach (var (label, change) in cases)
            {
                var response = Edited(change, partyId);
                var error = Refusal(Scenario, response, partyId);
                try
                {
                    ExpectRefusal(error, code, CapsaId, message);
                }
                catch (Exception ex)
                {
                    throw new Xunit.Sdk.XunitException("Case \"" + label + "\": " + ex.Message);
                }
            }
        }

        private static void AssertAll(string code, params (string Label, Action<JsonObject> Change)[] cases) =>
            AssertAll(code, null, ReceiveScenario.RecipientId, cases);

        private static JsonNode SigningKeysOf(TestKey key) =>
            ToNode(KeyBundles.CreatorSigningKeysOf(KeyBundles.ValidatePublicBundle(key.PublicKeyBundle)));

        private static string ChangedHash(string hash) => hash.Substring(0, hash.Length - 1) + (hash.EndsWith("0") ? "1" : "0");

        // ---- the capsa is the one that was asked for ----

        [Fact]
        public void ARequestedIdThatIsNotTheResponsesId_IsSignatureVerificationFailed()
        {
            var error = Refusal(Scenario, Scenario.Response(), requestedId: OtherCapsaId);

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", OtherCapsaId);
        }

        [Fact]
        public void AResponseWhoseIdWasChanged_IsSignatureVerificationFailed()
        {
            AssertAll(
                "SIGNATURE_VERIFICATION_FAILED",
                ("another id", r => r["id"] = OtherCapsaId),
                ("no id", r => r.Remove("id")),
                ("id that is not a string", r => r["id"] = 7));
        }

        [Fact]
        public void TheIdCheckComesBeforeEverythingElse()
        {
            var response = Edited(r =>
            {
                r.Remove("version");
                r.Remove("creatorSigningKeys");
                r["signatures"] = new JsonArray();
            });

            var error = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), OtherCapsaId, new[] { TestHelpers.NotAPrivateKeyBundle }, null, false));

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", OtherCapsaId);
        }

        [Fact]
        public void AResponseThatIsNotAnObject_IsSignatureVerificationFailed()
        {
            foreach (var text in new[] { "null", "\"capsa\"", "[]", "5" })
            {
                using var document = JsonDocument.Parse(text);
                var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

                var error = Assert.Throws<CapsaraCapsaException>(() =>
                    CapsaDecryptor.Decrypt(document.RootElement, CapsaId, ring, ReceiveScenario.RecipientId));

                ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
            }
        }

        // ---- earlier formats and other suites ----

        [Fact]
        public void EarlierFormatsAndOtherSuites_AreUnsupportedSuite()
        {
            AssertAll(
                "UNSUPPORTED_SUITE",
                ("a legacy signature member", r => r["signature"] = new JsonObject { ["algorithm"] = "RS256", ["protected"] = "p", ["payload"] = "q", ["signature"] = "s" }),
                ("no version", r => r.Remove("version")),
                ("version 2.0.1", r => r["version"] = "2.0.1"),
                ("version 1.0.0", r => r["version"] = "1.0.0"),
                ("version 3.1.0", r => r["version"] = "3.1.0"),
                ("version 4.0.0", r => r["version"] = "4.0.0"),
                ("a version that is not a version", r => r["version"] = "three"),
                ("no suite", r => r.Remove("suite")),
                ("another suite", r => r["suite"] = "OTHER"),
                ("the suite name in lowercase", r => r["suite"] = "capsara-pq1"));
        }

        [Fact]
        public void AVersionOrSuiteThatIsNotAString_IsValidationError()
        {
            AssertAll(
                "VALIDATION_ERROR",
                Invalid("version and suite must be strings"),
                ReceiveScenario.RecipientId,
                ("a numeric version", r => r["version"] = 3),
                ("a null version", r => r["version"] = null),
                ("a numeric suite", r => r["suite"] = 1),
                ("a null suite", r => r["suite"] = null));
        }

        [Fact]
        public void TheLegacySignatureMemberIsCheckedBeforeTheVersion()
        {
            AssertAll(
                "UNSUPPORTED_SUITE",
                ("a legacy signature with a numeric version", r =>
                {
                    r["signature"] = new JsonObject();
                    r["version"] = 3;
                }));
        }

        [Fact]
        public void AnEarlierFormatIsReportedBeforeMissingCreatorSigningKeys()
        {
            AssertAll(
                "UNSUPPORTED_SUITE",
                ("version 2.0.1 and no creator keys", r =>
                {
                    r["version"] = "2.0.1";
                    r.Remove("creatorSigningKeys");
                }));
        }

        // ---- the creator signing keys ----

        [Fact]
        public void ACreatorKeyBundleMember_IsInvalidPublicKeyWithOrWithoutCreatorSigningKeys()
        {
            AssertAll(
                "INVALID_PUBLIC_KEY",
                ("a creatorKeyBundle beside the signing keys", r => r["creatorKeyBundle"] = ToNode(ReceiveScenario.CreatorKey.PublicKeyBundle.Json)),
                ("a creatorKeyBundle and no signing keys", r =>
                {
                    r.Remove("creatorSigningKeys");
                    r["creatorKeyBundle"] = ToNode(ReceiveScenario.CreatorKey.PublicKeyBundle.Json);
                }),
                ("an empty creatorKeyBundle", r => r["creatorKeyBundle"] = new JsonObject()),
                ("a null creatorKeyBundle", r => r["creatorKeyBundle"] = null));
        }

        [Fact]
        public void AbsentCreatorSigningKeys_AreSignatureKeyMissing()
        {
            AssertAll("SIGNATURE_KEY_MISSING", ("no creatorSigningKeys", r => r.Remove("creatorSigningKeys")));
        }

        [Fact]
        public void CreatorSigningKeysThatArePresentButNotTheObject_AreInvalidPublicKeyNotMissing()
        {
            AssertAll(
                "INVALID_PUBLIC_KEY",
                ("null", r => r["creatorSigningKeys"] = null),
                ("a string", r => r["creatorSigningKeys"] = SigningKeysOf(ReceiveScenario.CreatorKey).ToJsonString()),
                ("a number", r => r["creatorSigningKeys"] = 7),
                ("an array", r => r["creatorSigningKeys"] = new JsonArray(SigningKeysOf(ReceiveScenario.CreatorKey))),
                ("empty", r => r["creatorSigningKeys"] = new JsonObject()),
                ("true", r => r["creatorSigningKeys"] = true));
        }

        [Fact]
        public void CreatorSigningKeysThatAreNotValid_AreInvalidPublicKey()
        {
            AssertAll(
                "INVALID_PUBLIC_KEY",
                ("a fourth member, the suite", r => r["creatorSigningKeys"]!.AsObject()["suite"] = "CAPSARA-PQ1"),
                ("a fourth member of any name", r => r["creatorSigningKeys"]!.AsObject()["extra"] = "x"),
                ("the encryption key as a fourth member", r =>
                    r["creatorSigningKeys"]!.AsObject()["mlKem1024PublicKey"] = ReceiveScenario.CreatorKey.PublicKeyBundle.MlKem1024PublicKey),
                ("a missing ML-DSA key", r => r["creatorSigningKeys"]!.AsObject().Remove("mlDsa87PublicKey")),
                ("a missing ECDSA key", r => r["creatorSigningKeys"]!.AsObject().Remove("ecdsaP384PublicKey")),
                ("a missing hash", r => r["creatorSigningKeys"]!.AsObject().Remove("encryptionKeysHash")),
                ("an ML-DSA key one byte short", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    var bytes = SuiteBytes.TryB64u(Text(keys["mlDsa87PublicKey"]))!;
                    keys["mlDsa87PublicKey"] = SuiteBytes.B64u(bytes.Take(bytes.Length - 1).ToArray());
                }),
                ("an ECDSA key one byte short", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    var bytes = SuiteBytes.TryB64u(Text(keys["ecdsaP384PublicKey"]))!;
                    keys["ecdsaP384PublicKey"] = SuiteBytes.B64u(bytes.Take(bytes.Length - 1).ToArray());
                }),
                ("an ECDSA key off the curve", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    var bytes = SuiteBytes.TryB64u(Text(keys["ecdsaP384PublicKey"]))!;
                    bytes[96] ^= 0x01;
                    keys["ecdsaP384PublicKey"] = SuiteBytes.B64u(bytes);
                }),
                ("an uppercase encryptionKeysHash", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    keys["encryptionKeysHash"] = Text(keys["encryptionKeysHash"]).ToUpperInvariant();
                }),
                ("an encryptionKeysHash of 63 characters", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    keys["encryptionKeysHash"] = Text(keys["encryptionKeysHash"]).Substring(1);
                }),
                ("an encryptionKeysHash that is a number", r => r["creatorSigningKeys"]!.AsObject()["encryptionKeysHash"] = 7));
        }

        [Fact]
        public void MissingCreatorSigningKeys_AreReportedBeforeABadSignatureSet()
        {
            AssertAll(
                "SIGNATURE_KEY_MISSING",
                ("no keys and no signatures", r =>
                {
                    r.Remove("creatorSigningKeys");
                    r["signatures"] = new JsonArray();
                }));
        }

        // ---- the signature set and its encodings ----

        [Fact]
        public void ASignaturesMemberThatIsNotExactlyTheTwoSignatures_IsInvalidSignatureSet()
        {
            AssertAll(
                "INVALID_SIGNATURE_SET",
                ("missing", r => r.Remove("signatures")),
                ("not an array", r => r["signatures"] = "sigs"),
                ("empty", r => r["signatures"] = new JsonArray()),
                ("one element", r => r["signatures"] = new JsonArray(Signature(r, 0).DeepClone())),
                ("three elements", r => r["signatures"] = new JsonArray(Signature(r, 0).DeepClone(), Signature(r, 1).DeepClone(), Signature(r, 1).DeepClone())),
                ("the other order", r => r["signatures"] = new JsonArray(Signature(r, 1).DeepClone(), Signature(r, 0).DeepClone())),
                ("the ML-DSA signature twice", r => r["signatures"] = new JsonArray(Signature(r, 0).DeepClone(), Signature(r, 0).DeepClone())),
                ("an element with an extra member", r => Signature(r, 0)["keyId"] = "k1"),
                ("an element with no signature", r => Signature(r, 0).Remove("signature")),
                ("an element with no algorithm", r => Signature(r, 1).Remove("algorithm")),
                ("an unknown algorithm", r => Signature(r, 1)["algorithm"] = "ECDSA-P256-SHA256"),
                ("an algorithm in lowercase", r => Signature(r, 0)["algorithm"] = "ml-dsa-87"),
                ("a signature that is not a string", r => Signature(r, 1)["signature"] = 7),
                ("an element that is not an object", r => r["signatures"] = new JsonArray(Signature(r, 0).DeepClone(), "text")));
        }

        [Fact]
        public void ASignatureThatIsNotInItsExactEncoding_IsInvalidSignatureEncoding()
        {
            AssertAll(
                "INVALID_SIGNATURE_ENCODING",
                ("an ML-DSA signature one character short", r => Signature(r, 0)["signature"] = Text(Signature(r, 0)["signature"]).Substring(0, Text(Signature(r, 0)["signature"]).Length - 1)),
                ("an ML-DSA signature one byte short", r =>
                {
                    var bytes = SuiteBytes.TryB64u(Text(Signature(r, 0)["signature"]))!;
                    Signature(r, 0)["signature"] = SuiteBytes.B64u(bytes.Take(bytes.Length - 1).ToArray());
                }),
                ("an ECDSA signature one byte short", r =>
                {
                    var bytes = SuiteBytes.TryB64u(Text(Signature(r, 1)["signature"]))!;
                    Signature(r, 1)["signature"] = SuiteBytes.B64u(bytes.Take(bytes.Length - 1).ToArray());
                }),
                ("an ECDSA signature of DER length", r => Signature(r, 1)["signature"] = Filled(102, 0x30)),
                ("an ECDSA signature with padding", r => Signature(r, 1)["signature"] = Text(Signature(r, 1)["signature"]) + "="),
                ("an ML-DSA signature with padding", r => Signature(r, 0)["signature"] = Text(Signature(r, 0)["signature"]) + "="),
                ("an empty signature", r => Signature(r, 0)["signature"] = string.Empty),
                ("a signature in plain base64", r => Signature(r, 1)["signature"] = Convert.ToBase64String(new byte[96]) + "+"));
        }

        [Fact]
        public void TheWholeSetIsCheckedBeforeEitherEncoding()
        {
            AssertAll(
                "INVALID_SIGNATURE_SET",
                ("both signatures short and in the wrong order", r =>
                {
                    var first = Signature(r, 0).DeepClone().AsObject();
                    var second = Signature(r, 1).DeepClone().AsObject();
                    first["signature"] = "short";
                    second["signature"] = "short";
                    r["signatures"] = new JsonArray(second, first);
                }));
        }

        // ---- the shape of the capsa and of each entry ----

        [Fact]
        public void KeyCommitmentThatIsNotSixtyFourLowercaseHexCharacters_IsValidationError()
        {
            foreach (var (label, change) in new (string, Action<JsonObject>)[]
            {
                ("a trailing newline", r => r["keyCommitment"] = Text(r["keyCommitment"]) + "\n"),
                ("uppercase", r => r["keyCommitment"] = Text(r["keyCommitment"]).ToUpperInvariant()),
                ("missing", r => r.Remove("keyCommitment")),
                ("short", r => r["keyCommitment"] = Text(r["keyCommitment"]).Substring(1)),
                ("not a string", r => r["keyCommitment"] = 5),
            })
            {
                var error = Refusal(Scenario, Edited(change));
                ExpectRefusalWithLabel(label, error, "VALIDATION_ERROR", ValidationMessages.KeyCommitment);
            }
        }

        private static void ExpectRefusalWithLabel(string label, CapsaraCapsaException error, string code, string message)
        {
            try
            {
                ExpectRefusal(error, code, CapsaId, message);
            }
            catch (Exception ex)
            {
                throw new Xunit.Sdk.XunitException("Case \"" + label + "\": " + ex.Message);
            }
        }

        [Fact]
        public void EntryShape_IsValidationErrorWithTheMessageOfItsCause()
        {
            var cases = new (string Label, string Message, Action<JsonObject> Change)[]
            {
                ("an uppercase entry fingerprint", Invalid("a keychain entry has a malformed fingerprint"), r => Entry(r)["fingerprint"] = Text(Entry(r)["fingerprint"]).ToUpperInvariant()),
                ("an entry with no fingerprint", Invalid("a keychain entry has a malformed fingerprint"), r => Entry(r).Remove("fingerprint")),
                ("a fingerprint with a trailing newline", Invalid("a keychain entry has a malformed fingerprint"), r => Entry(r)["fingerprint"] = Text(Entry(r)["fingerprint"]) + "\n"),
                ("a salt of the wrong length", ValidationMessages.Salt, r => Entry(r)["salt"] = Filled(15, 1)),
                ("a salt with padding", ValidationMessages.Salt, r => Entry(r)["salt"] = Text(Entry(r)["salt"]) + "="),
                ("no salt", ValidationMessages.Salt, r => Entry(r).Remove("salt")),
                ("a permission listed twice", ValidationMessages.DuplicateValue, r => Entry(r)["permissions"] = new JsonArray("read", "read")),
                ("an actingFor value listed twice", ValidationMessages.DuplicateValue, r => Entry(r)["actingFor"] = new JsonArray("party_a", "party_a")),
                ("a permission that is not a permission", Invalid("a keychain entry has malformed permissions"), r => Entry(r)["permissions"] = new JsonArray("READ")),
                ("no permissions", Invalid("a keychain entry has malformed permissions"), r => Entry(r).Remove("permissions")),
                ("an entry with no kemCiphertext member", Invalid("a keychain entry has no kemCiphertext string"), r => Entry(r).Remove("kemCiphertext")),
                ("an entry with a null encryptedKey", Invalid("a keychain entry has no encryptedKey string"), r => Entry(r)["encryptedKey"] = null),
                ("a party listed twice", ValidationMessages.PartyTwice, r => r["keychain"]!.AsObject()["keys"] = new JsonArray(Entry(r).DeepClone(), Entry(r).DeepClone())),
                ("a keychain that is not an object", Invalid("keychain is not an object"), r => r["keychain"] = new JsonArray()),
                ("no keychain", Invalid("keychain is not an object"), r => r.Remove("keychain")),
                ("a trailing newline on a party ID", Invalid("a keychain entry has a malformed party"), r => Entry(r)["party"] = Text(Entry(r)["party"]) + "\n"),
            };

            foreach (var (label, message, change) in cases)
            {
                ExpectRefusalWithLabel(label, Refusal(Scenario, Edited(change)), "VALIDATION_ERROR", message);
            }
        }

        [Fact]
        public void FileShape_IsValidationErrorWithTheMessageOfItsCause()
        {
            var cases = new (string Label, string Message, Action<JsonObject> Change)[]
            {
                ("a file size of zero", ValidationMessages.Size, r => File(r)["size"] = 0),
                ("a file size that is not an integer", ValidationMessages.Size, r => File(r)["size"] = 1.5),
                ("a file size that is a string", ValidationMessages.Size, r => File(r)["size"] = "12"),
                ("a negative file size", ValidationMessages.Size, r => File(r)["size"] = -3),
                ("a file size above the largest", ValidationMessages.Size, r => File(r)["size"] = 9007199254740992L),
                ("no file size", ValidationMessages.Size, r => File(r).Remove("size")),
                ("an original size that is not an integer", ValidationMessages.Size, r => File(r)["originalSize"] = 2.5),
                ("a media type with a parameter", Invalid("a file has a malformed mimetype"), r => File(r)["mimetype"] = "text/plain; charset=utf-8"),
                ("a media type without a slash", Invalid("a file has a malformed mimetype"), r => File(r)["mimetype"] = "textplain"),
                ("a file hash in uppercase", Invalid("a file has a malformed hash"), r => File(r)["hash"] = Text(File(r)["hash"]).ToUpperInvariant()),
                ("a file IV of the wrong length", Invalid("a file has a malformed iv"), r => File(r)["iv"] = Filled(11, 1)),
                ("a file tag of the wrong length", Invalid("a file has a malformed authTag"), r => File(r)["authTag"] = Filled(15, 1)),
                ("a file ID without the suffix", Invalid("a file has a malformed fileId"), r => File(r)["fileId"] = "file_abc"),
                ("an unknown compression algorithm", Invalid("a file has an unknown compressionAlgorithm"), r => File(r)["compressionAlgorithm"] = "brotli"),
                ("a compressed file without its original size", Invalid("a compressed file has no compressionAlgorithm or originalSize"), r => File(r).Remove("originalSize")),
                ("a file that is not compressed but has an original size", Invalid("a file that is not compressed has compression members"), r => File(r, 1)["originalSize"] = 10),
                ("a files member that is not an array", Invalid("files is not an array of at most 500"), r => r["files"] = "files"),
            };

            foreach (var (label, message, change) in cases)
            {
                ExpectRefusalWithLabel(label, Refusal(Scenario, Edited(change)), "VALIDATION_ERROR", message);
            }
        }

        [Fact]
        public void TextShape_IsValidationErrorWithTheMessageOfItsCause()
        {
            var cases = new (string Label, string Message, Action<JsonObject> Change)[]
            {
                ("a subject IV of the wrong length", Invalid("subjectIV is malformed"), r => r["subjectIV"] = Filled(11, 1)),
                ("a body that is not a string", Invalid("encryptedBody is not a string"), r => r["encryptedBody"] = 5),
                ("a null text member", Invalid("encryptedSubject is not a string"), r => r["encryptedSubject"] = null),
                ("a structured tag of the wrong length", Invalid("structuredAuthTag is malformed"), r => r["structuredAuthTag"] = Filled(15, 1)),
                ("a body with padding", Invalid("encryptedBody is malformed"), r => r["encryptedBody"] = Text(r["encryptedBody"]) + "="),
                ("a related package that is not a capsa ID", Invalid("metadata.relatedPackages is malformed"), r => r["metadata"] = new JsonObject { ["relatedPackages"] = new JsonArray("capsa_x") }),
            };

            foreach (var (label, message, change) in cases)
            {
                ExpectRefusalWithLabel(label, Refusal(Scenario, Edited(change)), "VALIDATION_ERROR", message);
            }
        }

        [Fact]
        public void ATrailingNewlineOnTheCapsaIdOrTheCreatorId_IsValidationError()
        {
            var idWithNewline = CapsaId + "\n";
            var response = Edited(r => r["id"] = idWithNewline);
            var error = Refusal(Scenario, response, requestedId: idWithNewline);
            ExpectRefusal(error, "VALIDATION_ERROR", idWithNewline, Invalid("the capsa ID is malformed"));

            ExpectRefusalWithLabel(
                "creator",
                Refusal(Scenario, Edited(r => r["creator"] = ReceiveScenario.CreatorId + "\n")),
                "VALIDATION_ERROR",
                Invalid("the creator party ID is malformed"));
        }

        [Fact]
        public void TheShapeOfEveryEntryIsReportedBeforeTheKeyMaterialOfAnyEntry()
        {
            // A local capsa holds the complete keychain. The first entry's IV is bad (key material) and the second's
            // salt is bad (shape): the shape fault wins, whatever the order
            var response = Scenario.CompleteResponse();
            response["keychain"]!.AsObject().Remove("digests");
            Entry(response, 0)["iv"] = Filled(11, 1);
            Entry(response, 1)["salt"] = "AAAA";

            var error = Refusal(Scenario, response, localKeychain: true);

            ExpectRefusal(error, "VALIDATION_ERROR", CapsaId, ValidationMessages.Salt);
        }

        [Fact]
        public void TheFirstFailingEntryInArrayOrderDecidesTheKeyMaterialCode()
        {
            var response = Scenario.CompleteResponse();
            response["keychain"]!.AsObject().Remove("digests");
            Entry(response, 0)["encryptedKey"] = Filled(47, 1);
            Entry(response, 1)["iv"] = Filled(11, 1);
            var reversed = Scenario.CompleteResponse();
            reversed["keychain"]!.AsObject().Remove("digests");
            Entry(reversed, 0)["kemCiphertext"] = Filled(1664, 1);
            Entry(reversed, 1)["encryptedKey"] = Filled(47, 1);

            ExpectRefusal(Refusal(Scenario, response, localKeychain: true), "INVALID_ENCRYPTED_KEY", CapsaId);
            ExpectRefusal(Refusal(Scenario, reversed, localKeychain: true), "INVALID_KEM_CIPHERTEXT", CapsaId);
        }

        // ---- key material ----

        [Fact]
        public void KeyMaterialThatIsNotInItsExactEncoding_GivesItsOwnCode()
        {
            AssertAll(
                "INVALID_ENCRYPTED_KEY",
                ("an entry IV of 11 bytes", r => Entry(r)["iv"] = Filled(11, 1)),
                ("an entry IV of 16 bytes", r => Entry(r)["iv"] = Filled(16, 1)),
                ("an empty entry IV", r => Entry(r)["iv"] = string.Empty),
                ("an encryptedKey of 47 bytes", r => Entry(r)["encryptedKey"] = Filled(47, 1)),
                ("an encryptedKey of 512 bytes", r => Entry(r)["encryptedKey"] = Filled(512, 1)),
                ("an encryptedKey one character short", r => Entry(r)["encryptedKey"] = Text(Entry(r)["encryptedKey"]).Substring(0, Text(Entry(r)["encryptedKey"]).Length - 1)));

            AssertAll(
                "INVALID_KEM_CIPHERTEXT",
                ("a kemCiphertext of 1664 bytes", r => Entry(r)["kemCiphertext"] = Filled(1664, 1)),
                ("a kemCiphertext of 1666 bytes", r => Entry(r)["kemCiphertext"] = Filled(1666, 1)),
                ("a kemCiphertext of 1568 bytes", r => Entry(r)["kemCiphertext"] = Filled(1568, 1)),
                ("a kemCiphertext with padding", r => Entry(r)["kemCiphertext"] = Text(Entry(r)["kemCiphertext"]) + "="));

            AssertAll(
                "INVALID_KEYCHAIN",
                ("an empty encryptedKey beside a kemCiphertext", r => Entry(r)["encryptedKey"] = string.Empty),
                ("an empty kemCiphertext beside an encryptedKey", r => Entry(r)["kemCiphertext"] = string.Empty));
        }

        [Fact]
        public void TheEncodingOfAnEntry_IsCheckedBeforeTheCallerIsLookedUpOrAPrivateKeyBundleIsLoaded()
        {
            var response = Edited(r => Entry(r)["encryptedKey"] = Filled(47, 1));

            var error = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), CapsaId, new[] { TestHelpers.NotAPrivateKeyBundle }, "party_nobody", false));

            ExpectRefusal(error, "INVALID_ENCRYPTED_KEY", CapsaId);
        }

        // ---- the creator's own key ----

        [Fact]
        public void TheCreatorFetchingItsOwnCapsaWithOtherSigningKeys_IsFingerprintMismatch()
        {
            var otherKeys = SigningKeysOf(ReceiveScenario.OtherKey);
            AssertAll(
                "FINGERPRINT_MISMATCH",
                null,
                ReceiveScenario.CreatorId,
                ("the creator signing keys of another bundle", r => r["creatorSigningKeys"] = otherKeys.DeepClone()),
                ("an encryption hash with one digit changed", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    keys["encryptionKeysHash"] = ChangedHash(Text(keys["encryptionKeysHash"]));
                }),
                ("an ML-DSA key of another party", r => r["creatorSigningKeys"]!.AsObject()["mlDsa87PublicKey"] = Text(otherKeys["mlDsa87PublicKey"])),
                ("an ECDSA key of another party", r => r["creatorSigningKeys"]!.AsObject()["ecdsaP384PublicKey"] = Text(otherKeys["ecdsaP384PublicKey"])),
                ("the creator's own entry with another fingerprint", r => Entry(r)["fingerprint"] = ReceiveScenario.OtherKey.Fingerprint));
        }

        [Fact]
        public void TheRecipientFetchingTheCapsaWithOtherSigningKeys_IsSignatureVerificationFailed()
        {
            // The recipient does not see the creator's entry: only the signatures can tell
            var otherKeys = SigningKeysOf(ReceiveScenario.OtherKey);
            AssertAll(
                "SIGNATURE_VERIFICATION_FAILED",
                ("the creator signing keys of another bundle", r => r["creatorSigningKeys"] = otherKeys.DeepClone()),
                ("an encryption hash with one digit changed", r =>
                {
                    var keys = r["creatorSigningKeys"]!.AsObject();
                    keys["encryptionKeysHash"] = ChangedHash(Text(keys["encryptionKeysHash"]));
                }),
                ("an ML-DSA key of another party", r => r["creatorSigningKeys"]!.AsObject()["mlDsa87PublicKey"] = Text(otherKeys["mlDsa87PublicKey"])),
                ("an ECDSA key of another party", r => r["creatorSigningKeys"]!.AsObject()["ecdsaP384PublicKey"] = Text(otherKeys["ecdsaP384PublicKey"])));
        }

        // ---- the keychain digests ----

        [Fact]
        public void KeychainDigestsThatAreNotTheSignedList_AreSignatureVerificationFailed()
        {
            AssertAll(
                "SIGNATURE_VERIFICATION_FAILED",
                ("no digests", r => r["keychain"]!.AsObject().Remove("digests")),
                ("an empty list", r => SetDigests(r, new string[0])),
                ("not an array", r => r["keychain"]!.AsObject()["digests"] = "digests"),
                ("null", r => r["keychain"]!.AsObject()["digests"] = null),
                ("a digest listed twice", r => SetDigests(r, Digests(r).Concat(new[] { Digests(r)[0] }))),
                ("an item that is not a string", r => r["keychain"]!.AsObject()["digests"] = new JsonArray(1, 2)),
                ("an item in uppercase", r => SetDigests(r, new[] { Digests(r)[0].ToUpperInvariant() }.Concat(Digests(r).Skip(1)))),
                ("an item of 63 characters", r => SetDigests(r, new[] { Digests(r)[0].Substring(1) }.Concat(Digests(r).Skip(1)))),
                ("the first two swapped", r => SetDigests(r, new[] { Digests(r)[1], Digests(r)[0] }.Concat(Digests(r).Skip(2)))),
                ("the list reversed", r => SetDigests(r, Digests(r).Reverse())),
                ("the first one removed", r => SetDigests(r, Digests(r).Skip(1))),
                ("the last one removed", r => SetDigests(r, Digests(r).Take(Digests(r).Count - 1))),
                ("one appended", r => SetDigests(r, Digests(r).Concat(new[] { new string('0', 64) }))),
                ("one replaced", r => SetDigests(r, new[] { new string('0', 64) }.Concat(Digests(r).Skip(1)))),
                ("the callers entry digest not in it", r => SetDigests(r, Digests(r).Select(d => ChangedHash(d)))),
                ("more than a hundred", r => SetDigests(r, Enumerable.Range(0, 101).Select(i => i.ToString("x64"))))
                );
        }

        [Fact]
        public void ALocalCapsaThatStatesDigests_IsSignatureVerificationFailed()
        {
            var response = Scenario.CompleteResponse();

            var error = Refusal(Scenario, response, localKeychain: true);

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
        }

        [Fact]
        public void ALocalCapsaWithoutDigests_IsOpenedAndAFetchedOneIsNeverTreatedAsLocal()
        {
            var withoutDigests = Scenario.CompleteResponse();
            withoutDigests["keychain"]!.AsObject().Remove("digests");

            var fetched = Refusal(Scenario, Clone(withoutDigests));
            ExpectRefusal(fetched, "SIGNATURE_VERIFICATION_FAILED", CapsaId);

            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            using var local = CapsaDecryptor.Decrypt(Element(withoutDigests), CapsaId, ring, ReceiveScenario.RecipientId, localKeychain: true);
            local.Subject.Should().Be("Test subject");
        }

        [Fact]
        public void AResponseThatHoldsTheCompleteKeychainAndItsDigests_IsOpened()
        {
            using var asRecipient = Open(Scenario, Scenario.CompleteResponse(), ReceiveScenario.RecipientId);
            using var asCreator = Open(Scenario, Scenario.CompleteResponse(ReceiveScenario.CreatorId), ReceiveScenario.CreatorId);

            asRecipient.Subject.Should().Be("Test subject");
            asCreator.Subject.Should().Be("Test subject");
        }

        // ---- values that are signed ----

        [Fact]
        public void AnySignedValueChangedAfterSigning_IsSignatureVerificationFailed()
        {
            AssertAll(
                "SIGNATURE_VERIFICATION_FAILED",
                ("encryptedSubject is another value of the same length", r => r["encryptedSubject"] = OtherValue(Text(r["encryptedSubject"]))),
                ("subjectIV is another value", r => r["subjectIV"] = OtherValue(Text(r["subjectIV"]))),
                ("subjectAuthTag is another value", r => r["subjectAuthTag"] = OtherValue(Text(r["subjectAuthTag"]))),
                ("encryptedBody is another value", r => r["encryptedBody"] = OtherValue(Text(r["encryptedBody"]))),
                ("bodyIV is another value", r => r["bodyIV"] = OtherValue(Text(r["bodyIV"]))),
                ("bodyAuthTag is another value", r => r["bodyAuthTag"] = OtherValue(Text(r["bodyAuthTag"]))),
                ("encryptedStructured is another value", r => r["encryptedStructured"] = OtherValue(Text(r["encryptedStructured"]))),
                ("structuredIV is another value", r => r["structuredIV"] = OtherValue(Text(r["structuredIV"]))),
                ("structuredAuthTag is another value", r => r["structuredAuthTag"] = OtherValue(Text(r["structuredAuthTag"]))),
                ("the subject is removed", r =>
                {
                    r.Remove("encryptedSubject");
                    r.Remove("subjectIV");
                    r.Remove("subjectAuthTag");
                }),
                ("the subject and the body change places", r =>
                {
                    (r["encryptedSubject"], r["encryptedBody"]) = (r["encryptedBody"]!.DeepClone(), r["encryptedSubject"]!.DeepClone());
                    (r["subjectIV"], r["bodyIV"]) = (r["bodyIV"]!.DeepClone(), r["subjectIV"]!.DeepClone());
                    (r["subjectAuthTag"], r["bodyAuthTag"]) = (r["bodyAuthTag"]!.DeepClone(), r["subjectAuthTag"]!.DeepClone());
                }),
                ("a subject is left without its tag", r => r.Remove("subjectAuthTag")),
                ("a body is left without its IV", r => r.Remove("bodyIV")),
                ("a structured field is left without its tag", r => r.Remove("structuredAuthTag")),
                ("a tag is left without its field", r =>
                {
                    r.Remove("encryptedBody");
                    r.Remove("bodyIV");
                }),
                ("a file mimetype is changed", r => File(r)["mimetype"] = "application/pdf"),
                ("a file size is changed", r => File(r)["size"] = File(r)["size"]!.GetValue<long>() + 1),
                ("a file hash is changed", r => File(r)["hash"] = new string('0', 64)),
                ("a file IV is changed", r => File(r)["iv"] = OtherValue(Text(File(r)["iv"]))),
                ("a file tag is changed", r => File(r)["authTag"] = OtherValue(Text(File(r)["authTag"]))),
                ("an encrypted file name is changed", r => File(r)["encryptedFilename"] = OtherValue(Text(File(r)["encryptedFilename"]))),
                ("a file name IV is changed", r => File(r)["filenameIV"] = OtherValue(Text(File(r)["filenameIV"]))),
                ("a file name tag is changed", r => File(r)["filenameAuthTag"] = OtherValue(Text(File(r)["filenameAuthTag"]))),
                ("a file ID is changed", r => File(r)["fileId"] = "file_AAAAAAAAAAAAAAAA.enc"),
                ("a compressed file loses its compression members", r =>
                {
                    File(r).Remove("compressed");
                    File(r).Remove("compressionAlgorithm");
                    File(r).Remove("originalSize");
                }),
                ("a file original size is changed", r => File(r)["originalSize"] = File(r)["originalSize"]!.GetValue<long>() + 1),
                ("a file gains a transform", r => File(r, 1)["transform"] = "https://example.com/t"),
                ("the files change places", r => r["files"] = new JsonArray(File(r, 1).DeepClone(), File(r, 0).DeepClone())),
                ("a file is removed", r => r["files"] = new JsonArray(File(r, 0).DeepClone())),
                ("keyCommitment is another value", r => r["keyCommitment"] = new string('0', 64)),
                ("the creator is another party", r => r["creator"] = "party_impostor"),
                ("the creator is missing", r => r.Remove("creator")),
                ("a related package is added", r => r["metadata"] = new JsonObject { ["relatedPackages"] = new JsonArray(OtherCapsaId) }),
                ("the entry permissions are another valid value", r => Entry(r)["permissions"] = new JsonArray("delegate")),
                ("the entry gains a permission", r => Entry(r)["permissions"] = new JsonArray("read", "delegate")),
                ("the entry gains an actingFor", r => Entry(r)["actingFor"] = new JsonArray("party_other")),
                ("the entry salt is another value", r => Entry(r)["salt"] = Filled(16, 9)),
                ("the entry party is another party", r => Entry(r)["party"] = "party_other"),
                ("the entry fingerprint is another fingerprint", r => Entry(r)["fingerprint"] = ReceiveScenario.OtherKey.Fingerprint),
                ("one bit of the entry kemCiphertext", r => Entry(r)["kemCiphertext"] = OtherValue(Text(Entry(r)["kemCiphertext"]))),
                ("the other entry's kemCiphertext", r => Entry(r, 1)["kemCiphertext"] = OtherValue(Text(Entry(r, 1)["kemCiphertext"]))),
                ("the ML-DSA signature is another value", r => Signature(r, 0)["signature"] = OtherValue(Text(Signature(r, 0)["signature"]))),
                ("the ECDSA signature is another value", r => Signature(r, 1)["signature"] = OtherValue(Text(Signature(r, 1)["signature"]))));
        }

        [Fact]
        public async Task TheOrderOfTheRelatedPackages_IsSigned()
        {
            var first = "capsa_" + new string('a', 22);
            var second = "capsa_" + new string('b', 22);
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                configure: builder => builder.EditMetadata(m => m.RelatedPackages = new[] { first, second }));
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, ReceiveScenario.RecipientId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            using (CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId))
            {
            }

            response["metadata"]!.AsObject()["relatedPackages"] = new JsonArray(second, first);
            var error = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), built.Capsa.PackageId, ring, ReceiveScenario.RecipientId));

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", built.Capsa.PackageId);
        }

        [Fact]
        public void ValuesThatAreNotSigned_CanChangeAndTheCapsaStillVerifies()
        {
            var response = Scenario.Response();
            response["status"] = "soft_deleted";
            response["createdAt"] = "2030-05-05T10:00:00.000Z";
            response["updatedAt"] = "2031-05-05T10:00:00.000Z";
            response["totalSize"] = 123456789;
            response["accessControl"] = new JsonObject { ["expiresAt"] = "2040-01-01T00:00:00.000Z" };
            response["metadata"] = new JsonObject
            {
                ["label"] = "another label",
                ["tags"] = new JsonArray("a", "b"),
                ["notes"] = "other notes",
            };

            using var result = Open(Scenario, response);

            result.Subject.Should().Be("Test subject");
            result.Status.Should().Be(CapsaStatus.SoftDeleted);
            result.Metadata!.Label.Should().Be("another label");
            result.AccessControl.ExpiresAt.Should().Be("2040-01-01T00:00:00.000Z");
        }

        [Fact]
        public void TotalSize_IsTheSumOfTheSignedFileSizesWhateverTheMemberSays()
        {
            var response = Scenario.Response();
            response["totalSize"] = 1;
            var sum = Scenario.Built.Capsa.Files.Sum(file => file.Size);

            using var result = Open(Scenario, response);

            result.Stats.TotalSize.Should().Be(sum);
        }

        [Fact]
        public void EitherSignatureFlipped_GivesTheSameCodeAndMessage()
        {
            var one = Refusal(Scenario, Edited(r => Signature(r, 0)["signature"] = OtherValue(Text(Signature(r, 0)["signature"]))));
            var two = Refusal(Scenario, Edited(r => Signature(r, 1)["signature"] = OtherValue(Text(Signature(r, 1)["signature"]))));

            ExpectRefusal(one, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
            ExpectRefusal(two, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
            one.Message.Should().Be(two.Message);
        }

        [Fact]
        public async Task TheSignaturesOfAnotherCapsaOfTheSameCreator_AreRefused()
        {
            var another = await ReceiveScenario.CreateAsync();
            var response = Edited(r => r["signatures"] = another.Response()["signatures"]!.DeepClone());

            var error = Refusal(Scenario, response);

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
        }

        [Fact]
        public async Task AKeychainEntryMovedInFromAnotherCapsaForTheSameParty_IsRefused()
        {
            var another = await ReceiveScenario.CreateAsync();
            var moved = another.Response()["keychain"]!["keys"]![0]!.DeepClone();
            var response = Edited(r => r["keychain"]!.AsObject()["keys"] = new JsonArray(moved));

            var error = Refusal(Scenario, response);

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
        }

        // ---- after verification ----

        private static async Task<(ReceiveScenario Scenario, JsonObject Response)> DelegatedRecipientAsync(string forParty)
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                ReceiveScenario.CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                subject: "Delegated",
                body: null,
                extraPartyKeys: new[] { ReceiveScenario.DelegateKey.ForParty(ReceiveScenario.DelegateId, new[] { ReceiveScenario.RecipientId }) },
                configure: builder => builder.SetRecipient(new RecipientConfig { PartyId = ReceiveScenario.RecipientId, Permissions = Array.Empty<string>() }));
            var response = TestHelpers.ResponseObjectFor(built, ReceiveScenario.CreatorId, ReceiveScenario.CreatorKey, forParty);
            return (new ReceiveScenario(built), response);
        }

        [Fact]
        public async Task ADelegatedRecipientWhoseEntryHasNoKey_IsNoEncryptedKey()
        {
            var (delegated, response) = await DelegatedRecipientAsync(ReceiveScenario.RecipientId);
            var recipientEntry = delegated.Built.Capsa.Keychain.Keys.Single(entry => entry.Party == ReceiveScenario.RecipientId);
            recipientEntry.EncryptedKey.Should().BeEmpty();
            recipientEntry.KemCiphertext.Should().BeEmpty();
            recipientEntry.Permissions.Should().BeEmpty();
            recipientEntry.Fingerprint.Should().Be(ReceiveScenario.RecipientKey.Fingerprint);

            var error = Refusal(delegated, response);

            ExpectRefusal(error, "NO_ENCRYPTED_KEY", delegated.CapsaId);
        }

        [Fact]
        public async Task ADelegatedRecipientWithItsOnlyEntryAndNoPartyId_IsNoEncryptedKey()
        {
            var (delegated, response) = await DelegatedRecipientAsync(ReceiveScenario.RecipientId);
            response["keychain"]!.AsObject()["keys"] = new JsonArray(Entry(response, 0).DeepClone());
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var error = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(Element(response), delegated.CapsaId, ring, null));

            ExpectRefusal(error, "NO_ENCRYPTED_KEY", delegated.CapsaId);
        }

        [Fact]
        public async Task ADelegatedRecipientsCapsa_IsOpenedByItsDelegate()
        {
            var (delegated, response) = await DelegatedRecipientAsync(ReceiveScenario.DelegateId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.DelegateKey.PrivateKeyBundle);

            using var result = CapsaDecryptor.Decrypt(Element(response), delegated.CapsaId, ring, ReceiveScenario.DelegateId);

            result.Subject.Should().Be("Delegated");
        }

        [Fact]
        public void ACallerThatIsNotInTheKeychain_IsNotInKeychain()
        {
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);

            var error = Refusal(Scenario, Scenario.Response(), "party_nobody", ring);

            ExpectRefusal(error, "NOT_IN_KEYCHAIN", CapsaId);
        }

        [Fact]
        public void NoBundleWithTheEntrysFingerprint_IsPrivateKeyNotAvailable()
        {
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.OtherKey.PrivateKeyBundle);

            var error = Refusal(Scenario, Scenario.Response(), ReceiveScenario.RecipientId, ring);

            ExpectRefusal(error, "PRIVATE_KEY_NOT_AVAILABLE", CapsaId, fingerprint: ReceiveScenario.RecipientKey.Fingerprint);
        }

        [Fact]
        public void AFlippedBitInTheWrappedKeyOrItsIv_IsKeyDecryptionFailed()
        {
            // The entry digest does not cover them; the wrapped key's own tag does
            AssertAll(
                "KEY_DECRYPTION_FAILED",
                ("the wrapped key", r => Entry(r)["encryptedKey"] = OtherValue(Text(Entry(r)["encryptedKey"]))),
                ("the IV of the wrapped key", r => Entry(r)["iv"] = OtherValue(Text(Entry(r)["iv"]))));
        }

        [Fact]
        public void AKeyCommitmentThatIsNotTheMasterKeys_IsKeyDecryptionFailed()
        {
            // Signed by the creator, so the signatures are good: the receiver still refuses to use another key
            var response = Scenario.Response();
            response["keyCommitment"] = new string('0', 64);
            Sign(Scenario, response);

            ExpectRefusal(Refusal(Scenario, response), "KEY_DECRYPTION_FAILED", CapsaId);
        }

        // ---- private key bundle texts ----

        [Fact]
        public void APrivateKeyBundleThatIsNotValid_IsInvalidPrivateKey()
        {
            var tampered = JsonNode.Parse(ReceiveScenario.RecipientKey.PrivateKeyBundle)!.AsObject();
            tampered["fingerprint"] = ReceiveScenario.OtherKey.Fingerprint;
            var response = Scenario.Response();

            foreach (var text in new[]
            {
                TestHelpers.NotAPrivateKeyBundle,
                string.Empty,
                TestHelpers.PemShapedPrivateKey,
                ReceiveScenario.RecipientKey.PublicKeyBundle.ToJson(),
                ReceiveScenario.RecipientKey.PrivateKeyBundle.Replace("\"CAPSARA-PQ1\"", "\"OTHER\""),
                tampered.ToJsonString(),
            })
            {
                var error = Assert.Throws<CapsaraCapsaException>(() =>
                    CapsaDecryptor.Decrypt(Element(response), CapsaId, new[] { text }, ReceiveScenario.RecipientId, false));

                ExpectRefusal(error, "INVALID_PRIVATE_KEY", CapsaId);
            }
        }

        [Fact]
        public void AnInvalidPreviousPrivateKeyBundle_IsRefusedEvenWhenTheCurrentOneOpensTheCapsa()
        {
            var error = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(
                Element(Scenario.Response()),
                CapsaId,
                new[] { ReceiveScenario.RecipientKey.PrivateKeyBundle, TestHelpers.NotAPrivateKeyBundle },
                ReceiveScenario.RecipientId,
                false));

            ExpectRefusal(error, "INVALID_PRIVATE_KEY", CapsaId);
        }

        [Fact]
        public void TheTextFormOpensACapsaWithTheCurrentAndPreviousBundles()
        {
            using var result = CapsaDecryptor.Decrypt(
                Element(Scenario.Response()),
                CapsaId,
                new[] { ReceiveScenario.OtherKey.PrivateKeyBundle, ReceiveScenario.RecipientKey.PrivateKeyBundle },
                ReceiveScenario.RecipientId,
                false);

            result.Subject.Should().Be("Test subject");
        }

        [Fact]
        public void ABadSignatureAndABadPrivateKeyBundleInOneCall_ReportTheSignatureFirst()
        {
            var response = Edited(r => r["encryptedSubject"] = OtherValue(Text(r["encryptedSubject"])));

            var error = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), CapsaId, new[] { TestHelpers.NotAPrivateKeyBundle }, ReceiveScenario.RecipientId, false));

            ExpectRefusal(error, "SIGNATURE_VERIFICATION_FAILED", CapsaId);
        }

        [Fact]
        public void AnInvalidPrivateKeyBundle_IsReportedBeforeTheCallerIsLookedUp()
        {
            var error = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(Scenario.Response()), CapsaId, new[] { TestHelpers.NotAPrivateKeyBundle }, "party_nobody", false));

            ExpectRefusal(error, "INVALID_PRIVATE_KEY", CapsaId);
        }

        // ---- content ----

        [Fact]
        public void DecryptedTextThatIsNotValidUtf8_IsContentDecryptionFailedAndNothingIsReleased()
        {
            foreach (var field in new[] { "subject", "body" })
            {
                var response = Scenario.Response();
                ReplaceContentAndSign(Scenario, response, field, new byte[] { 0xff, 0xfe, 0x41 });

                var error = Refusal(Scenario, response);

                ExpectRefusal(error, "CONTENT_DECRYPTION_FAILED", CapsaId);
            }
        }

        [Fact]
        public void DecryptedStructuredDataThatIsNotUtf8OrNotAnObject_IsContentDecryptionFailed()
        {
            foreach (var bytes in new[]
            {
                new byte[] { 0x7b, 0xff, 0x7d },
                Encoding.UTF8.GetBytes("[1,2]"),
                Encoding.UTF8.GetBytes("\"text\""),
            })
            {
                var response = Scenario.Response();
                ReplaceContentAndSign(Scenario, response, "structured", bytes);

                ExpectRefusal(Refusal(Scenario, response), "CONTENT_DECRYPTION_FAILED", CapsaId);
            }
        }

        [Fact]
        public void ADecryptedFileNameThatIsNotUtf8_IsContentDecryptionFailed()
        {
            var response = Scenario.Response();
            var file = File(response);
            var iv = SuiteBytes.TryB64u(Text(file["filenameIV"]))!;
            using var aes = AesGcmProviderFactory.Create();
            var encrypted = aes.Encrypt(new byte[] { 0xc3, 0x28 }, Scenario.MasterKey(), iv);
            file["encryptedFilename"] = encrypted.EncryptedData;
            file["filenameAuthTag"] = encrypted.AuthTag;
            Sign(Scenario, response);

            ExpectRefusal(Refusal(Scenario, response), "CONTENT_DECRYPTION_FAILED", CapsaId);
        }

        [Fact]
        public void ALeadingByteOrderMarkInDecryptedText_IsContent()
        {
            var response = Scenario.Response();
            ReplaceContentAndSign(Scenario, response, "subject", new byte[] { 0xef, 0xbb, 0xbf, 0x41 });

            using var result = Open(Scenario, response);

            result.Subject.Should().Be("\ufeffA");
        }

        // ---- JSON text faults ----

        private static string JsonTextOf(JsonObject response) => response.ToJsonString();

        private static CapsaraCapsaException ParseRefusal(string text)
        {
            return Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.ParseCapsaText(text, CapsaId));
        }

        [Fact]
        public void ParseCapsaText_AValidResponse_IsParsedAndOpens()
        {
            var json = JsonTextOf(Scenario.Response());

            var parsed = CapsaDecryptor.ParseCapsaText(json, CapsaId);
            var fromBytes = CapsaDecryptor.ParseCapsaBody(Encoding.UTF8.GetBytes(json), CapsaId);

            parsed.GetProperty("id").GetString().Should().Be(CapsaId);
            fromBytes.GetProperty("id").GetString().Should().Be(CapsaId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            using var result = CapsaDecryptor.Decrypt(parsed, CapsaId, ring, ReceiveScenario.RecipientId);
            result.Subject.Should().Be("Test subject");
        }

        [Fact]
        public void ParseCapsaText_DuplicateAtTheTop_IsValidationErrorWithTheDuplicateMessage()
        {
            var json = JsonTextOf(Scenario.Response());
            var duplicate = "{\"id\":\"" + OtherCapsaId + "\"," + json.Substring(1);

            ExpectRefusal(ParseRefusal(duplicate), "VALIDATION_ERROR", CapsaId, ValidationMessages.DuplicateMember);
            var bytes = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.ParseCapsaBody(Encoding.UTF8.GetBytes(duplicate), CapsaId));
            ExpectRefusal(bytes, "VALIDATION_ERROR", CapsaId, ValidationMessages.DuplicateMember);
        }

        [Fact]
        public void ParseCapsaText_DuplicateInsideMetadataAKeychainEntryOrAFile_IsValidationError()
        {
            var response = Scenario.Response();
            response["metadata"] = new JsonObject { ["label"] = "x" };
            var json = JsonTextOf(response);

            foreach (var (label, pattern, injected) in new[]
            {
                ("metadata", "\"metadata\":{", "\"metadata\":{\"label\":\"y\","),
                ("keychain entry", "\"keys\":[{", "\"keys\":[{\"party\":\"party_other\","),
                ("file", "\"files\":[{", "\"files\":[{\"size\":5,"),
            })
            {
                var duplicate = json.Replace(pattern, injected);
                duplicate.Should().NotBe(json, label);

                ExpectRefusal(ParseRefusal(duplicate), "VALIDATION_ERROR", CapsaId, ValidationMessages.DuplicateMember);
            }
        }

        [Fact]
        public void ParseCapsaText_DuplicateInsideASignatureElement_IsInvalidSignatureSet()
        {
            var json = JsonTextOf(Scenario.Response());
            var duplicate = json.Replace("\"signatures\":[{", "\"signatures\":[{\"algorithm\":\"ML-DSA-87\",");

            duplicate.Should().NotBe(json);
            ExpectRefusal(ParseRefusal(duplicate), "INVALID_SIGNATURE_SET", CapsaId);
        }

        [Fact]
        public void ParseCapsaText_DuplicateInsideCreatorSigningKeys_IsInvalidPublicKey()
        {
            var json = JsonTextOf(Scenario.Response());
            var duplicate = json.Replace("\"creatorSigningKeys\":{", "\"creatorSigningKeys\":{\"encryptionKeysHash\":\"00\",");

            duplicate.Should().NotBe(json);
            ExpectRefusal(ParseRefusal(duplicate), "INVALID_PUBLIC_KEY", CapsaId);
        }

        [Fact]
        public void ParseCapsaText_DuplicateInsideALegacyCreatorKeyBundle_IsValidationErrorButTheSameCapsaWithoutItIsInvalidPublicKey()
        {
            var json = JsonTextOf(Scenario.Response());
            var duplicate = "{\"creatorKeyBundle\":{\"suite\":\"a\",\"suite\":\"b\"}," + json.Substring(1);
            var withoutDuplicate = "{\"creatorKeyBundle\":{\"suite\":\"a\"}," + json.Substring(1);

            ExpectRefusal(ParseRefusal(duplicate), "VALIDATION_ERROR", CapsaId, ValidationMessages.DuplicateMember);

            var parsed = CapsaDecryptor.ParseCapsaText(withoutDuplicate, CapsaId);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            var error = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.Decrypt(parsed, CapsaId, ring, ReceiveScenario.RecipientId));
            ExpectRefusal(error, "INVALID_PUBLIC_KEY", CapsaId);
        }

        [Fact]
        public void ParseCapsaText_MemberNamesAreComparedAfterUnescaping()
        {
            var json = JsonTextOf(Scenario.Response());
            var duplicate = "{\"\\u0069d\":\"" + OtherCapsaId + "\"," + json.Substring(1);

            ExpectRefusal(ParseRefusal(duplicate), "VALIDATION_ERROR", CapsaId, ValidationMessages.DuplicateMember);
        }

        [Fact]
        public void ParseCapsaText_AnUnpairedSurrogateEscape_IsAFaultOfTheObjectThatHoldsIt()
        {
            var response = Scenario.Response();
            response["metadata"] = new JsonObject { ["label"] = "x" };
            var json = JsonTextOf(response).Replace("\"label\":\"x\"", "\"label\":\"x\\ud800\"");

            ExpectRefusal(ParseRefusal(json), "VALIDATION_ERROR", CapsaId, ValidationMessages.NotUnicode);
        }

        [Fact]
        public void ParseCapsaBody_BytesThatAreNotUtf8_AreValidationError()
        {
            var bytes = Encoding.ASCII.GetBytes("{\"id\":\"").Concat(new byte[] { 0xff, 0xfe }).Concat(Encoding.ASCII.GetBytes("\"}")).ToArray();

            var error = Assert.Throws<CapsaraCapsaException>(() => CapsaDecryptor.ParseCapsaBody(bytes, CapsaId));

            ExpectRefusal(error, "VALIDATION_ERROR", CapsaId, ValidationMessages.NotUnicode);
        }

        [Fact]
        public void ParseCapsaText_ARawUnpairedSurrogate_IsValidationErrorWithTheNotUnicodeMessage()
        {
            var json = JsonTextOf(Scenario.Response());
            var withSurrogate = json.Replace("\"status\":\"active\"", "\"status\":\"act\ud800ive\"");

            withSurrogate.Should().NotBe(json);
            ExpectRefusal(ParseRefusal(withSurrogate), "VALIDATION_ERROR", CapsaId, ValidationMessages.NotUnicode);
        }

        [Fact]
        public void ParseCapsaText_TruncatedOverDeepOrNotAnObject_IsInvalidResponse()
        {
            var json = JsonTextOf(Scenario.Response());
            var overDeep = "{\"a\":" + new string('[', 64) + new string(']', 64) + "}";
            var overDeepRoot = new string('[', 65) + new string(']', 65);

            foreach (var text in new[] { json.Substring(0, json.Length / 2), overDeep, overDeepRoot, "[]", "\"capsa\"", "5", "null", string.Empty, "{\"a\":1,\"a\":2" })
            {
                var error = ParseRefusal(text);

                error.Code.Should().Be("INVALID_RESPONSE", text.Length > 50 ? text.Substring(0, 50) : text);
                error.StatusCode.Should().Be(0);
                error.Message.Should().Be("Invalid capsa response for capsa " + CapsaId);
                error.Details!.Value.GetProperty("capsaId").GetString().Should().Be(CapsaId);
            }
        }

        [Fact]
        public void ParseCapsaText_SixtyFourOpenContainersInsideAnObject_AreAccepted()
        {
            var text = "{\"a\":" + new string('[', 63) + new string(']', 63) + "}";

            CapsaDecryptor.ParseCapsaText(text, CapsaId).ValueKind.Should().Be(JsonValueKind.Object);
        }

        [Fact]
        public void CapsaFaultCode_NamesTheNearestObject()
        {
            CapsaDecryptor.CapsaFaultCode(new object[] { "signatures", 0 }).Should().Be("INVALID_SIGNATURE_SET");
            CapsaDecryptor.CapsaFaultCode(new object[] { "signatures", 1 }).Should().Be("INVALID_SIGNATURE_SET");
            CapsaDecryptor.CapsaFaultCode(new object[] { "creatorSigningKeys" }).Should().Be("INVALID_PUBLIC_KEY");
            CapsaDecryptor.CapsaFaultCode(new object[] { "creatorSigningKeys", "deeper" }).Should().Be("INVALID_PUBLIC_KEY");
            CapsaDecryptor.CapsaFaultCode(Array.Empty<object>()).Should().Be("VALIDATION_ERROR");
            CapsaDecryptor.CapsaFaultCode(new object[] { "metadata" }).Should().Be("VALIDATION_ERROR");
            CapsaDecryptor.CapsaFaultCode(new object[] { "signatures" }).Should().Be("VALIDATION_ERROR");
            CapsaDecryptor.CapsaFaultCode(new object[] { "keychain", "keys", 0 }).Should().Be("VALIDATION_ERROR");
        }

        // ---- file downloads ----

        private static void ExpectFileRefusal(Action act, string code, string fileId)
        {
            var error = Assert.Throws<CapsaraCapsaException>(act);
            error.Code.Should().Be(code);
            error.StatusCode.Should().Be(0);
            error.Message.Should().Be(SuiteCodes.MessageFor(code));
            error.Details!.Value.GetRawText().Should().Be("{\"capsaId\":\"" + CapsaId + "\",\"fileId\":\"" + fileId + "\"}");
        }

        private static (byte[] Key, VerifiedFile File, string FileId) Download(int index)
        {
            using var decrypted = Open(Scenario, Scenario.Response(), ReceiveScenario.RecipientId);
            var file = decrypted.Files[index];
            return ((byte[])decrypted.GetMasterKey().Clone(), VerifiedFileOf(file), file.FileId);
        }

        private static byte[] Decrypt(byte[] key, VerifiedFile file, byte[] blob, string fileId, long max = 1_073_741_824) =>
            CapsaDecryptor.DecryptFileBlob(key, file, blob, CapsaId, fileId, max);

        [Fact]
        public void DecryptFileBlob_RightBlobsDecryptAndDecompress()
        {
            var (key0, file0, id0) = Download(0);
            var (key1, file1, id1) = Download(1);

            Decrypt(key0, file0, Scenario.Blob(0), id0).Should().Equal(ReceiveScenario.CompressibleContent);
            Decrypt(key1, file1, Scenario.Blob(1), id1).Should().Equal(ReceiveScenario.RawContent);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void DecryptFileBlob_ABlobWithOneFlippedBit_IsFileHashMismatch(int index)
        {
            var (key, file, id) = Download(index);
            var blob = Scenario.Blob(index);
            blob[blob.Length - 1] ^= 0x01;

            ExpectFileRefusal(() => Decrypt(key, file, blob, id), "FILE_HASH_MISMATCH", id);
        }

        [Fact]
        public void DecryptFileBlob_ALongerShorterOrOtherBlob_IsFileHashMismatch()
        {
            var (key, file, id) = Download(0);
            var blob = Scenario.Blob(0);

            foreach (var other in new[]
            {
                blob.Take(blob.Length - 1).ToArray(),
                blob.Concat(new byte[] { 0 }).ToArray(),
                Scenario.Blob(1),
                Array.Empty<byte>(),
            })
            {
                ExpectFileRefusal(() => Decrypt(key, file, other, id), "FILE_HASH_MISMATCH", id);
            }
        }

        [Fact]
        public void DecryptFileBlob_TheHashIsCheckedBeforeAnyDecryption()
        {
            // Under another key the blob would not open, but the blob is not the signed one, so it is the hash that fails
            var blob = Scenario.Blob(1);
            blob[0] ^= 0x01;
            var (_, file, id) = Download(1);

            ExpectFileRefusal(() => Decrypt(new byte[32], file, blob, id), "FILE_HASH_MISMATCH", id);
        }

        [Fact]
        public void DecryptFileBlob_CorrectHashButWrongTag_IsDownloadFailed()
        {
            var (key, file, id) = Download(1);
            var tampered = Scenario.Blob(1);
            tampered[0] ^= 0x01;
            file.Hash = HashProvider.ComputeHash(tampered);

            ExpectFileRefusal(() => Decrypt(key, file, tampered, id), "DOWNLOAD_FAILED", id);
        }

        [Fact]
        public void DecryptFileBlob_RightBlobUnderAnotherMasterKey_IsDownloadFailed()
        {
            var (_, file, id) = Download(1);

            ExpectFileRefusal(() => Decrypt(Filled32(0x42), file, Scenario.Blob(1), id), "DOWNLOAD_FAILED", id);
        }

        private static byte[] Filled32(byte value) => Enumerable.Repeat(value, 32).ToArray();

        [Fact]
        public void DecryptFileBlob_AnIvOrTagThatIsNotInItsExactEncoding_IsDownloadFailed()
        {
            var (key, file, id) = Download(1);

            foreach (var change in new Action<VerifiedFile>[]
            {
                f => f.IV = Filled(11, 1),
                f => f.IV = string.Empty,
                f => f.AuthTag = Filled(15, 1),
                f => f.AuthTag = f.AuthTag + "=",
            })
            {
                var copy = VerifiedFileOf(Scenario.Built.Capsa.Files[1]);
                change(copy);
                ExpectFileRefusal(() => Decrypt(key, copy, Scenario.Blob(1), id), "DOWNLOAD_FAILED", id);
            }

            file.Size.Should().Be(ReceiveScenario.RawContent.Length);
        }

        [Fact]
        public void DecryptFileBlob_ASignedOriginalSizeAboveTheMaximum_IsDownloadFailed()
        {
            var (key, file, id) = Download(0);
            var blob = Scenario.Blob(0);

            ExpectFileRefusal(() => Decrypt(key, file, blob, id, ReceiveScenario.CompressibleContent.Length - 1), "DOWNLOAD_FAILED", id);
            Decrypt(key, file, blob, id, ReceiveScenario.CompressibleContent.Length).Should().Equal(ReceiveScenario.CompressibleContent);
        }

        [Fact]
        public void DecryptFileBlob_TheMaximumIsNotAppliedToAFileThatIsNotCompressed()
        {
            var (key, file, id) = Download(1);

            Decrypt(key, file, Scenario.Blob(1), id, 1).Should().Equal(ReceiveScenario.RawContent);
        }

        [Fact]
        public void DecryptFileBlob_AnOriginalSizeBeyondWhatCanBeHeld_IsRefusedWithoutDecompressing()
        {
            var (key, file, id) = Download(0);
            file.OriginalSize = long.MaxValue;

            ExpectFileRefusal(() => Decrypt(key, file, Scenario.Blob(0), id), "DOWNLOAD_FAILED", id);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(-1)]
        public void DecryptFileBlob_ACompressedFileThatDoesNotComeToItsSignedSize_IsDownloadFailed(int difference)
        {
            var (key, file, id) = Download(0);
            file.OriginalSize = ReceiveScenario.CompressibleContent.Length + difference;

            ExpectFileRefusal(() => Decrypt(key, file, Scenario.Blob(0), id), "DOWNLOAD_FAILED", id);
        }

        [Fact]
        public void DecryptFileBlob_ACompressedFileWithoutAUsableOriginalSize_IsDownloadFailed()
        {
            foreach (long? size in new long?[] { null, 0, -5 })
            {
                var (key, file, id) = Download(0);
                file.OriginalSize = size;

                ExpectFileRefusal(() => Decrypt(key, file, Scenario.Blob(0), id), "DOWNLOAD_FAILED", id);
            }
        }

        [Fact]
        public void DecryptFileBlob_APlainFileThatClaimsToBeCompressed_IsDownloadFailed()
        {
            var (key, file, id) = Download(1);
            file.Compressed = true;
            file.OriginalSize = ReceiveScenario.RawContent.Length;

            ExpectFileRefusal(() => Decrypt(key, file, Scenario.Blob(1), id), "DOWNLOAD_FAILED", id);
        }
    }
}
