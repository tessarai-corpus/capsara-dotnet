// Every CAPSARA-PQ1 test vector (Fixtures/pq1), run against the real SDK internals.
//
// The vector files are found at run time by walking up from the test binary's directory until a
// directory holding tests/Capsara.SDK.Tests/Fixtures/pq1 is found. A missing or empty file, a file of the wrong
// kind, or a file with another number of vectors than the tables below pins fails its test.
// Nothing is skipped.
//
// Which file runs where:
//
//   encoding.json, combiner.json         run here through SuiteBytes and KeyWrap.Combine (the .NET SDK
//                                        has no separate crypto library)
//   fingerprint.json                     whole-bundle and creatorSigningKeys fingerprints
//   private-bundle.json                  KeyBundles.LoadPrivateBundle
//   wrap.json, key-commitment.json       binding, wrap key, wrap, unwrap, commitment
//   entry-digest.json, file-digest.json, text-digest.json, canonical-string.json
//   signatures.json                      DualSignature.Verify
//   kem-decaps.json, kem-draft-b3.json   KeyWrap.Decapsulate on a bundle holding only the vector's
//                                        seed and scalar; only the final shared secret is exposed
//   capsa.json                           the receiver, every response, every file blob
//   verify-capsa.json                    CapsaraClient.VerifyCapsa, see Pq1VectorTests.Verify.cs
//   negative.json, appliesTo ["sdk"]     six operations, see Pq1VectorTests.Negative.cs
//   negative.json, appliesTo ["server"]  not run: upload and register-key are server operations
//   legacy/                              not run: old-shape fixtures read only by server vectors
//
// Where the SDK exposes only the final value of a computation and not an intermediate value a
// vector also lists, only the final value is compared, and a comment says so.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        // ---- pinned counts ----

        /// <summary>
        /// How many vectors each file this class runs must hold. A file with another count fails its
        /// test, so a regenerated vector set cannot gain or lose a vector unnoticed: the numbers are
        /// changed here, by hand, when the vectors are.
        /// </summary>
        private static readonly (string File, int Count)[] VectorsPerFile =
        {
            ("canonical-string.json", 13),
            ("capsa.json", 4),
            ("combiner.json", 5),
            ("encoding.json", 28),
            ("entry-digest.json", 15),
            ("file-digest.json", 14),
            ("fingerprint.json", 4),
            ("kem-decaps.json", 8),
            ("kem-draft-b3.json", 10),
            ("key-commitment.json", 4),
            ("negative.json", 532),
            ("private-bundle.json", 5),
            ("signatures.json", 15),
            ("text-digest.json", 11),
            ("verify-capsa.json", 212),
            ("wrap.json", 5),
        };

        /// <summary>How many vectors of negative.json an SDK runs for each operation: 299 in all. The other 233 are the server's.</summary>
        private static readonly (string Operation, int Count)[] SdkVectorsPerOperation =
        {
            ("verify-bundle", 27),
            ("load-private-bundle", 22),
            ("decrypt-capsa", 160),
            ("decrypt-file", 14),
            ("unwrap", 1),
            ("build", 69),
            ("call", 6),
        };

        /// <summary>The negative vectors whose input is JSON text the SDK parses itself: a capsa response body, a bundle, or a party keys response body.</summary>
        private static readonly string[] JsonTextVectors =
        {
            "N104-sdk",
            "N106-number-sdk",
            "N106-string-sdk",
            "N107b-sdk",
            "N112-accessControl-sdk",
            "N112-metadata-sdk",
            "N126-over-sdk",
            "N126-rounded-sdk",
            "N148-bundle-sdk",
            "N148-response-sdk",
            "N149-bundle-sdk",
            "N149-response-sdk",
            "N150-response-sdk",
            "N151-private-sdk",
            "N153-sdk",
            "N154-64-sdk",
            "N154-65-sdk",
            "N155-sdk",
            "N160-private-sdk",
            "N160-response-sdk",
            "N161-encoding-sdk",
            "N161-truncated-sdk",
            "N170-first-sdk",
            "N170-second-sdk",
            "N171-eighth-sdk",
            "N171-first-sdk",
            "N171-second-sdk",
            "N171-third-sdk",
            "N185-fifth-sdk",
            "N185-first-sdk",
            "N185-second-sdk",
            "N83-sdk",
            "N84-sdk",
            "N85-sdk",
        };

        /// <summary>The input members that carry a text the SDK parses itself, in any of its forms.</summary>
        private static readonly string[] TextMembers =
        {
            "capsaText",
            "capsaTextHex",
            "capsaTextParts",
            "publicKeyBundleText",
            "privateKeyBundleHex",
            "privateKeyBundleParts",
            "partiesBodyHex",
            "partiesBodyText",
        };

        // ---- harness failures ----

        /// <summary>A value that is not the expected one. Never mistaken for the SDK refusing an input.</summary>
        private sealed class VectorMismatch : Exception
        {
            public VectorMismatch(string message)
                : base(message)
            {
            }
        }

        /// <summary>The SDK (or the harness standing in for a step the SDK client performs) refused with this code.</summary>
        private sealed class Refused : Exception
        {
            public Refused(string code, string? reason = null)
                : base("refused with " + code)
            {
                Code = code;
                Reason = reason;
            }

            public string Code { get; }

            public string? Reason { get; }
        }

        // ---- loading ----

        private static readonly Lazy<string> VectorDirectoryOnce = new Lazy<string>(FindVectorDirectory);

        private static readonly object DocumentGate = new object();

        // The documents stay alive for the whole test run, so every JsonElement taken from them stays valid.
        private static readonly Dictionary<string, JsonDocument> Documents = new Dictionary<string, JsonDocument>(StringComparer.Ordinal);

        private static readonly Lazy<JsonElement[]> NegativeOnce = new Lazy<JsonElement[]>(() => Vectors("negative.json", "negative"));

        private static string VectorDirectory => VectorDirectoryOnce.Value;

        private static string FindVectorDirectory()
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory != null)
            {
                var candidate = Path.Combine(directory.FullName, "tests", "Capsara.SDK.Tests", "Fixtures", "pq1");
                if (Directory.Exists(candidate)) return candidate;
                directory = directory.Parent;
            }
            throw new InvalidOperationException(
                "tests/Capsara.SDK.Tests/Fixtures/pq1 was not found in any directory above " + AppContext.BaseDirectory);
        }

        private static int ExpectedFileCount(string file)
        {
            foreach (var entry in VectorsPerFile)
            {
                if (string.Equals(entry.File, file, StringComparison.Ordinal)) return entry.Count;
            }
            throw new InvalidOperationException(file + " has no expected count");
        }

        private static int ExpectedOperationCount(string operation)
        {
            foreach (var entry in SdkVectorsPerOperation)
            {
                if (string.Equals(entry.Operation, operation, StringComparison.Ordinal)) return entry.Count;
            }
            throw new InvalidOperationException(operation + " has no expected count");
        }

        private static JsonElement Document(string file)
        {
            lock (DocumentGate)
            {
                if (!Documents.TryGetValue(file, out var document))
                {
                    var path = Path.Combine(VectorDirectory, file);
                    // The vectors for the nesting limit hold values nested past the reader's default depth of 64
                    document = JsonDocument.Parse(File.ReadAllText(path, new UTF8Encoding(false)), new JsonDocumentOptions { MaxDepth = 512 });
                    Documents[file] = document;
                }
                return document.RootElement;
            }
        }

        /// <summary>
        /// The vectors of one file. A missing or empty file, one of another kind, or one that does not
        /// hold the expected number of vectors fails the test.
        /// </summary>
        private static JsonElement[] Vectors(string file, string kind)
        {
            var root = Document(file);
            Assert.Equal("capsara-pq1-vectors/1", OptStr(root, "schema"));
            Assert.Equal("CAPSARA-PQ1", OptStr(root, "suite"));
            Assert.Equal(kind, OptStr(root, "kind"));
            Assert.True(root.TryGetProperty("vectors", out var list) && list.ValueKind == JsonValueKind.Array, file + ": vectors is not an array");
            var vectors = list.EnumerateArray().ToArray();
            Assert.True(vectors.Length > 0, file + " has no vectors");
            Assert.True(
                vectors.Length == ExpectedFileCount(file),
                file + ": number of vectors is " + vectors.Length + ", expected " + ExpectedFileCount(file));
            return vectors;
        }

        /// <summary>The bytes of a file named by a vector, relative to the vector directory.</summary>
        private static byte[] ReadBlob(string relative) => File.ReadAllBytes(Path.Combine(VectorDirectory, relative));

        // ---- small helpers ----

        private static string Id(JsonElement vector) => Str(vector, "id");

        private static string Str(JsonElement value, string name)
        {
            if (value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var member) && member.ValueKind == JsonValueKind.String)
            {
                return member.GetString()!;
            }
            throw new VectorMismatch("member " + name + " is missing or not a string");
        }

        private static string? OptStr(JsonElement value, string name) =>
            value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var member) && member.ValueKind == JsonValueKind.String
                ? member.GetString()
                : null;

        private static JsonElement Member(JsonElement value, string name)
        {
            if (value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var member)) return member;
            throw new VectorMismatch("member " + name + " is missing");
        }

        private static bool Has(JsonElement value, string name) =>
            value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out _);

        private static byte[] Bytes(JsonElement value, string name) =>
            SuiteBytes.TryUnhex(Str(value, name)) ?? throw new VectorMismatch("member " + name + " is not lowercase hex");

        private static string[] StringArray(JsonElement value, string name) => StringsOf(Member(value, name), name);

        private static string[] StringsOf(JsonElement array, string name)
        {
            if (array.ValueKind != JsonValueKind.Array) throw new VectorMismatch("member " + name + " is not an array");
            var items = new List<string>();
            foreach (var item in array.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) throw new VectorMismatch("member " + name + " holds a non-string");
                items.Add(item.GetString()!);
            }
            return items.ToArray();
        }

        private static byte[] Slice(byte[] source, int offset, int length)
        {
            var result = new byte[length];
            Array.Copy(source, offset, result, 0, length);
            return result;
        }

        /// <summary>Runs an SDK call and turns an SDK refusal into a failure that names the step.</summary>
        private static T Step<T>(string what, Func<T> action)
        {
            try
            {
                return action();
            }
            catch (VectorMismatch)
            {
                throw;
            }
            catch (SuiteException error)
            {
                throw new VectorMismatch(what + ": refused with " + error.Code + " (" + error.Detail + ")");
            }
            catch (CapsaraException error)
            {
                throw new VectorMismatch(what + ": refused with " + error.Code + ": " + error.Message);
            }
            catch (CanonicalException error)
            {
                throw new VectorMismatch(what + ": canonical string refused: " + error.Message);
            }
            catch (ArgumentException error)
            {
                throw new VectorMismatch(what + ": " + error.GetType().Name + ": " + error.Message);
            }
        }

        private static string Show(object? value)
        {
            if (value == null) return "null";
            var text = value is string s ? "\"" + s + "\"" : value.ToString() ?? string.Empty;
            return text.Length > 300 ? text.Substring(0, 300) + "... (" + text.Length + " characters)" : text;
        }

        private static void Same<T>(string what, T got, T want)
        {
            if (!EqualityComparer<T>.Default.Equals(got, want))
            {
                throw new VectorMismatch(what + ": got " + Show(got) + ", want " + Show(want));
            }
        }

        private static void SameBytes(string what, byte[] got, byte[] want)
        {
            if (!SuiteBytes.AreEqual(got, want))
            {
                throw new VectorMismatch(what + ": got " + Show(SuiteBytes.Hex(got)) + ", want " + Show(SuiteBytes.Hex(want)));
            }
        }

        private static void SameStrings(string what, IReadOnlyList<string> got, IReadOnlyList<string> want)
        {
            if (!got.SequenceEqual(want, StringComparer.Ordinal))
            {
                throw new VectorMismatch(what + ": got [" + string.Join(", ", got) + "], want [" + string.Join(", ", want) + "]");
            }
        }

        private static void IsTrue(string what, bool condition)
        {
            if (!condition) throw new VectorMismatch(what);
        }

        /// <summary>JSON equality: object members in any order, numbers by value.</summary>
        private static bool JsonEqual(JsonElement a, JsonElement b)
        {
            if (a.ValueKind != b.ValueKind) return false;
            switch (a.ValueKind)
            {
                case JsonValueKind.Object:
                    var left = a.EnumerateObject().ToList();
                    if (left.Count != b.EnumerateObject().Count()) return false;
                    foreach (var property in left)
                    {
                        if (!b.TryGetProperty(property.Name, out var other) || !JsonEqual(property.Value, other)) return false;
                    }
                    return true;
                case JsonValueKind.Array:
                    var items = a.EnumerateArray().ToList();
                    var others = b.EnumerateArray().ToList();
                    if (items.Count != others.Count) return false;
                    for (var i = 0; i < items.Count; i++)
                    {
                        if (!JsonEqual(items[i], others[i])) return false;
                    }
                    return true;
                case JsonValueKind.String:
                    return string.Equals(a.GetString(), b.GetString(), StringComparison.Ordinal);
                case JsonValueKind.Number:
                    return a.TryGetDecimal(out var x) && b.TryGetDecimal(out var y)
                        ? x == y
                        : string.Equals(a.GetRawText(), b.GetRawText(), StringComparison.Ordinal);
                default:
                    return true;
            }
        }

        /// <summary>One line for a failed vector: the id and what went wrong, whatever the exception type.</summary>
        private static string Describe(string vid, Exception error)
        {
            switch (error)
            {
                case VectorMismatch mismatch:
                    return vid + ": " + mismatch.Message;
                case SuiteException suite:
                    return vid + ": refused with " + suite.Code + " (" + suite.Detail + ")";
                case CapsaraException capsara:
                    return vid + ": refused with " + capsara.Code + ": " + capsara.Message;
                default:
                    return vid + ": unexpected " + error.GetType().Name + ": " + error.Message;
            }
        }

        /// <summary>Runs every vector of a file and reports all failing vector names together.</summary>
        private static void RunVectors(string file, string kind, Action<JsonElement> check)
        {
            var vectors = Vectors(file, kind);
            var failures = new List<string>();
            foreach (var vector in vectors)
            {
                var vid = OptStr(vector, "id") ?? "(no id)";
                try
                {
                    check(vector);
                }
                catch (Exception error)
                {
                    failures.Add(Describe(vid, error));
                }
            }
            Assert.True(
                failures.Count == 0,
                failures.Count + " of " + vectors.Length + " " + file + " vectors failed:\n" + string.Join("\n", failures));
        }

        private static (RawPublicKeys Keys, string Fingerprint) CheckBundle(string what, JsonElement bundle, string? stated)
        {
            return Step(what, () =>
            {
                var keys = KeyBundles.CheckPublicBundle(new Capsara.SDK.Models.PublicKeyBundle(bundle), stated, out var fingerprint);
                return (keys, fingerprint);
            });
        }

        // ---- encoding.json, combiner.json ----

        [Fact]
        public void Encoding_vectors_decode_exactly_as_listed()
        {
            RunVectors("encoding.json", "encoding", vector =>
            {
                var input = Str(vector, "input");
                var valid = Member(vector, "valid").ValueKind == JsonValueKind.True;
                Assert.True(vector.TryGetProperty("requiredLength", out var required) && required.ValueKind == JsonValueKind.Number, "requiredLength is not a number");
                var length = required.GetInt32();
                var decoded = SuiteBytes.TryB64u(input, length);
                if (valid)
                {
                    IsTrue("a valid input was refused", decoded != null);
                    SameBytes("bytesHex", decoded!, Bytes(vector, "bytesHex"));
                }
                else
                {
                    IsTrue("an invalid input was accepted", decoded == null);
                }
            });
        }

        [Fact]
        public void Combiner_vectors_give_the_listed_shared_secret()
        {
            // labelHex and combinerInputHex are not exposed by the SDK: they are covered through the
            // shared secret, which depends on both.
            RunVectors("combiner.json", "combiner", vector =>
            {
                var shared = Step("Combine", () => KeyWrap.Combine(
                    Bytes(vector, "ssPqHex"),
                    Bytes(vector, "ssTHex"),
                    Bytes(vector, "ctTHex"),
                    Bytes(vector, "ekTHex")));
                SameBytes("sharedSecretHex", shared, Bytes(vector, "sharedSecretHex"));
            });
        }

        // ---- fingerprint.json, private-bundle.json ----

        private static void SameBundleMembers(string what, Capsara.SDK.Models.PublicKeyBundle got, JsonElement want)
        {
            Same(what + " suite", got.Suite, Str(want, "suite"));
            Same(what + " mlKem1024PublicKey", got.MlKem1024PublicKey, Str(want, "mlKem1024PublicKey"));
            Same(what + " ecdhP384PublicKey", got.EcdhP384PublicKey, Str(want, "ecdhP384PublicKey"));
            Same(what + " mlDsa87PublicKey", got.MlDsa87PublicKey, Str(want, "mlDsa87PublicKey"));
            Same(what + " ecdsaP384PublicKey", got.EcdsaP384PublicKey, Str(want, "ecdsaP384PublicKey"));
        }

        [Fact]
        public void Fingerprint_vectors_agree_from_the_whole_bundle_and_from_the_creator_signing_keys()
        {
            RunVectors("fingerprint.json", "fingerprint", vector =>
            {
                var fingerprint = Str(vector, "fingerprint");
                var statedBundle = Member(vector, "publicKeyBundle");

                // The whole bundle, with the stated fingerprint compared inside.
                var (keys, computed) = CheckBundle("CheckPublicBundle", statedBundle, fingerprint);
                Same("fingerprint of the bundle", computed, fingerprint);
                SameBundleMembers("PublicBundleOf the validated bundle", KeyBundles.PublicBundleOf(keys), statedBundle);

                // The intermediate values the SDK exposes.
                var encryptionInput = KeyBundles.EncryptionKeysInput(keys.MlKem, keys.Ecdh);
                var signingInput = KeyBundles.SigningKeysInput(keys.MlDsa, keys.Ecdsa);
                Same("encryptionKeysInputLength", encryptionInput.Length, Member(vector, "encryptionKeysInputLength").GetInt32());
                Same("signingKeysInputLength", signingInput.Length, Member(vector, "signingKeysInputLength").GetInt32());
                var encryptionHash = KeyBundles.EncryptionKeysHash(keys);
                var signingHash = KeyBundles.SigningKeysHash(keys.MlDsa, keys.Ecdsa);
                Same("encryptionKeysHash", SuiteBytes.Hex(encryptionHash), Str(vector, "encryptionKeysHash"));
                Same("signingKeysHash", SuiteBytes.Hex(signingHash), Str(vector, "signingKeysHash"));
                SameBytes("fingerprintInputHex", KeyBundles.FingerprintInput(encryptionHash, signingHash), Bytes(vector, "fingerprintInputHex"));

                // The second way: from creatorSigningKeys, as a receiver computes it.
                var creatorJson = Member(vector, "creatorSigningKeys");
                var creator = Step("ValidateCreatorSigningKeys", () => KeyBundles.ValidateCreatorSigningKeys(creatorJson));
                Same("fingerprint from creatorSigningKeys", KeyBundles.FingerprintOf(creator), fingerprint);
                SameBytes("creator ML-DSA key", creator.MlDsa, keys.MlDsa);
                SameBytes("creator ECDSA key", creator.Ecdsa, keys.Ecdsa);
                SameBytes("creator encryptionKeysHash", creator.EncryptionKeysHash, encryptionHash);
                Same("FingerprintOf the whole bundle", KeyBundles.FingerprintOf(keys), fingerprint);

                var made = KeyBundles.CreatorSigningKeysOf(keys);
                Same("CreatorSigningKeysOf mlDsa87PublicKey", made.MlDsa87PublicKey, Str(creatorJson, "mlDsa87PublicKey"));
                Same("CreatorSigningKeysOf ecdsaP384PublicKey", made.EcdsaP384PublicKey, Str(creatorJson, "ecdsaP384PublicKey"));
                Same("CreatorSigningKeysOf encryptionKeysHash", made.EncryptionKeysHash, Str(creatorJson, "encryptionKeysHash"));
            });
        }

        [Fact]
        public void Private_bundle_vectors_load_to_the_listed_public_bundle_and_fingerprint()
        {
            RunVectors("private-bundle.json", "private-bundle", vector =>
            {
                using var loaded = Step("LoadPrivateBundle", () => KeyBundles.LoadPrivateBundle(Str(vector, "privateKeyBundle")));
                var publicJson = Member(vector, "publicKeyBundle");
                SameBundleMembers("derived public bundle", KeyBundles.PublicBundleOf(loaded.PublicKeys), publicJson);
                Same("fingerprint", loaded.Fingerprint, Str(vector, "fingerprint"));
                var (checkedKeys, _) = CheckBundle("CheckPublicBundle", publicJson, loaded.Fingerprint);
                SameBytes("validated ML-KEM key", checkedKeys.MlKem, loaded.PublicKeys.MlKem);
                SameBytes("validated ECDH key", checkedKeys.Ecdh, loaded.PublicKeys.Ecdh);
                SameBytes("validated ML-DSA key", checkedKeys.MlDsa, loaded.PublicKeys.MlDsa);
                SameBytes("validated ECDSA key", checkedKeys.Ecdsa, loaded.PublicKeys.Ecdsa);
            });
        }

        // ---- wrap.json, key-commitment.json ----

        [Fact]
        public void Wrap_vectors_reproduce_binding_wrap_key_wrapped_key_and_wire_forms()
        {
            RunVectors("wrap.json", "wrap", vector =>
            {
                var sharedSecret = Bytes(vector, "sharedSecretHex");
                var binding = Step("Binding", () => KeyWrap.Binding(Str(vector, "capsaId"), Str(vector, "partyId"), Str(vector, "fingerprint")));
                SameBytes("bindingHex", binding, Bytes(vector, "bindingHex"));

                // saltHex is the fixed key derivation salt, a private constant of the SDK: it is
                // covered through wrapKeyHex, which depends on it.
                var wrapKey = Step("DeriveWrapKey", () => KeyWrap.DeriveWrapKey(sharedSecret, binding));
                SameBytes("wrapKeyHex", wrapKey, Bytes(vector, "wrapKeyHex"));

                var iv = Bytes(vector, "ivHex");
                var masterKey = Bytes(vector, "masterKeyHex");
                var encryptedKey = Bytes(vector, "encryptedKeyHex");
                SameBytes("encryptedKeyHex (wrap)", Step("Wrap", () => KeyWrap.Wrap(wrapKey, iv, binding, masterKey)), encryptedKey);
                var opened = Step("Unwrap", () => KeyWrap.Unwrap(wrapKey, iv, binding, encryptedKey));
                IsTrue("Unwrap refused the listed wrapped key", opened != null);
                SameBytes("masterKeyHex (unwrap)", opened!, masterKey);
                Same("iv (wire)", SuiteBytes.B64u(iv), Str(vector, "iv"));
                Same("encryptedKey (wire)", SuiteBytes.B64u(encryptedKey), Str(vector, "encryptedKey"));
            });
        }

        [Fact]
        public void Key_commitment_vectors_give_the_listed_commitment()
        {
            // The salt, info, key and data intermediates are not exposed by the SDK; the commitment
            // depends on all of them.
            RunVectors("key-commitment.json", "key-commitment", vector =>
            {
                var masterKey = Bytes(vector, "masterKeyHex");
                var capsaId = Str(vector, "capsaId");
                var commitment = Step("KeyCommitment", () => KeyWrap.KeyCommitment(masterKey, capsaId));
                Same("keyCommitment", commitment, Str(vector, "keyCommitment"));
                IsTrue("KeyCommitmentMatches refuses the commitment", KeyWrap.KeyCommitmentMatches(masterKey, capsaId, commitment));
            });
        }

        // ---- signatures.json ----

        [Fact]
        public void Signature_vectors_verify_each_half_and_both()
        {
            RunVectors("signatures.json", "signature", vector =>
            {
                var message = Bytes(vector, "messageHex");
                SameBytes("messageHex vs UTF-8 of messageUtf8", SuiteBytes.Utf8(Str(vector, "messageUtf8")), message);
                var expected = Member(vector, "expected");
                bool Want(string name)
                {
                    var member = Member(expected, name);
                    if (member.ValueKind != JsonValueKind.True && member.ValueKind != JsonValueKind.False)
                    {
                        throw new VectorMismatch("expected." + name + " is not a boolean");
                    }
                    return member.ValueKind == JsonValueKind.True;
                }

                var both = DualSignature.Verify(
                    Bytes(vector, "mlDsa87PublicKeyHex"),
                    Bytes(vector, "ecdsaP384PublicKeyHex"),
                    message,
                    Bytes(vector, "mlDsa87SignatureHex"),
                    Bytes(vector, "ecdsaP384SignatureHex"),
                    out var mlDsaValid,
                    out var ecdsaValid);
                Same("ML-DSA-87 verdict", mlDsaValid, Want("mlDsa87"));
                Same("ECDSA verdict", ecdsaValid, Want("ecdsaP384"));
                Same("both", both, Want("valid"));
            });
        }

        // ---- kem-decaps.json, kem-draft-b3.json (SDK layer) ----

        /// <summary>
        /// A private bundle holding only what decapsulation reads: the ML-KEM seed, the ECDH scalar and
        /// the two encryption public keys. The signing members are filler: decapsulation never reads them.
        /// </summary>
        private static LoadedPrivateKeyBundle KemOnlyBundle(byte[] seed, byte[] scalar, byte[] mlKemPublic, byte[] ecdhPublic) =>
            new LoadedPrivateKeyBundle(
                seed,
                scalar,
                new byte[32],
                new byte[48],
                new RawPublicKeys(mlKemPublic, ecdhPublic, Array.Empty<byte>(), Array.Empty<byte>()),
                string.Empty);

        [Fact]
        public void Kem_decaps_vectors_give_the_listed_shared_secret_through_the_sdk_decapsulation()
        {
            // The SDK exposes only the combined shared secret, not ssPq or ssT, and not the keys it
            // derives from the seed and scalar; only the shared secret is compared.
            RunVectors("kem-decaps.json", "kem-decaps", vector =>
            {
                using var bundle = KemOnlyBundle(
                    Bytes(vector, "mlKem1024SeedHex"),
                    Bytes(vector, "ecdhP384PrivateKeyHex"),
                    Bytes(vector, "mlKem1024PublicKeyHex"),
                    Bytes(vector, "ecdhP384PublicKeyHex"));
                var shared = Step("Decapsulate", () => KeyWrap.Decapsulate(bundle, Bytes(vector, "kemCiphertextHex")));
                SameBytes("sharedSecretHex", shared, Bytes(vector, "sharedSecretHex"));
            });
        }

        [Fact]
        public void Kem_draft_vectors_give_the_listed_shared_secret_through_the_sdk_decapsulation()
        {
            // Run as decapsulation vectors, from the expanded seed and scalar onward. The encapsulation
            // key is the ML-KEM public key (1568 bytes) followed by the P-384 point (97 bytes).
            RunVectors("kem-draft-b3.json", "kem-draft-b3", vector =>
            {
                var encapsulationKey = Bytes(vector, "encapsulationKeyHex");
                Same("encapsulation key length", encapsulationKey.Length, Suite.MlKemPublicLength + Suite.P384PublicLength);
                using var bundle = KemOnlyBundle(
                    Bytes(vector, "mlKem1024SeedHex"),
                    Bytes(vector, "ecdhP384PrivateKeyHex"),
                    Slice(encapsulationKey, 0, Suite.MlKemPublicLength),
                    Slice(encapsulationKey, Suite.MlKemPublicLength, Suite.P384PublicLength));
                var shared = Step("Decapsulate", () => KeyWrap.Decapsulate(bundle, Bytes(vector, "kemCiphertextHex")));
                SameBytes("sharedSecretHex", shared, Bytes(vector, "sharedSecretHex"));
            });
        }
    }
}
