// negative.json: the vectors an SDK runs. The SDK operations are verify-bundle, load-private-bundle,
// decrypt-capsa, decrypt-file, unwrap, build and call. One test per operation runs all of its vectors and
// reports every failing vector name together. A completeness test checks that every vector in the file
// is accounted for: appliesTo is exactly ["sdk"] or ["server"], every SDK vector has one of the six
// operations, and no vector is pending.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Internal.Upload;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        private static JsonElement[] Negative => NegativeOnce.Value;

        /// <summary>appliesTo when it has exactly one element, else an empty string.</summary>
        private static string AppliesTo(JsonElement vector)
        {
            if (vector.TryGetProperty("appliesTo", out var list)
                && list.ValueKind == JsonValueKind.Array
                && list.GetArrayLength() == 1
                && list[0].ValueKind == JsonValueKind.String)
            {
                return list[0].GetString()!;
            }
            return string.Empty;
        }

        /// <summary>The vectors an SDK runs for one operation.</summary>
        private static List<JsonElement> SdkVectors(string operation) =>
            Negative.Where(v => AppliesTo(v) == "sdk" && OptStr(v, "operation") == operation).ToList();

        private static string? ReasonOf(CapsaraException error)
        {
            if (error.Details is JsonElement details
                && details.ValueKind == JsonValueKind.Object
                && details.TryGetProperty("reason", out var reason)
                && reason.ValueKind == JsonValueKind.String)
            {
                return reason.GetString();
            }
            return null;
        }

        /// <summary>
        /// Compares how a vector ended with expectedCode (and expectedReason), and returns the failure
        /// line or null. Only the SDK's own refusals count as refusals: a wrong value found by the
        /// harness, or any other exception, is a failure with its own message.
        /// </summary>
        private static async Task<string?> JudgeAsync(JsonElement vector, Func<Task> run)
        {
            var vid = Id(vector);
            string? code = null;
            string? reason = null;
            JsonElement? details = null;
            try
            {
                await run().ConfigureAwait(false);
            }
            catch (VectorMismatch mismatch)
            {
                return vid + ": " + mismatch.Message;
            }
            catch (Refused refused)
            {
                code = refused.Code;
                reason = refused.Reason;
            }
            catch (SuiteException suite)
            {
                code = suite.Code;
            }
            catch (CapsaraException capsara)
            {
                code = capsara.Code;
                reason = ReasonOf(capsara);
                details = capsara.Details;
            }
            catch (Exception other)
            {
                return vid + ": unexpected " + other.GetType().Name + ": " + other.Message;
            }

            if (!vector.TryGetProperty("expectedCode", out var expected)) return vid + ": the vector has no expectedCode";
            switch (expected.ValueKind)
            {
                case JsonValueKind.Null:
                    return code == null ? null : vid + ": a positive control was refused with " + code;
                case JsonValueKind.String:
                    var want = expected.GetString()!;
                    if (code == null) return vid + ": accepted, expected " + want;
                    if (code != want) return vid + ": got " + code + ", expected " + want;
                    var wantReason = OptStr(vector, "expectedReason");
                    if (wantReason != null && reason != wantReason)
                    {
                        return vid + ": reason " + (reason ?? "none") + ", expectedReason " + wantReason;
                    }
                    if (vector.TryGetProperty("expectedDetails", out var wantDetails) && wantDetails.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var member in wantDetails.EnumerateObject())
                        {
                            var got = details is JsonElement d && d.ValueKind == JsonValueKind.Object && d.TryGetProperty(member.Name, out var value)
                                ? value.ToString()
                                : null;
                            if (got != member.Value.ToString()) return vid + ": details." + member.Name + " is " + (got ?? "absent") + ", expected " + member.Value;
                        }
                    }
                    return null;
                default:
                    return vid + ": expectedCode is " + expected.ValueKind;
            }
        }

        private static async Task RunOperationAsync(string operation, Func<JsonElement, Task> run)
        {
            var vectors = SdkVectors(operation);
            var failures = new List<string>();
            foreach (var vector in vectors)
            {
                var failure = await JudgeAsync(vector, () => run(vector)).ConfigureAwait(false);
                if (failure != null) failures.Add(failure);
            }
            Assert.True(
                vectors.Count == ExpectedOperationCount(operation),
                "number of sdk vectors with the operation " + operation + " is " + vectors.Count + ", expected " + ExpectedOperationCount(operation));
            Assert.True(
                failures.Count == 0,
                failures.Count + " of " + vectors.Count + " " + operation + " vectors failed:\n" + string.Join("\n", failures));
        }

        private static Task RunSyncOperationAsync(string operation, Action<JsonElement> run) =>
            RunOperationAsync(operation, vector =>
            {
                run(vector);
                return Task.CompletedTask;
            });

        // ---- verify-bundle ----

        private static void VerifyBundleOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            var fingerprint = OptStr(input, "fingerprint");
            if (input.TryGetProperty("publicKeyBundleText", out var bundleText))
            {
                if (bundleText.ValueKind != JsonValueKind.String) throw new VectorMismatch("publicKeyBundleText is not a string");
                var bundle = KeyBundles.ReadPublicBundleText(bundleText.GetString());
                KeyBundles.ValidatePublicBundle(bundle);
                if (fingerprint != null) KeyBundles.CheckPublicBundle(new PublicKeyBundle(bundle), fingerprint, out _);
                return;
            }
            KeyBundles.CheckPublicBundle(new PublicKeyBundle(Member(input, "publicKeyBundle")), fingerprint, out _);
        }

        [Fact]
        public Task Negative_verify_bundle_vectors_give_their_codes() => RunSyncOperationAsync("verify-bundle", VerifyBundleOp);

        // ---- load-private-bundle ----

        private static void LoadPrivateBundleOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            if (input.TryGetProperty("privateKeyBundleHex", out _))
            {
                using var fromBytes = KeyBundles.LoadPrivateBundle(Bytes(input, "privateKeyBundleHex"));
                return;
            }
            using var loaded = KeyBundles.LoadPrivateBundle(TextOf(input, "privateKeyBundle"));
        }

        /// <summary>
        /// A text a vector gives as the exact text (the member <c>name</c>) or as parts (<c>name</c>
        /// followed by Parts: the text before, one lone UTF-16 code unit, the text after), joined into
        /// one string.
        /// </summary>
        private static string TextOf(JsonElement input, string name)
        {
            if (input.TryGetProperty(name + "Parts", out var parts))
            {
                var unit = Str(parts, "loneCodeUnitHex");
                if (!int.TryParse(unit, System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out var value)
                    || value < 0
                    || value > 0xFFFF)
                {
                    throw new VectorMismatch("loneCodeUnitHex " + unit + " is not a 16-bit hex value");
                }
                return Str(parts, "before") + (char)value + Str(parts, "after");
            }
            return Str(input, name);
        }

        [Fact]
        public Task Negative_load_private_bundle_vectors_give_their_codes() => RunSyncOperationAsync("load-private-bundle", LoadPrivateBundleOp);

        // ---- decrypt-capsa and decrypt-file ----

        /// <summary>
        /// Verifies and decrypts the capsa of a decrypt-capsa or decrypt-file input, as the client does:
        /// a capsaText is parsed with the client's own response parser first.
        /// </summary>
        private static DecryptedCapsa DecryptInput(JsonElement input)
        {
            var requestedId = Str(input, "requestedId");
            var partyId = OptStr(input, "partyId");
            var privateText = Str(input, "privateKeyBundle");
            var local = input.TryGetProperty("localKeychain", out var flag) && flag.ValueKind == JsonValueKind.True;
            JsonElement capsa;
            if (input.TryGetProperty("capsaTextHex", out _))
            {
                capsa = CapsaDecryptor.ParseCapsaBody(Bytes(input, "capsaTextHex"), requestedId);
            }
            else if (input.TryGetProperty("capsaTextParts", out _))
            {
                capsa = CapsaDecryptor.ParseCapsaText(TextOf(input, "capsaText"), requestedId);
            }
            else if (input.TryGetProperty("capsaText", out var capsaText))
            {
                if (capsaText.ValueKind != JsonValueKind.String) throw new VectorMismatch("capsaText is not a string");
                capsa = CapsaDecryptor.ParseCapsaText(capsaText.GetString()!, requestedId);
            }
            else
            {
                capsa = Member(input, "capsa");
            }
            return CapsaDecryptor.Decrypt(capsa, requestedId, new[] { privateText }, partyId, local);
        }

        private static void DecryptCapsaOp(JsonElement vector)
        {
            using var decrypted = DecryptInput(Member(vector, "input"));
            if (vector.TryGetProperty("expected", out var expected) && OptStr(expected, "subject") is string wantSubject)
            {
                if (decrypted.Subject != wantSubject)
                {
                    throw new VectorMismatch("subject is " + Show(decrypted.Subject) + ", expected " + Show(wantSubject));
                }
            }
        }

        [Fact]
        public Task Negative_decrypt_capsa_vectors_give_their_codes() => RunSyncOperationAsync("decrypt-capsa", DecryptCapsaOp);

        private static void DecryptFileOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            using var decrypted = DecryptInput(input);
            var fileId = Str(input, "fileId");
            // A file that is not in the verified capsa is the client's FILE_NOT_FOUND, as the client
            // reports it when a download names a file the capsa does not hold.
            var file = decrypted.Files.FirstOrDefault(f => f.FileId == fileId);
            if (file == null) throw new Refused(SuiteCodes.FileNotFound);
            var blob = ReadBlob(Str(input, "blob"));
            var max = CapsaDecryptor.DefaultMaxDecompressedSize;
            if (input.TryGetProperty("maxDecompressedSize", out var limit))
            {
                if (limit.ValueKind != JsonValueKind.Number || !limit.TryGetInt64(out max))
                {
                    throw new VectorMismatch("maxDecompressedSize is not an integer");
                }
            }
            CapsaDecryptor.DecryptFileBlob(decrypted.GetMasterKey(), VerifiedFileOf(file), blob, Str(input, "requestedId"), fileId, max);
        }

        [Fact]
        public Task Negative_decrypt_file_vectors_give_their_codes() => RunSyncOperationAsync("decrypt-file", DecryptFileOp);

        // ---- unwrap ----

        /// <summary>
        /// One keychain entry opened with a private bundle: the receiver's entry step, with no capsa
        /// and no signature around it. The fields decode as the receiver's key material pass does.
        /// </summary>
        private static void UnwrapOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            using var bundle = KeyBundles.LoadPrivateBundle(Str(input, "privateKeyBundle"));
            var iv = SuiteBytes.TryB64u(Str(input, "iv"), Suite.IvLength) ?? throw new Refused(SuiteCodes.InvalidEncryptedKey);
            var encryptedKey = SuiteBytes.TryB64u(Str(input, "encryptedKey"), Suite.EncryptedKeyLength) ?? throw new Refused(SuiteCodes.InvalidEncryptedKey);
            var kemCiphertext = SuiteBytes.TryB64u(Str(input, "kemCiphertext"), Suite.KemCiphertextLength) ?? throw new Refused(SuiteCodes.InvalidKemCiphertext);
            CapsaDecryptor.UnwrapEntry(Str(input, "capsaId"), Str(input, "partyId"), Str(input, "fingerprint"), iv, encryptedKey, kemCiphertext, bundle);
        }

        [Fact]
        public Task Negative_unwrap_vectors_give_their_codes() => RunSyncOperationAsync("unwrap", UnwrapOp);

        // ---- build ----

        /// <summary>
        /// Party records as the key service answers them: the vector's partyId is the record's id, and a
        /// fingerprint the vector omits is omitted here too.
        /// </summary>
        private static JsonDocument PartyRecords(JsonElement parties)
        {
            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartArray();
                foreach (var party in parties.EnumerateArray())
                {
                    writer.WriteStartObject();
                    writer.WritePropertyName("id");
                    Member(party, "partyId").WriteTo(writer);
                    writer.WritePropertyName("publicKeyBundle");
                    Member(party, "publicKeyBundle").WriteTo(writer);
                    if (party.TryGetProperty("fingerprint", out var fingerprint))
                    {
                        writer.WritePropertyName("fingerprint");
                        fingerprint.WriteTo(writer);
                    }
                    if (party.TryGetProperty("isDelegate", out var isDelegate))
                    {
                        writer.WritePropertyName("isDelegate");
                        isDelegate.WriteTo(writer);
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
            }
            return JsonDocument.Parse(stream.ToArray());
        }

        /// <summary>The built upload capsa put in response shape with the creator's own signing keys, as a local capsa.</summary>
        private static JsonDocument LocalResponse(JsonElement upload, string packageId, string creatorId, RawPublicKeys creatorKeys)
        {
            var signingKeys = KeyBundles.CreatorSigningKeysOf(creatorKeys);
            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartObject();
                foreach (var property in upload.EnumerateObject()) property.WriteTo(writer);
                writer.WriteString("id", packageId);
                writer.WriteString("createdAt", "2026-01-01T00:00:00.000Z");
                writer.WriteString("updatedAt", "2026-01-01T00:00:00.000Z");
                writer.WriteString("status", "active");
                writer.WriteString("creator", creatorId);
                var totalSize = 0L;
                if (upload.TryGetProperty("files", out var uploadFiles) && uploadFiles.ValueKind == JsonValueKind.Array)
                {
                    foreach (var file in uploadFiles.EnumerateArray()) totalSize += file.GetProperty("size").GetInt64();
                }
                writer.WriteNumber("totalSize", totalSize);
                if (!upload.TryGetProperty("accessControl", out _))
                {
                    writer.WritePropertyName("accessControl");
                    writer.WriteStartObject();
                    writer.WriteEndObject();
                }
                writer.WritePropertyName("creatorSigningKeys");
                writer.WriteStartObject();
                writer.WriteString("mlDsa87PublicKey", signingKeys.MlDsa87PublicKey);
                writer.WriteString("ecdsaP384PublicKey", signingKeys.EcdsaP384PublicKey);
                writer.WriteString("encryptionKeysHash", signingKeys.EncryptionKeysHash);
                writer.WriteEndObject();
                writer.WriteEndObject();
            }
            return JsonDocument.Parse(stream.ToArray());
        }

        /// <summary>Every entry of the built keychain, in order: party, fingerprint, key present, permissions and actingFor.</summary>
        private static void CheckKeychain(KeychainEntry[] got, JsonElement want)
        {
            var wanted = want.EnumerateArray().ToArray();
            IsTrue("the keychain has " + got.Length + " entries, expected " + wanted.Length, got.Length == wanted.Length);
            for (var position = 0; position < wanted.Length; position++)
            {
                var entry = got[position];
                var expected = wanted[position];
                var party = Str(expected, "party");
                Same("keychain entry " + position + " party", entry.Party, party);
                Same("keychain entry " + position + " fingerprint", entry.Fingerprint, Str(expected, "fingerprint"));

                // A key is an encrypted key and a KEM ciphertext, both set or both empty.
                var keyPresent = entry.EncryptedKey.Length > 0 && entry.KemCiphertext.Length > 0;
                var keyAbsent = entry.EncryptedKey.Length == 0 && entry.KemCiphertext.Length == 0;
                var wantKey = Member(expected, "hasKey").ValueKind == JsonValueKind.True;
                IsTrue("keychain entry " + position + " for " + party + ": key present " + keyPresent + ", expected hasKey " + wantKey, (keyPresent || keyAbsent) && keyPresent == wantKey);

                SameStrings("keychain entry " + position + " permissions", entry.Permissions, StringArray(expected, "permissions"));
                var actingFor = Member(expected, "actingFor");
                var wantActingFor = actingFor.ValueKind == JsonValueKind.Null ? Array.Empty<string>() : StringsOf(actingFor, "actingFor");
                SameStrings("keychain entry " + position + " actingFor", entry.ActingFor ?? Array.Empty<string>(), wantActingFor);
            }
        }

        /// <summary>The instant a build vector runs at; no real time is read.</summary>
        private static readonly DateTimeOffset BuildNow = new DateTimeOffset(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);

        /// <summary>The server limit <c>maxExpirationDays</c> the builder falls back to when it is given none.</summary>
        private const int MaxExpirationDays = 3650;

        /// <summary>A relative date of a vector: <c>-1d</c>, <c>+2d</c>, <c>maxExpirationDays</c> or <c>maxExpirationDays+1d</c>, as the date it names at <see cref="BuildNow"/>.</summary>
        private static DateTimeOffset DateOf(string offset)
        {
            switch (offset)
            {
                case "maxExpirationDays": return BuildNow.AddDays(MaxExpirationDays);
                case "maxExpirationDays+1d": return BuildNow.AddDays(MaxExpirationDays + 1);
                case "-1d": return BuildNow.AddDays(-1);
                case "+1d": return BuildNow.AddDays(1);
                case "+2d": return BuildNow.AddDays(2);
                default: throw new VectorMismatch("expiresAtOffset " + offset + " is not one the harness knows");
            }
        }

        /// <summary>The value of a text member of a build input after the vector's fill entries: its own value, or <c>length</c> copies of <c>char</c>.</summary>
        private static string? FilledText(JsonElement input, string path, string? given)
        {
            if (!input.TryGetProperty("fill", out var fills)) return given;
            foreach (var fill in fills.EnumerateArray())
            {
                if (Str(fill, "path") != path) continue;
                var character = Str(fill, "char");
                if (character.Length != 1) throw new VectorMismatch("fill char is not one character");
                return new string(character[0], Member(fill, "length").GetInt32());
            }
            return given;
        }

        private static async Task BuildOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            var creatorId = Str(input, "creatorPartyId");
            var creatorText = Str(input, "creatorPrivateKeyBundle");

            // The records go through the SDK's party key reader, as a server answer arrives, so a
            // record it refuses is refused there and not by the builder. A response body given as
            // text or hex is handed over as its bytes, unparsed. With partiesDirect the records go
            // to the builder as they are.
            PartyKey[] partyKeys;
            if (input.TryGetProperty("partiesBodyHex", out _))
            {
                partyKeys = KeyService.ReadPartyKeysBody(Bytes(input, "partiesBodyHex"));
            }
            else if (input.TryGetProperty("partiesBodyText", out _))
            {
                partyKeys = KeyService.ReadPartyKeysBody(new UTF8Encoding(false).GetBytes(Str(input, "partiesBodyText")));
            }
            else if (input.TryGetProperty("partiesDirect", out var direct) && direct.ValueKind == JsonValueKind.True)
            {
                partyKeys = Member(input, "parties").EnumerateArray()
                    .Select(party => new PartyKey
                    {
                        Id = Str(party, "partyId"),
                        PublicKeyBundle = new PublicKeyBundle(Member(party, "publicKeyBundle")),
                        Fingerprint = OptStr(party, "fingerprint") ?? string.Empty,
                        IsDelegate = party.TryGetProperty("isDelegate", out var isDelegate) ? StringsOf(isDelegate, "isDelegate") : null,
                    })
                    .ToArray();
            }
            else
            {
                using var records = PartyRecords(Member(input, "parties"));
                partyKeys = KeyService.ReadPartyKeyRecords(records.RootElement);
            }

            using var builder = new CapsaBuilder(creatorId, creatorText, null);
            builder.Clock = () => BuildNow;
            if (input.TryGetProperty("recipients", out var recipientIds))
            {
                // Several recipients, each with the read permission, in the order listed
                builder.AddRecipients(StringsOf(recipientIds, "recipients"));
            }
            else
            {
                var recipient = Member(input, "recipient");
                var config = new RecipientConfig
                {
                    PartyId = Str(recipient, "partyId"),
                    Permissions = StringArray(recipient, "permissions"),
                    ActingFor = recipient.TryGetProperty("actingFor", out var actingFor) ? StringsOf(actingFor, "actingFor") : null,
                };
                builder.SetRecipient(config);
            }
            var withoutCreatorAccess = input.TryGetProperty("withoutCreatorAccess", out var noCreator) && noCreator.ValueKind == JsonValueKind.True;
            if (withoutCreatorAccess) builder.WithoutCreatorAccess();

            // A text with an unpaired surrogate is refused at the call that sets it.
            var subject = input.TryGetProperty("subjectParts", out _) ? TextOf(input, "subject") : FilledText(input, "subject", OptStr(input, "subject"));
            var body = input.TryGetProperty("bodyParts", out _) ? TextOf(input, "body") : FilledText(input, "body", OptStr(input, "body"));
            if (subject != null) builder.WithSubject(subject);
            if (body != null) builder.WithBody(body);
            if (input.TryGetProperty("structuredParts", out _))
            {
                builder.WithStructured("note", TextOf(input, "structured"));
            }
            else if (input.TryGetProperty("structured", out var structured))
            {
                var data = new Dictionary<string, object>();
                foreach (var member in structured.EnumerateObject())
                {
                    var filled = member.Value.ValueKind == JsonValueKind.String ? FilledText(input, "structured." + member.Name, member.Value.GetString()) : null;
                    data[member.Name] = filled ?? (object)member.Value.Clone();
                }
                builder.WithStructured(data);
            }

            if (input.TryGetProperty("metadata", out var metadata))
            {
                if (OptStr(metadata, "label") is string label) builder.EditMetadata(m => m.Label = label);
                if (OptStr(metadata, "notes") is string notes) builder.EditMetadata(m => m.Notes = notes);
                if (metadata.TryGetProperty("tags", out var tags)) builder.EditMetadata(m => m.Tags = StringsOf(tags, "tags"));
                if (metadata.TryGetProperty("relatedPackages", out var related)) builder.EditMetadata(m => m.RelatedPackages = StringsOf(related, "relatedPackages"));
            }

            var pathDirectory = Path.Combine(Path.GetTempPath(), "pq1-vector-" + Guid.NewGuid().ToString("N"));
            try
            {
                // A refusal at AddFile is the vector's code.
                if (input.TryGetProperty("files", out var files))
                {
                    foreach (var file in files.EnumerateArray())
                    {
                        var filename = file.TryGetProperty("filenameParts", out _) ? TextOf(file, "filename") : Str(file, "filename");
                        var content = Bytes(file, "contentHex");
                        var mimetype = OptStr(file, "mimetype");
                        FileInput fileInput;
                        if (file.TryGetProperty("fromPath", out var fromPath) && fromPath.ValueKind == JsonValueKind.True)
                        {
                            Directory.CreateDirectory(pathDirectory);
                            var path = Path.Combine(pathDirectory, filename);
                            File.WriteAllBytes(path, content);
                            fileInput = FileInput.FromPath(path, null, mimetype);
                        }
                        else
                        {
                            fileInput = FileInput.FromBytes(content, filename, mimetype);
                        }
                        if (OptStr(file, "transform") is string transform) fileInput.Transform = transform;
                        if (OptStr(file, "expiresAtOffset") is string fileOffset) fileInput.WithExpiration(DateOf(fileOffset));
                        builder.AddFile(fileInput);
                    }
                }
                builder.WithExpiration(OptStr(input, "expiresAtOffset") is string capsaOffset ? DateOf(capsaOffset) : BuildNow.AddDays(1));

                await BuildAndCheckAsync(vector, input, builder, partyKeys, creatorId, creatorText, withoutCreatorAccess).ConfigureAwait(false);
            }
            finally
            {
                if (Directory.Exists(pathDirectory)) Directory.Delete(pathDirectory, true);
            }
        }

        private static async Task BuildAndCheckAsync(
            JsonElement vector,
            JsonElement input,
            CapsaBuilder builder,
            PartyKey[] partyKeys,
            string creatorId,
            string creatorText,
            bool withoutCreatorAccess)
        {
            if (input.TryGetProperty("ivs", out var ivs))

            {
                var list = ivs.EnumerateArray()
                    .Select(iv => SuiteBytes.TryUnhex(iv.GetString()) ?? throw new VectorMismatch("an iv is not lowercase hex"))
                    .ToList();
                IsTrue("ivs is empty", list.Count > 0);
                IsTrue("an iv is not 12 bytes", list.All(iv => iv.Length == Suite.IvLength));
                // The builder's draw order is not specified: the values cycle if it asks for more.
                var next = -1;
                builder.IvSource = () => (byte[])list[(Interlocked.Increment(ref next) & int.MaxValue) % list.Count].Clone();
            }

            var built = await builder.BuildAsync(partyKeys).ConfigureAwait(false);

            // The vector built successfully: its own expectations, on the capsa as it is sent.
            using var uploadDocument = JsonDocument.Parse(MultipartBuilder.SerializeCapsa(built.Capsa));
            var upload = uploadDocument.RootElement;
            if (vector.TryGetProperty("expected", out var expected))
            {
                if (expected.TryGetProperty("present", out var present))
                {
                    foreach (var name in StringsOf(present, "present"))
                    {
                        IsTrue("the built capsa has no " + name, upload.TryGetProperty(name, out _));
                    }
                }
                if (expected.TryGetProperty("absent", out var absent))
                {
                    foreach (var name in StringsOf(absent, "absent"))
                    {
                        IsTrue("the built capsa has " + name, !upload.TryGetProperty(name, out _));
                    }
                }
                if (expected.TryGetProperty("files", out var wantFiles))
                {
                    var got = built.Capsa.Files.Select(f => f.Mimetype).ToArray();
                    var want = wantFiles.EnumerateArray().Select(f => Str(f, "mimetype")).ToArray();
                    SameStrings("media types", got, want);
                }
                if (OptStr(expected, "creatorEntryFingerprint") is string wantFingerprint)
                {
                    var inList = built.RecipientKeyFingerprints.FirstOrDefault(r => r.Party == creatorId)?.Fingerprint;
                    Same("RecipientKeyFingerprints for the creator", inList, wantFingerprint);
                    string? inKeychain = null;
                    foreach (var entry in Member(Member(upload, "keychain"), "keys").EnumerateArray())
                    {
                        if (OptStr(entry, "party") == creatorId) inKeychain = OptStr(entry, "fingerprint");
                    }
                    Same("the creator's keychain entry fingerprint", inKeychain, wantFingerprint);
                }
            }

            if (vector.TryGetProperty("expected", out var wantState) && wantState.TryGetProperty("keychain", out var wantKeychain))
            {
                CheckKeychain(built.Capsa.Keychain.Keys, wantKeychain);
            }

            // The creator can decrypt what was built: the built capsa is put in response shape with the
            // creator's own signing keys, as a local capsa, and opened with the creator's private bundle.
            var packageId = Str(upload, "packageId");
            using var creator = KeyBundles.LoadPrivateBundle(creatorText);
            using var response = LocalResponse(upload, packageId, creatorId, creator.PublicKeys);
            if (withoutCreatorAccess)
            {
                // The sender signed it but has no entry: it cannot open what it sent
                var refused = false;
                try
                {
                    using var unexpected = CapsaDecryptor.Decrypt(response.RootElement, packageId, new[] { creatorText }, creatorId, true);
                }
                catch (CapsaraException)
                {
                    refused = true;
                }
                IsTrue("the creator opened a capsa built without creator access", refused);
                return;
            }
            DecryptedCapsa decrypted;
            try
            {
                decrypted = CapsaDecryptor.Decrypt(response.RootElement, packageId, new[] { creatorText }, creatorId, true);
            }
            catch (CapsaraException error)
            {
                throw new VectorMismatch("the creator cannot decrypt the built capsa: " + error.Code);
            }
            using (decrypted)
            {
                string? NonEmpty(string name) => OptStr(input, name) is string text && text.Length > 0 ? text : null;
                if (decrypted.Subject != NonEmpty("subject") || decrypted.Body != NonEmpty("body"))
                {
                    throw new VectorMismatch("the creator decrypts another subject or body than was built");
                }
            }
        }

        [Fact]
        public Task Negative_build_vectors_give_their_codes() => RunOperationAsync("build", BuildOp);

        // ---- call ----

        /// <summary>
        /// An SDK call given a malformed ID: it is refused before any request is sent. The client's
        /// transport records every request, and the vector fails if one was made.
        /// </summary>
        private static async Task CallOp(JsonElement vector)
        {
            var input = Member(vector, "input");
            var handler = new StubHttpHandler(_ => StubHttpHandler.Json(System.Net.HttpStatusCode.InternalServerError, "{}"));
            var options = new CapsaraClientOptions { Transport = handler };
            using var client = new CapsaraClient("https://api.test.com", options);
            try
            {
                switch (Str(input, "call"))
                {
                    case "getCapsa":
                        await client.GetCapsaAsync(Str(input, "capsaId")).ConfigureAwait(false);
                        break;
                    case "deleteCapsa":
                        await client.DeleteCapsaAsync(Str(input, "capsaId")).ConfigureAwait(false);
                        break;
                    case "getAudit":
                        await client.GetAuditEntriesAsync(Str(input, "capsaId")).ConfigureAwait(false);
                        break;
                    case "downloadFile":
                        await client.DownloadFileAsync(Str(input, "capsaId"), Str(input, "fileId")).ConfigureAwait(false);
                        break;
                    default:
                        throw new VectorMismatch("the call " + Str(input, "call") + " is not one the harness knows");
                }
            }
            finally
            {
                if (handler.Requests.Count > 0) throw new VectorMismatch("a request was sent: " + handler.Requests[0].Path);
            }
        }

        [Fact]
        public Task Negative_call_vectors_give_their_codes() => RunOperationAsync("call", CallOp);

        // ---- completeness ----

        [Fact]
        public void Every_negative_vector_is_accounted_for()
        {
            var sdkOperations = new[] { "verify-bundle", "load-private-bundle", "decrypt-capsa", "decrypt-file", "unwrap", "build", "call" };
            // Server operations cannot be run against an SDK.
            var serverOperations = new[] { "upload", "register-key", "request" };
            var problems = new List<string>();
            var sdkTotal = 0;
            foreach (var vector in Negative)
            {
                var vid = OptStr(vector, "id") ?? "(no id)";
                var side = AppliesTo(vector);
                if (side != "sdk" && side != "server")
                {
                    problems.Add(vid + ": appliesTo is not exactly [\"sdk\"] or [\"server\"]");
                }
                if (vector.TryGetProperty("pending", out var pending) && pending.ValueKind == JsonValueKind.True)
                {
                    problems.Add(vid + ": the vector is pending");
                }
                if (!vector.TryGetProperty("expectedCode", out var code) || (code.ValueKind != JsonValueKind.Null && code.ValueKind != JsonValueKind.String))
                {
                    problems.Add(vid + ": expectedCode is neither a string nor null");
                }
                var operation = OptStr(vector, "operation") ?? string.Empty;
                if (side == "sdk")
                {
                    if (!sdkOperations.Contains(operation))
                    {
                        problems.Add(vid + ": the sdk operation \"" + operation + "\" is not one of the seven an SDK runs");
                    }
                    sdkTotal++;
                }
                else if (side == "server" && !serverOperations.Contains(operation))
                {
                    problems.Add(vid + ": the server operation \"" + operation + "\" is unknown");
                }
            }
            Assert.True(problems.Count == 0, string.Join("\n", problems));

            // Every sdk vector is picked up by exactly one operation test.
            var pickedUp = sdkOperations.Sum(operation => SdkVectors(operation).Count);
            Assert.Equal(sdkTotal, pickedUp);
            Assert.Equal(299, sdkTotal);
            Assert.Equal(233, Negative.Length - sdkTotal);
            Assert.Equal(sdkTotal, SdkVectorsPerOperation.Sum(entry => entry.Count));

            // The vectors whose input is JSON text are exactly the listed ones, and each is among the
            // sdk vectors run by its operation's test.
            var jsonText = Negative
                .Where(v => AppliesTo(v) == "sdk")
                .Where(v => v.TryGetProperty("input", out var input) && TextMembers.Any(member => Has(input, member)))
                .Select(Id)
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(JsonTextVectors, jsonText);
        }
    }
}
