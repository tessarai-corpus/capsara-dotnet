// The capsa models read with the default System.Text.Json options: a member the server always writes fails to
// read when it is absent or null, and a member it may leave out reads as null when it is absent. The valid
// JSON of each model is taken from the base response of the shared raw-capsa vectors.

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using Capsara.SDK.Models;
using Xunit;

namespace Capsara.SDK.Tests.Vectors
{
    public sealed partial class Pq1VectorTests
    {
        private static JsonNode ModelBase()
        {
            using var document = RawCapsaDocument();
            return RawCapsaBase(document.RootElement).Base;
        }

        /// <summary>Every member of the list, removed and then set to null in turn, fails to read; the model reads whole.</summary>
        private static void RequiredMembers<T>(JsonNode valid, params string[] required)
        {
            Assert.NotNull(JsonSerializer.Deserialize<T>(valid.ToJsonString()));
            foreach (var member in required)
            {
                var removed = JsonNode.Parse(valid.ToJsonString())!.AsObject();
                removed.Remove(member);
                Assert.True(Throws<T>(removed), typeof(T).Name + " without " + member + " was read");
                var nulled = JsonNode.Parse(valid.ToJsonString())!.AsObject();
                nulled[member] = null;
                Assert.True(Throws<T>(nulled), typeof(T).Name + " with " + member + " null was read");
            }
        }

        private static bool Throws<T>(JsonObject json)
        {
            try
            {
                JsonSerializer.Deserialize<T>(json.ToJsonString());
                return false;
            }
            catch (JsonException)
            {
                return true;
            }
        }

        /// <summary>Every optional member, removed in turn, reads as null and the model still reads.</summary>
        private static void OptionalMembers<T>(JsonNode valid, Dictionary<string, Func<T, object?>> optional)
        {
            foreach (var member in optional)
            {
                var removed = JsonNode.Parse(valid.ToJsonString())!.AsObject();
                removed.Remove(member.Key);
                var read = JsonSerializer.Deserialize<T>(removed.ToJsonString())!;
                Assert.True(member.Value(read) == null, typeof(T).Name + " without " + member.Key + " does not read as null");
            }
        }

        /// <summary>Whether the model reads the valid JSON with one member set to the given JSON.</summary>
        private static bool Reads<T>(JsonNode valid, string member, string json)
        {
            var changed = JsonNode.Parse(valid.ToJsonString())!.AsObject();
            changed[member] = JsonNode.Parse(json);
            try
            {
                JsonSerializer.Deserialize<T>(changed.ToJsonString());
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        [Fact]
        public void Models_refuse_members_of_the_wrong_type_and_sizes_have_their_limits()
        {
            var capsa = ModelBase();
            var entry = capsa["keychain"]!["keys"]![0]!;
            var file = capsa["files"]![0]!;
            foreach (var member in new[] { "party", "fingerprint", "encryptedKey", "kemCiphertext", "iv", "salt" })
            {
                Assert.False(Reads<KeychainEntry>(entry, member, "7"), "entry " + member + " as a number was read");
                Assert.False(Reads<KeychainEntry>(entry, member, "true"), "entry " + member + " as true was read");
            }
            foreach (var member in new[] { "fileId", "encryptedFilename", "filenameIV", "filenameAuthTag", "iv", "authTag", "mimetype", "hash", "hashAlgorithm" })
            {
                Assert.False(Reads<EncryptedFile>(file, member, "7"), "file " + member + " as a number was read");
                Assert.False(Reads<EncryptedFile>(file, member, "true"), "file " + member + " as true was read");
            }
            foreach (var member in new[] { "algorithm", "signature" })
            {
                Assert.False(Reads<CapsaSignature>(capsa["signatures"]![0]!, member, "7"), member + " as a number was read");
            }
            Assert.False(Reads<KeychainEntry>(entry, "revoked", "\"true\""), "revoked as text was read");
            Assert.False(Reads<EncryptedFile>(file, "compressed", "\"true\""), "compressed as text was read");
            Assert.False(Reads<EncryptedFile>(file, "size", "0"), "file size 0 was read");
            Assert.False(Reads<EncryptedFile>(file, "originalSize", "0"), "file originalSize 0 was read");
            Assert.True(Reads<EncryptedFile>(file, "size", "1"), "file size 1 was refused");
            Assert.True(Reads<EncryptedFile>(file, "originalSize", "1"), "file originalSize 1 was refused");
            Assert.True(Reads<Capsa>(capsa, "totalSize", "0"), "totalSize 0 was refused");
        }

        [Fact]
        public void Capsa_model_needs_the_members_the_server_always_writes()
        {
            var valid = ModelBase();
            RequiredMembers<Capsa>(valid, "id", "createdAt", "updatedAt", "creator", "keyCommitment", "totalSize", "signatures", "keychain", "files", "accessControl");
            OptionalMembers<Capsa>(valid, new Dictionary<string, Func<Capsa, object?>>
            {
                ["status"] = c => c.Status,
                ["creatorSigningKeys"] = c => c.CreatorSigningKeys,
                ["encryptedStructured"] = c => c.EncryptedStructured,
                ["structuredIV"] = c => c.StructuredIV,
                ["structuredAuthTag"] = c => c.StructuredAuthTag,
                ["encryptedSubject"] = c => c.EncryptedSubject,
                ["subjectIV"] = c => c.SubjectIV,
                ["subjectAuthTag"] = c => c.SubjectAuthTag,
                ["encryptedBody"] = c => c.EncryptedBody,
                ["bodyIV"] = c => c.BodyIV,
                ["bodyAuthTag"] = c => c.BodyAuthTag,
                ["metadata"] = c => c.Metadata,
            });
        }

        [Fact]
        public void CapsaKeychain_model_needs_its_keys()
        {
            var valid = ModelBase()["keychain"]!;
            RequiredMembers<CapsaKeychain>(valid, "keys");
            OptionalMembers<CapsaKeychain>(valid, new Dictionary<string, Func<CapsaKeychain, object?>> { ["digests"] = c => c.Digests });
        }

        [Fact]
        public void KeychainEntry_model_needs_the_members_the_server_always_writes()
        {
            var valid = ModelBase()["keychain"]!["keys"]![0]!;
            RequiredMembers<KeychainEntry>(valid, "party", "fingerprint", "encryptedKey", "kemCiphertext", "iv", "salt", "permissions");
            OptionalMembers<KeychainEntry>(valid, new Dictionary<string, Func<KeychainEntry, object?>>
            {
                ["actingFor"] = e => e.ActingFor,
                ["revoked"] = e => e.Revoked,
            });
        }

        [Fact]
        public void EncryptedFile_model_needs_the_members_the_server_always_writes()
        {
            var valid = ModelBase()["files"]![0]!;
            RequiredMembers<EncryptedFile>(valid, "fileId", "encryptedFilename", "filenameIV", "filenameAuthTag", "iv", "authTag", "mimetype", "hash", "hashAlgorithm", "size");
            OptionalMembers<EncryptedFile>(valid, new Dictionary<string, Func<EncryptedFile, object?>>
            {
                ["expiresAt"] = f => f.ExpiresAt,
                ["compressed"] = f => f.Compressed,
                ["compressionAlgorithm"] = f => f.CompressionAlgorithm,
                ["originalSize"] = f => f.OriginalSize,
                ["transform"] = f => f.Transform,
            });
        }

        [Fact]
        public void CapsaSignature_model_needs_its_members()
        {
            RequiredMembers<CapsaSignature>(ModelBase()["signatures"]![0]!, "algorithm", "signature");
        }

        [Fact]
        public void CreatorSigningKeys_model_needs_its_members()
        {
            RequiredMembers<CreatorSigningKeys>(ModelBase()["creatorSigningKeys"]!, "mlDsa87PublicKey", "ecdsaP384PublicKey", "encryptionKeysHash");
        }
    }
}
