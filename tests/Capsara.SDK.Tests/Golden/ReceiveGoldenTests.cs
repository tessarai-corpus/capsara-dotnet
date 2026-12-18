using System;
using System.Linq;
using System.Text;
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

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for CapsaDecryptor: wrong private key, signature verification (always on),
    /// encrypted key validation, and master key size.
    /// </summary>
    [Collection("SharedKeys")]
    public class ReceiveGoldenTests
    {
        private static TestKey CreatorKey => ReceiveScenario.CreatorKey;

        private static async Task<ReceiveScenario> BuildSelfCapsaAsync(string? subject = null)
        {
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.RecipientKey,
                subject: subject,
                body: null,
                files: new[] { new FileInput { Filename = "test.txt", Data = Encoding.UTF8.GetBytes("content") } });
            return new ReceiveScenario(built);
        }

        /// <summary>The creator's own view of the capsa: its own entry only.</summary>
        private static JsonObject CreatorResponse(ReceiveScenario scenario) => scenario.Response(ReceiveScenario.CreatorId);

        [Fact]
        public async Task Decrypt_WithKeyNotMatchingEntry_ThrowsPrivateKeyNotAvailable()
        {
            var scenario = await BuildSelfCapsaAsync("Secret Subject");
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.OtherKey.PrivateKeyBundle);

            var ex = Refusal(scenario, CreatorResponse(scenario), ReceiveScenario.CreatorId, ring);

            ex.Code.Should().Be("PRIVATE_KEY_NOT_AVAILABLE");
        }

        [Fact]
        public async Task Decrypt_WithCorrectPrivateKey_Succeeds()
        {
            var scenario = await BuildSelfCapsaAsync("My Subject");

            using var decrypted = Open(scenario, CreatorResponse(scenario), ReceiveScenario.CreatorId);

            decrypted.Subject.Should().Be("My Subject");
        }

        [Fact]
        public async Task Decrypt_InvalidSignature_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            Signature(response, 0)["signature"] = Filled(4627, 0);
            Signature(response, 1)["signature"] = Filled(96, 0);

            var ex = Refusal(scenario, response, ReceiveScenario.CreatorId);

            ex.Code.Should().Be("SIGNATURE_VERIFICATION_FAILED");
        }

        [Fact]
        public async Task Decrypt_NoCreatorSigningKeys_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            response.Remove("creatorSigningKeys");

            var ex = Refusal(scenario, response, ReceiveScenario.CreatorId);

            ex.Code.Should().Be("SIGNATURE_KEY_MISSING");
        }

        [Fact]
        public async Task Decrypt_MissingSignatures_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            response.Remove("signatures");

            var ex = Refusal(scenario, response, ReceiveScenario.CreatorId);

            ex.Code.Should().Be("INVALID_SIGNATURE_SET");
        }

        [Fact]
        public async Task Decrypt_InvalidEncryptedKeyLength_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            Entry(response)["encryptedKey"] = Filled(47, 1);

            var ex = Refusal(scenario, response, ReceiveScenario.CreatorId);

            ex.Code.Should().Be("INVALID_ENCRYPTED_KEY");
        }

        [Fact]
        public async Task Decrypt_EmptyEncryptedKeyBesideAKemCiphertext_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            Entry(response)["encryptedKey"] = string.Empty;

            var ex = Refusal(scenario, response, ReceiveScenario.CreatorId);

            ex.Code.Should().Be("INVALID_KEYCHAIN");
        }

        [Fact]
        public async Task Decrypt_ProducesMasterKeyOf32Bytes()
        {
            var scenario = await BuildSelfCapsaAsync();

            using var decrypted = Open(scenario, CreatorResponse(scenario), ReceiveScenario.CreatorId);

            decrypted.GetMasterKey().Length.Should().Be(32);
        }

        [Fact]
        public async Task DecryptedCapsa_DisposeClearsMasterKey()
        {
            var scenario = await BuildSelfCapsaAsync();

            var decrypted = Open(scenario, CreatorResponse(scenario), ReceiveScenario.CreatorId);
            decrypted.Dispose();

            Assert.Throws<ObjectDisposedException>(() => decrypted.GetMasterKey());
        }

        [Fact]
        public async Task Decrypt_PartyNotInKeychain_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var ring = PrivateKeyRing.FromCurrent(CreatorKey.PrivateKeyBundle);

            var ex = Refusal(scenario, CreatorResponse(scenario), "party_other", ring);

            ex.Code.Should().Be("NOT_IN_KEYCHAIN");
        }

        [Fact]
        public async Task Decrypt_EmptyKeychain_Throws()
        {
            var scenario = await BuildSelfCapsaAsync();
            var response = CreatorResponse(scenario);
            response["keychain"]!.AsObject()["keys"] = new JsonArray();
            var ring = PrivateKeyRing.FromCurrent(CreatorKey.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.Decrypt(Element(response), scenario.CapsaId, ring, null));

            ex.Code.Should().Be("NOT_IN_KEYCHAIN");
        }

        [Fact]
        public async Task Decrypt_RecipientWithRotatedKey_UsesPreviousKey()
        {
            // The capsa was built for the key the recipient held before rotating
            var built = await TestHelpers.BuildCapsaAsync(
                ReceiveScenario.CreatorId,
                CreatorKey,
                ReceiveScenario.RecipientId,
                ReceiveScenario.OtherKey,
                files: new[] { new FileInput { Filename = "a.txt", Data = new byte[10] } });
            var scenario = new ReceiveScenario(built);
            var ring = PrivateKeyRing.FromCurrent(ReceiveScenario.RecipientKey.PrivateKeyBundle);
            ring.AddPrevious(ReceiveScenario.OtherKey.PrivateKeyBundle);

            using var decrypted = CapsaDecryptor.Decrypt(Element(scenario.Response()), scenario.CapsaId, ring, ReceiveScenario.RecipientId);

            decrypted.Id.Should().Be(scenario.CapsaId);
        }
    }
}
