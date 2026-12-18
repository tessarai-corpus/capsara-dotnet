using System;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for key bundle generation through KeyGenerator and the client's own entry points.</summary>
    public class KeyGeneratorTests
    {
        [Fact]
        public void GenerateKeyBundle_ReturnsPublicBundlePrivateTextAndFingerprint()
        {
            var result = KeyGenerator.GenerateKeyBundle();

            Assert.NotNull(result);
            Assert.NotNull(result.PublicKeyBundle);
            Assert.NotEmpty(result.PrivateKeyBundle);
            Assert.NotEmpty(result.PublicKeyFingerprint);
        }

        [Fact]
        public void GenerateKeyBundle_PublicBundleHasTheSuiteAndFourKeys()
        {
            var bundle = KeyGenerator.GenerateKeyBundle().PublicKeyBundle;

            bundle.Suite.Should().Be("CAPSARA-PQ1");
            bundle.MlKem1024PublicKey.Should().NotBeNullOrEmpty();
            bundle.EcdhP384PublicKey.Should().NotBeNullOrEmpty();
            bundle.MlDsa87PublicKey.Should().NotBeNullOrEmpty();
            bundle.EcdsaP384PublicKey.Should().NotBeNullOrEmpty();
            JsonSerializer.Serialize(bundle).Should().StartWith("{\"suite\":\"CAPSARA-PQ1\"");
        }

        [Fact]
        public void GenerateKeyBundle_PrivateBundleIsJsonTextNotPem()
        {
            var text = KeyGenerator.GenerateKeyBundle().PrivateKeyBundle;

            text.Should().StartWith("{");
            text.Should().NotContain("BEGIN");
            using var document = JsonDocument.Parse(text);
            document.RootElement.GetProperty("type").GetString().Should().Be("capsara-private-key-bundle");
        }

        [Fact]
        public void GenerateKeyBundle_FingerprintIs64LowercaseHexCharacters()
        {
            var result = KeyGenerator.GenerateKeyBundle();

            Assert.Equal(64, result.PublicKeyFingerprint.Length);
            Assert.Matches("^[a-f0-9]{64}$", result.PublicKeyFingerprint);
        }

        [Fact]
        public void GenerateKeyBundle_UniqueKeysEachTime()
        {
            var result1 = KeyGenerator.GenerateKeyBundle();
            var result2 = KeyGenerator.GenerateKeyBundle();

            Assert.NotEqual(result1.PublicKeyBundle.MlKem1024PublicKey, result2.PublicKeyBundle.MlKem1024PublicKey);
            Assert.NotEqual(result1.PrivateKeyBundle, result2.PrivateKeyBundle);
            Assert.NotEqual(result1.PublicKeyFingerprint, result2.PublicKeyFingerprint);
        }

        [Fact]
        public void GenerateKeyBundle_FingerprintIsTheOneComputedFromThePublicBundle()
        {
            var result = KeyGenerator.GenerateKeyBundle();

            Assert.Equal(result.PublicKeyFingerprint, result.PublicKeyBundle.Fingerprint());
            Assert.Equal(result.PublicKeyFingerprint, PrivateKeyRing.FingerprintOf(result.PrivateKeyBundle));
        }

        [Fact]
        public void Fingerprint_DoesNotDependOnTheJsonLayoutOfTheBundle()
        {
            var result = KeyGenerator.GenerateKeyBundle();
            var text = result.PublicKeyBundle.ToJson();
            var compact = JsonSerializer.Serialize(JsonDocument.Parse(text).RootElement);

            foreach (var layout in new[] { text, compact, text.Replace("\n", "\r\n"), "\ufeff" + text, "  " + text + "\n\n" })
            {
                PublicKeyBundle.FromJson(layout).Fingerprint().Should().Be(result.PublicKeyFingerprint);
            }
        }

        [Fact]
        public void GenerateKeyBundle_OnlyOneSuiteIsOffered()
        {
            var overloads = typeof(KeyGenerator).GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
                .Where(m => m.Name.StartsWith("GenerateKey", StringComparison.Ordinal));

            overloads.Should().OnlyContain(m => m.GetParameters().All(p => p.ParameterType != typeof(int) && p.ParameterType != typeof(string)));
        }

        [Fact]
        public void ClientGenerateKeyBundle_GivesAWorkingBundle()
        {
            var result = CapsaraClient.GenerateKeyBundle();

            result.Suite.Should().Be("CAPSARA-PQ1");
            result.PublicKeyBundle.Fingerprint().Should().Be(result.PublicKeyFingerprint);
            PrivateKeyRing.FingerprintOf(result.PrivateKeyBundle).Should().Be(result.PublicKeyFingerprint);
        }

        [Fact]
        public async Task GenerateKeyBundleAsync_GivesAWorkingBundle()
        {
            var result = await CapsaraClient.GenerateKeyBundleAsync();

            result.PublicKeyBundle.Fingerprint().Should().Be(result.PublicKeyFingerprint);
            PrivateKeyRing.FingerprintOf(result.PrivateKeyBundle).Should().Be(result.PublicKeyFingerprint);
        }

        [Fact]
        public async Task GenerateKeyBundleAsync_AlreadyCancelled_IsCancelled()
        {
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();

            Func<Task> act = () => KeyGenerator.GenerateKeyBundleAsync(cancelled.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }
    }
}
