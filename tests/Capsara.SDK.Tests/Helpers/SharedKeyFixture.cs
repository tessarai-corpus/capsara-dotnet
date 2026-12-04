using System;
using Capsara.SDK.Models;
using Xunit;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// One generated key bundle of the test run: the generated bundle, plus the pieces tests ask for.
    /// </summary>
    public sealed class TestKey
    {
        /// <summary>Initializes a new instance of the <see cref="TestKey"/> class.</summary>
        /// <param name="bundle">The generated key bundle.</param>
        public TestKey(GeneratedKeyBundle bundle)
        {
            Bundle = bundle;
        }

        /// <summary>The generated key bundle: public bundle, private bundle text and fingerprint.</summary>
        public GeneratedKeyBundle Bundle { get; }

        /// <summary>The private key bundle text, the value SetPrivateKey takes.</summary>
        public string PrivateKeyBundle => Bundle.PrivateKeyBundle;

        /// <summary>The public key bundle.</summary>
        public PublicKeyBundle PublicKeyBundle => Bundle.PublicKeyBundle;

        /// <summary>Fingerprint of the public key bundle.</summary>
        public string Fingerprint => Bundle.PublicKeyFingerprint;

        /// <summary>A party key record for this bundle under the given party ID.</summary>
        /// <param name="partyId">Party the record belongs to.</param>
        /// <param name="actsFor">Parties the record's party is a delegate for, or null.</param>
        /// <returns>The party key record.</returns>
        public PartyKey ForParty(string partyId, string[]? actsFor = null) => new PartyKey
        {
            Id = partyId,
            PublicKeyBundle = Bundle.PublicKeyBundle,
            Fingerprint = Bundle.PublicKeyFingerprint,
            IsDelegate = actsFor,
        };

        /// <summary>A test key stands in wherever a generated key bundle is taken.</summary>
        /// <param name="key">The test key.</param>
        public static implicit operator GeneratedKeyBundle(TestKey key) => key.Bundle;
    }

    /// <summary>
    /// Key bundles generated once per test run, shared by every test that needs a few keys.
    /// </summary>
    public static class TestKeys
    {
        private static readonly Lazy<TestKey[]> Keys = new(() => new[]
        {
            Generate(),
            Generate(),
            Generate(),
        });

        /// <summary>Primary shared key.</summary>
        public static TestKey Primary => Keys.Value[0];

        /// <summary>Secondary shared key, for tests with a second party.</summary>
        public static TestKey Secondary => Keys.Value[1];

        /// <summary>Third shared key, for multi-party tests.</summary>
        public static TestKey Tertiary => Keys.Value[2];

        /// <summary>A fresh key bundle, for a test that needs a key of its own.</summary>
        /// <returns>The new key.</returns>
        public static TestKey Generate() => new TestKey(Capsara.SDK.CapsaraClient.GenerateKeyBundle());
    }

    /// <summary>
    /// Shared key fixture for test classes that need key bundles. The bundles are generated once per
    /// test run and shared by every collection that uses this fixture.
    /// </summary>
    public class SharedKeyFixture : IDisposable
    {
        /// <summary>Primary key available for most tests.</summary>
        public TestKey PrimaryKey { get; } = TestKeys.Primary;

        /// <summary>Secondary key for tests that need multiple parties.</summary>
        public TestKey SecondaryKey { get; } = TestKeys.Secondary;

        /// <summary>Third key for multi-party tests.</summary>
        public TestKey TertiaryKey { get; } = TestKeys.Tertiary;

        /// <summary>Releases the fixture. Nothing is held.</summary>
        public void Dispose()
        {
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Collection definition for tests that share key bundles.
    /// All test classes in this collection will receive the same SharedKeyFixture instance.
    /// </summary>
    [CollectionDefinition("SharedKeys")]
    public class SharedKeyCollection : ICollectionFixture<SharedKeyFixture>
    {
        // This class has no code, and is never created. Its purpose is simply
        // to be the place to apply [CollectionDefinition] and all the
        // ICollectionFixture<> interfaces.
    }

    /// <summary>
    /// Tests whose outcome depends on a timer not firing before work that should take far less time completes.
    /// They run on their own after the parallel collections, so CPU-bound tests running alongside cannot delay
    /// their continuations past the timeout under test. Shares the keys of <see cref="SharedKeyFixture"/>.
    /// </summary>
    [CollectionDefinition(Name, DisableParallelization = true)]
    public class TimingSensitiveCollection : ICollectionFixture<SharedKeyFixture>
    {
        /// <summary>Collection name for [Collection] attributes.</summary>
        public const string Name = "TimingSensitive";
    }
}
