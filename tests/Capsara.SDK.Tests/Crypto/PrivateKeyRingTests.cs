using System;
using System.Linq;
using System.Text.Json.Nodes;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for PrivateKeyRing: validation on entry and lookup by fingerprint.</summary>
    [Collection("SharedKeys")]
    public class PrivateKeyRingTests
    {
        private readonly TestKey _keyA;
        private readonly TestKey _keyB;
        private readonly TestKey _keyC;

        public PrivateKeyRingTests(SharedKeyFixture fixture)
        {
            _keyA = fixture.PrimaryKey;
            _keyB = fixture.SecondaryKey;
            _keyC = fixture.TertiaryKey;
        }

        private static string FingerprintOfCurrent(PrivateKeyRing ring) => ring.Current!.Fingerprint;

        [Fact]
        public void Rotate_MakesNewKeyCurrentAndKeepsOldAsPrevious()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            ring.Rotate(_keyB.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyB.Fingerprint);
            ring.FindByFingerprint(_keyA.Fingerprint)!.Fingerprint.Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeSameAs(ring.Current);
        }

        [Fact]
        public void Rotate_WithoutCurrentKey_OnlySetsCurrent()
        {
            var ring = new PrivateKeyRing();

            ring.Rotate(_keyC.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyC.Fingerprint);
            ring.FindByFingerprint(_keyA.Fingerprint).Should().BeNull();
        }

        [Fact]
        public void Rotate_ToTheKeyAlreadyCurrent_KeepsItCurrentAndAddsNoPrevious()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            ring.Rotate(_keyA.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyA.Fingerprint).Should().BeSameAs(ring.Current);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeNull();
        }

        [Fact]
        public void Rotate_ThreeTimes_KeepsEveryReplacedKey()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            ring.Rotate(_keyB.PrivateKeyBundle);
            ring.Rotate(_keyC.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyC.Fingerprint);
            ring.FindByFingerprint(_keyA.Fingerprint).Should().NotBeNull();
            ring.FindByFingerprint(_keyB.Fingerprint).Should().NotBeNull();
            ring.FindByFingerprint(_keyC.Fingerprint).Should().NotBeNull();
        }

        [Fact]
        public void Rotate_BackToAnEarlierKey_KeepsTheOneItReplaced()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.Rotate(_keyB.PrivateKeyBundle);

            ring.Rotate(_keyA.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().NotBeNull();
        }

        [Fact]
        public void Rotate_InvalidKey_LeavesRingUnchanged()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            Action act = () => ring.Rotate(TestHelpers.NotAPrivateKeyBundle);

            act.Should().Throw<CapsaraException>();
            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeNull();
        }

        [Fact]
        public void FingerprintOf_MatchesGeneratedKeyFingerprint()
        {
            PrivateKeyRing.FingerprintOf(_keyA.PrivateKeyBundle).Should().Be(_keyA.Fingerprint);
            PrivateKeyRing.FingerprintOf(_keyB.PrivateKeyBundle).Should().Be(_keyB.Fingerprint);
        }

        [Fact]
        public void FingerprintOf_InvalidText_IsInvalidPrivateKey()
        {
            var ex = Assert.Throws<CapsaraException>(() => PrivateKeyRing.FingerprintOf(TestHelpers.NotAPrivateKeyBundle));

            ex.Code.Should().Be("INVALID_PRIVATE_KEY");
        }

        [Fact]
        public void FindByFingerprint_FindsCurrentAndPrevious()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);

            ring.FindByFingerprint(_keyA.Fingerprint)!.Fingerprint.Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint)!.Fingerprint.Should().Be(_keyB.Fingerprint);
            ring.FindByFingerprint(_keyC.Fingerprint).Should().BeNull();
            ring.FindByFingerprint(string.Empty).Should().BeNull();
            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
        }

        [Fact]
        public void FindByFingerprint_ReturnsTheCurrentBundleBeforeAnEqualPreviousOne()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);

            ring.FindByFingerprint(_keyA.Fingerprint).Should().BeSameAs(ring.Current);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().NotBeSameAs(ring.Current);
        }

        [Fact]
        public void FindByFingerprint_PreviousBundles_AreFoundWhateverTheirOrder()
        {
            var ring = new PrivateKeyRing();
            ring.SetCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyC.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);

            ring.FindByFingerprint(_keyC.Fingerprint)!.Fingerprint.Should().Be(_keyC.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint)!.Fingerprint.Should().Be(_keyB.Fingerprint);
        }

        [Fact]
        public void FindByFingerprint_NullOrDifferentCase_DoesNotMatch()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);

            ring.FindByFingerprint(null!).Should().BeNull();
            ring.FindByFingerprint(_keyA.Fingerprint.ToUpperInvariant()).Should().BeNull();
            ring.FindByFingerprint(_keyB.Fingerprint.ToUpperInvariant()).Should().BeNull();
            ring.FindByFingerprint(_keyA.Fingerprint + "\n").Should().BeNull();
        }

        [Fact]
        public void SetCurrent_ReplacesWithoutKeepingOldKey()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.SetCurrent(_keyB.PrivateKeyBundle);

            FingerprintOfCurrent(ring).Should().Be(_keyB.Fingerprint);
            ring.FindByFingerprint(_keyA.Fingerprint).Should().BeNull();
        }

        [Fact]
        public void AddPrevious_SameKeyTwice_IsStoredOnce()
        {
            var ring = new PrivateKeyRing();
            ring.AddPrevious(_keyC.PrivateKeyBundle);
            var first = ring.FindByFingerprint(_keyC.Fingerprint);

            ring.AddPrevious(_keyC.PrivateKeyBundle);

            // The first copy stays the one that is held
            ring.FindByFingerprint(_keyC.Fingerprint).Should().BeSameAs(first);
            ring.Current.Should().BeNull();
            ring.HasCurrent.Should().BeFalse();
        }

        [Fact]
        public void Clear_DropsEveryKeyAndOverwritesTheirPrivateValues()
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);
            var current = ring.Current!;
            var previous = ring.FindByFingerprint(_keyB.Fingerprint)!;

            ring.Clear();

            ring.Current.Should().BeNull();
            ring.HasCurrent.Should().BeFalse();
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeNull();
            current.MlKemSeed.All(b => b == 0).Should().BeTrue();
            previous.EcdhScalar.All(b => b == 0).Should().BeTrue();
        }

        public static TheoryData<string?> InvalidKeys()
        {
            var shared = TestKeys.Primary;
            var wrongFingerprint = JsonNode.Parse(shared.PrivateKeyBundle)!.AsObject();
            wrongFingerprint["fingerprint"] = TestKeys.Secondary.Fingerprint;
            var extraMember = JsonNode.Parse(shared.PrivateKeyBundle)!.AsObject();
            extraMember["extra"] = "x";
            return new TheoryData<string?>
            {
                null,
                string.Empty,
                "   ",
                TestHelpers.NotAPrivateKeyBundle,
                TestHelpers.PemShapedPrivateKey,
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
                shared.PublicKeyBundle.ToJson(),
                wrongFingerprint.ToJsonString(),
                extraMember.ToJsonString(),
                shared.PrivateKeyBundle.Replace("CAPSARA-PQ1", "OTHER"),
            };
        }

        private static void ExpectInvalidPrivateKey(CapsaraException ex, string? text)
        {
            ex.Should().BeOfType<CapsaraException>();
            ex.Code.Should().Be("INVALID_PRIVATE_KEY");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(SuiteCodes.MessageFor(SuiteCodes.InvalidPrivateKey));
            ex.Details.Should().BeNull();
            if (!string.IsNullOrWhiteSpace(text)) ex.Message.Should().NotContain(text!.Trim());
        }

        [Theory]
        [MemberData(nameof(InvalidKeys))]
        public void SetCurrent_InvalidKey_ThrowsInvalidPrivateKeyAndKeepsCurrent(string? text)
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraException>(() => ring.SetCurrent(text));

            ExpectInvalidPrivateKey(ex, text);
            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
        }

        [Theory]
        [MemberData(nameof(InvalidKeys))]
        public void AddPrevious_InvalidKey_ThrowsInvalidPrivateKeyAndAddsNothing(string? text)
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraException>(() => ring.AddPrevious(text));

            ExpectInvalidPrivateKey(ex, text);
            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeNull();
        }

        [Theory]
        [MemberData(nameof(InvalidKeys))]
        public void Rotate_InvalidKey_ThrowsInvalidPrivateKeyAndKeepsState(string? text)
        {
            var ring = PrivateKeyRing.FromCurrent(_keyA.PrivateKeyBundle);

            var ex = Assert.Throws<CapsaraException>(() => ring.Rotate(text));

            ExpectInvalidPrivateKey(ex, text);
            FingerprintOfCurrent(ring).Should().Be(_keyA.Fingerprint);
            ring.FindByFingerprint(_keyB.Fingerprint).Should().BeNull();
        }

        [Fact]
        public void SetCurrentAndAddPrevious_ValidKeys_AreUsable()
        {
            var ring = new PrivateKeyRing();

            ring.SetCurrent(_keyA.PrivateKeyBundle);
            ring.AddPrevious(_keyB.PrivateKeyBundle);

            ring.HasCurrent.Should().BeTrue();
            ring.FindByFingerprint(_keyA.Fingerprint).Should().NotBeNull();
            ring.FindByFingerprint(_keyB.Fingerprint).Should().NotBeNull();
        }

        [Fact]
        public void PublicKeyBundle_IsRejectedAsPrivateKey()
        {
            var ring = new PrivateKeyRing();

            var ex = Assert.Throws<CapsaraException>(() => ring.SetCurrent(_keyA.PublicKeyBundle.ToJson()));

            ex.Code.Should().Be("INVALID_PRIVATE_KEY");
            ring.Current.Should().BeNull();
        }

        [Fact]
        public void Load_ValidText_GivesABundleThatKeepsNoTextAndFailureIsACapsaraException()
        {
            using var loaded = PrivateKeyRing.Load(_keyA.PrivateKeyBundle);

            loaded.Fingerprint.Should().Be(_keyA.Fingerprint);
            var ex = Assert.Throws<CapsaraException>(() => PrivateKeyRing.Load(null));
            ex.InnerException.Should().BeOfType<SuiteException>();
        }
    }
}
