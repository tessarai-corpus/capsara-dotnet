using System;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for key bundles: generation, the private bundle text, loading, public bundle validation and fingerprints.</summary>
    [Collection("SharedKeys")]
    public class KeyBundlesTests
    {
        private const string OrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

        private readonly TestKey _key;
        private readonly TestKey _other;

        public KeyBundlesTests(SharedKeyFixture fixture)
        {
            _key = fixture.PrimaryKey;
            _other = fixture.SecondaryKey;
        }

        // ---- helpers ----

        private static JsonObject PrivateObject(string text) => JsonNode.Parse(text)!.AsObject();

        private static JsonObject PublicObject(PublicKeyBundle bundle) => JsonNode.Parse(bundle.Json.GetRawText())!.AsObject();

        private static PublicKeyBundle PublicFrom(JsonObject value)
        {
            using var document = JsonDocument.Parse(value.ToJsonString());
            return new PublicKeyBundle(document.RootElement);
        }

        private static string Member(JsonObject value, string name) => value[name]!.GetValue<string>();

        private static string ShortByOne(string base64url)
        {
            var bytes = SuiteBytes.TryB64u(base64url)!;
            return SuiteBytes.B64u(bytes.Take(bytes.Length - 1).ToArray());
        }

        private static string LongByOne(string base64url)
        {
            var bytes = SuiteBytes.TryB64u(base64url)!;
            return SuiteBytes.B64u(bytes.Concat(new byte[] { 1 }).ToArray());
        }

        private static void ExpectCode(Action act, string code)
        {
            var ex = Assert.Throws<SuiteException>(act);
            ex.Code.Should().Be(code);
            ex.Message.Should().Be(SuiteCodes.MessageFor(code));
        }

        private static void ExpectInvalidPrivateKey(string? text)
        {
            ExpectCode(() => KeyBundles.LoadPrivateBundle(text).Dispose(), SuiteCodes.InvalidPrivateKey);
        }

        private static void ExpectInvalidPublicKey(PublicKeyBundle? bundle)
        {
            ExpectCode(() => KeyBundles.ValidatePublicBundle(bundle), SuiteCodes.InvalidPublicKey);
        }

        // ---- generation ----

        [Fact]
        public void Generate_GivesBundleWithTheSuiteAndTheRightMemberLengths()
        {
            var generated = KeyBundles.Generate();

            generated.Suite.Should().Be("CAPSARA-PQ1");
            generated.PublicKeyBundle.Suite.Should().Be("CAPSARA-PQ1");
            SuiteBytes.TryB64u(generated.PublicKeyBundle.MlKem1024PublicKey).Should().HaveCount(1568);
            SuiteBytes.TryB64u(generated.PublicKeyBundle.EcdhP384PublicKey).Should().HaveCount(97);
            SuiteBytes.TryB64u(generated.PublicKeyBundle.MlDsa87PublicKey).Should().HaveCount(2592);
            SuiteBytes.TryB64u(generated.PublicKeyBundle.EcdsaP384PublicKey).Should().HaveCount(97);
            generated.PublicKeyFingerprint.Should().MatchRegex("^[0-9a-f]{64}$");
        }

        [Fact]
        public void Generate_TwoP384KeysAreDifferent()
        {
            var generated = KeyBundles.Generate();

            generated.PublicKeyBundle.EcdhP384PublicKey.Should().NotBe(generated.PublicKeyBundle.EcdsaP384PublicKey);
            var keys = KeyBundles.ValidatePublicBundle(generated.PublicKeyBundle);
            SuiteBytes.AreEqual(keys.Ecdh, keys.Ecdsa).Should().BeFalse();
        }

        [Fact]
        public void Generate_TwoGenerationsDiffer()
        {
            var first = KeyBundles.Generate();
            var second = KeyBundles.Generate();

            first.PrivateKeyBundle.Should().NotBe(second.PrivateKeyBundle);
            first.PublicKeyFingerprint.Should().NotBe(second.PublicKeyFingerprint);
            first.PublicKeyBundle.MlKem1024PublicKey.Should().NotBe(second.PublicKeyBundle.MlKem1024PublicKey);
            first.PublicKeyBundle.MlDsa87PublicKey.Should().NotBe(second.PublicKeyBundle.MlDsa87PublicKey);
        }

        [Fact]
        public void Generate_PrivateBundleTextHasExactlyTheDocumentedFormat()
        {
            var text = KeyBundles.Generate().PrivateKeyBundle;

            var pattern = "\\A\\{\n" +
                "  \"type\": \"capsara-private-key-bundle\",\n" +
                "  \"suite\": \"CAPSARA-PQ1\",\n" +
                "  \"fingerprint\": \"[0-9a-f]{64}\",\n" +
                "  \"mlKem1024Seed\": \"[A-Za-z0-9_-]{86}\",\n" +
                "  \"ecdhP384PrivateKey\": \"[A-Za-z0-9_-]{64}\",\n" +
                "  \"mlDsa87Seed\": \"[A-Za-z0-9_-]{43}\",\n" +
                "  \"ecdsaP384PrivateKey\": \"[A-Za-z0-9_-]{64}\"\n" +
                "\\}\n\\z";
            Regex.IsMatch(text, pattern).Should().BeTrue(text);
            text.Should().NotContain("\r");
            text[0].Should().Be('{');
            text.Count(c => c == '\n').Should().Be(9);
        }

        [Fact]
        public void Generate_PrivateBundleMemberValuesDecodeToSeedsAndScalars()
        {
            var value = PrivateObject(KeyBundles.Generate().PrivateKeyBundle);

            value.Select(member => member.Key).Should().Equal("type", "suite", "fingerprint", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed", "ecdsaP384PrivateKey");
            SuiteBytes.TryB64u(Member(value, "mlKem1024Seed")).Should().HaveCount(64);
            SuiteBytes.TryB64u(Member(value, "ecdhP384PrivateKey")).Should().HaveCount(48);
            SuiteBytes.TryB64u(Member(value, "mlDsa87Seed")).Should().HaveCount(32);
            SuiteBytes.TryB64u(Member(value, "ecdsaP384PrivateKey")).Should().HaveCount(48);
        }

        [Fact]
        public void Generate_StatedFingerprintIsTheFingerprintOfThePublicBundle()
        {
            var generated = KeyBundles.Generate();

            Member(PrivateObject(generated.PrivateKeyBundle), "fingerprint").Should().Be(generated.PublicKeyFingerprint);
            generated.PublicKeyBundle.Fingerprint().Should().Be(generated.PublicKeyFingerprint);
        }

        [Fact]
        public void PrivateBundleText_WithoutBundleParts_IsTheSameTextAsGenerated()
        {
            using var loaded = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            KeyBundles.PrivateBundleText(loaded.MlKemSeed, loaded.EcdhScalar, loaded.MlDsaSeed, loaded.EcdsaScalar, loaded.Fingerprint)
                .Should().Be(_key.PrivateKeyBundle);
        }

        // ---- loading ----

        [Fact]
        public void Load_RoundTripGivesTheSamePublicBundleAndFingerprint()
        {
            using var loaded = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            loaded.Fingerprint.Should().Be(_key.Fingerprint);
            KeyBundles.PublicBundleOf(loaded.PublicKeys).Json.GetRawText().Should().Be(_key.PublicKeyBundle.Json.GetRawText());
            loaded.PublicKeys.MlKem.Should().HaveCount(1568);
            loaded.PublicKeys.MlDsa.Should().HaveCount(2592);
            loaded.MlKemSeed.Should().HaveCount(64);
            loaded.MlDsaSeed.Should().HaveCount(32);
        }

        [Fact]
        public void Load_WithoutTheFingerprintMember_StillLoads()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value.Remove("fingerprint");

            using var loaded = KeyBundles.LoadPrivateBundle(value.ToJsonString());

            loaded.Fingerprint.Should().Be(_key.Fingerprint);
        }

        [Fact]
        public void Load_WrongFingerprint_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["fingerprint"] = _other.Fingerprint;

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_UppercaseFingerprint_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["fingerprint"] = _key.Fingerprint.ToUpperInvariant();

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_FingerprintThatIsNotAString_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["fingerprint"] = 7;

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Theory]
        [InlineData("type")]
        [InlineData("suite")]
        [InlineData("mlKem1024Seed")]
        [InlineData("ecdhP384PrivateKey")]
        [InlineData("mlDsa87Seed")]
        [InlineData("ecdsaP384PrivateKey")]
        public void Load_MissingMember_IsInvalidPrivateKey(string member)
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value.Remove(member);

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_ExtraMember_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["extra"] = "x";

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_ExpandedLatticeKeyMember_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["mlKem1024PrivateKey"] = "AAAA";

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_WrongTypeOrSuite_IsInvalidPrivateKey()
        {
            foreach (var (member, wrong) in new[] { ("type", "capsara-public-key-bundle"), ("suite", "OTHER"), ("suite", "capsara-pq1"), ("type", "") })
            {
                var value = PrivateObject(_key.PrivateKeyBundle);
                value[member] = wrong;

                ExpectInvalidPrivateKey(value.ToJsonString());
            }
        }

        [Fact]
        public void Load_MemberOfTheWrongJsonType_IsInvalidPrivateKey()
        {
            foreach (var member in new[] { "type", "suite", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed", "ecdsaP384PrivateKey" })
            {
                var value = PrivateObject(_key.PrivateKeyBundle);
                value[member] = 5;

                ExpectInvalidPrivateKey(value.ToJsonString());
            }
        }

        [Theory]
        [InlineData("mlKem1024Seed")]
        [InlineData("ecdhP384PrivateKey")]
        [InlineData("mlDsa87Seed")]
        [InlineData("ecdsaP384PrivateKey")]
        public void Load_ValueOneByteShortOrLong_IsInvalidPrivateKey(string member)
        {
            var shortValue = PrivateObject(_key.PrivateKeyBundle);
            shortValue[member] = ShortByOne(Member(shortValue, member));
            var longValue = PrivateObject(_key.PrivateKeyBundle);
            longValue[member] = LongByOne(Member(longValue, member));

            ExpectInvalidPrivateKey(shortValue.ToJsonString());
            ExpectInvalidPrivateKey(longValue.ToJsonString());
        }

        [Theory]
        [InlineData("mlKem1024Seed")]
        [InlineData("ecdhP384PrivateKey")]
        [InlineData("mlDsa87Seed")]
        [InlineData("ecdsaP384PrivateKey")]
        public void Load_PaddedBase64Value_IsInvalidPrivateKey(string member)
        {
            var one = PrivateObject(_key.PrivateKeyBundle);
            one[member] = Member(one, member) + "=";
            var two = PrivateObject(_key.PrivateKeyBundle);
            two[member] = Member(two, member) + "==";

            ExpectInvalidPrivateKey(one.ToJsonString());
            ExpectInvalidPrivateKey(two.ToJsonString());
        }

        [Fact]
        public void Load_ZeroScalar_IsInvalidPrivateKey()
        {
            foreach (var member in new[] { "ecdhP384PrivateKey", "ecdsaP384PrivateKey" })
            {
                var value = PrivateObject(_key.PrivateKeyBundle);
                value[member] = SuiteBytes.B64u(new byte[48]);

                ExpectInvalidPrivateKey(value.ToJsonString());
            }
        }

        [Fact]
        public void Load_ScalarEqualToOrAboveTheGroupOrder_IsInvalidPrivateKey()
        {
            var order = SuiteBytes.TryUnhex(OrderHex)!;
            var orderPlusOne = (byte[])order.Clone();
            orderPlusOne[47]++;
            var allOnes = Enumerable.Repeat((byte)0xff, 48).ToArray();

            foreach (var scalar in new[] { order, orderPlusOne, allOnes })
            {
                foreach (var member in new[] { "ecdhP384PrivateKey", "ecdsaP384PrivateKey" })
                {
                    var value = PrivateObject(_key.PrivateKeyBundle);
                    value[member] = SuiteBytes.B64u(scalar);

                    ExpectInvalidPrivateKey(value.ToJsonString());
                }
            }
        }

        [Fact]
        public void Load_ScalarJustBelowTheGroupOrder_IsAccepted()
        {
            var below = SuiteBytes.TryUnhex(OrderHex)!;
            below[47]--;
            var value = PrivateObject(_key.PrivateKeyBundle);
            value.Remove("fingerprint");
            value["ecdhP384PrivateKey"] = SuiteBytes.B64u(below);

            using var loaded = KeyBundles.LoadPrivateBundle(value.ToJsonString());

            loaded.EcdhScalar.Should().Equal(below);
        }

        [Fact]
        public void Load_TwoEqualScalars_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["ecdsaP384PrivateKey"] = Member(value, "ecdhP384PrivateKey");

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_AFewKeyValuesOfAnotherBundle_AreRefusedByTheStatedFingerprint()
        {
            var value = PrivateObject(_key.PrivateKeyBundle);
            value["mlDsa87Seed"] = Member(PrivateObject(_other.PrivateKeyBundle), "mlDsa87Seed");

            ExpectInvalidPrivateKey(value.ToJsonString());
        }

        [Fact]
        public void Load_TextWithOneLeadingByteOrderMarkAndSurroundingWhitespace_IsAccepted()
        {
            var text = _key.PrivateKeyBundle;

            foreach (var variant in new[]
            {
                "\ufeff" + text,
                " \t\r\n" + text + " \t\r\n",
                "\ufeff \t\r\n" + text.TrimEnd() + "\n\n",
                text.TrimEnd(),
            })
            {
                using var loaded = KeyBundles.LoadPrivateBundle(variant);
                loaded.Fingerprint.Should().Be(_key.Fingerprint);
            }
        }

        [Theory]
        [InlineData("\u00a0")]
        [InlineData("\u2028")]
        [InlineData("\u3000")]
        [InlineData("\u0085")]
        [InlineData("\v")]
        [InlineData("\f")]
        [InlineData("\ufeff")]
        public void Load_TextWithOtherLeadingCharacters_IsInvalidPrivateKey(string lead)
        {
            // For the byte order mark this is the second one: the first is removed, the second stays
            var text = _key.PrivateKeyBundle;

            ExpectInvalidPrivateKey(lead + (lead == "\ufeff" ? "\ufeff" : string.Empty) + text);
            ExpectInvalidPrivateKey(text.TrimEnd() + lead);
        }

        [Fact]
        public void Load_TwoByteOrderMarksOneAfterTheOther_IsInvalidPrivateKey()
        {
            ExpectInvalidPrivateKey("\ufeff\ufeff" + _key.PrivateKeyBundle);
            ExpectInvalidPrivateKey("\ufeff \ufeff" + _key.PrivateKeyBundle);
        }

        [Fact]
        public void Load_DuplicateMember_IsInvalidPrivateKey()
        {
            var text = _key.PrivateKeyBundle;
            var duplicate = text.Replace("{\n", "{\n  \"suite\": \"CAPSARA-PQ1\",\n");

            duplicate.Should().NotBe(text);
            ExpectInvalidPrivateKey(duplicate);
        }

        [Fact]
        public void Load_DuplicateMemberWrittenWithAnEscape_IsInvalidPrivateKey()
        {
            var duplicate = _key.PrivateKeyBundle.Replace("{\n", "{\n  \"\\u0073uite\": \"CAPSARA-PQ1\",\n");

            ExpectInvalidPrivateKey(duplicate);
        }

        [Fact]
        public void Load_OverDeepNesting_IsInvalidPrivateKey()
        {
            ExpectInvalidPrivateKey(new string('[', 65) + new string(']', 65));
            var text = _key.PrivateKeyBundle.TrimEnd();
            ExpectInvalidPrivateKey(text.Substring(0, text.Length - 1) + ",\"x\":" + new string('[', 70) + new string(']', 70) + "}");
        }

        [Fact]
        public void Load_TruncatedText_IsInvalidPrivateKey()
        {
            var text = _key.PrivateKeyBundle;

            ExpectInvalidPrivateKey(text.Substring(0, text.Length / 2));
            ExpectInvalidPrivateKey(text.TrimEnd().TrimEnd('}'));
        }

        [Fact]
        public void Load_UnpairedSurrogate_IsInvalidPrivateKey()
        {
            var value = PrivateObject(_key.PrivateKeyBundle).ToJsonString();

            ExpectInvalidPrivateKey(value.Replace("\"capsara-private-key-bundle\"", "\"capsara-private-key-bundle\\ud800\""));
            ExpectInvalidPrivateKey(value.Replace("\"suite\"", "\"su\ud800ite\""));
        }

        [Fact]
        public void Load_NullAndEmptyText_AreInvalidPrivateKey()
        {
            ExpectInvalidPrivateKey(null);
            ExpectInvalidPrivateKey(string.Empty);
            ExpectInvalidPrivateKey("   \n");
            ExpectInvalidPrivateKey(TestHelpers.NotAPrivateKeyBundle);
            ExpectInvalidPrivateKey(TestHelpers.PemShapedPrivateKey);
        }

        [Fact]
        public void Load_TextThatIsNotAnObject_IsInvalidPrivateKey()
        {
            ExpectInvalidPrivateKey("[]");
            ExpectInvalidPrivateKey("\"text\"");
            ExpectInvalidPrivateKey("null");
        }

        [Fact]
        public void Load_PublicBundleText_IsInvalidPrivateKey()
        {
            ExpectInvalidPrivateKey(_key.PublicKeyBundle.ToJson());
        }

        [Fact]
        public void Load_Dispose_OverwritesThePrivateValues()
        {
            var loaded = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);
            var seed = loaded.MlKemSeed;
            seed.Any(b => b != 0).Should().BeTrue();

            loaded.Dispose();

            seed.All(b => b == 0).Should().BeTrue();
            loaded.EcdhScalar.All(b => b == 0).Should().BeTrue();
            loaded.MlDsaSeed.All(b => b == 0).Should().BeTrue();
            loaded.EcdsaScalar.All(b => b == 0).Should().BeTrue();
        }

        [Fact]
        public void Load_CopyOwnsItsOwnValues()
        {
            using var loaded = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);
            var copy = loaded.Copy();

            loaded.Dispose();

            copy.MlKemSeed.Any(b => b != 0).Should().BeTrue();
            copy.Fingerprint.Should().Be(_key.Fingerprint);
            copy.Dispose();
        }

        [Fact]
        public void BundleTextOf_RemovesOneByteOrderMarkAndJsonWhitespaceOnly()
        {
            KeyBundles.BundleTextOf("\ufeff \t{}\r\n").Should().Be("{}");
            KeyBundles.BundleTextOf("{}").Should().Be("{}");
            KeyBundles.BundleTextOf(string.Empty).Should().Be(string.Empty);
            KeyBundles.BundleTextOf("   ").Should().Be(string.Empty);
            KeyBundles.BundleTextOf("\u00a0{}").Should().Be("\u00a0{}");
            KeyBundles.BundleTextOf("\ufeff\ufeff{}").Should().Be("\ufeff{}");
            KeyBundles.BundleTextOf("{ }\u00a0").Should().Be("{ }\u00a0");
        }

        // ---- scalars and points ----

        [Fact]
        public void IsValidP384Scalar_JudgesLengthZeroAndOrder()
        {
            var order = SuiteBytes.TryUnhex(OrderHex)!;
            var below = (byte[])order.Clone();
            below[47]--;
            var one = new byte[48];
            one[47] = 1;

            KeyBundles.IsValidP384Scalar(one).Should().BeTrue();
            KeyBundles.IsValidP384Scalar(below).Should().BeTrue();
            KeyBundles.IsValidP384Scalar(order).Should().BeFalse();
            KeyBundles.IsValidP384Scalar(new byte[48]).Should().BeFalse();
            KeyBundles.IsValidP384Scalar(new byte[47]).Should().BeFalse();
            KeyBundles.IsValidP384Scalar(new byte[49]).Should().BeFalse();
        }

        [Fact]
        public void IsValidP384Public_JudgesMarkerLengthFieldAndCurve()
        {
            var good = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle).Ecdh;
            var zeroMarker = (byte[])good.Clone();
            zeroMarker[0] = 0x00;
            var compressedMarker = (byte[])good.Clone();
            compressedMarker[0] = 0x02;
            var offCurve = (byte[])good.Clone();
            offCurve[96] ^= 0x01;
            var coordinateAbovePrime = (byte[])good.Clone();
            for (var i = 1; i <= 48; i++) coordinateAbovePrime[i] = 0xff;

            KeyBundles.IsValidP384Public(good).Should().BeTrue();
            KeyBundles.IsValidP384Public(zeroMarker).Should().BeFalse();
            KeyBundles.IsValidP384Public(compressedMarker).Should().BeFalse();
            KeyBundles.IsValidP384Public(offCurve).Should().BeFalse();
            KeyBundles.IsValidP384Public(coordinateAbovePrime).Should().BeFalse();
            KeyBundles.IsValidP384Public(good.Take(96).ToArray()).Should().BeFalse();
            KeyBundles.IsValidP384Public(good.Take(49).ToArray()).Should().BeFalse();
            KeyBundles.IsValidP384Public(new byte[97]).Should().BeFalse();
        }

        // ---- public bundle validation ----

        [Fact]
        public void ValidatePublicBundle_GeneratedBundle_Passes()
        {
            var keys = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);

            keys.MlKem.Should().HaveCount(1568);
            keys.Ecdh.Should().HaveCount(97);
            keys.MlDsa.Should().HaveCount(2592);
            keys.Ecdsa.Should().HaveCount(97);
        }

        [Theory]
        [InlineData("suite")]
        [InlineData("mlKem1024PublicKey")]
        [InlineData("ecdhP384PublicKey")]
        [InlineData("mlDsa87PublicKey")]
        [InlineData("ecdsaP384PublicKey")]
        public void ValidatePublicBundle_MissingMember_IsInvalidPublicKey(string member)
        {
            var value = PublicObject(_key.PublicKeyBundle);
            value.Remove(member);

            ExpectInvalidPublicKey(PublicFrom(value));
        }

        [Fact]
        public void ValidatePublicBundle_ExtraMember_IsInvalidPublicKey()
        {
            var value = PublicObject(_key.PublicKeyBundle);
            value["fingerprint"] = _key.Fingerprint;

            ExpectInvalidPublicKey(PublicFrom(value));
        }

        [Theory]
        [InlineData("suite")]
        [InlineData("mlKem1024PublicKey")]
        [InlineData("ecdhP384PublicKey")]
        [InlineData("mlDsa87PublicKey")]
        [InlineData("ecdsaP384PublicKey")]
        public void ValidatePublicBundle_MemberThatIsNotAString_IsInvalidPublicKey(string member)
        {
            var number = PublicObject(_key.PublicKeyBundle);
            number[member] = 5;
            var nothing = PublicObject(_key.PublicKeyBundle);
            nothing[member] = null;

            ExpectInvalidPublicKey(PublicFrom(number));
            ExpectInvalidPublicKey(PublicFrom(nothing));
        }

        [Fact]
        public void ValidatePublicBundle_WrongSuite_IsInvalidPublicKey()
        {
            foreach (var suite in new[] { "OTHER", "capsara-pq1", "CAPSARA-PQ1 ", string.Empty })
            {
                var value = PublicObject(_key.PublicKeyBundle);
                value["suite"] = suite;

                ExpectInvalidPublicKey(PublicFrom(value));
            }
        }

        [Theory]
        [InlineData("mlKem1024PublicKey")]
        [InlineData("ecdhP384PublicKey")]
        [InlineData("mlDsa87PublicKey")]
        [InlineData("ecdsaP384PublicKey")]
        public void ValidatePublicBundle_KeyOneByteShortOrLong_IsInvalidPublicKey(string member)
        {
            var shortValue = PublicObject(_key.PublicKeyBundle);
            shortValue[member] = ShortByOne(Member(shortValue, member));
            var longValue = PublicObject(_key.PublicKeyBundle);
            longValue[member] = LongByOne(Member(longValue, member));
            var padded = PublicObject(_key.PublicKeyBundle);
            padded[member] = Member(padded, member) + "=";

            ExpectInvalidPublicKey(PublicFrom(shortValue));
            ExpectInvalidPublicKey(PublicFrom(longValue));
            ExpectInvalidPublicKey(PublicFrom(padded));
        }

        [Fact]
        public void ValidatePublicBundle_CompressedPoint_IsInvalidPublicKey()
        {
            foreach (var member in new[] { "ecdhP384PublicKey", "ecdsaP384PublicKey" })
            {
                var good = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);
                var point = member == "ecdhP384PublicKey" ? good.Ecdh : good.Ecdsa;

                // The compressed form is 49 bytes with a 02 or 03 marker
                var compressed = new[] { (byte)(0x02 | (point[96] & 1)) }.Concat(point.Skip(1).Take(48)).ToArray();
                var value = PublicObject(_key.PublicKeyBundle);
                value[member] = SuiteBytes.B64u(compressed);
                ExpectInvalidPublicKey(PublicFrom(value));

                // And a 97-byte value that carries the compressed marker
                var marked = (byte[])point.Clone();
                marked[0] = 0x02;
                var withMarker = PublicObject(_key.PublicKeyBundle);
                withMarker[member] = SuiteBytes.B64u(marked);
                ExpectInvalidPublicKey(PublicFrom(withMarker));
            }
        }

        [Fact]
        public void ValidatePublicBundle_PointNotOnTheCurve_IsInvalidPublicKey()
        {
            foreach (var member in new[] { "ecdhP384PublicKey", "ecdsaP384PublicKey" })
            {
                var value = PublicObject(_key.PublicKeyBundle);
                var point = SuiteBytes.TryB64u(Member(value, member))!;
                point[96] ^= 0x01;
                value[member] = SuiteBytes.B64u(point);

                ExpectInvalidPublicKey(PublicFrom(value));
            }
        }

        [Fact]
        public void ValidatePublicBundle_FirstByteZero_IsInvalidPublicKey()
        {
            foreach (var member in new[] { "ecdhP384PublicKey", "ecdsaP384PublicKey" })
            {
                var value = PublicObject(_key.PublicKeyBundle);
                var point = SuiteBytes.TryB64u(Member(value, member))!;
                point[0] = 0x00;
                value[member] = SuiteBytes.B64u(point);

                ExpectInvalidPublicKey(PublicFrom(value));
            }
        }

        [Fact]
        public void ValidatePublicBundle_IdenticalEcdhAndEcdsaKeys_IsInvalidPublicKey()
        {
            var value = PublicObject(_key.PublicKeyBundle);
            value["ecdsaP384PublicKey"] = Member(value, "ecdhP384PublicKey");

            ExpectInvalidPublicKey(PublicFrom(value));
        }

        [Fact]
        public void ValidatePublicBundle_MlKemKeyThatFailsItsCheck_IsInvalidPublicKey()
        {
            var value = PublicObject(_key.PublicKeyBundle);
            var key = SuiteBytes.TryB64u(Member(value, "mlKem1024PublicKey"))!;
            // The first two 12-bit values become 4095, which is not below the modulus 3329
            key[0] = 0xff;
            key[1] = 0xff;
            key[2] = 0xff;
            value["mlKem1024PublicKey"] = SuiteBytes.B64u(key);

            ExpectInvalidPublicKey(PublicFrom(value));
        }

        [Fact]
        public void ValidatePublicBundle_NullBundleAndNonObject_AreInvalidPublicKey()
        {
            ExpectInvalidPublicKey(null);
            foreach (var text in new[] { "[]", "\"text\"", "5", "null" })
            {
                using var document = JsonDocument.Parse(text);
                ExpectInvalidPublicKey(new PublicKeyBundle(document.RootElement));
            }
        }

        // ---- the public bundle class ----

        [Fact]
        public void PublicKeyBundle_ToJson_HasTheFixedFormat()
        {
            var text = _key.PublicKeyBundle.ToJson();

            var pattern = "\\A\\{\n" +
                "  \"suite\": \"CAPSARA-PQ1\",\n" +
                "  \"mlKem1024PublicKey\": \"[A-Za-z0-9_-]{2091}\",\n" +
                "  \"ecdhP384PublicKey\": \"[A-Za-z0-9_-]{130}\",\n" +
                "  \"mlDsa87PublicKey\": \"[A-Za-z0-9_-]{3456}\",\n" +
                "  \"ecdsaP384PublicKey\": \"[A-Za-z0-9_-]{130}\"\n" +
                "\\}\n\\z";
            Regex.IsMatch(text, pattern).Should().BeTrue();
            text.Should().NotContain("\r");
        }

        [Fact]
        public void PublicKeyBundle_FromJson_RoundTripsToJson()
        {
            var text = _key.PublicKeyBundle.ToJson();

            var read = PublicKeyBundle.FromJson(text);

            read.MlKem1024PublicKey.Should().Be(_key.PublicKeyBundle.MlKem1024PublicKey);
            read.EcdhP384PublicKey.Should().Be(_key.PublicKeyBundle.EcdhP384PublicKey);
            read.MlDsa87PublicKey.Should().Be(_key.PublicKeyBundle.MlDsa87PublicKey);
            read.EcdsaP384PublicKey.Should().Be(_key.PublicKeyBundle.EcdsaP384PublicKey);
            read.ToJson().Should().Be(text);
            read.Fingerprint().Should().Be(_key.Fingerprint);
        }

        [Fact]
        public void PublicKeyBundle_FromJson_AcceptsByteOrderMarkAndSurroundingWhitespace()
        {
            var text = _key.PublicKeyBundle.ToJson();

            PublicKeyBundle.FromJson("\ufeff \t" + text + "\r\n\r\n").Fingerprint().Should().Be(_key.Fingerprint);
        }

        [Fact]
        public void PublicKeyBundle_FromJson_ReadsAJsonObjectThatIsNotAValidBundle_AndTheUseRefusesIt()
        {
            var shortKey = PublicObject(_key.PublicKeyBundle);
            shortKey["ecdhP384PublicKey"] = ShortByOne(Member(shortKey, "ecdhP384PublicKey"));

            foreach (var text in new[] { "{}", shortKey.ToJsonString() })
            {
                var read = PublicKeyBundle.FromJson(text);

                Assert.Throws<CapsaraException>(() => read.Fingerprint()).Code.Should().Be(SuiteCodes.InvalidPublicKey);
            }
        }

        [Fact]
        public void PublicKeyBundle_FromJson_TextThatIsNotJson_IsInvalidPublicKey()
        {
            foreach (var text in new[] { string.Empty, "not json", "\u00a0" + _key.PublicKeyBundle.ToJson() })
            {
                var ex = Assert.Throws<CapsaraException>(() => PublicKeyBundle.FromJson(text));
                ex.Code.Should().Be(SuiteCodes.InvalidPublicKey);
                ex.StatusCode.Should().Be(0);
                ex.Message.Should().Be(SuiteCodes.MessageFor(SuiteCodes.InvalidPublicKey));
            }
        }

        [Fact]
        public void PublicKeyBundle_ToJsonAndFingerprintOfAnInvalidBundle_AreInvalidPublicKey()
        {
            var value = PublicObject(_key.PublicKeyBundle);
            value.Remove("mlDsa87PublicKey");
            var invalid = PublicFrom(value);

            Assert.Throws<CapsaraException>(() => invalid.ToJson()).Code.Should().Be(SuiteCodes.InvalidPublicKey);
            Assert.Throws<CapsaraException>(() => invalid.Fingerprint()).Code.Should().Be(SuiteCodes.InvalidPublicKey);
        }

        [Fact]
        public void PublicKeyBundle_Constructor_BuildsABundleThatValidates()
        {
            var built = new PublicKeyBundle(
                _key.PublicKeyBundle.MlKem1024PublicKey!,
                _key.PublicKeyBundle.EcdhP384PublicKey!,
                _key.PublicKeyBundle.MlDsa87PublicKey!,
                _key.PublicKeyBundle.EcdsaP384PublicKey!);

            built.Suite.Should().Be("CAPSARA-PQ1");
            built.Fingerprint().Should().Be(_key.Fingerprint);
            Assert.Throws<CapsaraException>(() => new PublicKeyBundle(null!, "a", "b", "c")).Message
                .Should().Be("Missing required argument: mlKem1024PublicKey");
        }

        [Fact]
        public void PublicKeyBundle_ReceivedJson_IsKeptAsSentAndSerializesBack()
        {
            var json = "{\"suite\":\"OTHER\",\"extra\":1}";

            var bundle = JsonSerializer.Deserialize<PublicKeyBundle>(json)!;

            bundle.Suite.Should().Be("OTHER");
            bundle.MlKem1024PublicKey.Should().BeNull();
            JsonSerializer.Serialize(bundle).Should().Be(json);
        }

        // ---- fingerprints ----

        [Fact]
        public void Fingerprint_OfAWholeBundle_EqualsTheOneFromCreatorSigningKeys()
        {
            var keys = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);
            var signing = KeyBundles.CreatorSigningKeysOf(keys);
            using var document = JsonDocument.Parse(JsonSerializer.Serialize(signing));

            var validated = KeyBundles.ValidateCreatorSigningKeys(document.RootElement);

            KeyBundles.FingerprintOf(validated).Should().Be(KeyBundles.FingerprintOf(keys));
            KeyBundles.FingerprintOf(keys).Should().Be(_key.Fingerprint);
            signing.EncryptionKeysHash.Should().Be(SuiteBytes.Hex(KeyBundles.EncryptionKeysHash(keys)));
        }

        [Fact]
        public void Fingerprint_DependsOnEveryKeyOfTheBundle()
        {
            var original = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);
            var seen = new System.Collections.Generic.HashSet<string> { KeyBundles.FingerprintOf(original) };

            // Each key replaced by the same key of another bundle changes the fingerprint
            var other = KeyBundles.ValidatePublicBundle(_other.PublicKeyBundle);
            seen.Add(KeyBundles.FingerprintOf(new RawPublicKeys(other.MlKem, original.Ecdh, original.MlDsa, original.Ecdsa)));
            seen.Add(KeyBundles.FingerprintOf(new RawPublicKeys(original.MlKem, other.Ecdh, original.MlDsa, original.Ecdsa)));
            seen.Add(KeyBundles.FingerprintOf(new RawPublicKeys(original.MlKem, original.Ecdh, other.MlDsa, original.Ecdsa)));
            seen.Add(KeyBundles.FingerprintOf(new RawPublicKeys(original.MlKem, original.Ecdh, original.MlDsa, other.Ecdsa)));

            seen.Count.Should().Be(5);
        }

        [Fact]
        public void ValidateCreatorSigningKeys_ChecksMembersLengthsPointAndHash()
        {
            var keys = KeyBundles.ValidatePublicBundle(_key.PublicKeyBundle);
            var good = JsonSerializer.SerializeToNode(KeyBundles.CreatorSigningKeysOf(keys))!.AsObject();

            KeyBundles.ValidateCreatorSigningKeys(Parse(good)).EncryptionKeysHash.Should().HaveCount(32);

            void Refused(Action<JsonObject> change)
            {
                var value = JsonNode.Parse(good.ToJsonString())!.AsObject();
                change(value);
                ExpectCode(() => KeyBundles.ValidateCreatorSigningKeys(Parse(value)), SuiteCodes.InvalidPublicKey);
            }

            Refused(v => v.Remove("mlDsa87PublicKey"));
            Refused(v => v["suite"] = "CAPSARA-PQ1");
            Refused(v => v["extra"] = 1);
            Refused(v => v["encryptionKeysHash"] = Member(v, "encryptionKeysHash").ToUpperInvariant());
            Refused(v => v["encryptionKeysHash"] = Member(v, "encryptionKeysHash").Substring(1));
            Refused(v => v["encryptionKeysHash"] = 7);
            Refused(v => v["mlDsa87PublicKey"] = ShortByOne(Member(v, "mlDsa87PublicKey")));
            Refused(v => v["ecdsaP384PublicKey"] = SuiteBytes.B64u(Enumerable.Repeat((byte)0x04, 97).ToArray()));

            foreach (var text in new[] { "null", "\"text\"", "5", "[]" })
            {
                using var document = JsonDocument.Parse(text);
                ExpectCode(() => KeyBundles.ValidateCreatorSigningKeys(document.RootElement), SuiteCodes.InvalidPublicKey);
            }
        }

        private static JsonElement Parse(JsonObject value)
        {
            using var document = JsonDocument.Parse(value.ToJsonString());
            return document.RootElement.Clone();
        }

        [Fact]
        public void CheckPublicBundle_ReturnsTheComputedFingerprint()
        {
            KeyBundles.CheckPublicBundle(_key.PublicKeyBundle, null, out var withoutStated);
            KeyBundles.CheckPublicBundle(_key.PublicKeyBundle, _key.Fingerprint, out var withStated);

            withoutStated.Should().Be(_key.Fingerprint);
            withStated.Should().Be(_key.Fingerprint);
        }

        [Fact]
        public void CheckPublicBundle_WrongOrUppercaseFingerprint_IsAMismatch()
        {
            foreach (var stated in new[] { _other.Fingerprint, _key.Fingerprint.ToUpperInvariant(), string.Empty, "x" })
            {
                ExpectCode(() => KeyBundles.CheckPublicBundle(_key.PublicKeyBundle, stated, out _), SuiteCodes.FingerprintMismatch);
            }
        }

        [Fact]
        public void CheckPublicBundle_InvalidBundleIsReportedBeforeAWrongFingerprint()
        {
            var value = PublicObject(_key.PublicKeyBundle);
            value.Remove("ecdsaP384PublicKey");

            ExpectCode(() => KeyBundles.CheckPublicBundle(PublicFrom(value), _other.Fingerprint, out _), SuiteCodes.InvalidPublicKey);
            ExpectCode(() => KeyBundles.CheckPublicBundle(null, _other.Fingerprint, out _), SuiteCodes.InvalidPublicKey);
        }
    }
}
