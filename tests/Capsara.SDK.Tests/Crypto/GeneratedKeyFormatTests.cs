using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>
    /// A generated key bundle uses the documented formats on every target framework: a public bundle
    /// of four base64url keys under the suite name, and a private bundle that is JSON text in a fixed layout.
    /// Both work for what they are made for.
    /// </summary>
    public class GeneratedKeyFormatTests
    {
        private static readonly GeneratedKeyBundle Bundle = CapsaraClient.GenerateKeyBundle();

        [Fact]
        public void GenerateKeyBundle_PrivateBundle_IsTheDocumentedText()
        {
            var text = Bundle.PrivateKeyBundle;

            var pattern = "\\A\\{\n" +
                "  \"type\": \"capsara-private-key-bundle\",\n" +
                "  \"suite\": \"CAPSARA-PQ1\",\n" +
                "  \"fingerprint\": \"" + Bundle.PublicKeyFingerprint + "\",\n" +
                "  \"mlKem1024Seed\": \"[A-Za-z0-9_-]{86}\",\n" +
                "  \"ecdhP384PrivateKey\": \"[A-Za-z0-9_-]{64}\",\n" +
                "  \"mlDsa87Seed\": \"[A-Za-z0-9_-]{43}\",\n" +
                "  \"ecdsaP384PrivateKey\": \"[A-Za-z0-9_-]{64}\"\n" +
                "\\}\n\\z";
            Regex.IsMatch(text, pattern).Should().BeTrue();
            text.Should().NotContain("\r");
            Encoding.UTF8.GetBytes(text).Take(3).Should().NotEqual(new byte[] { 0xef, 0xbb, 0xbf });
        }

        [Fact]
        public void GenerateKeyBundle_PublicBundle_HoldsTheFourKeysAtTheirFixedLengths()
        {
            var bundle = Bundle.PublicKeyBundle;

            bundle.Suite.Should().Be("CAPSARA-PQ1");
            SuiteBytes.TryB64u(bundle.MlKem1024PublicKey, 1568).Should().NotBeNull();
            SuiteBytes.TryB64u(bundle.EcdhP384PublicKey, 97).Should().NotBeNull();
            SuiteBytes.TryB64u(bundle.MlDsa87PublicKey, 2592).Should().NotBeNull();
            SuiteBytes.TryB64u(bundle.EcdsaP384PublicKey, 97).Should().NotBeNull();
        }

        [Fact]
        public void GenerateKeyBundle_PublicBundleText_IsTheDocumentedText()
        {
            var text = Bundle.PublicKeyBundle.ToJson();

            text.Should().StartWith("{\n  \"suite\": \"CAPSARA-PQ1\",\n  \"mlKem1024PublicKey\": \"");
            text.Should().EndWith("\"\n}\n");
            text.Should().NotContain("\r");
        }

        [Fact]
        public void GenerateKeyBundle_Keys_WrapAndUnwrapAMasterKey()
        {
            var masterKey = TestHelpers.GenerateTestMasterKey();
            var iv = TestHelpers.GenerateTestIV();
            var binding = KeyWrap.Binding("capsa_AAAAAAAAAAAAAAAAAAAAAA", "party_one", Bundle.PublicKeyFingerprint);

            KeyWrap.Encapsulate(KeyBundles.ValidatePublicBundle(Bundle.PublicKeyBundle), out var kem, out var secret);
            var wrapped = KeyWrap.Wrap(KeyWrap.DeriveWrapKey(secret, binding), iv, binding, masterKey);

            using var receiver = KeyBundles.LoadPrivateBundle(Bundle.PrivateKeyBundle);
            var wrapKey = KeyWrap.DeriveWrapKey(KeyWrap.Decapsulate(receiver, kem), binding);
            KeyWrap.Unwrap(wrapKey, iv, binding, wrapped).Should().Equal(masterKey);
        }

        [Fact]
        public void GenerateKeyBundle_Keys_SignAndVerify()
        {
            var message = Encoding.UTF8.GetBytes("canonical|payload");
            using var creator = KeyBundles.LoadPrivateBundle(Bundle.PrivateKeyBundle);
            var keys = KeyBundles.ValidatePublicBundle(Bundle.PublicKeyBundle);

            DualSignature.Sign(creator, message, out var mlDsa, out var ecdsa);

            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, message, mlDsa, ecdsa).Should().BeTrue();
            PublicKeyBundle.FromJson(Bundle.PublicKeyBundle.ToJson()).Fingerprint().Should().Be(Bundle.PublicKeyFingerprint);
        }
    }
}
