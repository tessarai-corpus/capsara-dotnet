using System;
using System.Linq;
using System.Numerics;
using System.Text;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for the hybrid key encapsulation, the master key wrap, the key commitment and the dual signature.</summary>
    [Collection("SharedKeys")]
    public class KeyWrapTests
    {
        private const string CapsaId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
        private const string OtherCapsaId = "capsa_BBBBBBBBBBBBBBBBBBBBBB";
        private const string OrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

        private readonly TestKey _key;
        private readonly TestKey _other;

        public KeyWrapTests(SharedKeyFixture fixture)
        {
            _key = fixture.PrimaryKey;
            _other = fixture.SecondaryKey;
        }

        private static byte[] Flip(byte[] bytes, int index)
        {
            var copy = (byte[])bytes.Clone();
            copy[index] ^= 0x01;
            return copy;
        }

        private static byte[] Bytes(int length, byte fill) => Enumerable.Repeat(fill, length).ToArray();

        private RawPublicKeys Public(TestKey key) => KeyBundles.ValidatePublicBundle(key.PublicKeyBundle);

        private static void ExpectCode(Action act, string code)
        {
            var ex = Assert.Throws<SuiteException>(act);
            ex.Code.Should().Be(code);
            ex.Message.Should().Be(SuiteCodes.MessageFor(code));
        }

        // ---- encapsulation ----

        [Fact]
        public void Encapsulate_ThenDecapsulate_GiveTheSameSecret()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out var secret);
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            var opened = KeyWrap.Decapsulate(receiver, ciphertext);

            ciphertext.Should().HaveCount(1665);
            secret.Should().HaveCount(32);
            opened.Should().Equal(secret);
        }

        [Fact]
        public void Encapsulate_TwiceToOneBundle_GivesDifferentCiphertextsAndSecrets()
        {
            KeyWrap.Encapsulate(Public(_key), out var first, out var firstSecret);
            KeyWrap.Encapsulate(Public(_key), out var second, out var secondSecret);

            first.Should().NotEqual(second);
            firstSecret.Should().NotEqual(secondSecret);
            // The ephemeral points differ, so the ECDH part is fresh as well as the ML-KEM part
            first.Skip(1568).Should().NotEqual(second.Skip(1568));
            first.Take(1568).Should().NotEqual(second.Take(1568));
        }

        [Fact]
        public void Decapsulate_WithAnotherBundle_GivesAnotherSecretWithoutAnError()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out var secret);
            using var stranger = KeyBundles.LoadPrivateBundle(_other.PrivateKeyBundle);

            KeyWrap.Decapsulate(stranger, ciphertext).Should().NotEqual(secret);
        }

        [Theory]
        [InlineData(1664)]
        [InlineData(1666)]
        [InlineData(1568)]
        [InlineData(0)]
        [InlineData(3330)]
        public void Decapsulate_CiphertextOfTheWrongLength_IsInvalidKemCiphertext(int length)
        {
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            ExpectCode(() => KeyWrap.Decapsulate(receiver, new byte[length]), SuiteCodes.InvalidKemCiphertext);
        }

        [Fact]
        public void Decapsulate_EphemeralPointMarkerNotFour_IsInvalidKemCiphertext()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out _);
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            foreach (var marker in new byte[] { 0x00, 0x02, 0x03, 0x05 })
            {
                var changed = (byte[])ciphertext.Clone();
                changed[1568] = marker;

                ExpectCode(() => KeyWrap.Decapsulate(receiver, changed), SuiteCodes.InvalidKemCiphertext);
            }
        }

        [Fact]
        public void Decapsulate_EphemeralPointOffTheCurve_IsInvalidKemCiphertext()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out _);
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            // The last byte of y changed: x and y are below the prime, but the point is not on P-384
            ExpectCode(() => KeyWrap.Decapsulate(receiver, Flip(ciphertext, ciphertext.Length - 1)), SuiteCodes.InvalidKemCiphertext);
            ExpectCode(() => KeyWrap.Decapsulate(receiver, ciphertext.Take(1569).Concat(new byte[96]).ToArray()), SuiteCodes.InvalidKemCiphertext);
        }

        [Fact]
        public void Decapsulate_FlippedBitInTheMlKemPart_GivesADifferentSecretWithoutAnError()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out var secret);
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            foreach (var index in new[] { 0, 100, 1567 })
            {
                var changed = KeyWrap.Decapsulate(receiver, Flip(ciphertext, index));

                changed.Should().HaveCount(32);
                changed.Should().NotEqual(secret);
            }
        }

        [Fact]
        public void Decapsulate_AnotherValidEphemeralPoint_GivesADifferentSecret()
        {
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out var secret);
            KeyWrap.Encapsulate(Public(_key), out var another, out _);
            var swapped = ciphertext.Take(1568).Concat(another.Skip(1568)).ToArray();
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);

            KeyWrap.Decapsulate(receiver, swapped).Should().NotEqual(secret);
        }

        [Fact]
        public void Combine_RefusesFieldsOfTheWrongLength()
        {
            var ok = (new byte[32], new byte[48], new byte[97], new byte[97]);

            KeyWrap.Combine(ok.Item1, ok.Item2, ok.Item3, ok.Item4).Should().HaveCount(32);
            Assert.Throws<ArgumentException>(() => KeyWrap.Combine(new byte[31], ok.Item2, ok.Item3, ok.Item4));
            Assert.Throws<ArgumentException>(() => KeyWrap.Combine(ok.Item1, new byte[47], ok.Item3, ok.Item4));
            Assert.Throws<ArgumentException>(() => KeyWrap.Combine(ok.Item1, ok.Item2, new byte[96], ok.Item4));
            Assert.Throws<ArgumentException>(() => KeyWrap.Combine(ok.Item1, ok.Item2, ok.Item3, new byte[98]));
        }

        // ---- wrap and unwrap ----

        private byte[] Binding(string capsaId = CapsaId, string partyId = "party_one", string? fingerprint = null) =>
            KeyWrap.Binding(capsaId, partyId, fingerprint ?? _key.Fingerprint);

        [Fact]
        public void WrapThenUnwrap_GivesTheMasterKey()
        {
            var masterKey = TestHelpers.GenerateTestMasterKey();
            var iv = TestHelpers.GenerateTestIV();
            KeyWrap.Encapsulate(Public(_key), out var ciphertext, out var secret);
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(secret, binding);

            var wrapped = KeyWrap.Wrap(wrapKey, iv, binding, masterKey);

            wrapped.Should().HaveCount(48);
            KeyWrap.Unwrap(wrapKey, iv, binding, wrapped).Should().Equal(masterKey);

            // The receiver derives the same wrap key from its own decapsulation
            using var receiver = KeyBundles.LoadPrivateBundle(_key.PrivateKeyBundle);
            var receiverKey = KeyWrap.DeriveWrapKey(KeyWrap.Decapsulate(receiver, ciphertext), binding);
            KeyWrap.Unwrap(receiverKey, iv, binding, wrapped).Should().Equal(masterKey);
        }

        [Fact]
        public void Unwrap_FlippedBitInTheWrappedKey_IsNull()
        {
            var masterKey = TestHelpers.GenerateTestMasterKey();
            var iv = TestHelpers.GenerateTestIV();
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(Bytes(32, 7), binding);
            var wrapped = KeyWrap.Wrap(wrapKey, iv, binding, masterKey);

            foreach (var index in new[] { 0, 31, 32, 47 })
            {
                KeyWrap.Unwrap(wrapKey, iv, binding, Flip(wrapped, index)).Should().BeNull("byte " + index);
            }
        }

        [Fact]
        public void Unwrap_FlippedBitInTheIv_IsNull()
        {
            var iv = TestHelpers.GenerateTestIV();
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(Bytes(32, 7), binding);
            var wrapped = KeyWrap.Wrap(wrapKey, iv, binding, TestHelpers.GenerateTestMasterKey());

            KeyWrap.Unwrap(wrapKey, Flip(iv, 0), binding, wrapped).Should().BeNull();
        }

        [Fact]
        public void Unwrap_BindingOfAnotherCapsaPartyOrFingerprint_IsNull()
        {
            var masterKey = TestHelpers.GenerateTestMasterKey();
            var iv = TestHelpers.GenerateTestIV();
            var shared = Bytes(32, 9);
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(shared, binding);
            var wrapped = KeyWrap.Wrap(wrapKey, iv, binding, masterKey);

            foreach (var other in new[]
            {
                Binding(capsaId: OtherCapsaId),
                Binding(partyId: "party_two"),
                Binding(fingerprint: _other.Fingerprint),
            })
            {
                // The seal alone: the right wrap key with another binding as associated data
                KeyWrap.Unwrap(wrapKey, iv, other, wrapped).Should().BeNull();
                // The whole receiver path: the wrap key derived from the other binding too
                KeyWrap.Unwrap(KeyWrap.DeriveWrapKey(shared, other), iv, other, wrapped).Should().BeNull();
            }
        }

        [Fact]
        public void Unwrap_WrongLengthsAndAnotherKey_AreNull()
        {
            var iv = TestHelpers.GenerateTestIV();
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(Bytes(32, 7), binding);
            var wrapped = KeyWrap.Wrap(wrapKey, iv, binding, TestHelpers.GenerateTestMasterKey());

            KeyWrap.Unwrap(wrapKey, iv, binding, wrapped.Take(47).ToArray()).Should().BeNull();
            KeyWrap.Unwrap(wrapKey, iv, binding, wrapped.Concat(new byte[1]).ToArray()).Should().BeNull();
            KeyWrap.Unwrap(wrapKey, new byte[11], binding, wrapped).Should().BeNull();
            KeyWrap.Unwrap(KeyWrap.DeriveWrapKey(Bytes(32, 8), binding), iv, binding, wrapped).Should().BeNull();
        }

        [Fact]
        public void Wrap_RefusesAMasterKeyOrIvOfTheWrongLength()
        {
            var binding = Binding();
            var wrapKey = KeyWrap.DeriveWrapKey(Bytes(32, 7), binding);

            Assert.Throws<ArgumentException>(() => KeyWrap.Wrap(wrapKey, TestHelpers.GenerateTestIV(), binding, new byte[31]));
            Assert.Throws<ArgumentException>(() => KeyWrap.Wrap(wrapKey, new byte[11], binding, new byte[32]));
        }

        [Fact]
        public void Binding_IsThePrefixedSuiteCapsaPartyAndRawFingerprint()
        {
            var binding = KeyWrap.Binding(CapsaId, "party_one", _key.Fingerprint);

            var expected = SuiteBytes.Concat(
                SuiteBytes.Lp16(Encoding.UTF8.GetBytes("CAPSARA-PQ1")),
                SuiteBytes.Lp16(Encoding.UTF8.GetBytes(CapsaId)),
                SuiteBytes.Lp16(Encoding.UTF8.GetBytes("party_one")),
                SuiteBytes.Lp16(SuiteBytes.TryUnhex(_key.Fingerprint)!));
            binding.Should().Equal(expected);
        }

        [Theory]
        [InlineData("")]
        [InlineData("abcd")]
        [InlineData("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD")]
        public void Binding_FingerprintThatIsNotLowercaseHexOf32Bytes_IsRefused(string fingerprint)
        {
            Assert.Throws<ArgumentException>(() => KeyWrap.Binding(CapsaId, "party_one", fingerprint));
        }

        [Fact]
        public void DeriveWrapKey_DependsOnTheSecretAndTheBinding()
        {
            var first = KeyWrap.DeriveWrapKey(Bytes(32, 1), Binding());

            first.Should().HaveCount(32);
            first.Should().Equal(KeyWrap.DeriveWrapKey(Bytes(32, 1), Binding()));
            first.Should().NotEqual(KeyWrap.DeriveWrapKey(Bytes(32, 2), Binding()));
            first.Should().NotEqual(KeyWrap.DeriveWrapKey(Bytes(32, 1), Binding(capsaId: OtherCapsaId)));
            first.Should().NotEqual(KeyWrap.DeriveWrapKey(Bytes(32, 1), Binding(partyId: "party_two")));
            first.Should().NotEqual(KeyWrap.DeriveWrapKey(Bytes(32, 1), Binding(fingerprint: _other.Fingerprint)));
        }

        // ---- key commitment ----

        [Fact]
        public void KeyCommitment_IsDeterministicLowercaseHexOf32Bytes()
        {
            var masterKey = Bytes(32, 5);

            var commitment = KeyWrap.KeyCommitment(masterKey, CapsaId);

            commitment.Should().MatchRegex("^[0-9a-f]{64}$");
            KeyWrap.KeyCommitment(masterKey, CapsaId).Should().Be(commitment);
        }

        [Fact]
        public void KeyCommitment_DependsOnTheKeyAndTheCapsaId()
        {
            var commitment = KeyWrap.KeyCommitment(Bytes(32, 5), CapsaId);

            KeyWrap.KeyCommitment(Bytes(32, 6), CapsaId).Should().NotBe(commitment);
            KeyWrap.KeyCommitment(Bytes(32, 5), OtherCapsaId).Should().NotBe(commitment);
        }

        [Fact]
        public void KeyCommitment_RefusesAMasterKeyOfTheWrongLength()
        {
            Assert.Throws<ArgumentException>(() => KeyWrap.KeyCommitment(new byte[31], CapsaId));
            Assert.Throws<ArgumentException>(() => KeyWrap.KeyCommitment(new byte[33], CapsaId));
        }

        [Fact]
        public void KeyCommitmentMatches_OnlyTheExactLowercaseValue()
        {
            var masterKey = Bytes(32, 5);
            var commitment = KeyWrap.KeyCommitment(masterKey, CapsaId);

            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, commitment).Should().BeTrue();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, commitment.ToUpperInvariant()).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, commitment + "\n").Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, commitment.Substring(1)).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, new string('0', 64)).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, null).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, CapsaId, string.Empty).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(Bytes(32, 6), CapsaId, commitment).Should().BeFalse();
            KeyWrap.KeyCommitmentMatches(masterKey, OtherCapsaId, commitment).Should().BeFalse();
        }

        // ---- the dual signature ----

        private static readonly byte[] Message = Encoding.UTF8.GetBytes("capsa_x|3.0.0|10|CAPSARA-PQ1|party_creator|key:00");

        private void SignWith(TestKey key, byte[] message, out byte[] mlDsa, out byte[] ecdsa)
        {
            using var creator = KeyBundles.LoadPrivateBundle(key.PrivateKeyBundle);
            DualSignature.Sign(creator, message, out mlDsa, out ecdsa);
        }

        [Fact]
        public void Sign_ThenVerify_IsTrueWithBothHalvesValid()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);

            mlDsa.Should().HaveCount(4627);
            ecdsa.Should().HaveCount(96);
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, ecdsa).Should().BeTrue();
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, ecdsa, out var mlDsaValid, out var ecdsaValid).Should().BeTrue();
            mlDsaValid.Should().BeTrue();
            ecdsaValid.Should().BeTrue();
        }

        [Fact]
        public void Verify_FlippedMlDsaSignature_IsFalseAndTheOtherHalfStaysValid()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);

            foreach (var index in new[] { 0, 2000, 4626 })
            {
                DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, Flip(mlDsa, index), ecdsa, out var mlDsaValid, out var ecdsaValid).Should().BeFalse();
                mlDsaValid.Should().BeFalse();
                ecdsaValid.Should().BeTrue();
            }
        }

        [Fact]
        public void Verify_FlippedEcdsaSignature_IsFalseAndTheOtherHalfStaysValid()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);

            foreach (var index in new[] { 0, 47, 48, 95 })
            {
                DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, Flip(ecdsa, index), out var mlDsaValid, out var ecdsaValid).Should().BeFalse();
                mlDsaValid.Should().BeTrue();
                ecdsaValid.Should().BeFalse();
            }
        }

        [Fact]
        public void Verify_ChangedMessageOrAnotherCreatorKey_IsFalse()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);
            var stranger = Public(_other);

            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Flip(Message, 3), mlDsa, ecdsa, out var changedMl, out var changedEc).Should().BeFalse();
            changedMl.Should().BeFalse();
            changedEc.Should().BeFalse();
            DualSignature.Verify(stranger.MlDsa, keys.Ecdsa, Message, mlDsa, ecdsa, out var otherMl, out var sameEc).Should().BeFalse();
            otherMl.Should().BeFalse();
            sameEc.Should().BeTrue();
            DualSignature.Verify(keys.MlDsa, stranger.Ecdsa, Message, mlDsa, ecdsa, out var sameMl, out var otherEc).Should().BeFalse();
            sameMl.Should().BeTrue();
            otherEc.Should().BeFalse();
        }

        [Fact]
        public void Verify_SignaturesOfTheWrongLength_AreFalse()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);

            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa.Take(4626).ToArray(), ecdsa).Should().BeFalse();
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, ecdsa.Take(95).ToArray()).Should().BeFalse();
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, ecdsa.Concat(new byte[6]).ToArray()).Should().BeFalse();
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, Array.Empty<byte>(), Array.Empty<byte>()).Should().BeFalse();
        }

        [Fact]
        public void Verify_EcdsaKeyThatIsNotAValidPoint_IsFalse()
        {
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);

            DualSignature.Verify(keys.MlDsa, Bytes(97, 0x04), Message, mlDsa, ecdsa, out var mlDsaValid, out var ecdsaValid).Should().BeFalse();
            mlDsaValid.Should().BeTrue();
            ecdsaValid.Should().BeFalse();
        }

        [Fact]
        public void Sign_Twice_GivesDifferentMlDsaSignaturesBothValid()
        {
            SignWith(_key, Message, out var first, out var firstEcdsa);
            SignWith(_key, Message, out var second, out var secondEcdsa);
            var keys = Public(_key);

            first.Should().NotEqual(second);
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, first, firstEcdsa).Should().BeTrue();
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, second, secondEcdsa).Should().BeTrue();
        }

        [Fact]
        public void Verify_EcdsaSignatureWithSReplacedByNMinusS_StillVerifies()
        {
            // Both s and n - s verify for ECDSA; a receiver does not insist on the low form
            SignWith(_key, Message, out var mlDsa, out var ecdsa);
            var keys = Public(_key);
            var order = new BigInteger(Enumerable.Concat(SuiteBytes.TryUnhex(OrderHex)!.Reverse(), new byte[] { 0 }).ToArray());
            var s = new BigInteger(Enumerable.Concat(ecdsa.Skip(48).Reverse(), new byte[] { 0 }).ToArray());
            var flipped = order - s;
            var flippedBytes = flipped.ToByteArray().Concat(new byte[48]).Take(48).Reverse().ToArray();
            var other = ecdsa.Take(48).Concat(flippedBytes).ToArray();

            other.Should().HaveCount(96);
            other.Should().NotEqual(ecdsa);
            DualSignature.Verify(keys.MlDsa, keys.Ecdsa, Message, mlDsa, other, out var mlDsaValid, out var ecdsaValid).Should().BeTrue();
            mlDsaValid.Should().BeTrue();
            ecdsaValid.Should().BeTrue();
        }
    }
}
