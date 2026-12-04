using System;
using System.Linq;
using Capsara.SDK.Internal.Crypto;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for SuiteBytes: strict encodings, fixed-width integers, length prefixes and sorted lists.</summary>
    public class SuiteBytesTests
    {
        // ---- base64url ----

        [Fact]
        public void TryB64u_RoundTripsEveryLength()
        {
            for (var length = 0; length <= 40; length++)
            {
                var bytes = Enumerable.Range(0, length).Select(i => (byte)((i * 37) + 11)).ToArray();

                var text = SuiteBytes.B64u(bytes);

                SuiteBytes.TryB64u(text).Should().Equal(bytes, "length " + length);
            }
        }

        [Fact]
        public void TryB64u_UsesTheUrlAlphabetWithoutPadding()
        {
            // fb ff is "-_8" in base64url ("+/8=" in plain base64)
            SuiteBytes.B64u(new byte[] { 0xfb, 0xff }).Should().Be("-_8");
            SuiteBytes.TryB64u("-_8").Should().Equal(new byte[] { 0xfb, 0xff });
        }

        [Theory]
        [InlineData("AA==")]
        [InlineData("AAA=")]
        [InlineData("AA=")]
        [InlineData("=")]
        public void TryB64u_Padding_IsRefused(string text)
        {
            SuiteBytes.TryB64u(text).Should().BeNull();
        }

        [Theory]
        [InlineData("+_8")]
        [InlineData("-/8")]
        [InlineData("+/8")]
        public void TryB64u_PlainBase64Characters_AreRefused(string text)
        {
            SuiteBytes.TryB64u(text).Should().BeNull();
        }

        [Theory]
        [InlineData(" AAAA")]
        [InlineData("AAAA ")]
        [InlineData("AA AA")]
        [InlineData("AAAA\n")]
        [InlineData("AA\nAA")]
        [InlineData("AAAA\r\n")]
        [InlineData("\tAAAA")]
        public void TryB64u_Whitespace_IsRefused(string text)
        {
            SuiteBytes.TryB64u(text).Should().BeNull();
        }

        [Theory]
        [InlineData("A")]
        [InlineData("AAAAA")]
        [InlineData("AAAAAAAAA")]
        public void TryB64u_LengthOneModuloFour_IsRefused(string text)
        {
            SuiteBytes.TryB64u(text).Should().BeNull();
        }

        [Theory]
        [InlineData("AB")]
        [InlineData("AAB")]
        [InlineData("AAC")]
        [InlineData("AAAAAB")]
        public void TryB64u_NonZeroTrailingBits_AreRefused(string text)
        {
            SuiteBytes.TryB64u(text).Should().BeNull();
        }

        [Fact]
        public void TryB64u_ZeroTrailingBits_AreAccepted()
        {
            SuiteBytes.TryB64u("AQ").Should().Equal(new byte[] { 0x01 });
            SuiteBytes.TryB64u("AAA").Should().Equal(new byte[] { 0x00, 0x00 });
        }

        [Fact]
        public void TryB64u_NullAndNonAscii_AreRefused()
        {
            SuiteBytes.TryB64u(null).Should().BeNull();
            SuiteBytes.TryB64u("AAAé").Should().BeNull();
            SuiteBytes.TryB64u("AAA٠").Should().BeNull();
        }

        [Fact]
        public void TryB64u_EmptyText_IsTheEmptyArray()
        {
            SuiteBytes.TryB64u(string.Empty).Should().NotBeNull().And.BeEmpty();
        }

        [Fact]
        public void TryB64u_WithRequiredLength_AcceptsOnlyThatLength()
        {
            var text = SuiteBytes.B64u(new byte[12]);

            SuiteBytes.TryB64u(text, 12).Should().HaveCount(12);
            SuiteBytes.TryB64u(text, 11).Should().BeNull();
            SuiteBytes.TryB64u(text, 13).Should().BeNull();
            SuiteBytes.TryB64u(null, 12).Should().BeNull();
            SuiteBytes.TryB64u(text + "=", 12).Should().BeNull();
        }

        [Fact]
        public void TryB64uAtLeast_AcceptsLongerValuesToo()
        {
            var text = SuiteBytes.B64u(new byte[5]);

            SuiteBytes.TryB64uAtLeast(text, 1).Should().HaveCount(5);
            SuiteBytes.TryB64uAtLeast(text, 5).Should().HaveCount(5);
            SuiteBytes.TryB64uAtLeast(text, 6).Should().BeNull();
            SuiteBytes.TryB64uAtLeast(string.Empty, 1).Should().BeNull();
            SuiteBytes.TryB64uAtLeast(null, 1).Should().BeNull();
        }

        // ---- fixed-width integers and length prefixes ----

        [Fact]
        public void U8_RangeIsZeroToTwoFiftyFive()
        {
            SuiteBytes.U8(0).Should().Equal(new byte[] { 0 });
            SuiteBytes.U8(255).Should().Equal(new byte[] { 0xff });
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U8(-1));
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U8(256));
        }

        [Fact]
        public void U16_IsBigEndianAndBounded()
        {
            SuiteBytes.U16(0).Should().Equal(new byte[] { 0, 0 });
            SuiteBytes.U16(1).Should().Equal(new byte[] { 0, 1 });
            SuiteBytes.U16(0x0102).Should().Equal(new byte[] { 1, 2 });
            SuiteBytes.U16(0xffff).Should().Equal(new byte[] { 0xff, 0xff });
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U16(-1));
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U16(0x10000));
        }

        [Fact]
        public void U64_IsBigEndianAndStopsAtTwoToThe53Minus1()
        {
            SuiteBytes.U64(0).Should().Equal(new byte[8]);
            SuiteBytes.U64(1).Should().Equal(new byte[] { 0, 0, 0, 0, 0, 0, 0, 1 });
            SuiteBytes.U64(0x0102030405L).Should().Equal(new byte[] { 0, 0, 0, 1, 2, 3, 4, 5 });
            SuiteBytes.U64(9007199254740991L).Should().Equal(new byte[] { 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff });
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U64(9007199254740992L));
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U64(-1));
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.U64(long.MaxValue));
        }

        [Fact]
        public void Lp16_PrefixesTheLengthAndStopsAtTwoBytes()
        {
            SuiteBytes.Lp16(new byte[] { 7, 8 }).Should().Equal(new byte[] { 0, 2, 7, 8 });
            SuiteBytes.Lp16(Array.Empty<byte>()).Should().Equal(new byte[] { 0, 0 });
            SuiteBytes.Lp16(new byte[65535]).Should().HaveCount(65537);
            Assert.Throws<ArgumentOutOfRangeException>(() => SuiteBytes.Lp16(new byte[65536]));
        }

        [Fact]
        public void Concat_JoinsInOrder()
        {
            SuiteBytes.Concat(new byte[] { 1 }, Array.Empty<byte>(), new byte[] { 2, 3 }).Should().Equal(new byte[] { 1, 2, 3 });
            SuiteBytes.Concat().Should().BeEmpty();
        }

        // ---- sorted lists ----

        [Fact]
        public void List_SortsByUtf8BytesWhateverTheInputOrder()
        {
            const string expected = "0002" + "0008" + "64656c6567617465" + "0004" + "72656164";

            SuiteBytes.Hex(SuiteBytes.List(new[] { "read", "delegate" })).Should().Be(expected);
            SuiteBytes.Hex(SuiteBytes.List(new[] { "delegate", "read" })).Should().Be(expected);
        }

        [Fact]
        public void List_UppercaseSortsBeforeLowercase()
        {
            var bytes = SuiteBytes.List(new[] { "delegate", "Read" });

            // count 2, then "Read" (0x52...) before "delegate" (0x64...)
            SuiteBytes.Hex(bytes).Should().Be("0002" + "0004" + "52656164" + "0008" + "64656c6567617465");
        }

        [Fact]
        public void List_APrefixSortsFirst()
        {
            var bytes = SuiteBytes.List(new[] { "readall", "read" });

            SuiteBytes.Hex(bytes).Should().Be("0002" + "0004" + "72656164" + "0007" + "72656164616c6c");
        }

        [Fact]
        public void List_NonAsciiSortsByUnsignedBytes()
        {
            // "z" is 7a; the first byte of "e acute" is c3, so it sorts after "z" (a signed compare would put it first)
            var bytes = SuiteBytes.List(new[] { "é", "z" });

            SuiteBytes.Hex(bytes).Should().Be("0002" + "0001" + "7a" + "0002" + "c3a9");
        }

        [Fact]
        public void List_EmptyAndSingle()
        {
            SuiteBytes.List(Array.Empty<string>()).Should().Equal(new byte[] { 0, 0 });
            SuiteBytes.Hex(SuiteBytes.List(new[] { "a" })).Should().Be("00010001" + "61");
        }

        [Fact]
        public void CompareUnsigned_ComparesBytesThenLength()
        {
            SuiteBytes.CompareUnsigned(new byte[] { 1 }, new byte[] { 2 }).Should().BeNegative();
            SuiteBytes.CompareUnsigned(new byte[] { 0x80 }, new byte[] { 0x7f }).Should().BePositive();
            SuiteBytes.CompareUnsigned(new byte[] { 1 }, new byte[] { 1, 0 }).Should().BeNegative();
            SuiteBytes.CompareUnsigned(new byte[] { 1, 2 }, new byte[] { 1, 2 }).Should().Be(0);
            SuiteBytes.AreEqual(new byte[] { 1, 2 }, new byte[] { 1, 2 }).Should().BeTrue();
            SuiteBytes.AreEqual(new byte[] { 1, 2 }, new byte[] { 1, 3 }).Should().BeFalse();
            SuiteBytes.AreEqual(new byte[] { 1 }, new byte[] { 1, 0 }).Should().BeFalse();
        }

        // ---- UTF-8 ----

        [Fact]
        public void Utf8_EncodesWithoutByteOrderMark()
        {
            SuiteBytes.Utf8("Aé").Should().Equal(new byte[] { 0x41, 0xc3, 0xa9 });
            SuiteBytes.Utf8("😀").Should().Equal(new byte[] { 0xf0, 0x9f, 0x98, 0x80 });
            SuiteBytes.Utf8(string.Empty).Should().BeEmpty();
        }

        [Fact]
        public void Utf8_LoneSurrogate_Throws()
        {
            Assert.ThrowsAny<ArgumentException>(() => SuiteBytes.Utf8("a\ud800b"));
            Assert.ThrowsAny<ArgumentException>(() => SuiteBytes.Utf8("\udc00"));
            Assert.ThrowsAny<ArgumentException>(() => SuiteBytes.Utf8("\ud83d"));
            Assert.Throws<ArgumentNullException>(() => SuiteBytes.Utf8(null!));
        }

        [Fact]
        public void TryDecodeUtf8_DecodesValidBytes()
        {
            SuiteBytes.TryDecodeUtf8(new byte[] { 0x41, 0xc3, 0xa9, 0xf0, 0x9f, 0x98, 0x80 }).Should().Be("Aé😀");
            SuiteBytes.TryDecodeUtf8(Array.Empty<byte>()).Should().Be(string.Empty);
        }

        [Theory]
        [InlineData(new byte[] { 0xff })]
        [InlineData(new byte[] { 0xc3 })]
        [InlineData(new byte[] { 0xc0, 0x80 })]
        [InlineData(new byte[] { 0xe0, 0x80, 0x80 })]
        [InlineData(new byte[] { 0xed, 0xa0, 0x80 })]
        [InlineData(new byte[] { 0xf4, 0x90, 0x80, 0x80 })]
        [InlineData(new byte[] { 0x41, 0x80 })]
        public void TryDecodeUtf8_InvalidBytes_ReturnNull(byte[] bytes)
        {
            SuiteBytes.TryDecodeUtf8(bytes).Should().BeNull();
        }

        [Fact]
        public void TryDecodeUtf8_LeadingByteOrderMark_IsKeptAsTheCharacter()
        {
            var text = SuiteBytes.TryDecodeUtf8(new byte[] { 0xef, 0xbb, 0xbf, 0x41 });

            text.Should().Be("﻿A");
            text!.Length.Should().Be(2);
        }

        // ---- hex ----

        [Fact]
        public void Hex_IsLowercaseTwoCharactersPerByte()
        {
            SuiteBytes.Hex(new byte[] { 0x00, 0x0a, 0xab, 0xff }).Should().Be("000aabff");
            SuiteBytes.Hex(Array.Empty<byte>()).Should().Be(string.Empty);
        }

        [Fact]
        public void TryUnhex_AcceptsLowercaseOnly()
        {
            SuiteBytes.TryUnhex("000aabff").Should().Equal(new byte[] { 0x00, 0x0a, 0xab, 0xff });
            SuiteBytes.TryUnhex(string.Empty).Should().BeEmpty();
            SuiteBytes.TryUnhex("ABCD").Should().BeNull();
            SuiteBytes.TryUnhex("abCD").Should().BeNull();
        }

        [Theory]
        [InlineData("abc")]
        [InlineData("zz")]
        [InlineData("0g")]
        [InlineData("ab cd")]
        [InlineData("ab\n")]
        [InlineData("0x00")]
        [InlineData("٠٠")]
        public void TryUnhex_OtherText_IsRefused(string text)
        {
            SuiteBytes.TryUnhex(text).Should().BeNull();
        }

        [Fact]
        public void TryUnhex_Null_IsRefused()
        {
            SuiteBytes.TryUnhex(null).Should().BeNull();
        }

        [Fact]
        public void HexAndUnhex_RoundTrip()
        {
            var bytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();

            SuiteBytes.TryUnhex(SuiteBytes.Hex(bytes)).Should().Equal(bytes);
        }
    }
}
