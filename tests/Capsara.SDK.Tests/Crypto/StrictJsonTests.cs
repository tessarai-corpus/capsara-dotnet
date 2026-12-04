using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Capsara.SDK.Internal.Crypto;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for StrictJson: the order of its checks, what it faults and where, and the size reader.</summary>
    public class StrictJsonTests
    {
        private static StrictJsonOutcome OutcomeOf(string text) => StrictJson.Read(text).Outcome;

        private static string HolderOf(string text)
        {
            var result = StrictJson.Read(text);
            result.Outcome.Should().Be(StrictJsonOutcome.Fault, text);
            return string.Join("/", result.FaultHolder!.Select(step => step is int index ? "#" + index : (string)step));
        }

        private static string Arrays(int depth) => new string('[', depth) + "1" + new string(']', depth);

        private static string Objects(int depth)
        {
            var open = new StringBuilder();
            for (var i = 0; i < depth; i++) open.Append("{\"a\":");
            return open + "1" + new string('}', depth);
        }

        private static string Mixed(int depth)
        {
            var open = new StringBuilder();
            var close = new List<char>();
            for (var level = 0; level < depth; level++)
            {
                if (level % 2 == 0)
                {
                    open.Append("{\"a\":");
                    close.Add('}');
                }
                else
                {
                    open.Append('[');
                    close.Add(']');
                }
            }
            close.Reverse();
            return open + "1" + new string(close.ToArray());
        }

        // ---- a value ----

        [Theory]
        [InlineData("{}")]
        [InlineData("[]")]
        [InlineData("1")]
        [InlineData("\"text\"")]
        [InlineData("null")]
        [InlineData("true")]
        [InlineData(" \t\r\n{\"a\":[1,2.5,\"x\",null,true,false,-0.5e+3]}\n")]
        [InlineData("{\"a\":\"\\ud83d\\ude00\"}")]
        [InlineData("{\"\\ud83d\\ude00\":1}")]
        public void Read_ExactlyOneJsonValue_IsAValue(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_Value_GivesTheParsedRoot()
        {
            var result = StrictJson.Read("{\"a\":[1,2],\"b\":\"x\"}");

            result.Outcome.Should().Be(StrictJsonOutcome.Value);
            result.Root.GetProperty("a").GetArrayLength().Should().Be(2);
            result.Root.GetProperty("b").GetString().Should().Be("x");
            result.FaultHolder.Should().BeNull();
        }

        [Fact]
        public void Read_Bytes_ReadsValidUtf8()
        {
            var result = StrictJson.Read(Encoding.UTF8.GetBytes("{\"name\":\"Zo\u00eb \ud83d\ude00\"}"));

            result.Outcome.Should().Be(StrictJsonOutcome.Value);
            result.Root.GetProperty("name").GetString().Should().Be("Zo\u00eb \ud83d\ude00");
        }

        // ---- not well-formed Unicode ----

        [Fact]
        public void Read_StringWithRawUnpairedSurrogate_IsNotUnicode()
        {
            OutcomeOf("{\"a\":\"x\ud800y\"}").Should().Be(StrictJsonOutcome.NotUnicode);
            OutcomeOf("{\"a\":\"x\udc00y\"}").Should().Be(StrictJsonOutcome.NotUnicode);
            OutcomeOf("\ud800").Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void Read_RawHighSurrogateBeforeEscapedLowSurrogate_IsNotUnicode()
        {
            // The raw high surrogate is followed by the six characters of an escape, not by a low surrogate
            OutcomeOf("{\"a\":\"\ud800\\udc00\"}").Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void Read_RawPairedSurrogates_AreFine()
        {
            OutcomeOf("{\"a\":\"\ud83d\ude00\"}").Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_BytesThatAreNotUtf8_AreNotUnicode()
        {
            var truncated = new List<byte> { (byte)'{', (byte)'"', (byte)'a', (byte)'"', (byte)':', (byte)'"', 0xc3, (byte)'"', (byte)'}' };
            StrictJson.Read(truncated.ToArray()).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);

            var invalid = Encoding.ASCII.GetBytes("{\"a\":\"").Concat(new byte[] { 0xff, 0xfe }).Concat(Encoding.ASCII.GetBytes("\"}")).ToArray();
            StrictJson.Read(invalid).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void Read_OverlongBytes_AreNotUnicode()
        {
            // C0 80 is an overlong encoding of U+0000; E0 80 80 an overlong encoding too
            var overlong = Encoding.ASCII.GetBytes("\"").Concat(new byte[] { 0xc0, 0x80 }).Concat(Encoding.ASCII.GetBytes("\"")).ToArray();
            StrictJson.Read(overlong).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);

            var overlongThree = Encoding.ASCII.GetBytes("\"").Concat(new byte[] { 0xe0, 0x80, 0x80 }).Concat(Encoding.ASCII.GetBytes("\"")).ToArray();
            StrictJson.Read(overlongThree).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void Read_EncodedSurrogate_IsNotUnicode()
        {
            // ED A0 80 is U+D800 written the way UTF-8 never writes it
            var surrogate = Encoding.ASCII.GetBytes("\"").Concat(new byte[] { 0xed, 0xa0, 0x80 }).Concat(Encoding.ASCII.GetBytes("\"")).ToArray();
            StrictJson.Read(surrogate).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void Read_UnicodeIsCheckedBeforeJsonSyntax()
        {
            // Not JSON at all, and not Unicode: the Unicode check comes first
            OutcomeOf("{ \ud800 ").Should().Be(StrictJsonOutcome.NotUnicode);
            StrictJson.Read(new byte[] { 0xff, (byte)'{' }).Outcome.Should().Be(StrictJsonOutcome.NotUnicode);
        }

        [Fact]
        public void IsWellFormedUnicode_JudgesSurrogatePairs()
        {
            StrictJson.IsWellFormedUnicode("plain \ud83d\ude00 text").Should().BeTrue();
            StrictJson.IsWellFormedUnicode(string.Empty).Should().BeTrue();
            StrictJson.IsWellFormedUnicode("\ud83d").Should().BeFalse();
            StrictJson.IsWellFormedUnicode("\ude00\ud83d").Should().BeFalse();
            StrictJson.IsWellFormedUnicode("a\ude00").Should().BeFalse();
        }

        // ---- not exactly one JSON value ----

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("{")]
        [InlineData("{\"a\":")]
        [InlineData("{\"a\":1")]
        [InlineData("[1,2")]
        [InlineData("\"abc")]
        [InlineData("{} x")]
        [InlineData("{}{}")]
        [InlineData("1 2")]
        [InlineData("\ufeff{}")]
        [InlineData("{/* c */}")]
        [InlineData("{} // c")]
        [InlineData("{\"a\":1,}")]
        [InlineData("[1,]")]
        [InlineData("{'a':1}")]
        [InlineData("['a']")]
        [InlineData("{\"a\":01}")]
        [InlineData("01")]
        [InlineData("-01")]
        [InlineData("+1")]
        [InlineData(".5")]
        [InlineData("1.")]
        [InlineData("1.e3")]
        [InlineData("1e")]
        [InlineData("1e+")]
        [InlineData("-")]
        [InlineData("NaN")]
        [InlineData("Infinity")]
        [InlineData("-Infinity")]
        [InlineData("tru")]
        [InlineData("nul")]
        [InlineData("True")]
        [InlineData("{\"a\" 1}")]
        [InlineData("{a:1}")]
        [InlineData("{\"a\":1 \"b\":2}")]
        [InlineData("{,}")]
        public void Read_TextThatIsNotOneJsonValue_IsNotJson(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Theory]
        [InlineData("\"a\u0001b\"")]
        [InlineData("\"a\tb\"")]
        [InlineData("\"a\nb\"")]
        [InlineData("\"a\rb\"")]
        public void Read_RawControlCharacterInString_IsNotJson(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Theory]
        [InlineData("\"\\x41\"")]
        [InlineData("\"\\a\"")]
        [InlineData("\"\\u12\"")]
        [InlineData("\"\\u12g4\"")]
        [InlineData("\"\\U0041\"")]
        [InlineData("\"\\")]
        public void Read_BadEscape_IsNotJson(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Fact]
        public void Read_AllEscapesOfJson_AreAccepted()
        {
            var result = StrictJson.Read("\"\\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u0041 \\u00e9\"");

            result.Outcome.Should().Be(StrictJsonOutcome.Value);
            result.Root.GetString().Should().Be("\" \\ / \b \f \n \r \t A \u00e9");
        }

        [Theory]
        [InlineData("\u00a0{}")]
        [InlineData("{}\u00a0")]
        [InlineData("\u2028{}")]
        [InlineData("\u3000{}")]
        [InlineData("\v{}")]
        [InlineData("\f{}")]
        public void Read_WhitespaceOtherThanTheFourOfJson_IsNotJson(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Fact]
        public void Read_SpaceTabLineFeedCarriageReturn_AreWhitespace()
        {
            OutcomeOf(" \t\n\r{ \t\n\r\"a\" \t\n\r: \t\n\r[ \t\n\r1 \t\n\r, \t\n\r2 \t\n\r] \t\n\r} \t\n\r").Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_LeadingByteOrderMarkInBytes_IsNotJson()
        {
            var bytes = new byte[] { 0xef, 0xbb, 0xbf }.Concat(Encoding.ASCII.GetBytes("{}")).ToArray();

            StrictJson.Read(bytes).Outcome.Should().Be(StrictJsonOutcome.NotJson);
        }

        // ---- duplicates and unpaired surrogate escapes ----

        [Fact]
        public void Read_DuplicateMember_IsAFault()
        {
            foreach (var text in new[] { "{\"a\":1,\"a\":2}", "{\"a\":1,\"b\":{\"c\":1,\"c\":1}}", "[{\"a\":1},{\"a\":1,\"a\":1}]" })
            {
                var result = StrictJson.Read(text);
                result.Outcome.Should().Be(StrictJsonOutcome.Fault, text);
                result.FaultIsSurrogate.Should().BeFalse(text);
            }
        }

        [Fact]
        public void Read_SameNameInDifferentObjects_IsNotAFault()
        {
            OutcomeOf("{\"a\":{\"a\":1},\"b\":{\"a\":2},\"c\":[{\"a\":3},{\"a\":4}]}").Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_NamesAreComparedAfterUnescaping()
        {
            OutcomeOf("{\"fingerprint\":\"a\",\"\\u0066ingerprint\":\"b\"}").Should().Be(StrictJsonOutcome.Fault);
            OutcomeOf("{\"\\u0069d\":\"a\",\"id\":\"b\"}").Should().Be(StrictJsonOutcome.Fault);
            OutcomeOf("{\"a\\/b\":1,\"a/b\":2}").Should().Be(StrictJsonOutcome.Fault);
        }

        [Fact]
        public void Read_NamesAreNotCaseFolded()
        {
            OutcomeOf("{\"id\":1,\"ID\":2,\"Id\":3}").Should().Be(StrictJsonOutcome.Value);
            OutcomeOf("{\"\\u0069d\":1,\"\\u0049D\":2}").Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_WellFormedEscapedPair_IsFine()
        {
            OutcomeOf("{\"a\":\"\\ud83d\\ude00\"}").Should().Be(StrictJsonOutcome.Value);
            OutcomeOf("{\"\\ud83d\\ude00\":1}").Should().Be(StrictJsonOutcome.Value);
        }

        [Theory]
        [InlineData("{\"a\":\"\\ud800\"}")]
        [InlineData("{\"a\":\"\\udc00\"}")]
        [InlineData("{\"a\":\"x\\ud800y\"}")]
        [InlineData("{\"\\ud800\":1}")]
        [InlineData("{\"\\udc00\":1}")]
        [InlineData("{\"a\":\"\\ude00\\ud83d\"}")]
        [InlineData("{\"a\":\"\\ud83d\\u0041\"}")]
        public void Read_UnpairedSurrogateEscape_IsAFault(string text)
        {
            var result = StrictJson.Read(text);
            result.Outcome.Should().Be(StrictJsonOutcome.Fault);
            result.FaultIsSurrogate.Should().BeTrue();
        }

        [Theory]
        [InlineData("{\"a\":1,\"a\":2")]
        [InlineData("{\"a\":1,\"a\":2} x")]
        [InlineData("{\"a\":{\"b\":1,\"b\":2},\"c\":")]
        [InlineData("{\"a\":\"\\udc00\"")]
        [InlineData("{\"a\":\"\\udc00\"} x")]
        [InlineData("{\"a\":\"\\ud800\",\"b\":}")]
        public void Read_FaultFollowedBySyntaxErrorOrTrailingText_IsNotJson(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Theory]
        [InlineData("{\"a\":1,\"a\":2}")]
        [InlineData(" {\"a\":1,\"a\":2} ")]
        [InlineData("{\"a\":\"\\udc00\"}")]
        [InlineData("{\"a\":\"\\ud800\",\"b\":1}")]
        public void Read_TheSameFaultInCompleteText_IsAFault(string text)
        {
            OutcomeOf(text).Should().Be(StrictJsonOutcome.Fault);
        }

        // ---- where the fault is ----

        [Fact]
        public void FaultHolder_RootObject_IsEmpty()
        {
            HolderOf("{\"a\":1,\"a\":2}").Should().Be(string.Empty);
            HolderOf("{\"a\":\"\\ud800\"}").Should().Be(string.Empty);
            HolderOf("{\"\\ud800\":1}").Should().Be(string.Empty);
        }

        [Fact]
        public void FaultHolder_NestedObject_IsItsPath()
        {
            HolderOf("{\"metadata\":{\"label\":\"x\",\"label\":\"y\"}}").Should().Be("metadata");
            HolderOf("{\"creatorSigningKeys\":{\"suite\":\"\\udc00\"}}").Should().Be("creatorSigningKeys");
            HolderOf("{\"signatures\":[{\"a\":1},{\"signature\":\"a\",\"signature\":\"b\"}]}").Should().Be("signatures/#1");
            HolderOf("{\"signatures\":[{\"signature\":\"a\",\"signature\":\"b\"}]}").Should().Be("signatures/#0");
        }

        [Fact]
        public void FaultHolder_StringInsideAnArray_BelongsToTheObjectAroundTheArray()
        {
            HolderOf("{\"keychain\":{\"keys\":[{\"actingFor\":[\"x\\ud800\"]}]}}").Should().Be("keychain/keys/#0");
            HolderOf("{\"a\":[[\"\\udc00\"]]}").Should().Be(string.Empty);
            HolderOf("{\"m\":{\"list\":[\"fine\",\"\\ud800\"]}}").Should().Be("m");
        }

        [Fact]
        public void FaultHolder_FirstFaultInTextOrderDecides()
        {
            HolderOf("{\"creatorSigningKeys\":{\"x\":1,\"x\":2},\"metadata\":{\"y\":1,\"y\":2}}").Should().Be("creatorSigningKeys");
            HolderOf("{\"metadata\":{\"y\":1,\"y\":2},\"creatorSigningKeys\":{\"x\":1,\"x\":2}}").Should().Be("metadata");
        }

        [Fact]
        public void FaultHolder_DuplicateNameOnTheRootWhileAnEarlierObjectIsFine_PointsAtTheRoot()
        {
            HolderOf("{\"a\":{\"b\":1},\"a\":2}").Should().Be(string.Empty);
        }

        [Fact]
        public void FaultHolder_OfAValueOrNotJson_IsNull()
        {
            StrictJson.Read("{}").FaultHolder.Should().BeNull();
            StrictJson.Read("{").FaultHolder.Should().BeNull();
            StrictJson.Read("\ud800").FaultHolder.Should().BeNull();
        }

        // ---- nesting ----

        [Fact]
        public void Read_SixtyFourOpenContainers_AreAccepted()
        {
            OutcomeOf(Arrays(StrictJson.MaxDepth)).Should().Be(StrictJsonOutcome.Value);
            OutcomeOf(Objects(StrictJson.MaxDepth)).Should().Be(StrictJsonOutcome.Value);
            OutcomeOf(Mixed(StrictJson.MaxDepth)).Should().Be(StrictJsonOutcome.Value);
            StrictJson.MaxDepth.Should().Be(64);
        }

        [Fact]
        public void Read_SixtyFiveOpenContainers_AreNotJson()
        {
            OutcomeOf(Arrays(65)).Should().Be(StrictJsonOutcome.NotJson);
            OutcomeOf(Objects(65)).Should().Be(StrictJsonOutcome.NotJson);
            OutcomeOf(Mixed(65)).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Fact]
        public void Read_BracketsInsideStrings_DoNotCount()
        {
            OutcomeOf("{\"a\":\"" + new string('[', 100) + "\"}").Should().Be(StrictJsonOutcome.Value);
            OutcomeOf("{\"" + new string('{', 100) + "\":1}").Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_ClosedContainersDoNotAddUp()
        {
            // Many containers one after the other are never more than two open at once
            var siblings = "[" + string.Join(",", Enumerable.Repeat("[1]", 200)) + "]";

            OutcomeOf(siblings).Should().Be(StrictJsonOutcome.Value);
        }

        [Fact]
        public void Read_EarlierDuplicateDoesNotTurnTooDeepTextIntoAFault()
        {
            var tooDeep = "{\"a\":1,\"a\":2,\"b\":" + Arrays(65) + "}";

            OutcomeOf(tooDeep).Should().Be(StrictJsonOutcome.NotJson);
        }

        [Fact]
        public void Read_DeepEnoughTextWithADuplicate_IsAFault()
        {
            // The outer object is one of the open containers: 64 open at the deepest
            var deepEnough = "{\"a\":1,\"a\":2,\"b\":" + Arrays(63) + "}";

            OutcomeOf(deepEnough).Should().Be(StrictJsonOutcome.Fault);
        }

        // ---- the size reader ----

        [Theory]
        [InlineData("1", 1L)]
        [InlineData("1000", 1000L)]
        [InlineData("1000.0", 1000L)]
        [InlineData("1e3", 1000L)]
        [InlineData("1E3", 1000L)]
        [InlineData("1e+3", 1000L)]
        [InlineData("10e2", 1000L)]
        [InlineData("0.1e4", 1000L)]
        [InlineData("9007199254740991", 9007199254740991L)]
        [InlineData("4503599627370496.5", 4503599627370496L)]
        [InlineData("4503599627370497.5", 4503599627370498L)]
        [InlineData("0.99999999999999999999999", 1L)]
        [InlineData("1000.000000000000000000000001", 1000L)]
        public void TryReadSize_Accepted(string token, long expected)
        {
            SuiteNumbers.TryReadSize(token, out var size).Should().BeTrue(token);
            size.Should().Be(expected);
        }

        [Theory]
        [InlineData("0")]
        [InlineData("0.0")]
        [InlineData("-1")]
        [InlineData("-0")]
        [InlineData("1000.5")]
        [InlineData("0.5")]
        [InlineData("1e-1")]
        [InlineData("9007199254740992")]
        [InlineData("9007199254740993")]
        [InlineData("1e16")]
        [InlineData("1e400")]
        [InlineData("1e-400")]
        [InlineData("1e99999999999999999999")]
        [InlineData("")]
        [InlineData("abc")]
        public void TryReadSize_Refused(string token)
        {
            SuiteNumbers.TryReadSize(token, out _).Should().BeFalse(token);
        }

        [Fact]
        public void TryReadSize_TokenWithThousandsOfDigits_DoesNotHangAndIsRight()
        {
            var big = "1" + new string('0', 5000);
            var wholeThousand = "1000." + new string('0', 5000);
            var justAboveThousand = "1000." + new string('0', 5000) + "1";

            SuiteNumbers.TryReadSize(big, out _).Should().BeFalse();

            SuiteNumbers.TryReadSize(wholeThousand, out var whole).Should().BeTrue();
            whole.Should().Be(1000L);

            SuiteNumbers.TryReadSize(justAboveThousand, out var above).Should().BeTrue();
            above.Should().Be(1000L);
        }

        [Fact]
        public void TryReadSize_JsonElement_ReadsNumbersOnly()
        {
            var result = StrictJson.Read("{\"n\":1e3,\"s\":\"1000\",\"f\":1000.5}");

            SuiteNumbers.TryReadSize(result.Root.GetProperty("n"), out var size).Should().BeTrue();
            size.Should().Be(1000L);
            SuiteNumbers.TryReadSize(result.Root.GetProperty("s"), out _).Should().BeFalse();
            SuiteNumbers.TryReadSize(result.Root.GetProperty("f"), out _).Should().BeFalse();
        }

        /// <summary>A number that rounds to infinity is not JSON; one that fits, or underflows to zero, is.</summary>
        [Theory]
        [InlineData("1e400", false)]
        [InlineData("-1e400", false)]
        [InlineData("1e309", false)]
        [InlineData("1.7976931348623159e308", false)]
        [InlineData("1.797693134862315808e308", false)]
        [InlineData("1.797693134862315807e308", true)]
        [InlineData("1.7976931348623157e308", true)]
        [InlineData("1.797693134862315708e308", true)]
        [InlineData("1e308", true)]
        [InlineData("123456789e300", true)]
        [InlineData("1e-400", true)]
        [InlineData("-1e-400", true)]
        [InlineData("0e999999", true)]
        [InlineData("1e-9999999999999999999", true)]
        [InlineData("1e9999999999999999999", false)]
        [InlineData("0.000001e310", true)]
        [InlineData("0", true)]
        [InlineData("-12.5e3", true)]
        public void NumberOutsideBinary64_IsNotJson(string number, bool isJson)
        {
            var text = "{\"a\":" + number + "}";

            OutcomeOf(text).Should().Be(isJson ? StrictJsonOutcome.Value : StrictJsonOutcome.NotJson);
            SuiteNumbers.IsFiniteBinary64(number).Should().Be(isJson);
        }

        /// <summary>The range check applies wherever the number is, nested and inside arrays too.</summary>
        [Fact]
        public void NumberOutsideBinary64_InsideNestedValues_IsNotJson()
        {
            OutcomeOf("{\"a\":[1,{\"b\":1e400}]}").Should().Be(StrictJsonOutcome.NotJson);
        }
    }
}
