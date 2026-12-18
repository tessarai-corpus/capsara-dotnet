using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>How a JSON text was read.</summary>
    internal enum StrictJsonOutcome
    {
        /// <summary>The text is one JSON value with no fault.</summary>
        Value,

        /// <summary>The text is not well-formed Unicode (bytes that are not valid UTF-8, or a string with an unpaired surrogate).</summary>
        NotUnicode,

        /// <summary>The text is not exactly one JSON value, or it nests deeper than the limit.</summary>
        NotJson,

        /// <summary>The text is JSON but an object names a member twice, or a name or string holds an unpaired surrogate.</summary>
        Fault,
    }

    /// <summary>The result of reading JSON text strictly.</summary>
    internal sealed class StrictJsonResult
    {
        private StrictJsonResult(StrictJsonOutcome outcome, JsonElement root, IReadOnlyList<object>? faultHolder, bool faultIsSurrogate = false)
        {
            Outcome = outcome;
            Root = root;
            FaultHolder = faultHolder;
            FaultIsSurrogate = faultIsSurrogate;
        }

        /// <summary>For a fault: true when it is an unpaired surrogate escape, false when it is a member name given twice.</summary>
        public bool FaultIsSurrogate { get; }

        public StrictJsonOutcome Outcome { get; }

        /// <summary>The parsed value; set only for <see cref="StrictJsonOutcome.Value"/>.</summary>
        public JsonElement Root { get; }

        /// <summary>
        /// For <see cref="StrictJsonOutcome.Fault"/>: member names (strings) and array indexes (ints)
        /// from the root to the object that holds the first fault in the text.
        /// </summary>
        public IReadOnlyList<object>? FaultHolder { get; }

        public static StrictJsonResult Of(JsonElement root) => new(StrictJsonOutcome.Value, root, null);

        public static StrictJsonResult NotUnicode() => new(StrictJsonOutcome.NotUnicode, default, null);

        public static StrictJsonResult NotJson() => new(StrictJsonOutcome.NotJson, default, null);

        public static StrictJsonResult Fault(IReadOnlyList<object> holder, bool isSurrogate) => new(StrictJsonOutcome.Fault, default, holder, isSurrogate);
    }

    /// <summary>
    /// Reads JSON text the way every SDK and the server must, so that all of them accept or refuse
    /// the same text with the same result. The checks run in a fixed order:
    /// first the text is well-formed Unicode; then it is exactly one JSON value, with at most
    /// <see cref="MaxDepth"/> arrays and objects open at once; then no object names a member twice
    /// (names compared after unescaping) and no name or string holds an unpaired surrogate.
    /// A parser that silently keeps one of two duplicate members could validate one value and use
    /// another, so the text is checked here before any parser sees it.
    /// </summary>
    internal static class StrictJson
    {
        /// <summary>The most arrays and objects that may be open at once.</summary>
        public const int MaxDepth = 64;

        // The checks above are this class's own; the library's limit only has to stay out of the way.
        private static readonly JsonDocumentOptions DocumentOptions = new() { MaxDepth = MaxDepth * 2 };

        /// <summary>Reads a body received as bytes: valid UTF-8 first, then <see cref="Read(string)"/>.</summary>
        public static StrictJsonResult Read(byte[] utf8)
        {
            var text = SuiteBytes.TryDecodeUtf8(utf8);
            return text == null ? StrictJsonResult.NotUnicode() : Read(text);
        }

        /// <summary>Reads text held as a string.</summary>
        public static StrictJsonResult Read(string text)
        {
            if (!IsWellFormedUnicode(text)) return StrictJsonResult.NotUnicode();

            var scanner = new Scanner(text);
            if (!scanner.Run()) return StrictJsonResult.NotJson();
            if (scanner.FaultHolder != null) return StrictJsonResult.Fault(scanner.FaultHolder, scanner.FaultIsSurrogate);

            try
            {
                using var document = JsonDocument.Parse(text, DocumentOptions);
                return StrictJsonResult.Of(document.RootElement.Clone());
            }
            catch (JsonException)
            {
                return StrictJsonResult.NotJson();
            }
        }

        /// <summary>True when no UTF-16 code unit of the string is a surrogate outside a correctly ordered pair.</summary>
        public static bool IsWellFormedUnicode(string text)
        {
            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1])) return false;
                    i++;
                }
                else if (char.IsLowSurrogate(c))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>
        /// Checks the grammar of the whole text and notes the first fault met reading from the
        /// start. It builds no values.
        /// </summary>
        private sealed class Scanner
        {
            private readonly string _text;
            private readonly List<object> _path = new();
            private int _at;
            private int _open;

            public Scanner(string text)
            {
                _text = text;
            }

            /// <summary>The path of the object that holds the first fault, or null when there is none.</summary>
            public object[]? FaultHolder { get; private set; }

            /// <summary>Whether the first fault is an unpaired surrogate (true) or a repeated name (false).</summary>
            public bool FaultIsSurrogate { get; private set; }

            /// <summary>False when the text is not one JSON value or nests too deeply.</summary>
            public bool Run()
            {
                SkipWhitespace();
                if (!ReadValue(0)) return false;
                SkipWhitespace();
                return _at == _text.Length;
            }

            private void SkipWhitespace()
            {
                while (_at < _text.Length)
                {
                    var c = _text[_at];
                    if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
                    _at++;
                }
            }

            private void NoteFault(int holderLength, bool isSurrogate)
            {
                if (FaultHolder != null) return;
                FaultIsSurrogate = isSurrogate;
                var holder = new object[holderLength];
                _path.CopyTo(0, holder, 0, holderLength);
                FaultHolder = holder;
            }

            /// <summary>
            /// Reads one value. <paramref name="holderLength"/> is how much of the current path
            /// names the nearest object around the value: a string belongs to that object.
            /// </summary>
            private bool ReadValue(int holderLength)
            {
                if (_at >= _text.Length) return false;
                switch (_text[_at])
                {
                    case '{':
                        return ReadObject();
                    case '[':
                        return ReadArray(holderLength);
                    case '"':
                        if (!ReadString(out var decoded)) return false;
                        if (HasUnpairedSurrogate(decoded)) NoteFault(holderLength, isSurrogate: true);
                        return true;
                    case 't':
                        return ReadLiteral("true");
                    case 'f':
                        return ReadLiteral("false");
                    case 'n':
                        return ReadLiteral("null");
                    default:
                        return ReadNumber();
                }
            }

            private bool ReadObject()
            {
                if (++_open > MaxDepth) return false;
                _at++;
                var own = _path.Count;
                var names = new HashSet<string>(StringComparer.Ordinal);
                SkipWhitespace();
                if (_at < _text.Length && _text[_at] == '}')
                {
                    _at++;
                    _open--;
                    return true;
                }
                while (true)
                {
                    SkipWhitespace();
                    if (_at >= _text.Length || _text[_at] != '"') return false;
                    if (!ReadString(out var name)) return false;
                    // The name as a parser reads it, so "a" and its escaped spelling are one name
                    if (HasUnpairedSurrogate(name)) NoteFault(own, isSurrogate: true);
                    if (!names.Add(name)) NoteFault(own, isSurrogate: false);
                    SkipWhitespace();
                    if (_at >= _text.Length || _text[_at] != ':') return false;
                    _at++;
                    SkipWhitespace();
                    _path.Add(name);
                    var ok = ReadValue(own);
                    _path.RemoveAt(_path.Count - 1);
                    if (!ok) return false;
                    SkipWhitespace();
                    if (_at >= _text.Length) return false;
                    var next = _text[_at++];
                    if (next == '}')
                    {
                        _open--;
                        return true;
                    }
                    if (next != ',') return false;
                }
            }

            private bool ReadArray(int holderLength)
            {
                if (++_open > MaxDepth) return false;
                _at++;
                SkipWhitespace();
                if (_at < _text.Length && _text[_at] == ']')
                {
                    _at++;
                    _open--;
                    return true;
                }
                for (var index = 0; ; index++)
                {
                    SkipWhitespace();
                    _path.Add(index);
                    var ok = ReadValue(holderLength);
                    _path.RemoveAt(_path.Count - 1);
                    if (!ok) return false;
                    SkipWhitespace();
                    if (_at >= _text.Length) return false;
                    var next = _text[_at++];
                    if (next == ']')
                    {
                        _open--;
                        return true;
                    }
                    if (next != ',') return false;
                }
            }

            private bool ReadLiteral(string literal)
            {
                if (string.CompareOrdinal(_text, _at, literal, 0, literal.Length) != 0) return false;
                _at += literal.Length;
                return true;
            }

            private bool ReadNumber()
            {
                var start = _at;
                if (_at < _text.Length && _text[_at] == '-') _at++;
                if (_at >= _text.Length) return false;
                if (_text[_at] == '0')
                {
                    _at++;
                }
                else if (_text[_at] >= '1' && _text[_at] <= '9')
                {
                    ReadDigits();
                }
                else
                {
                    return false;
                }
                if (_at < _text.Length && _text[_at] == '.')
                {
                    _at++;
                    if (!ReadDigits()) return false;
                }
                if (_at < _text.Length && (_text[_at] == 'e' || _text[_at] == 'E'))
                {
                    _at++;
                    if (_at < _text.Length && (_text[_at] == '+' || _text[_at] == '-')) _at++;
                    if (!ReadDigits()) return false;
                }
                // A number outside the binary64 range is not JSON
                return _at > start && SuiteNumbers.IsFiniteBinary64(_text.Substring(start, _at - start));
            }

            private bool ReadDigits()
            {
                var start = _at;
                while (_at < _text.Length && _text[_at] >= '0' && _text[_at] <= '9') _at++;
                return _at > start;
            }

            /// <summary>Reads a string token, positioned on its opening quote, and unescapes it.</summary>
            private bool ReadString(out string decoded)
            {
                decoded = string.Empty;
                var builder = new StringBuilder();
                _at++;
                while (true)
                {
                    if (_at >= _text.Length) return false;
                    var c = _text[_at++];
                    if (c == '"') break;
                    if (c < 0x20) return false;
                    if (c != '\\')
                    {
                        builder.Append(c);
                        continue;
                    }
                    if (_at >= _text.Length) return false;
                    var escape = _text[_at++];
                    switch (escape)
                    {
                        case '"': builder.Append('"'); break;
                        case '\\': builder.Append('\\'); break;
                        case '/': builder.Append('/'); break;
                        case 'b': builder.Append('\b'); break;
                        case 'f': builder.Append('\f'); break;
                        case 'n': builder.Append('\n'); break;
                        case 'r': builder.Append('\r'); break;
                        case 't': builder.Append('\t'); break;
                        case 'u':
                            if (_at + 4 > _text.Length) return false;
                            var unit = 0;
                            for (var i = 0; i < 4; i++)
                            {
                                var digit = HexDigit(_text[_at + i]);
                                if (digit < 0) return false;
                                unit = (unit << 4) | digit;
                            }
                            _at += 4;
                            builder.Append((char)unit);
                            break;
                        default:
                            return false;
                    }
                }
                decoded = builder.ToString();
                return true;
            }

            private static int HexDigit(char c)
            {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            }

            private static bool HasUnpairedSurrogate(string value) => !IsWellFormedUnicode(value);
        }
    }

    /// <summary>Reads the sizes of a capsa from their JSON number tokens.</summary>
    internal static class SuiteNumbers
    {
        // More significant digits than any binary64 value below 2^53, or any midpoint between two
        // of them, has in decimal. Digits beyond this many can only say "and a little more".
        private const int MaxSignificantDigits = 400;

        private static readonly BigInteger MaxSize = new(Suite.MaxSize);

        /// <summary>
        /// The size a JSON number stands for, when it is one. A size is judged by its value, and
        /// the value is the one an IEEE 754 binary64 parser gives with correct rounding, as
        /// JavaScript does: <c>1000</c>, <c>1000.0</c> and <c>1e3</c> are the same size, and
        /// <c>1000.5</c> is not a size. The value must be a whole number from 1 to 2^53 - 1.
        /// The conversion is exact arithmetic on the digits, so both target frameworks agree.
        /// </summary>
        public static bool TryReadSize(JsonElement value, out long size)
        {
            size = 0;
            return value.ValueKind == JsonValueKind.Number && TryReadSize(value.GetRawText(), out size);
        }

        /// <summary>
        /// True when a JSON number token is inside the binary64 range, that is, it does not round to
        /// infinity as JavaScript reads it. A value too small to tell from zero is inside the range.
        /// The judgement is exact arithmetic on the digits, so both target frameworks agree.
        /// </summary>
        public static bool IsFiniteBinary64(string token)
        {
            var at = token.Length > 0 && token[0] == '-' ? 1 : 0;
            var digits = new StringBuilder();
            long exponent = 0;
            var truncated = false;
            var inFraction = false;
            for (; at < token.Length; at++)
            {
                var c = token[at];
                if (c == '.')
                {
                    inFraction = true;
                    continue;
                }
                if (c == 'e' || c == 'E') break;
                if (digits.Length == 0 && c == '0')
                {
                    if (inFraction) exponent--;
                    continue;
                }
                if (digits.Length < MaxSignificantDigits)
                {
                    digits.Append(c);
                    if (inFraction) exponent--;
                }
                else
                {
                    if (c != '0') truncated = true;
                    if (!inFraction) exponent++;
                }
            }
            if (digits.Length == 0) return true;
            if (at < token.Length)
            {
                var text = token.Substring(at + 1);
                if (!long.TryParse(text, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var written)
                    || written > 100000 || written < -100000)
                {
                    // A written exponent that large puts a non-zero value far outside the range, or far below it
                    return text.Length > 0 && text[0] == '-';
                }
                exponent += written;
            }
            if (truncated)
            {
                digits.Append('1');
                exponent--;
            }

            // value = mantissa * 10^exponent, below 10^magnitude
            var magnitude = digits.Length + exponent;
            if (magnitude <= 308) return true;
            if (magnitude >= 311) return false;
            var numerator = BigInteger.Parse(digits.ToString(), System.Globalization.CultureInfo.InvariantCulture);
            var denominator = BigInteger.One;
            if (exponent >= 0) numerator *= BigInteger.Pow(10, (int)exponent);
            else denominator = BigInteger.Pow(10, (int)-exponent);

            // Rounds to infinity from 2^1024 - 2^970, half way between the largest binary64 and 2^1024
            var limit = (BigInteger.One << 1024) - (BigInteger.One << 970);
            return numerator < limit * denominator;
        }

        /// <summary>See <see cref="TryReadSize(JsonElement, out long)"/>. The token must be a JSON number.</summary>
        public static bool TryReadSize(string token, out long size)
        {
            size = 0;
            var at = 0;
            if (token.Length > 0 && token[0] == '-') return false;

            // The significant digits, without leading zeros, and the power of ten that scales them
            var digits = new StringBuilder();
            long exponent = 0;
            var truncated = false;
            var inFraction = false;
            for (; at < token.Length; at++)
            {
                var c = token[at];
                if (c == '.')
                {
                    inFraction = true;
                    continue;
                }
                if (c == 'e' || c == 'E') break;
                if (c < '0' || c > '9') return false;
                if (digits.Length == 0 && c == '0')
                {
                    if (inFraction) exponent--;
                    continue;
                }
                if (digits.Length < MaxSignificantDigits)
                {
                    digits.Append(c);
                    if (inFraction) exponent--;
                }
                else
                {
                    if (c != '0') truncated = true;
                    if (!inFraction) exponent++;
                }
            }
            if (at < token.Length)
            {
                // A written exponent too long to read as a number puts the value far outside the range
                if (!long.TryParse(token.Substring(at + 1), System.Globalization.NumberStyles.AllowLeadingSign,
                    System.Globalization.CultureInfo.InvariantCulture, out var written))
                {
                    return false;
                }
                if (written > 100000 || written < -100000) return false;
                exponent += written;
            }
            if (digits.Length == 0) return false;
            if (truncated)
            {
                // The value lies strictly between the kept digits and the next value they could
                // spell; one more digit says so without moving it across any rounding boundary
                digits.Append('1');
                exponent--;
            }

            // value = mantissa * 10^exponent, between 10^(magnitude-1) and 10^magnitude
            var magnitude = digits.Length + exponent;
            if (magnitude > 17 || magnitude < 0) return false;
            var numerator = BigInteger.Parse(digits.ToString(), System.Globalization.CultureInfo.InvariantCulture);
            var denominator = BigInteger.One;
            if (exponent >= 0) numerator *= BigInteger.Pow(10, (int)exponent);
            else denominator = BigInteger.Pow(10, (int)-exponent);

            // The binary exponent e with 2^e <= value < 2^(e+1)
            var e = 0;
            if (numerator >= denominator)
            {
                while (numerator >= (denominator << (e + 1))) e++;
            }
            else
            {
                while ((numerator << -e) < denominator) e--;
            }

            // The 53-bit significand, rounded to nearest with ties to even
            var shift = 52 - e;
            var scaledNumerator = shift >= 0 ? numerator << shift : numerator;
            var scaledDenominator = shift >= 0 ? denominator : denominator << -shift;
            var significand = BigInteger.DivRem(scaledNumerator, scaledDenominator, out var remainder);
            var twice = remainder << 1;
            if (twice > scaledDenominator || (twice == scaledDenominator && !significand.IsEven)) significand += 1;

            // The rounded value is significand * 2^(e - 52); it must be a whole number
            BigInteger whole;
            if (shift <= 0)
            {
                whole = significand << -shift;
            }
            else
            {
                var fractionMask = (BigInteger.One << shift) - 1;
                if ((significand & fractionMask) != BigInteger.Zero) return false;
                whole = significand >> shift;
            }
            if (whole < BigInteger.One || whole > MaxSize) return false;
            size = (long)whole;
            return true;
        }
    }
}
