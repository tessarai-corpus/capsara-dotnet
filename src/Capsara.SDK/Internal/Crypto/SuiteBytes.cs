using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// Byte and encoding helpers of the suite: length prefixes, fixed-width integers, strict hex,
    /// strict base64url and strict UTF-8. Composition only; no cryptographic primitive lives here.
    /// </summary>
    internal static class SuiteBytes
    {
        // Throws on a string that is not well-formed Unicode and on bytes that are not valid
        // UTF-8, instead of substituting U+FFFD. No byte order mark is written or removed.
        private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        /// <summary>UTF-8 bytes of a string. Throws when the string holds an unpaired surrogate.</summary>
        /// <exception cref="ArgumentException">The string is not well-formed Unicode.</exception>
        public static byte[] Utf8(string text)
        {
            if (text == null) throw new ArgumentNullException(nameof(text));
            return StrictUtf8.GetBytes(text);
        }

        /// <summary>The string a UTF-8 byte sequence encodes, or null when the bytes are not valid UTF-8.</summary>
        public static string? TryDecodeUtf8(byte[] bytes)
        {
            try
            {
                return StrictUtf8.GetString(bytes);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        /// <summary>Concatenation of byte strings.</summary>
        public static byte[] Concat(params byte[][] parts)
        {
            var length = 0;
            foreach (var part in parts) length += part.Length;
            var result = new byte[length];
            var at = 0;
            foreach (var part in parts)
            {
                Buffer.BlockCopy(part, 0, result, at, part.Length);
                at += part.Length;
            }
            return result;
        }

        /// <summary>One byte.</summary>
        public static byte[] U8(int value)
        {
            if (value < 0 || value > 0xff) throw new ArgumentOutOfRangeException(nameof(value));
            return new[] { (byte)value };
        }

        /// <summary>Two bytes, big-endian.</summary>
        public static byte[] U16(int value)
        {
            if (value < 0 || value > 0xffff) throw new ArgumentOutOfRangeException(nameof(value));
            return new[] { (byte)(value >> 8), (byte)value };
        }

        /// <summary>Eight bytes, big-endian, for a value from 0 to 2^53 - 1.</summary>
        public static byte[] U64(long value)
        {
            if (value < 0 || value > Suite.MaxSize) throw new ArgumentOutOfRangeException(nameof(value));
            var result = new byte[8];
            for (var i = 7; i >= 0; i--)
            {
                result[i] = (byte)value;
                value >>= 8;
            }
            return result;
        }

        /// <summary>A two-byte length, then the bytes. The length must fit in two bytes.</summary>
        public static byte[] Lp16(byte[] bytes) => Concat(U16(bytes.Length), bytes);

        /// <summary>
        /// A count, then each item with its length prefix, in ascending order of the items' UTF-8
        /// bytes compared as unsigned values. The order of the input does not matter.
        /// </summary>
        public static byte[] List(IEnumerable<string> items)
        {
            var encoded = new List<byte[]>();
            foreach (var item in items) encoded.Add(Utf8(item));
            encoded.Sort(CompareUnsigned);
            using var output = new MemoryStream();
            Write(output, U16(encoded.Count));
            foreach (var item in encoded) Write(output, Lp16(item));
            return output.ToArray();
        }

        /// <summary>Byte-by-byte unsigned comparison; a prefix sorts before a longer value.</summary>
        public static int CompareUnsigned(byte[] a, byte[] b)
        {
            var shared = Math.Min(a.Length, b.Length);
            for (var i = 0; i < shared; i++)
            {
                if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
            }
            return a.Length.CompareTo(b.Length);
        }

        /// <summary>True when the two arrays hold the same bytes. Not constant-time: for public values only.</summary>
        public static bool AreEqual(byte[] a, byte[] b) => a.Length == b.Length && CompareUnsigned(a, b) == 0;

        public static void Write(Stream output, byte[] bytes) => output.Write(bytes, 0, bytes.Length);

        /// <summary>Lowercase hex, two characters per byte.</summary>
        public static string Hex(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            var chars = new char[bytes.Length * 2];
            for (var i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = digits[bytes[i] >> 4];
                chars[(i * 2) + 1] = digits[bytes[i] & 0xf];
            }
            return new string(chars);
        }

        /// <summary>Bytes of a lowercase hex string, or null when the text is anything else.</summary>
        public static byte[]? TryUnhex(string? text)
        {
            if (text == null || text.Length % 2 != 0) return null;
            var bytes = new byte[text.Length / 2];
            for (var i = 0; i < bytes.Length; i++)
            {
                var high = HexValue(text[i * 2]);
                var low = HexValue(text[(i * 2) + 1]);
                if (high < 0 || low < 0) return null;
                bytes[i] = (byte)((high << 4) | low);
            }
            return bytes;
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        }

        /// <summary>Base64url without padding.</summary>
        public static string B64u(byte[] bytes) => Base64Url.Encode(bytes);

        /// <summary>
        /// Strict base64url decode: only the 64-character alphabet (no padding, no whitespace), a
        /// length that is not 1 modulo 4, and unused trailing bits that are zero, which is checked
        /// by encoding the result again and comparing the text. Null when the text is not acceptable.
        /// </summary>
        public static byte[]? TryB64u(string? text)
        {
            if (text == null) return null;
            if (text.Length % 4 == 1) return null;
            foreach (var c in text)
            {
                var ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok) return null;
            }
            byte[] bytes;
            try
            {
                bytes = Base64Url.Decode(text);
            }
            catch (FormatException)
            {
                return null;
            }
            return string.Equals(Base64Url.Encode(bytes), text, StringComparison.Ordinal) ? bytes : null;
        }

        /// <summary>Strict base64url decode of a value of exactly <paramref name="requiredLength"/> bytes, or null.</summary>
        public static byte[]? TryB64u(string? text, int requiredLength)
        {
            var bytes = TryB64u(text);
            return bytes != null && bytes.Length == requiredLength ? bytes : null;
        }

        /// <summary>Strict base64url decode of a value of at least <paramref name="minimumLength"/> bytes, or null.</summary>
        public static byte[]? TryB64uAtLeast(string? text, int minimumLength)
        {
            var bytes = TryB64u(text);
            return bytes != null && bytes.Length >= minimumLength ? bytes : null;
        }
    }
}
