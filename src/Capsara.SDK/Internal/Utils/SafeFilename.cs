using System;
using System.Collections.Generic;
using System.Text;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// Safe file names for received files.
    /// </summary>
    /// <remarks>
    /// A received file's name is decrypted from what the sender supplied, so it is untrusted: it can hold
    /// path separators, control characters or names that Windows reserves. <see cref="Sanitize"/> turns any
    /// name into a single path segment that is safe to join to a directory of the caller's choosing.
    /// </remarks>
    internal static class SafeFilename
    {
        /// <summary>Maximum UTF-8 bytes of a safe file name.</summary>
        internal const int MaxFilenameBytes = 255;

        /// <summary>Longest extension, in UTF-8 bytes including the dot, kept when a name is cut.</summary>
        private const int MaxExtensionBytes = 32;

        private const string FallbackFilename = "file";

        private const string WindowsInvalid = "<>:\"|?*";

        private static readonly HashSet<string> ReservedNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        };

        /// <summary>Whether a code point is a control character (U+0000 to U+001F, or U+007F).</summary>
        internal static bool IsControl(int codePoint) => codePoint <= 0x1F || codePoint == 0x7F;

        /// <summary>
        /// Turn an untrusted file name into a safe single path segment. See
        /// <see cref="Models.DecryptedFileResult.SanitizeFilename"/> for the rules.
        /// </summary>
        internal static string Sanitize(string? name)
        {
            var source = name ?? string.Empty;
            var lastSeparator = Math.Max(source.LastIndexOf('/'), source.LastIndexOf('\\'));
            var segment = source.Substring(lastSeparator + 1);

            var cleaned = new StringBuilder(segment.Length);
            for (var i = 0; i < segment.Length; i++)
            {
                var c = segment[i];
                if (IsControl(c))
                {
                    continue;
                }

                cleaned.Append(WindowsInvalid.IndexOf(c) >= 0 ? '_' : c);
            }

            var result = TrimEndSpacesAndDots(cleaned.ToString().TrimStart(' '));
            result = CapLength(result, MaxFilenameBytes);

            if (result.Length == 0)
            {
                return FallbackFilename;
            }

            if (result == "." || result == ".." || IsReserved(result))
            {
                return "_" + CapLength(result, MaxFilenameBytes - 1);
            }

            return result;
        }

        private static string TrimEndSpacesAndDots(string value) => value.TrimEnd(' ', '.');

        private static bool IsReserved(string name)
        {
            var dot = name.IndexOf('.');
            var stem = (dot == -1 ? name : name.Substring(0, dot)).TrimEnd(' ');
            return ReservedNames.Contains(stem.ToUpperInvariant());
        }

        /// <summary>Code point at <paramref name="index"/>; <paramref name="charCount"/> is 2 for a surrogate pair, else 1.</summary>
        private static int CodePointAt(string value, int index, out int charCount)
        {
            var c = value[index];
            if (char.IsHighSurrogate(c) && index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
            {
                charCount = 2;
                return char.ConvertToUtf32(c, value[index + 1]);
            }

            charCount = 1;
            return c;
        }

        private static int Utf8Length(int codePoint)
        {
            if (codePoint < 0x80)
            {
                return 1;
            }

            if (codePoint < 0x800)
            {
                return 2;
            }

            return codePoint < 0x10000 ? 3 : 4;
        }

        private static int Utf8ByteLength(string value)
        {
            var total = 0;
            var index = 0;
            while (index < value.Length)
            {
                total += Utf8Length(CodePointAt(value, index, out var count));
                index += count;
            }

            return total;
        }

        private static string TruncateUtf8(string value, int maxBytes)
        {
            var used = 0;
            var index = 0;
            while (index < value.Length)
            {
                var size = Utf8Length(CodePointAt(value, index, out var count));
                if (used + size > maxBytes)
                {
                    break;
                }

                used += size;
                index += count;
            }

            return value.Substring(0, index);
        }

        private static string CapLength(string name, int maxBytes)
        {
            if (Utf8ByteLength(name) <= maxBytes)
            {
                return name;
            }

            var stem = name;
            var extension = string.Empty;
            var dot = name.LastIndexOf('.');
            if (dot > 0)
            {
                var candidate = name.Substring(dot);
                if (Utf8ByteLength(candidate) <= MaxExtensionBytes)
                {
                    extension = candidate;
                    stem = name.Substring(0, dot);
                }
            }

            stem = TrimEndSpacesAndDots(TruncateUtf8(stem, maxBytes - Utf8ByteLength(extension)));
            return stem + extension;
        }
    }
}
