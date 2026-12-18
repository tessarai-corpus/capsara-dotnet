using System;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// RFC 3339 date-times, the one date form the SDKs accept and the server checks: a full date, <c>T</c>,
    /// hours, minutes and seconds, an optional fraction, and an explicit UTC offset (<c>Z</c> or <c>+hh:mm</c> /
    /// <c>-hh:mm</c>). Nothing else: no date-only forms, no missing seconds, no local time, no lowercase
    /// <c>t</c>/<c>z</c>, no surrounding whitespace. The same rule, vectors and message are in every SDK (the
    /// TypeScript <c>parseRfc3339Ms</c>).
    /// </summary>
    internal static class Rfc3339
    {
        /// <summary>The sentence every date error ends with; shared text in the parity fixture.</summary>
        public const string Rule = "Use an RFC 3339 date-time with seconds and an explicit UTC offset "
            + "(Z or +hh:mm/-hh:mm), for example 2030-01-01T00:00:00.000Z.";

        // ASCII digits only ([0-9], never \d): .NET's \d matches every Unicode decimal digit
        private static readonly Regex Format = new Regex(
            @"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})$",
            RegexOptions.CultureInvariant);

        /// <summary>
        /// Whether <paramref name="text"/> is an RFC 3339 date-time with every field in range (month 1-12, a real
        /// day of that month, hour 0-23, minute and second 0-59, offset below 24:00).
        /// </summary>
        /// <param name="text">The caller's string, may be null.</param>
        /// <returns>True when the server's date filters and the SDK's own date rule accept it.</returns>
        public static bool IsValid(string? text)
        {
            if (text == null) return false;
            var match = Format.Match(text);
            if (!match.Success) return false;
            var year = Field(match, 1);
            var month = Field(match, 2);
            var day = Field(match, 3);
            var hour = Field(match, 4);
            var minute = Field(match, 5);
            var second = Field(match, 6);
            if (hour > 23 || minute > 59 || second > 59) return false;
            if (month < 1 || month > 12 || day < 1 || day > DateTime.DaysInMonth(year, month)) return false;
            var zone = match.Groups[8].Value;
            if (zone != "Z")
            {
                var zoneHour = int.Parse(zone.Substring(1, 2), CultureInfo.InvariantCulture);
                var zoneMinute = int.Parse(zone.Substring(4, 2), CultureInfo.InvariantCulture);
                if (zoneHour > 23 || zoneMinute > 59) return false;
            }
            return true;
        }

        private static int Field(Match match, int group) =>
            int.Parse(match.Groups[group].Value, CultureInfo.InvariantCulture);
    }
}
