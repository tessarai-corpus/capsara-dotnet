using System;
using System.IO;
using System.Text.RegularExpressions;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>Keeps a signed download URL out of everything a caller can read from a failure.</summary>
    internal static class UrlText
    {
        private static readonly Regex Url = new Regex(
            @"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s""'<>]+",
            RegexOptions.CultureInvariant);

        /// <summary>Text with every URL, and every copy of the download URL's query string, taken out.</summary>
        /// <param name="text">The text.</param>
        /// <param name="downloadUrl">The download URL, or null.</param>
        public static string WithoutUrls(string text, string? downloadUrl)
        {
            var cleaned = Url.Replace(text, "[URL]");
            var query = QueryOf(downloadUrl);
            return query.Length > 0 ? cleaned.Replace(query, "[query]") : cleaned;
        }

        /// <summary>
        /// A failed blob request as the caller may see it. A failure that names no URL is returned as it is.
        /// One that does is replaced by a failure with the same text without the URL, and without the
        /// original as its inner exception.
        /// </summary>
        /// <param name="failure">The failure.</param>
        /// <param name="downloadUrl">The download URL of the request.</param>
        public static Exception WithoutUrls(Exception failure, string? downloadUrl)
        {
            var named = false;
            for (var current = failure; current != null && !named; current = current.InnerException)
            {
                var message = current.Message ?? string.Empty;
                named = !string.Equals(message, WithoutUrls(message, downloadUrl), StringComparison.Ordinal);
            }

            if (!named)
            {
                return failure;
            }

            var text = string.IsNullOrEmpty(failure.Message) ? failure.GetType().Name : failure.Message;
            return new IOException(WithoutUrls(text, downloadUrl));
        }

        private static string QueryOf(string? url)
        {
            if (url == null)
            {
                return string.Empty;
            }

            var start = url.IndexOf('?');
            return start >= 0 ? url.Substring(start + 1) : string.Empty;
        }
    }
}
