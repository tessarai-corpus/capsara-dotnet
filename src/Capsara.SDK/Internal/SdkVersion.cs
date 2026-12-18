using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Capsara.SDK.Exceptions;

namespace Capsara.SDK.Internal
{
    /// <summary>SDK version as built, read from the assembly (the project's Version property).</summary>
    internal static class SdkVersion
    {
        public static string Version { get; }
        public static string FullName { get; }

        /// <summary>
        /// Default User-Agent, <c>Capsara-SDK-dotnet/&lt;version&gt; (&lt;framework&gt;; &lt;os&gt;)</c>: one shape in every SDK.
        /// </summary>
        public static string DefaultUserAgent { get; }

        private static readonly Regex ReservedCharacters = new("[;()\r\n]", RegexOptions.CultureInvariant);

        static SdkVersion()
        {
            Version = ReadVersion(typeof(SdkVersion).Assembly);
            FullName = $"Capsara.SDK/{Version}";
            DefaultUserAgent = $"Capsara-SDK-dotnet/{Version} ({Token(RuntimeInformation.FrameworkDescription)}; {OsName()})";
        }

        public static string BuildUserAgent(string? customAgent = null)
        {
            return string.IsNullOrEmpty(customAgent)
                ? DefaultUserAgent
                : $"{DefaultUserAgent} {customAgent}";
        }

        /// <summary>Message of the <c>VALIDATION_ERROR</c> for a User-Agent the SDK will not send; the same text in every SDK.</summary>
        public const string InvalidUserAgentMessage =
            "The user agent must contain only printable ASCII characters (0x20-0x7E); control characters and non-ASCII characters cannot be sent in a header.";

        /// <summary>
        /// Message of the VALIDATION_ERROR for an access token that cannot go in a header; the same text in every
        /// SDK. It never holds the token.
        /// </summary>
        public const string InvalidAccessTokenMessage =
            "The access token must contain only printable ASCII characters (0x20-0x7E); control characters and non-ASCII characters cannot be sent in a header.";

        /// <summary>Whether text can go in a request header as it is: printable ASCII only.</summary>
        /// <param name="text">The text.</param>
        public static bool IsSendableHeaderText(string text)
        {
            foreach (var c in text)
            {
                if (c < 0x20 || c > 0x7e) return false;
            }
            return true;
        }

        /// <summary>
        /// Refuses an access token of the caller that cannot go in a header, at client construction and never at
        /// request time.
        /// </summary>
        /// <param name="accessToken">The token the caller configured, if any.</param>
        /// <exception cref="CapsaraException"><c>VALIDATION_ERROR</c> (status 0, reason <c>INVALID_ACCESS_TOKEN</c>).</exception>
        public static void RequireValidAccessToken(string? accessToken)
        {
            if (accessToken != null && !IsSendableHeaderText(accessToken))
            {
                throw CapsaraException.Refusal(InvalidAccessTokenMessage, CapsaraException.ValidationErrorCode, "INVALID_ACCESS_TOKEN");
            }
        }

        /// <summary>
        /// Refuses a whole User-Agent the HTTP stack could refuse or that could inject a header, so the check
        /// happens once at client construction and never at request time.
        /// </summary>
        /// <param name="userAgent">The complete header value the client would send.</param>
        /// <exception cref="CapsaraException"><c>VALIDATION_ERROR</c> (status 0) when it holds a character outside printable ASCII.</exception>
        public static void RequireValidUserAgent(string userAgent)
        {
            if (!IsSendableHeaderText(userAgent))
            {
                throw CapsaraException.ValidationError(InvalidUserAgentMessage);
            }
        }

        /// <summary>Refuses a custom User-Agent suffix by checking the whole User-Agent it would produce.</summary>
        /// <param name="customAgent">The suffix the caller configured, if any.</param>
        /// <exception cref="CapsaraException"><c>VALIDATION_ERROR</c> (status 0), see <see cref="RequireValidUserAgent"/>.</exception>
        public static void RequireValidSuffix(string? customAgent)
        {
            RequireValidUserAgent(BuildUserAgent(customAgent));
        }

        /// <summary>Informational version without build metadata, else the assembly version.</summary>
        internal static string ReadVersion(Assembly assembly)
        {
            var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrEmpty(informational))
            {
                var plus = informational!.IndexOf('+');
                return plus >= 0 ? informational.Substring(0, plus) : informational;
            }

            var version = assembly.GetName().Version;
            return version != null
                ? $"{version.Major}.{version.Minor}.{version.Build}"
                : "0.0.0";
        }

        /// <summary>The operating system family every SDK names: Windows, Linux, macOS, or unknown for anything else.</summary>
        private static string OsName()
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return "Windows";
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) return "Linux";
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return "macOS";
            return "unknown";
        }

        /// <summary>A runtime token with the characters the User-Agent shape reserves replaced.</summary>
        private static string Token(string? value)
        {
            return string.IsNullOrWhiteSpace(value) ? "unknown" : ReservedCharacters.Replace(value!.Trim(), "_");
        }
    }
}
