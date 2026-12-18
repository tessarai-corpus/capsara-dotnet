using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>
    /// The proxy settings every request of the SDK uses, read from the environment: HTTPS_PROXY for https
    /// URLs, HTTP_PROXY for http URLs, and NO_PROXY for the hosts reached directly. The lower-case names
    /// are read too; the upper-case one wins when both are set and it is not empty. A proxy is an http URL or
    /// a bare host:port; any other value, an https, socks or ftp proxy among them, is refused when the settings
    /// are read, whatever NO_PROXY says, and so is a proxy with a user name or password. The system proxy is
    /// never used.
    /// </summary>
    internal sealed class ProxySettings
    {
        /// <summary>No proxy for any request.</summary>
        internal static readonly ProxySettings None = new ProxySettings(null, null, Array.Empty<string>(), false);

        private ProxySettings(Uri? httpsProxy, Uri? httpProxy, string[] noProxy, bool noneProxied)
        {
            HttpsProxy = httpsProxy;
            HttpProxy = httpProxy;
            NoProxy = noProxy;
            NoneProxied = noneProxied;
        }

        /// <summary>The proxy for https URLs, or null.</summary>
        internal Uri? HttpsProxy { get; }

        /// <summary>The proxy for http URLs, or null.</summary>
        internal Uri? HttpProxy { get; }

        /// <summary>The NO_PROXY hosts and domain suffixes, lower case, without a leading dot.</summary>
        internal string[] NoProxy { get; }

        /// <summary>True when NO_PROXY is "*": no request goes through a proxy.</summary>
        internal bool NoneProxied { get; }

        /// <summary>True when some request goes through a proxy.</summary>
        internal bool UsesProxy => !NoneProxied && (HttpsProxy != null || HttpProxy != null);

        /// <summary>A text that is equal for equal settings, so that equal settings share one connection pool.</summary>
        internal string Key =>
            UsesProxy
                ? (HttpsProxy?.AbsoluteUri ?? string.Empty) + "|" + (HttpProxy?.AbsoluteUri ?? string.Empty) + "|" + string.Join(",", NoProxy)
                : string.Empty;

        /// <summary>The settings of this process's environment.</summary>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR with the reason INVALID_PROXY, as <see cref="From"/>.</exception>
        internal static ProxySettings FromEnvironment() => From(Environment.GetEnvironmentVariable);

        /// <summary>
        /// The message of the VALIDATION_ERROR for a proxy variable that holds a user name or password, the same in
        /// every SDK. It names the variable and never holds its value.
        /// </summary>
        internal static string ProxyCredentialsMessage(string name) =>
            "The proxy in " + name + " cannot be used: a user name or password in the proxy address is not supported. Use a proxy that does not need them.";

        /// <summary>
        /// The message of the VALIDATION_ERROR for a proxy variable whose host name has an internationalized
        /// label, the same in every SDK. It names the variable and never holds its value.
        /// </summary>
        internal static string ProxyPunycodeMessage(string name) =>
            "The proxy in " + name + " cannot be used: an internationalized host name (a label starting with xn--) is not supported. Use the proxy's IP address or an ASCII host name.";

        /// <summary>
        /// The message of the VALIDATION_ERROR for a proxy variable the SDK cannot use, the same in every SDK. It
        /// names the variable and never holds its value.
        /// </summary>
        internal static string InvalidProxyMessage(string name) =>
            "The proxy in " + name + " cannot be used: it must be an http:// URL with a host name, such as http://proxy.example.com:8080.";

        /// <summary>The settings given by the variables <paramref name="variable"/> returns.</summary>
        /// <param name="variable">Returns the value of the named variable, or null when it is not set.</param>
        /// <exception cref="Exceptions.CapsaraException">
        /// VALIDATION_ERROR with the reason INVALID_PROXY when a proxy variable is set to a value that is not an
        /// http URL with a host name.
        /// </exception>
        internal static ProxySettings From(Func<string, string?> variable)
        {
            var noProxy = Read(variable, "NO_PROXY", "no_proxy")?.Value;
            var entries = (noProxy ?? string.Empty)
                .Split(',')
                .Select(entry => entry.Trim().ToLowerInvariant())
                .Where(entry => entry.Length > 0)
                .ToArray();
            var noneProxied = entries.Contains("*");
            return new ProxySettings(
                ProxyUri(Read(variable, "HTTPS_PROXY", "https_proxy")),
                ProxyUri(Read(variable, "HTTP_PROXY", "http_proxy")),
                entries.Select(entry => entry.TrimStart('.')).Where(entry => entry.Length > 0).ToArray(),
                noneProxied);
        }

        /// <summary>The proxy for a request to <paramref name="destination"/>, or null to go directly.</summary>
        internal Uri? ProxyFor(Uri destination)
        {
            if (NoneProxied)
            {
                return null;
            }

            var proxy = string.Equals(destination.Scheme, "https", StringComparison.OrdinalIgnoreCase)
                ? HttpsProxy
                : string.Equals(destination.Scheme, "http", StringComparison.OrdinalIgnoreCase) ? HttpProxy : null;
            if (proxy == null)
            {
                return null;
            }

            var host = destination.Host.ToLowerInvariant();
            foreach (var entry in NoProxy)
            {
                if (host == entry || host.EndsWith("." + entry, StringComparison.Ordinal))
                {
                    return null;
                }
            }

            return proxy;
        }

        /// <summary>The name and the trimmed value of the first of the two names that is set to more than spaces.</summary>
        private static (string Name, string Value)? Read(Func<string, string?> variable, string upper, string lower)
        {
            foreach (var name in new[] { upper, lower })
            {
                var value = variable(name)?.Trim(AsciiSpaces);
                if (!string.IsNullOrEmpty(value))
                {
                    return (name, value!);
                }
            }

            return null;
        }

        // The longest proxy value taken, the same in every SDK
        private const int MaxProxyLength = 2048;

        // The ASCII spaces, tabs and line breaks every SDK trims from a value
        private static readonly char[] AsciiSpaces = { ' ', '\t', '\n', '\v', '\f', '\r' };

        // The proxy grammar every SDK checks with its own code, so no URL parser's leniency decides what is
        // taken: [http://][user[:password]@]host[:port][/]
        private static readonly Regex Scheme = new Regex("^([A-Za-z][A-Za-z0-9+.-]*)://", RegexOptions.CultureInvariant);
        private static readonly Regex Authority = new Regex(
            @"^(?:([A-Za-z0-9\-._~!$&'()*+,;=:%]*)@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::([0-9]*))?/?$",
            RegexOptions.CultureInvariant);
        private static readonly Regex HostLabel = new Regex("^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$", RegexOptions.CultureInvariant);
        private static readonly Regex Ipv4Part = new Regex("^(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$", RegexOptions.CultureInvariant);
        private static readonly Regex Number = new Regex("^[0-9]+$", RegexOptions.CultureInvariant);
        private static readonly Regex HexNumber = new Regex("^0[xX][0-9A-Fa-f]*$", RegexOptions.CultureInvariant);
        private static readonly Regex Port = new Regex("^[1-9][0-9]{0,4}$", RegexOptions.CultureInvariant);
        private static readonly Regex LongHextet = new Regex("[0-9A-Fa-f]{5,}", RegexOptions.CultureInvariant);

        // The proxy a variable names, read the same way in every SDK. Without a scheme it is an http proxy;
        // without a port it uses 80. The host is used in lower case.
        private static Uri? ProxyUri((string Name, string Value)? setting)
        {
            if (setting == null)
            {
                return null;
            }

            var (name, value) = setting.Value;
            if (value.Length > MaxProxyLength)
            {
                throw Refused(name);
            }

            var scheme = Scheme.Match(value);
            if (scheme.Success && !string.Equals(scheme.Groups[1].Value, "http", StringComparison.OrdinalIgnoreCase))
            {
                throw Refused(name);
            }

            var authority = Authority.Match(scheme.Success ? value.Substring(scheme.Length) : value);
            if (!authority.Success)
            {
                throw Refused(name);
            }

            var host = authority.Groups[2].Value.ToLowerInvariant();
            var hostValid = host.StartsWith("[", StringComparison.Ordinal)
                ? IsPlainIpv6(host.Substring(1, host.Length - 2))
                    && IPAddress.TryParse(host.Substring(1, host.Length - 2), out var address)
                    && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                    && host.IndexOf(':') >= 0
                : IsProxyHostName(host);
            if (!hostValid)
            {
                throw Refused(name);
            }

            var port = 80;
            if (authority.Groups[3].Success)
            {
                var digits = authority.Groups[3].Value;
                port = Port.IsMatch(digits) ? int.Parse(digits, CultureInfo.InvariantCulture) : 0;
                if (port < 1 || port > 65535)
                {
                    throw Refused(name);
                }
            }

            var text = "http://" + host + ":" + port.ToString(CultureInfo.InvariantCulture);
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri))
            {
                throw Refused(name);
            }

            // An internationalized name is not supported: the platforms convert such names differently
            if (!host.StartsWith("[", StringComparison.Ordinal)
                && host.Split('.').Any(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)))
            {
                throw Exceptions.CapsaraException.Refusal(ProxyPunycodeMessage(name), Exceptions.CapsaraException.ValidationErrorCode, "INVALID_PROXY");
            }

            // A user name or password is not supported: not every SDK's HTTP client can send it to the proxy
            if (authority.Groups[1].Success)
            {
                throw Exceptions.CapsaraException.Refusal(ProxyCredentialsMessage(name), Exceptions.CapsaraException.ValidationErrorCode, "INVALID_PROXY");
            }

            return uri;
        }

        // Whether text in brackets has the shape every SDK reads alike as an IPv6 address: groups of at most
        // four hex digits, and an IPv4 address at the end only in four decimal parts with no leading zeros,
        // which .NET would otherwise read in fewer parts or in octal. The address itself is then checked by
        // IPAddress.
        private static bool IsPlainIpv6(string text)
        {
            if (text.IndexOf(':') < 0 || LongHextet.IsMatch(text))
            {
                return false;
            }

            var lastColon = text.LastIndexOf(':');
            if (text.Substring(0, lastColon).IndexOf('.') >= 0)
            {
                return false;
            }

            var tail = text.Substring(lastColon + 1);
            if (tail.IndexOf('.') < 0)
            {
                return true;
            }

            var parts = tail.Split('.');
            return parts.Length == 4 && parts.All(part => Ipv4Part.IsMatch(part));
        }

        // Whether a host name is one the SDKs all read alike: labels of ASCII letters, digits, "_" and "-", or an
        // IPv4 address in four decimal parts. A name whose last label is a number, or a hex number, is an
        // address to some URL parsers, so it must be a plain IPv4 address.
        private static bool IsProxyHostName(string host)
        {
            if (host.Length > 253)
            {
                return false;
            }

            var labels = host.Split('.');
            var last = labels[labels.Length - 1];
            if (Number.IsMatch(last) || HexNumber.IsMatch(last))
            {
                return labels.Length == 4 && labels.All(part => Ipv4Part.IsMatch(part));
            }

            return labels.All(label => HostLabel.IsMatch(label));
        }

        private static Exceptions.CapsaraException Refused(string name) =>
            Exceptions.CapsaraException.Refusal(InvalidProxyMessage(name), Exceptions.CapsaraException.ValidationErrorCode, "INVALID_PROXY");
    }

    /// <summary>The proxy of <see cref="ProxySettings"/>, for the HTTP stack.</summary>
    internal sealed class EnvironmentProxy : IWebProxy
    {
        public EnvironmentProxy(ProxySettings settings)
        {
            Settings = settings ?? throw new ArgumentNullException(nameof(settings));
        }

        /// <summary>The settings this proxy applies.</summary>
        internal ProxySettings Settings { get; }

        /// <inheritdoc/>
        public ICredentials? Credentials { get; set; }

        /// <inheritdoc/>
        public Uri GetProxy(Uri destination) => Settings.ProxyFor(destination) ?? destination;

        /// <inheritdoc/>
        public bool IsBypassed(Uri host) => Settings.ProxyFor(host) == null;
    }
}
