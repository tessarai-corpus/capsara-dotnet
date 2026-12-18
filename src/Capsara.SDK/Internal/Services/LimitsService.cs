using System;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>System limits management with caching.</summary>
    internal sealed class LimitsService
    {
        private readonly HttpClient _httpClient;
        private readonly TimeSpan _cacheTTL = TimeSpan.FromDays(7);
        private readonly TimeSpan _fallbackTTL = TimeSpan.FromSeconds(60);
        private readonly Func<DateTimeOffset> _now;
        private readonly SdkLogger _logger;
        private SystemLimits? _cachedLimits;
        private DateTimeOffset? _cachedAt;
        private TimeSpan _cachedTTL;

        public LimitsService(HttpClient httpClient, SdkLogger? logger = null)
            : this(httpClient, () => DateTimeOffset.UtcNow, logger)
        {
        }

        internal LimitsService(HttpClient httpClient, Func<DateTimeOffset> now, SdkLogger? logger = null)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _now = now ?? throw new ArgumentNullException(nameof(now));
            _logger = logger ?? SdkLogger.Silent;
        }

        /// <summary>Get system limits (from cache or fetch from API).</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>System limits.</returns>
        public async Task<SystemLimits> GetLimitsAsync(CancellationToken cancellationToken = default)
        {
            if (_cachedLimits != null && _cachedAt.HasValue)
            {
                var age = _now() - _cachedAt.Value;

                if (age < _cachedTTL)
                {
                    return _cachedLimits;
                }

                _cachedLimits = null;
                _cachedAt = null;
            }

            var fetched = await FetchLimitsAsync(cancellationToken).ConfigureAwait(false);
            if (fetched == null)
            {
                _logger.Log("Could not fetch system limits, using fallback values");
            }

            var limits = fetched ?? SystemLimits.Default;

            _cachedLimits = limits;
            _cachedAt = _now();
            _cachedTTL = fetched != null ? _cacheTTL : _fallbackTTL;

            return limits;
        }

        /// <summary>Fetch system limits from API, or null when they could not be read.</summary>
        private async Task<SystemLimits?> FetchLimitsAsync(CancellationToken cancellationToken)
        {
            try
            {
                using var response = await _httpClient.GetAsync("api/limits", cancellationToken).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    return null;
                }

                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
                return Parse(responseBody);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                return null;
            }
        }

        /// <summary>Read each limit separately; a field that is not a finite number above zero takes its fallback.</summary>
        internal static SystemLimits? Parse(string? body)
        {
            if (!JsonBody.IsObject(body))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(body!);
            var root = doc.RootElement;
            var fallback = SystemLimits.Default;

            return new SystemLimits
            {
                MaxFileSize = ReadBytes(root, "maxFileSize", fallback.MaxFileSize),
                MaxFilesPerCapsa = ReadCount(root, "maxFilesPerCapsa", fallback.MaxFilesPerCapsa),
                MaxTotalSize = ReadBytes(root, "maxTotalSize", fallback.MaxTotalSize),
                MaxRequestSize = Math.Max(1, ReadBytes(root, "maxRequestSize", fallback.MaxRequestSize)),
                MaxRequestFieldBytes = Math.Max(1, ReadBytes(root, "maxRequestFieldBytes", fallback.MaxRequestFieldBytes)),
                MaxFilesPerRequest = (int)Math.Min(int.MaxValue, Math.Max(1, ReadBytes(root, "maxFilesPerRequest", fallback.MaxFilesPerRequest))),
                MaxCapsasPerRequest = (int)Math.Min(int.MaxValue, Math.Max(1, ReadBytes(root, "maxCapsasPerRequest", fallback.MaxCapsasPerRequest))),
                MaxExpirationDays = ReadPositive(root, "maxExpirationDays") ?? fallback.MaxExpirationDays,
                FromDefaults = LimitFields.Any(name => !ReadPositive(root, name).HasValue)
            };
        }

        /// <summary>The fields of a /api/limits body; one that is not usable takes its fallback.</summary>
        private static readonly string[] LimitFields =
        {
            "maxFileSize", "maxFilesPerCapsa", "maxTotalSize", "maxRequestSize",
            "maxRequestFieldBytes", "maxFilesPerRequest", "maxCapsasPerRequest", "maxExpirationDays"
        };

        private static double? ReadPositive(JsonElement root, string name)
        {
            if (root.TryGetProperty(name, out var element)
                && element.ValueKind == JsonValueKind.Number
                && element.TryGetDouble(out var value)
                && value > 0
                && !double.IsInfinity(value))
            {
                return value;
            }

            return null;
        }

        private static long ReadBytes(JsonElement root, string name, long fallback)
        {
            var value = ReadPositive(root, name);
            if (!value.HasValue) return fallback;
            return value.Value >= long.MaxValue ? long.MaxValue : (long)Math.Floor(value.Value);
        }

        private static int ReadCount(JsonElement root, string name, int fallback)
        {
            var value = ReadPositive(root, name);
            if (!value.HasValue) return fallback;
            return value.Value >= int.MaxValue ? int.MaxValue : (int)Math.Ceiling(value.Value);
        }

        /// <summary>Clear the limits cache.</summary>
        public void ClearCache()
        {
            _cachedLimits = null;
            _cachedAt = null;
        }
    }
}
