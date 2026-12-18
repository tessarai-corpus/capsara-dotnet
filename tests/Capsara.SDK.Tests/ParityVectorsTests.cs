using System.Collections.Generic;
using System.Linq;
using Capsara.SDK.Internal;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// Loads the shared parity vectors and pins which groups they hold, so a group added to the
    /// fixture fails here until a test of this project exercises it.
    /// </summary>
    public class ParityVectorsTests
    {
        /// <summary>Every group of the fixture, with the test class that exercises it.</summary>
        private static readonly Dictionary<string, string> GroupConsumers = new Dictionary<string, string>
        {
            ["version"] = "ParityVectorsTests",
            ["defaults"] = "ParityVectorsTests",
            ["userAgent"] = "UserAgentEveryRequestTests",
            ["gzip"] = "GzipVectorsTests",
            ["jwt"] = "AuthServiceJwtClaimsTests",
            ["limits"] = "LimitsServiceTests",
            ["invalidResponse"] = "CapsaServiceTests",
            ["dates"] = "CapsaServiceTests",
            ["structured"] = "CapsaBuilderTests, CapsaDecryptorTests",
            ["partyKeys"] = "KeyServiceTests",
            ["listPagination"] = "CapsaServiceTests",
            ["wire"] = "CapsaBuilderTests",
            ["unexpectedFailure"] = "UploadServiceSendTests",
            ["rawCapsa"] = "Pq1VectorTests",
            ["listEntries"] = "Pq1VectorTests",
            ["capsaMessages"] = "Pq1VectorTests",
            ["publicKeyBundleFromJson"] = "Pq1VectorTests",
            ["behaviour"] = "BehaviourVectorsTests",
        };

        /// <summary>The shared vectors load and carry the expected version and defaults.</summary>
        [Fact]
        public void LoadsTheSharedParityVectors()
        {
            using var vectors = ParityVectors.Load();
            var root = vectors.RootElement;
            Assert.Equal(1, root.GetProperty("version").GetInt32());
            Assert.Equal(3, root.GetProperty("defaults").GetProperty("retry").GetProperty("maxRetries").GetInt32());
        }

        /// <summary>The retry, timeout and cache size defaults of the SDK are the shared ones.</summary>
        [Fact]
        public void SdkDefaultsMatchTheSharedDefaults()
        {
            using var vectors = ParityVectors.Load();
            var defaults = vectors.RootElement.GetProperty("defaults");

            var retry = defaults.GetProperty("retry");
            var retryConfig = RetryConfig.Default;
            Assert.Equal(retry.GetProperty("maxRetries").GetInt32(), retryConfig.MaxRetries);
            Assert.Equal(retry.GetProperty("baseDelayMs").GetInt32(), (int)retryConfig.BaseDelay.TotalMilliseconds);
            Assert.Equal(retry.GetProperty("maxDelayMs").GetInt32(), (int)retryConfig.MaxDelay.TotalMilliseconds);

            var timeout = defaults.GetProperty("timeout");
            var timeouts = HttpTimeoutConfig.Default;
            Assert.Equal(timeout.GetProperty("connectMs").GetInt32(), (int)timeouts.ConnectTimeout.TotalMilliseconds);
            Assert.Equal(timeout.GetProperty("apiMs").GetInt32(), (int)timeouts.ApiTimeout.TotalMilliseconds);
            Assert.Equal(timeout.GetProperty("downloadMs").GetInt32(), (int)timeouts.DownloadTimeout.TotalMilliseconds);
            Assert.Equal(timeout.GetProperty("uploadMs").GetInt32(), (int)timeouts.UploadTimeout.TotalMilliseconds);

            Assert.Equal(CapsaCache.DefaultMaxSize, defaults.GetProperty("capsaCache").GetProperty("maxSize").GetInt32());
        }

        /// <summary>The limits the SDK falls back to are the shared fallback limits.</summary>
        [Fact]
        public void SdkFallbackLimitsMatchTheSharedFallback()
        {
            using var vectors = ParityVectors.Load();
            var fallback = vectors.RootElement.GetProperty("limits").GetProperty("fallback");
            var limits = SystemLimits.Default;

            Assert.Equal(fallback.GetProperty("maxFileSize").GetInt64(), limits.MaxFileSize);
            Assert.Equal(fallback.GetProperty("maxFilesPerCapsa").GetInt32(), limits.MaxFilesPerCapsa);
            Assert.Equal(fallback.GetProperty("maxTotalSize").GetInt64(), limits.MaxTotalSize);
            Assert.Equal(fallback.GetProperty("maxRequestSize").GetInt64(), limits.MaxRequestSize);
            Assert.Equal(fallback.GetProperty("maxRequestFieldBytes").GetInt64(), limits.MaxRequestFieldBytes);
            Assert.Equal(fallback.GetProperty("maxFilesPerRequest").GetInt32(), limits.MaxFilesPerRequest);
            Assert.Equal(fallback.GetProperty("maxCapsasPerRequest").GetInt32(), limits.MaxCapsasPerRequest);
            Assert.Equal(fallback.GetProperty("maxExpirationDays").GetDouble(), limits.MaxExpirationDays);
            Assert.Equal(fallback.GetProperty("fromDefaults").GetBoolean(), limits.FromDefaults);
        }

        /// <summary>The fixture holds exactly the groups the tests know, so none goes unexercised unnoticed.</summary>
        [Fact]
        public void HoldsExactlyTheGroupsThatTestsExercise()
        {
            using var vectors = ParityVectors.Load();
            var groups = vectors.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n, System.StringComparer.Ordinal).ToArray();
            var expected = GroupConsumers.Keys.OrderBy(n => n, System.StringComparer.Ordinal).ToArray();
            Assert.Equal(expected, groups);
        }
    }
}
