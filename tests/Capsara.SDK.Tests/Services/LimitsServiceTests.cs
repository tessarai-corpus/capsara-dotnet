using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for LimitsService usage limits retrieval.
    /// </summary>
    public class LimitsServiceTests : IDisposable
    {
        private readonly MockHttpMessageHandler _mockHttp;
        private readonly HttpClient _httpClient;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public LimitsServiceTests()
        {
            _mockHttp = new MockHttpMessageHandler();
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        #region GetLimits Tests

        [Fact]
        public async Task GetLimitsAsync_ReturnsLimitsFromServer()
        {
            // Arrange
            var expectedLimits = new SystemLimits
            {
                MaxFileSize = 500 * 1024 * 1024, // 500 MB
                MaxFilesPerCapsa = 50,
                MaxTotalSize = 5L * 1024 * 1024 * 1024 // 5 GB
            };

            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Respond("application/json", JsonSerializer.Serialize(expectedLimits, JsonOptions));

            var service = CreateLimitsService();

            // Act
            var result = await service.GetLimitsAsync();

            // Assert
            result.Should().NotBeNull();
            result.MaxFileSize.Should().Be(500 * 1024 * 1024);
            result.MaxFilesPerCapsa.Should().Be(50);
            result.MaxTotalSize.Should().Be(5L * 1024 * 1024 * 1024);
        }

        [Fact]
        public async Task GetLimitsAsync_ServerError_ReturnsDefaultLimits()
        {
            // Arrange
            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Respond(HttpStatusCode.InternalServerError);

            var service = CreateLimitsService();

            // Act
            var result = await service.GetLimitsAsync();

            // Assert
            result.Should().NotBeNull();
            result.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
            result.MaxFilesPerCapsa.Should().Be(SystemLimits.Default.MaxFilesPerCapsa);
            result.MaxTotalSize.Should().Be(SystemLimits.Default.MaxTotalSize);
        }

        [Fact]
        public async Task GetLimitsAsync_NetworkError_ReturnsDefaultLimits()
        {
            // Arrange
            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateLimitsService();

            // Act
            var result = await service.GetLimitsAsync();

            // Assert
            result.Should().NotBeNull();
            result.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
        }

        [Fact]
        public async Task GetLimitsAsync_NotFoundEndpoint_ReturnsDefaultLimits()
        {
            // Arrange
            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Respond(HttpStatusCode.NotFound);

            var service = CreateLimitsService();

            // Act
            var result = await service.GetLimitsAsync();

            // Assert
            result.Should().NotBeNull();
            result.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
        }

        #endregion

        #region Caching Tests

        [Fact]
        public async Task GetLimitsAsync_CachesResult()
        {
            // Arrange
            var expectedLimits = new SystemLimits
            {
                MaxFileSize = 100 * 1024 * 1024,
                MaxFilesPerCapsa = 25,
                MaxTotalSize = 1L * 1024 * 1024 * 1024
            };

            int requestCount = 0;
            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Respond(_ =>
                {
                    requestCount++;
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(
                            JsonSerializer.Serialize(expectedLimits, JsonOptions),
                            System.Text.Encoding.UTF8,
                            "application/json")
                    };
                });

            var service = CreateLimitsService();

            // Act
            var result1 = await service.GetLimitsAsync();
            var result2 = await service.GetLimitsAsync();
            var result3 = await service.GetLimitsAsync();

            // Assert
            requestCount.Should().Be(1); // Only one request should be made
            result1.MaxFileSize.Should().Be(result2.MaxFileSize);
            result2.MaxFileSize.Should().Be(result3.MaxFileSize);
        }

        [Fact]
        public async Task ClearCache_ForcesNewRequest()
        {
            // Arrange
            var limits1 = new SystemLimits { MaxFileSize = 100 * 1024 * 1024 };
            var limits2 = new SystemLimits { MaxFileSize = 200 * 1024 * 1024 };

            int requestCount = 0;
            _mockHttp.When(HttpMethod.Get, "*/api/limits")
                .Respond(_ =>
                {
                    requestCount++;
                    var limits = requestCount == 1 ? limits1 : limits2;
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(
                            JsonSerializer.Serialize(limits, JsonOptions),
                            System.Text.Encoding.UTF8,
                            "application/json")
                    };
                });

            var service = CreateLimitsService();

            // Act
            var result1 = await service.GetLimitsAsync();
            service.ClearCache();
            var result2 = await service.GetLimitsAsync();

            // Assert
            requestCount.Should().Be(2);
            result1.MaxFileSize.Should().Be(100 * 1024 * 1024);
            result2.MaxFileSize.Should().Be(200 * 1024 * 1024);
        }

        [Fact]
        public void ClearCache_DoesNotThrow()
        {
            // Arrange
            var service = CreateLimitsService();

            // Act & Assert
            service.Invoking(s => s.ClearCache())
                .Should().NotThrow();
        }

        #endregion

        #region Default Limits Tests

        [Fact]
        public void SystemLimits_Default_HasExpectedValues()
        {
            // Act
            var defaults = SystemLimits.Default;

            // Assert: these match the server defaults, used when /api/limits is unreachable.
            defaults.MaxFileSize.Should().Be(50L * 1024 * 1024); // 50 MB
            defaults.MaxFilesPerCapsa.Should().Be(500);
            defaults.MaxTotalSize.Should().Be(1024L * 1024 * 1024); // 1 GB per capsa
            defaults.MaxRequestSize.Should().Be(2L * 1024 * 1024 * 1024); // 2 GiB per request, the server's default
            defaults.MaxRequestFieldBytes.Should().Be(64L * 1024 * 1024);
            defaults.MaxFilesPerRequest.Should().Be(500);
            defaults.MaxCapsasPerRequest.Should().Be(500);
        }

        [Fact]
        public void SystemLimits_Default_RequestLimitHoldsTheLargestCapsa()
        {
            var defaults = SystemLimits.Default;

            // The built-in request limit is the server's default, which holds the largest capsa the builder allows
            defaults.MaxRequestSize.Should().BeGreaterOrEqualTo(defaults.MaxTotalSize);
        }

        #endregion

        [Fact]
        public async Task GetLimitsAsync_FallbackIsCachedForSixtySeconds_ThenFetchedAgain()
        {
            var calls = 0;
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            _mockHttp.When(HttpMethod.Get, "*/api/limits").Respond(_ =>
            {
                calls++;
                return calls == 1
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("{\"maxFileSize\":1234,\"maxFilesPerCapsa\":7,\"maxTotalSize\":5678,\"maxRequestSize\":9999}")
                    };
            });

            var service = new LimitsService(_httpClient, () => now);

            var first = await service.GetLimitsAsync();
            now = now.AddSeconds(59);
            var withinFallbackWindow = await service.GetLimitsAsync();
            calls.Should().Be(1, "the fallback is cached for 60 seconds");

            now = now.AddSeconds(2);
            var afterFallbackWindow = await service.GetLimitsAsync();
            now = now.AddDays(6);
            var cachedSuccess = await service.GetLimitsAsync();

            first.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
            withinFallbackWindow.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
            afterFallbackWindow.MaxFileSize.Should().Be(1234);
            cachedSuccess.MaxFilesPerCapsa.Should().Be(7);
            calls.Should().Be(2, "a fetched result is cached for 7 days");
        }

        [Fact]
        public async Task GetLimitsAsync_NetworkFailure_ReturnsFallbackAndDoesNotRetryWithinWindow()
        {
            var calls = 0;
            _mockHttp.When(HttpMethod.Get, "*/api/limits").Respond(_ =>
            {
                calls++;
                throw new HttpRequestException("refused");
            });
            var service = new LimitsService(_httpClient, () => new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

            for (int i = 0; i < 10; i++)
            {
                (await service.GetLimitsAsync()).MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
            }

            calls.Should().Be(1);
        }

        [Fact]
        public async Task GetLimitsAsync_SuccessExpiresAfterSevenDays()
        {
            var calls = 0;
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            _mockHttp.When(HttpMethod.Get, "*/api/limits").Respond(_ =>
            {
                calls++;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"maxFileSize\":1}") };
            });
            var service = new LimitsService(_httpClient, () => now);

            await service.GetLimitsAsync();
            now = now.AddDays(7).AddSeconds(1);
            await service.GetLimitsAsync();

            calls.Should().Be(2);
        }

        [Fact]
        public async Task GetLimitsAsync_Cancelled_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/limits").Respond("application/json", "{}");
            using var cts = new System.Threading.CancellationTokenSource();
            cts.Cancel();

            Func<Task> act = () => CreateLimitsService().GetLimitsAsync(cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }

        #region Per-field parsing

        private async Task<SystemLimits> LimitsFromBodyAsync(string body)
        {
            _mockHttp.When(HttpMethod.Get, "*/api/limits").Respond("application/json", body);
            return await CreateLimitsService().GetLimitsAsync();
        }

        [Fact]
        public async Task Parse_AllFieldsValid_AreUsed()
        {
            var limits = await LimitsFromBodyAsync("{\"maxFileSize\":1000,\"maxFilesPerCapsa\":7,\"maxTotalSize\":2000,\"maxRequestSize\":3000,\"maxRequestFieldBytes\":4000,\"maxExpirationDays\":30,\"maxFilesPerRequest\":5000}");

            limits.MaxFileSize.Should().Be(1000);
            limits.MaxFilesPerCapsa.Should().Be(7);
            limits.MaxTotalSize.Should().Be(2000);
            limits.MaxRequestSize.Should().Be(3000);
            limits.MaxRequestFieldBytes.Should().Be(4000);
            limits.MaxExpirationDays.Should().Be(30);
            limits.MaxFilesPerRequest.Should().Be(5000);
        }

        [Theory]
        [InlineData("\"1000\"")]
        [InlineData("null")]
        [InlineData("0")]
        [InlineData("-5")]
        [InlineData("true")]
        [InlineData("{}")]
        [InlineData("[1]")]
        [InlineData("1e400")]
        public async Task Parse_OneBadField_FallsBackForThatFieldOnly(string bad)
        {
            var limits = await LimitsFromBodyAsync("{\"maxFileSize\":" + bad + ",\"maxFilesPerCapsa\":" + bad + ",\"maxTotalSize\":2000,\"maxRequestSize\":" + bad + ",\"maxRequestFieldBytes\":4000,\"maxExpirationDays\":" + bad + ",\"maxFilesPerRequest\":" + bad + "}");
            var fallback = SystemLimits.Default;

            limits.MaxFileSize.Should().Be(fallback.MaxFileSize);
            limits.MaxFilesPerCapsa.Should().Be(fallback.MaxFilesPerCapsa);
            limits.MaxRequestSize.Should().Be(2147483648L);
            limits.MaxExpirationDays.Should().Be(3650);
            limits.MaxFilesPerRequest.Should().Be(500);
            limits.MaxTotalSize.Should().Be(2000);
            limits.MaxRequestFieldBytes.Should().Be(4000);
        }

        [Fact]
        public async Task Parse_MissingFields_TakeTheirFallbacks()
        {
            var limits = await LimitsFromBodyAsync("{\"maxTotalSize\":2000}");

            limits.MaxTotalSize.Should().Be(2000);
            limits.MaxFileSize.Should().Be(50L * 1024 * 1024);
            limits.MaxFilesPerCapsa.Should().Be(500);
            limits.MaxRequestSize.Should().Be(2147483648L);
            limits.MaxRequestFieldBytes.Should().Be(67108864L);
            limits.MaxFilesPerRequest.Should().Be(500);
            limits.MaxExpirationDays.Should().Be(3650);
        }

        [Fact]
        public async Task Parse_FractionalValues_KeepTheSameOutcomesAsTheSentNumber()
        {
            var limits = await LimitsFromBodyAsync("{\"maxFileSize\":1000.7,\"maxFilesPerCapsa\":2.5,\"maxTotalSize\":0.5,\"maxRequestSize\":3000.9,\"maxRequestFieldBytes\":4000.2,\"maxExpirationDays\":1.5}");

            limits.MaxFileSize.Should().Be(1000, "a whole-byte size exceeds 1000.7 exactly when it exceeds 1000");
            limits.MaxFilesPerCapsa.Should().Be(3, "a count reaches 2.5 exactly when it reaches 3");
            limits.MaxTotalSize.Should().Be(0, "every non-empty capsa exceeds 0.5");
            limits.MaxRequestSize.Should().Be(3000);
            limits.MaxRequestFieldBytes.Should().Be(4000);
            limits.MaxExpirationDays.Should().Be(1.5);
        }

        [Theory]
        [InlineData("0.5")]
        [InlineData("0.001")]
        [InlineData("1")]
        [InlineData("1.9")]
        public async Task Parse_RequestLimitsBelowTwo_FloorToAtLeastOne(string value)
        {
            var limits = await LimitsFromBodyAsync("{\"maxRequestSize\":" + value + ",\"maxRequestFieldBytes\":" + value + "}");

            limits.MaxRequestSize.Should().Be(1);
            limits.MaxRequestFieldBytes.Should().Be(1);
        }

        [Fact]
        public async Task Parse_HugeValues_ClampWithoutResettingOtherFields()
        {
            var limits = await LimitsFromBodyAsync("{\"maxFileSize\":1e30,\"maxFilesPerCapsa\":99999999999,\"maxTotalSize\":2000,\"maxRequestSize\":9223372036854775808,\"maxRequestFieldBytes\":4000,\"maxExpirationDays\":1e300}");

            limits.MaxFileSize.Should().Be(long.MaxValue);
            limits.MaxFilesPerCapsa.Should().Be(int.MaxValue);
            limits.MaxTotalSize.Should().Be(2000);
            limits.MaxRequestSize.Should().Be(long.MaxValue);
            limits.MaxRequestFieldBytes.Should().Be(4000);
            limits.MaxExpirationDays.Should().Be(1e300);
        }

        [Theory]
        [InlineData("[1,2]")]
        [InlineData("\"limits\"")]
        [InlineData("null")]
        [InlineData("not json")]
        public async Task Parse_NonObjectBody_UsesDefaults(string body)
        {
            var limits = await LimitsFromBodyAsync(body);

            limits.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
            limits.MaxExpirationDays.Should().Be(3650);
        }

        [Fact]
        public async Task Parse_SharedVectors_MatchExpected()
        {
            using var vectors = ParityVectors.Load();
            foreach (var c in vectors.RootElement.GetProperty("limits").GetProperty("cases").EnumerateArray())
            {
                var name = c.GetProperty("name").GetString();
                var e = c.GetProperty("expected");
                _mockHttp.Clear();
                var limits = await LimitsFromBodyAsync(c.GetProperty("body").GetRawText());

                limits.MaxFileSize.Should().Be(e.GetProperty("maxFileSize").GetInt64(), name);
                limits.MaxFilesPerCapsa.Should().Be(e.GetProperty("maxFilesPerCapsa").GetInt32(), name);
                limits.MaxTotalSize.Should().Be(e.GetProperty("maxTotalSize").GetInt64(), name);
                limits.MaxRequestSize.Should().Be(e.GetProperty("maxRequestSize").GetInt64(), name);
                limits.MaxRequestFieldBytes.Should().Be(e.GetProperty("maxRequestFieldBytes").GetInt64(), name);
                limits.MaxFilesPerRequest.Should().Be(e.GetProperty("maxFilesPerRequest").GetInt32(), name);
                limits.MaxCapsasPerRequest.Should().Be(e.GetProperty("maxCapsasPerRequest").GetInt32(), name);
                limits.MaxExpirationDays.Should().Be(e.GetProperty("maxExpirationDays").GetDouble(), name);
                limits.FromDefaults.Should().Be(e.GetProperty("fromDefaults").GetBoolean(), name);
            }
        }

        [Fact]
        public async Task FromDefaults_IsFalseOnlyWhenEveryFieldCameFromTheServer()
        {
            var all = "{\"maxFileSize\":1000,\"maxFilesPerCapsa\":5,\"maxTotalSize\":5000,\"maxRequestSize\":10000,\"maxRequestFieldBytes\":2000,\"maxFilesPerRequest\":7,\"maxCapsasPerRequest\":9,\"maxExpirationDays\":90}";
            (await LimitsFromBodyAsync(all)).FromDefaults.Should().BeFalse();

            foreach (var field in new[] { "maxFileSize", "maxFilesPerCapsa", "maxTotalSize", "maxRequestSize", "maxRequestFieldBytes", "maxFilesPerRequest", "maxCapsasPerRequest", "maxExpirationDays" })
            {
                _mockHttp.Clear();
                var without = System.Text.Json.Nodes.JsonNode.Parse(all)!.AsObject();
                without.Remove(field);
                var limits = await LimitsFromBodyAsync(without.ToJsonString());

                limits.FromDefaults.Should().BeTrue(field);
            }
        }

        [Fact]
        public async Task FromDefaults_IsTrueWhenAFieldIsNotAPositiveNumber()
        {
            var limits = await LimitsFromBodyAsync("{\"maxFileSize\":-1,\"maxFilesPerCapsa\":5,\"maxTotalSize\":5000,\"maxRequestSize\":10000,\"maxRequestFieldBytes\":2000,\"maxFilesPerRequest\":7,\"maxExpirationDays\":90}");

            limits.FromDefaults.Should().BeTrue();
            limits.MaxFileSize.Should().Be(SystemLimits.Default.MaxFileSize);
        }

        [Fact]
        public void FromDefaults_IsTrueForTheBuiltInDefault_AndEveryCopyOfIt()
        {
            SystemLimits.Default.FromDefaults.Should().BeTrue();
            var copy = SystemLimits.Default;
            copy.MaxFileSize = 1;
            SystemLimits.Default.MaxFileSize.Should().NotBe(1);
            SystemLimits.Default.FromDefaults.Should().BeTrue();
        }

        [Fact]
        public async Task FromDefaults_IsTrueWhenTheBodyCannotBeRead()
        {
            (await LimitsFromBodyAsync("[1]")).FromDefaults.Should().BeTrue();
            _mockHttp.Clear();
            (await LimitsFromBodyAsync("not json")).FromDefaults.Should().BeTrue();
        }

        #endregion

        private LimitsService CreateLimitsService()
        {
            return new LimitsService(_httpClient);
        }
    }
}
