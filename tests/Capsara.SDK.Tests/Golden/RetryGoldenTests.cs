using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for retry handler: configuration, backoff calculation, and retry behavior.
    /// </summary>
    public class RetryGoldenTests
    {
        #region Configuration Tests

        [Fact]
        public void RetryConfig_Default_HasCorrectValues()
        {
            // Act
            var config = RetryConfig.Default;

            // Assert
            config.MaxRetries.Should().Be(3);
            config.BaseDelay.Should().Be(TimeSpan.FromSeconds(1));
            config.MaxDelay.Should().Be(TimeSpan.FromSeconds(30));
            config.EnableLogging.Should().BeFalse();
            config.Logger.Should().BeNull();
        }

        [Fact]
        public void RetryConfig_WithNoRetries_HasZeroRetries()
        {
            // Act
            var config = new RetryConfig { MaxRetries = 0 };

            // Assert
            config.MaxRetries.Should().Be(0);
        }

        [Fact]
        public void RetryConfig_CustomValues_AreRespected()
        {
            // Arrange & Act
            var config = new RetryConfig
            {
                MaxRetries = 5,
                BaseDelay = TimeSpan.FromMilliseconds(500),
                MaxDelay = TimeSpan.FromSeconds(60),
                EnableLogging = true,
                Logger = msg => { }
            };

            // Assert
            config.MaxRetries.Should().Be(5);
            config.BaseDelay.Should().Be(TimeSpan.FromMilliseconds(500));
            config.MaxDelay.Should().Be(TimeSpan.FromSeconds(60));
            config.EnableLogging.Should().BeTrue();
            config.Logger.Should().NotBeNull();
        }

        #endregion

        #region Retry Behavior Tests

        [Fact]
        public async Task RetryHandler_NonRetryableStatus_DoesNotRetry()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.BadRequest);

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig { MaxRetries = 3 });
            using var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
            mockHandler.RequestCount.Should().Be(1, "Should not retry 400 errors");
        }

        [Fact]
        public async Task RetryHandler_503_RetriesUpToMax()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var config = new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            };

            var retryHandler = new RetryHandler(mockHandler, config);
            using var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(3);
            sleeps.Delays.Should().HaveCount(2);
            sleeps.Delays[0].TotalMilliseconds.Should().BeInRange(10, 13);
            sleeps.Delays[1].TotalMilliseconds.Should().BeInRange(20, 26);
        }

        [Fact]
        public async Task RetryHandler_429_Retries()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(req =>
            {
                var resp = new HttpResponseMessage((HttpStatusCode)429);
                resp.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(1));
                resp.Content = new System.Net.Http.StringContent("", System.Text.Encoding.UTF8, "application/json");
                return resp;
            });
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var config = new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromSeconds(5)
            };

            var retryHandler = new RetryHandler(mockHandler, config);
            using var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
            sleeps.Delays.Should().Equal(TimeSpan.FromSeconds(1));
        }

        [Fact]
        public async Task RetryHandler_MaxRetriesExhausted_ReturnsLastResponse()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable); // Beyond max retries

            var sleeps = new RecordedSleeps();
            var config = new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 2,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(50)
            };

            var retryHandler = new RetryHandler(mockHandler, config);
            using var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            mockHandler.RequestCount.Should().Be(3); // 1 initial + 2 retries
            sleeps.Delays.Should().HaveCount(2);
            sleeps.Delays[0].TotalMilliseconds.Should().BeInRange(10, 13);
            sleeps.Delays[1].TotalMilliseconds.Should().BeInRange(20, 26);
        }

        [Fact]
        public async Task RetryHandler_NoRetryConfig_DoesNotRetry()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig { MaxRetries = 0 });
            using var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            mockHandler.RequestCount.Should().Be(1);
        }

        #endregion
    }
}
