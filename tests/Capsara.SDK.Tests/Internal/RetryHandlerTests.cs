using System;
using System.IO;
using System.Net;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// Tests for RetryHandler HTTP retry logic with exponential backoff.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public class RetryHandlerTests
    {
        #region Successful Request Tests

        [Fact]
        public async Task SendAsync_SuccessfulRequest_ReturnsResponse()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.OK, "{\"data\": \"test\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3 });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(1);
        }

        [Fact]
        public async Task SendAsync_NonRetryableError_DoesNotRetry()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.BadRequest, "{\"error\": \"bad request\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3 });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
            mockHandler.RequestCount.Should().Be(1); // No retries
        }

        #endregion

        #region Retry on 503 Tests

        [Fact]
        public async Task SendAsync_503ThenSuccess_Retries()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK, "{\"data\": \"test\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_503Multiple_RetriesUntilSuccess()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK, "{\"data\": \"test\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(3);
        }

        [Fact]
        public async Task SendAsync_503ExceedsMaxRetries_Returns503()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            mockHandler.RequestCount.Should().Be(4); // 1 initial + 3 retries
        }

        #endregion

        #region Retry on 429 Tests

        [Fact]
        public async Task SendAsync_429ThenSuccess_Retries()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(req =>
            {
                var resp = new HttpResponseMessage((HttpStatusCode)429);
                resp.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMilliseconds(10));
                resp.Content = new StringContent("", System.Text.Encoding.UTF8, "application/json");
                return resp;
            });
            mockHandler.AddResponse(HttpStatusCode.OK, "{\"data\": \"test\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_429WithRetryAfterHeader_UsesServerDelay()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(req =>
            {
                var response = new HttpResponseMessage((HttpStatusCode)429);
                response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(1));
                // Must set Content to avoid null reference in RetryHandler.GetServerSuggestedDelayAsync
                response.Content = new StringContent("", System.Text.Encoding.UTF8, "application/json");
                return response;
            });
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromSeconds(5)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
            sleeps.Delays.Should().Equal(TimeSpan.FromSeconds(1));
        }

        #endregion

        #region Network Error Tests

        [Fact]
        public async Task SendAsync_NetworkErrorThenSuccess_Retries()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.OK, "{\"data\": \"test\"}");

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_NetworkErrorExceedsRetries_Throws()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddException(ConnectionReset());

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100)
            });
            var client = new HttpClient(retryHandler);

            // Act & Assert
            await Assert.ThrowsAsync<HttpRequestException>(
                () => client.GetAsync("https://api.test.com/test"));

            mockHandler.RequestCount.Should().Be(4); // 1 initial + 3 retries
        }

        #endregion

        #region Exponential Backoff Tests

        [Fact]
        public async Task SendAsync_UsesExponentialBackoff()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(100),
                MaxDelay = TimeSpan.FromSeconds(10)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            // First retry: 100ms plus up to 30% jitter, second retry: 200ms plus up to 30% jitter
            sleeps.Delays.Should().HaveCount(2);
            sleeps.Delays[0].TotalMilliseconds.Should().BeInRange(100, 130);
            sleeps.Delays[1].TotalMilliseconds.Should().BeInRange(200, 260);
        }

        #endregion

        #region Max Delay Tests

        [Fact]
        public async Task SendAsync_RespectsMaxDelay()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 5,
                BaseDelay = TimeSpan.FromSeconds(10), // Very long base delay
                MaxDelay = TimeSpan.FromMilliseconds(50) // But capped at 50ms
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            sleeps.Delays.Should().Equal(TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(50));
        }

        #endregion

        #region Cancellation Tests

        [Fact]
        public async Task SendAsync_CancellationRequested_ThrowsOperationCanceled()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);

            using var cts = new CancellationTokenSource();
            // The caller cancels at the moment the handler starts to wait between attempts
            var sleeps = new RecordedSleeps { OnSleep = _ => cts.Cancel() };
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromSeconds(10)
            });
            var client = new HttpClient(retryHandler);

            // Act & Assert
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => client.GetAsync("https://api.test.com/test", cts.Token));
            sleeps.Delays.Should().HaveCount(1);
            mockHandler.RequestCount.Should().Be(1);
        }

        #endregion

        #region Non-Retryable Status Codes Tests

        [Theory]
        [InlineData(HttpStatusCode.BadRequest)]
        [InlineData(HttpStatusCode.Unauthorized)]
        [InlineData(HttpStatusCode.Forbidden)]
        [InlineData(HttpStatusCode.NotFound)]
        [InlineData(HttpStatusCode.InternalServerError)]
        public async Task SendAsync_NonRetryableStatusCode_DoesNotRetry(HttpStatusCode statusCode)
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(statusCode);

            var retryHandler = new RetryHandler(mockHandler, new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3 });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(statusCode);
            mockHandler.RequestCount.Should().Be(1);
        }

        #endregion

        #region Server Suggested Delay Tests

        [Fact]
        public async Task SendAsync_ServerSuggestedRetryAfter_UsesServerDelay()
        {
            // Arrange
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable,
                "{\"error\": {\"retryAfter\": 1}}"); // 1 second delay
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromSeconds(5)
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            sleeps.Delays.Should().Equal(TimeSpan.FromSeconds(1));
        }

        [Fact]
        public async Task SendAsync_ServerSuggestedDelayExceedsMax_IsCappedAtMaxDelay()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable,
                "{\"error\": {\"retryAfter\": 1}}"); // 1 second delay from server
            mockHandler.AddResponse(HttpStatusCode.OK);

            var sleeps = new RecordedSleeps();
            var retryHandler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = sleeps.Sleeper,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(10),
                MaxDelay = TimeSpan.FromMilliseconds(100) // maxDelay is 100ms but server says 1s
            });
            var client = new HttpClient(retryHandler);

            // Act
            var response = await client.GetAsync("https://api.test.com/test");

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
            sleeps.Delays.Should().Equal(TimeSpan.FromMilliseconds(100));
        }

        #endregion

        #region Retry Policy Tests

        private static HttpRequestException ConnectionReset() =>
            new HttpRequestException("Connection reset", new IOException("forcibly closed", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)));

        public static TheoryData<Exception, bool> NetworkErrors => new()
        {
            { ConnectionReset(), true },
            { new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused)), true },
            { new HttpRequestException("dns", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.HostNotFound)), true },
            { new HttpRequestException("unreachable", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.NetworkUnreachable)), true },
            { new HttpRequestException("ended", new IOException("The response ended prematurely.")), true },
            { new IOException("reset", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)), true },
            { new HttpRequestException("tls", new System.Security.Authentication.AuthenticationException("bad certificate")), false },
            { new HttpRequestException("tls io", new IOException("handshake", new System.Security.Authentication.AuthenticationException("bad certificate"))), false },
            { new HttpRequestException("access denied", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.AccessDenied)), false },
            { new HttpRequestException("bare"), false },
            { new InvalidOperationException("other"), false }
        };

        [Theory]
        [MemberData(nameof(NetworkErrors))]
        public void IsRetryableNetworkError_FollowsAllowList(Exception error, bool expected)
        {
            RetryHandler.IsRetryableNetworkError(error).Should().Be(expected);
        }

        [Fact]
        public async Task SendAsync_TlsFailure_IsNotRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(new HttpRequestException("tls", new System.Security.Authentication.AuthenticationException("bad certificate")));
            mockHandler.AddResponse(HttpStatusCode.OK);
            var client = new HttpClient(FastRetry(mockHandler));

            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("https://api.test.com/test"));
            mockHandler.RequestCount.Should().Be(1);
        }

        [Fact]
        public async Task DelayForResponse_HintAboveMaxDelay_IsCappedAtMaxDelay()
        {
            using var response = WithHint("{\"error\":{\"retryAfter\":10}}");

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxDelay = TimeSpan.FromSeconds(5) });

            delay.Should().Be(TimeSpan.FromSeconds(5));
        }

        [Fact]
        public async Task DelayForResponse_FractionalHeaderSeconds_IsHonoured()
        {
            using var response = WithHint(string.Empty);
            response.Headers.TryAddWithoutValidation("Retry-After", "1.5");

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, RetryConfig.Default);

            delay.Should().Be(TimeSpan.FromMilliseconds(1500));
        }

        [Theory]
        [InlineData("2", 2000.0)]
        [InlineData("0.25", 250.0)]
        [InlineData(" 1.125 ", 1125.0)]
        [InlineData("0", 0.0)]
        public void ParseRetryAfterHeader_Seconds_UsedExactly(string header, double expectedMs)
        {
            RetryHandler.ParseRetryAfterHeader(header).Should().Be(TimeSpan.FromMilliseconds(expectedMs));
        }

        [Fact]
        public void ParseRetryAfterHeader_PastHttpDate_IsZero()
        {
            RetryHandler.ParseRetryAfterHeader("Wed, 21 Oct 2015 07:28:00 GMT").Should().Be(TimeSpan.Zero);
        }

        [Theory]
        [InlineData("-1")]
        [InlineData("soon")]
        [InlineData("1.")]
        public void ParseRetryAfterHeader_Invalid_IsNull(string header)
        {
            RetryHandler.ParseRetryAfterHeader(header).Should().BeNull();
        }

        [Fact]
        public async Task SendAsync_FractionalRetryAfterHeader_AsksForThatLongAWait()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(_ =>
            {
                var resp = new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent(string.Empty) };
                resp.Headers.TryAddWithoutValidation("Retry-After", "0.6");
                return resp;
            });
            mockHandler.AddResponse(HttpStatusCode.OK);
            var sleeps = new RecordedSleeps();
            var client = new HttpClient(new RetryHandler(mockHandler, new RetryConfig { Sleeper = sleeps.Sleeper, BaseDelay = TimeSpan.FromMilliseconds(1) }));

            var response = await client.GetAsync("https://api.test.com/test");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            sleeps.Delays.Should().Equal(TimeSpan.FromMilliseconds(600));
        }

        private static RetryHandler FastRetry(HttpMessageHandler inner, TimeSpan? attemptTimeout = null) =>
            new RetryHandler(inner, new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3, BaseDelay = TimeSpan.FromMilliseconds(1), MaxDelay = TimeSpan.FromMilliseconds(20) }, attemptTimeout);

        [Fact]
        public async Task SendAsync_429WithoutHint_IsRetriedWithBackoff()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse((HttpStatusCode)429, "{\"error\":{\"code\":\"RATE_LIMITED\",\"message\":\"Slow down\"}}");
            mockHandler.AddResponse(HttpStatusCode.OK);
            var client = new HttpClient(FastRetry(mockHandler));

            var response = await client.GetAsync("https://api.test.com/test");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_429Always_StopsAfterThreeRetries()
        {
            var mockHandler = new MockRetryHandler();
            for (int i = 0; i < 5; i++) mockHandler.AddResponse((HttpStatusCode)429);
            var client = new HttpClient(FastRetry(mockHandler));

            var response = await client.GetAsync("https://api.test.com/test");

            response.StatusCode.Should().Be((HttpStatusCode)429);
            mockHandler.RequestCount.Should().Be(4);
        }

        [Fact]
        public async Task SendAsync_PostConnectionDropped_IsRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.Created, "{}");
            var client = new HttpClient(FastRetry(mockHandler));

            var response = await client.PostAsync("https://api.test.com/api/capsas", new StringContent("{}"));

            response.StatusCode.Should().Be(HttpStatusCode.Created);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_OtherException_IsNotRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(new InvalidOperationException("bad state"));
            mockHandler.AddResponse(HttpStatusCode.OK);
            var client = new HttpClient(FastRetry(mockHandler));

            await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetAsync("https://api.test.com/test"));
            mockHandler.RequestCount.Should().Be(1);
        }

        [Fact]
        public async Task SendAsync_CallerCancelsDuringAttempt_IsNotRetried()
        {
            using var cts = new CancellationTokenSource();
            var attempts = 0;
            var stub = new StubHttpHandler(async _ =>
            {
                attempts++;
                cts.Cancel();
                cts.Token.ThrowIfCancellationRequested();
                return await Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)).ConfigureAwait(false);
            });
            var client = new HttpClient(FastRetry(stub, TimeSpan.FromSeconds(5)));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAsync("https://api.test.com/test", cts.Token));
            attempts.Should().Be(1);
        }

        private static HttpResponseMessage WithHint(string body, System.Net.Http.Headers.RetryConditionHeaderValue? header = null)
        {
            var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            };
            response.Headers.RetryAfter = header;
            return response;
        }

        [Fact]
        public async Task DelayForResponse_BodyHintOver30s_IsCappedAt30s()
        {
            using var response = WithHint("{\"error\":{\"retryAfter\":120}}");

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, RetryConfig.Default);

            delay.Should().Be(TimeSpan.FromSeconds(30));
        }

        [Fact]
        public async Task DelayForResponse_HeaderHintOver30s_IsCappedAt30s()
        {
            using var response = WithHint(string.Empty, new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(90)));

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, RetryConfig.Default);

            delay.Should().Be(TimeSpan.FromSeconds(30));
        }

        [Fact]
        public async Task DelayForResponse_BodyHintWinsOverHeader()
        {
            using var response = WithHint("{\"error\":{\"retryAfter\":2}}", new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(9)));

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, RetryConfig.Default);

            delay.Should().Be(TimeSpan.FromSeconds(2));
        }

        [Fact]
        public async Task DelayForResponse_HeaderDate_UsesTimeUntilDate()
        {
            using var response = WithHint(string.Empty, new System.Net.Http.Headers.RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddSeconds(10)));

            var delay = await RetryHandler.DelayForResponseAsync(response, 0, RetryConfig.Default);

            delay.Should().BeGreaterThan(TimeSpan.FromSeconds(7)).And.BeLessOrEqualTo(TimeSpan.FromSeconds(10));
        }

        [Theory]
        [InlineData(0, 1000, 1300)]
        [InlineData(1, 2000, 2600)]
        [InlineData(2, 4000, 5200)]
        public async Task DelayForResponse_NoHint_UsesExponentialBackoffWithJitter(int retryIndex, double minMs, double maxMs)
        {
            using var response = WithHint("{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\"}}");

            var delay = await RetryHandler.DelayForResponseAsync(response, retryIndex, RetryConfig.Default);

            delay.TotalMilliseconds.Should().BeInRange(minMs, maxMs);
        }

        #endregion

        #region Retry Messages

        private static RetryHandler LoggingRetry(HttpMessageHandler inner, System.Collections.Generic.List<string> messages, bool enableLogging = true, TimeSpan? attemptTimeout = null) =>
            new RetryHandler(inner, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(1),
                MaxDelay = TimeSpan.FromMilliseconds(20),
                EnableLogging = enableLogging,
                Logger = messages.Add
            }, attemptTimeout);

        [Fact]
        public void RetryMessage_IsWordForWordTheSharedFormat()
        {
            RetryHandler.RetryMessage(2, 3, "timeout", TimeSpan.FromMilliseconds(250))
                .Should().Be("[Capsara SDK] Retry 2/3 for timeout - waiting 250ms");
        }

        [Fact]
        public async Task SendAsync_RetriedStatus_LogsTheStatus()
        {
            var messages = new System.Collections.Generic.List<string>();
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse((HttpStatusCode)429);
            mockHandler.AddResponse(HttpStatusCode.OK);

            await new HttpClient(LoggingRetry(mockHandler, messages)).GetAsync("https://api.test.com/test");

            messages.Should().HaveCount(2);
            messages[0].Should().MatchRegex(@"^\[Capsara SDK\] Retry 1/3 for 503 - waiting \d+ms$");
            messages[1].Should().MatchRegex(@"^\[Capsara SDK\] Retry 2/3 for 429 - waiting \d+ms$");
        }

        [Fact]
        public async Task SendAsync_DroppedConnection_LogsNetworkError()
        {
            var messages = new System.Collections.Generic.List<string>();
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.OK);

            await new HttpClient(LoggingRetry(mockHandler, messages)).GetAsync("https://api.test.com/test");

            messages.Should().ContainSingle().Which.Should().MatchRegex(@"^\[Capsara SDK\] Retry 1/3 for network error - waiting \d+ms$");
        }

        [Fact]
        public async Task SendAsync_LoggingDisabled_LogsNothing()
        {
            var messages = new System.Collections.Generic.List<string>();
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK);

            await new HttpClient(LoggingRetry(mockHandler, messages, enableLogging: false)).GetAsync("https://api.test.com/test");

            messages.Should().BeEmpty();
        }

        [Fact]
        public async Task SendAsync_ThrowingLogger_DoesNotBreakTheRequest()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(HttpStatusCode.ServiceUnavailable);
            mockHandler.AddResponse(HttpStatusCode.OK);
            var handler = new RetryHandler(mockHandler, new RetryConfig
            {
                Sleeper = RecordedSleeps.NoWait,
                BaseDelay = TimeSpan.FromMilliseconds(1),
                EnableLogging = true,
                Logger = _ => throw new InvalidOperationException("boom")
            });

            var response = await new HttpClient(handler).GetAsync("https://api.test.com/test");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
        }

        #endregion

        #region Default Config Tests

        [Fact]
        public void RetryConfig_Default_HasExpectedValues()
        {
            // Act
            var config = RetryConfig.Default;

            // Assert
            config.MaxRetries.Should().BeGreaterThan(0);
            config.BaseDelay.TotalMilliseconds.Should().BeGreaterThan(0);
            config.MaxDelay.TotalMilliseconds.Should().BeGreaterThan(config.BaseDelay.TotalMilliseconds);
        }

        #endregion
    }
}
