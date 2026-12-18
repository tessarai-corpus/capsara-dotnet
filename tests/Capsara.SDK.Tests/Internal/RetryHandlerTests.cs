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
        public async Task SendAsync_ServerSuggestedDelayExceedsMax_IsNotWaitedOrRetried()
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

            // Assert: a wait past the longest the settings allow ends the retries at once
            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            sleeps.Delays.Should().BeEmpty();
            mockHandler.RequestCount.Should().Be(1);
        }

        #endregion

        #region Retry Policy Tests

        private static HttpRequestException ConnectionReset() =>
            new HttpRequestException("Connection reset", new IOException("forcibly closed", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)));

        public static TheoryData<Exception, HttpMethod, bool> NetworkErrors => new()
        {
            { ConnectionReset(), HttpMethod.Get, true },
            { new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused)), HttpMethod.Get, true },
            { new HttpRequestException("dns", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.HostNotFound)), HttpMethod.Get, true },
            { new HttpRequestException("unreachable", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.NetworkUnreachable)), HttpMethod.Get, true },
            { new HttpRequestException("ended", new IOException("The response ended prematurely.")), HttpMethod.Get, true },
            { new IOException("reset", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)), HttpMethod.Get, true },
            { new HttpRequestException("tls", new System.Security.Authentication.AuthenticationException("bad certificate")), HttpMethod.Get, false },
            { new HttpRequestException("tls io", new IOException("handshake", new System.Security.Authentication.AuthenticationException("bad certificate"))), HttpMethod.Get, false },
            { new HttpRequestException("access denied", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.AccessDenied)), HttpMethod.Get, false },
            { new HttpRequestException("bare"), HttpMethod.Get, false },
            { new InvalidOperationException("other"), HttpMethod.Get, false },

            // A request that never reached the server is retried on every method
            { new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused)), HttpMethod.Post, true },
            { new HttpRequestException("dns", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.HostNotFound)), HttpMethod.Delete, true },
            { new HttpRequestException("unreachable", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.NetworkUnreachable)), HttpMethod.Post, true },

            // .NET Framework reports a broken connection as a WebException with a status
            { new HttpRequestException("closed", new System.Net.WebException("The underlying connection was closed", System.Net.WebExceptionStatus.ReceiveFailure)), HttpMethod.Get, true },
            { new HttpRequestException("closed", new System.Net.WebException("The underlying connection was closed", System.Net.WebExceptionStatus.ReceiveFailure)), HttpMethod.Post, false },
            { new HttpRequestException("closed", new System.Net.WebException("The underlying connection was closed", System.Net.WebExceptionStatus.ReceiveFailure)), HttpMethod.Delete, true },
            { new HttpRequestException("refused", new System.Net.WebException("Unable to connect", System.Net.WebExceptionStatus.ConnectFailure)), HttpMethod.Post, true },

            // One the server may have processed is retried for GET and DELETE, never for a POST
            { ConnectionReset(), HttpMethod.Post, false },
            { ConnectionReset(), HttpMethod.Delete, true },
            { new HttpRequestException("ended", new IOException("The response ended prematurely.")), HttpMethod.Post, false },
            { new HttpRequestException("ended", new IOException("The response ended prematurely.")), HttpMethod.Delete, true },
            { new IOException("reset", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)), HttpMethod.Delete, true }
        };

        [Theory]
        [MemberData(nameof(NetworkErrors))]
        public void IsRetryableNetworkError_FollowsAllowList(Exception error, HttpMethod method, bool expected)
        {
            RetryHandler.IsRetryableNetworkError(error, method).Should().Be(expected);
        }

        [Fact]
        public void IsRepeatable_GetDeleteAndTheMarkedPostsOnly()
        {
            using var get = new HttpRequestMessage(HttpMethod.Get, "https://api.test.com/api/capsas");
            using var post = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas");
            using var delete = new HttpRequestMessage(HttpMethod.Delete, "https://api.test.com/api/capsas/capsa_1");
            using var refresh = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/auth/refresh");
            using var audit = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas/capsa_1/audit");
            RequestOptions.MarkResendable(refresh);
            RequestOptions.MarkRefresh(refresh);
            RequestOptions.MarkResendable(audit);

            RetryHandler.IsRepeatable(get).Should().BeTrue();
            RetryHandler.IsRepeatable(post).Should().BeFalse();
            RetryHandler.IsRepeatable(delete).Should().BeTrue();
            RetryHandler.IsRepeatable(refresh).Should().BeTrue();
            RetryHandler.IsRepeatable(audit).Should().BeTrue();

            // Only the refresh keeps its resends within a minute of its first attempt
            RequestOptions.IsRefresh(refresh).Should().BeTrue();
            RequestOptions.IsRefresh(audit).Should().BeFalse();

            // A lost answer is retried for the refresh, as for a GET, and not for any other POST
            RetryHandler.IsRetryableNetworkError(ConnectionReset(), RetryHandler.IsRepeatable(refresh)).Should().BeTrue();
            RetryHandler.IsRetryableNetworkError(ConnectionReset(), RetryHandler.IsRepeatable(post)).Should().BeFalse();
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
        public async Task WaitHint_FractionalHeaderSeconds_IsHonoured()
        {
            using var response = WithHint(string.Empty);
            response.Headers.TryAddWithoutValidation("Retry-After", "1.5");

            (await RetryHandler.WaitHintAsync(response)).Should().Be(1.5);
        }

        [Theory]
        [InlineData("2", 2.0)]
        [InlineData("0.25", 0.25)]
        [InlineData(" 1.125 ", 1.125)]
        [InlineData("0", 0.0)]
        [InlineData("-1", 0.0)]
        [InlineData("-0.5", 0.0)]
        public void ParseRetryAfterHeader_Seconds_UsedExactly(string header, double expected)
        {
            RetryHandler.ParseRetryAfterHeader(header).Should().Be(expected);
        }

        [Theory]
        [InlineData("99999999999999999999")]
        [InlineData("999999999999999999999999999999999999999999.5")]
        public void ParseRetryAfterHeader_HugeSeconds_IsNeverNegative(string header)
        {
            RetryHandler.ParseRetryAfterHeader(header)!.Value.Should().BeGreaterThan(1e19);
        }

        [Fact]
        public void ParseRetryAfterHeader_FarFutureHttpDate_IsALongWait()
        {
            RetryHandler.ParseRetryAfterHeader("Fri, 31 Dec 9999 23:59:59 GMT")!.Value.Should().BeGreaterThan(1e10);
        }

        [Theory]
        [InlineData("99999999999999999999")]
        [InlineData("Fri, 31 Dec 9999 23:59:59 GMT")]
        [InlineData("5")]
        public async Task SendAsync_HintOverMaxDelay_IsNotRetriedAndKeepsTheWait(string header)
        {
            var sleeps = new System.Collections.Generic.List<TimeSpan>();
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(_ =>
            {
                var resp = new HttpResponseMessage((HttpStatusCode)503) { Content = new StringContent("{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"Down\",\"details\":{\"x\":1}}}") };
                resp.Headers.TryAddWithoutValidation("Retry-After", header);
                return resp;
            });
            mockHandler.AddResponse(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") });
            var config = new RetryConfig { MaxRetries = 3, MaxDelay = TimeSpan.FromSeconds(4), Sleeper = (delay, _) => { sleeps.Add(delay); return Task.CompletedTask; } };
            using var client = new HttpClient(new RetryHandler(mockHandler, config));

            using var response = await client.GetAsync("https://api.test.com/api/limits");

            ((int)response.StatusCode).Should().Be(503);
            sleeps.Should().BeEmpty();
            mockHandler.RequestCount.Should().Be(1);
            var error = Capsara.SDK.Exceptions.CapsaraException.FromHttpResponse(response, await response.Content.ReadAsStringAsync());
            error.Code.Should().Be("SERVICE_UNAVAILABLE");
            error.StatusCode.Should().Be(503);
            error.Details!.Value.GetProperty("x").GetInt32().Should().Be(1);
            error.Details!.Value.GetProperty("retryAfter").GetInt64().Should().BeGreaterThanOrEqualTo(5);
        }

        [Theory]
        [InlineData("4", 4.0)]
        [InlineData("2.5", 2.5)]
        public async Task SendAsync_HintWithinMaxDelay_IsWaitedExactly(string header, double seconds)
        {
            var sleeps = new System.Collections.Generic.List<TimeSpan>();
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(_ =>
            {
                var resp = new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent(string.Empty) };
                resp.Headers.TryAddWithoutValidation("Retry-After", header);
                return resp;
            });
            mockHandler.AddResponse(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") });
            var config = new RetryConfig { MaxRetries = 1, MaxDelay = TimeSpan.FromSeconds(4), Sleeper = (delay, _) => { sleeps.Add(delay); return Task.CompletedTask; } };
            using var client = new HttpClient(new RetryHandler(mockHandler, config));

            using var response = await client.GetAsync("https://api.test.com/api/limits");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            sleeps.Should().Equal(TimeSpan.FromSeconds(seconds));
        }

        [Fact]
        public async Task SendAsync_RetriesSpentWithAHint_TheFailureCarriesTheWaitRoundedUp()
        {
            var mockHandler = new MockRetryHandler();
            for (var i = 0; i < 2; i++)
            {
                mockHandler.AddResponse(_ => new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent("{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow down\",\"retryAfter\":1.2}}") });
            }

            var config = new RetryConfig { MaxRetries = 1, MaxDelay = TimeSpan.FromSeconds(4), Sleeper = RecordedSleeps.NoWait };
            using var client = new HttpClient(new RetryHandler(mockHandler, config));

            using var response = await client.GetAsync("https://api.test.com/api/limits");

            var error = Capsara.SDK.Exceptions.CapsaraException.FromHttpResponse(response, await response.Content.ReadAsStringAsync());
            mockHandler.RequestCount.Should().Be(2);
            error.Code.Should().Be("RATE_LIMIT_EXCEEDED");
            error.Details!.Value.GetRawText().Should().Be("{\"retryAfter\":2}");
            error.RetryAfter.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_NoHint_TheFailureHasNoWait()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddResponse(_ => new HttpResponseMessage((HttpStatusCode)503) { Content = new StringContent("{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"Down\"}}") });
            using var client = new HttpClient(new RetryHandler(mockHandler, new RetryConfig { MaxRetries = 0 }));

            using var response = await client.GetAsync("https://api.test.com/api/limits");

            var error = Capsara.SDK.Exceptions.CapsaraException.FromHttpResponse(response, await response.Content.ReadAsStringAsync());
            error.Details.Should().BeNull();
        }

        [Fact]
        public void ParseRetryAfterHeader_PastHttpDate_IsZero()
        {
            RetryHandler.ParseRetryAfterHeader("Wed, 21 Oct 2015 07:28:00 GMT").Should().Be(0);
        }

        [Theory]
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
        public async Task SendAsync_PostConnectionDropped_IsNotRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.Created, "{}");
            var client = new HttpClient(FastRetry(mockHandler));

            await Assert.ThrowsAsync<HttpRequestException>(() => client.PostAsync("https://api.test.com/api/capsas", new StringContent("{}")));
            mockHandler.RequestCount.Should().Be(1);
        }

        [Fact]
        public async Task SendAsync_PostConnectionRefused_IsRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused)));
            mockHandler.AddResponse(HttpStatusCode.Created, "{}");
            var client = new HttpClient(FastRetry(mockHandler));

            var response = await client.PostAsync("https://api.test.com/api/capsas", new StringContent("{}"));

            response.StatusCode.Should().Be(HttpStatusCode.Created);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_DeleteConnectionDropped_IsRetried()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.OK);
            var client = new HttpClient(FastRetry(mockHandler));

            var response = await client.DeleteAsync("https://api.test.com/api/capsas/c");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            mockHandler.RequestCount.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_MarkedAuditEntryConnectionDropped_IsRetriedWithTheSameKey()
        {
            var mockHandler = new MockRetryHandler();
            mockHandler.AddException(ConnectionReset());
            mockHandler.AddResponse(HttpStatusCode.Created);
            var client = new HttpClient(FastRetry(mockHandler));
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas/c/audit") { Content = new StringContent("{}") };
            request.Headers.TryAddWithoutValidation(IdempotencyKey.Header, IdempotencyKey.New());
            RequestOptions.MarkResendable(request);

            var response = await client.SendAsync(request);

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
        public async Task WaitHint_BodyHintOver30s_IsNotCapped()
        {
            using var response = WithHint("{\"error\":{\"retryAfter\":120}}");

            (await RetryHandler.WaitHintAsync(response)).Should().Be(120);
        }

        [Fact]
        public async Task WaitHint_HeaderWinsOverBody()
        {
            using var response = WithHint("{\"error\":{\"retryAfter\":2}}", new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(9)));

            (await RetryHandler.WaitHintAsync(response)).Should().Be(9);
        }

        [Theory]
        [InlineData("{\"error\":{\"retryAfter\":-3}}", 0.0)]
        [InlineData("{\"error\":{\"retryAfter\":\"soon\"}}", null)]
        [InlineData("{\"error\":{\"retryAfter\":1e400}}", double.PositiveInfinity)]
        public async Task WaitHint_BodyNegativeIsZero_NonNumericIsIgnored_HugeIsInfinite(string body, double? expected)
        {
            using var response = WithHint(body);

            (await RetryHandler.WaitHintAsync(response)).Should().Be(expected);
        }

        [Fact]
        public async Task WaitHint_HeaderDate_UsesTimeUntilDate()
        {
            using var response = WithHint(string.Empty, new System.Net.Http.Headers.RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddSeconds(10)));

            (await RetryHandler.WaitHintAsync(response))!.Value.Should().BeGreaterThan(7).And.BeLessOrEqualTo(10);
        }

        [Theory]
        [InlineData(0, 1000, 1300)]
        [InlineData(1, 2000, 2600)]
        [InlineData(2, 4000, 5200)]
        public void DelayFor_NoHint_UsesExponentialBackoffWithJitter(int retryIndex, double minMs, double maxMs)
        {
            RetryHandler.DelayFor(null, retryIndex, RetryConfig.Default).TotalMilliseconds.Should().BeInRange(minMs, maxMs);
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

        #region Refresh retry window

        [Fact]
        public void RefreshResendInWindow_StartsEveryResendWithinAMinuteOfTheFirstAttempt()
        {
            RetryHandler.RefreshResendInWindow(TimeSpan.FromSeconds(59), TimeSpan.FromSeconds(1)).Should().BeTrue();
            RetryHandler.RefreshResendInWindow(TimeSpan.FromSeconds(59), TimeSpan.FromSeconds(2)).Should().BeFalse();
            RetryHandler.RefreshResendInWindow(TimeSpan.Zero, TimeSpan.FromSeconds(61)).Should().BeFalse();
            RetryHandler.RefreshRetryWindow.Should().Be(TimeSpan.FromSeconds(60));
        }

        #endregion
    }
}
