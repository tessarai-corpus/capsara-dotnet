using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// Tests for AuthHandler bearer injection and refresh-on-401 behavior.
    /// </summary>
    public class AuthHandlerTests
    {
        private const string BaseUrl = "https://api.test.com";

        private static AuthService CreateAuthService(StubHttpHandler authStub)
        {
            var http = new HttpClient(authStub) { BaseAddress = new Uri(BaseUrl) };
            return new AuthService(http);
        }

        private static HttpClient CreateApiClient(StubHttpHandler apiStub, AuthService auth)
        {
            var handler = new AuthHandler(apiStub, () => auth.GetToken(), auth);
            return new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };
        }

        private static StubHttpHandler AcceptOnly(string token)
        {
            return new StubHttpHandler(r => r.BearerToken == token
                ? StubHttpHandler.Json(HttpStatusCode.OK, "{\"ok\":true}")
                : StubHttpHandler.Unauthorized());
        }

        [Fact]
        public async Task Unauthorized_RefreshesAndRetriesWithNewToken()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("new-token");
            using var client = CreateApiClient(apiStub, auth);

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            apiStub.Requests.Select(r => r.BearerToken).Should().Equal("old-token", "new-token");
            authStub.Count("/api/auth/refresh").Should().Be(1);
            auth.GetToken().Should().Be("new-token");
            auth.GetRefreshToken().Should().Be("refresh-2");
        }

        [Fact]
        public async Task UnauthorizedAgainAfterRetry_RefreshesOnlyOncePerRequest()
        {
            var refreshes = 0;
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token-" + Interlocked.Increment(ref refreshes), "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var calls = 0;
            var apiStub = new StubHttpHandler(_ => Interlocked.Increment(ref calls) == 2
                ? StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}")
                : StubHttpHandler.Unauthorized());
            var retry = new RetryHandler(
                new AuthHandler(apiStub, () => auth.GetToken(), auth),
                new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3, BaseDelay = TimeSpan.FromMilliseconds(1), MaxDelay = TimeSpan.FromMilliseconds(5) });
            using var client = new HttpClient(retry) { BaseAddress = new Uri(BaseUrl) };

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            refreshes.Should().Be(1);
            apiStub.Requests.Select(r => r.BearerToken).Should().Equal("old-token", "new-token-1", "new-token-1");
        }

        [Fact]
        public async Task RetriesBeforeAndAfterRefresh_ShareOneBudget()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = new StubHttpHandler(r => r.BearerToken == "old-token" && r.Path == "/api/capsas/cap_1"
                ? (Interlocked.Increment(ref _budgetCalls) <= 2 ? StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}") : StubHttpHandler.Unauthorized())
                : StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}"));
            var retry = new RetryHandler(
                new AuthHandler(apiStub, () => auth.GetToken(), auth),
                new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3, BaseDelay = TimeSpan.FromMilliseconds(1), MaxDelay = TimeSpan.FromMilliseconds(5) });
            using var client = new HttpClient(retry) { BaseAddress = new Uri(BaseUrl) };

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
            authStub.Count("/api/auth/refresh").Should().Be(1);
            apiStub.Requests.Select(r => r.BearerToken).Should().Equal("old-token", "old-token", "old-token", "new-token", "new-token");
        }

        private int _budgetCalls;

        [Fact]
        public async Task Unauthorized_RefreshSendsStoredRefreshToken()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            using var client = CreateApiClient(AcceptOnly("new-token"), auth);

            await client.GetAsync("/api/capsas/cap_1");

            var refresh = authStub.Requests.Single();
            refresh.Method.Should().Be(HttpMethod.Post);
            refresh.Path.Should().Be("/api/auth/refresh");
            Encoding.UTF8.GetString(refresh.Body!).Should().Be("{\"refreshToken\":\"refresh-1\"}");
        }

        [Fact]
        public async Task ConcurrentUnauthorized_ShareOneRefresh()
        {
            const int concurrency = 10;
            var allRejected = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var rejected = 0;

            var apiStub = new StubHttpHandler(r =>
            {
                if (r.BearerToken == "new-token")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, "{\"ok\":true}");
                }

                if (Interlocked.Increment(ref rejected) == concurrency)
                {
                    allRejected.TrySetResult(true);
                }

                return StubHttpHandler.Unauthorized();
            });

            var authStub = new StubHttpHandler(async _ =>
            {
                await allRejected.Task.ConfigureAwait(false);
                return StubHttpHandler.TokenResponse("new-token", "refresh-2");
            });

            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            using var client = CreateApiClient(apiStub, auth);

            var responses = await Task.WhenAll(
                Enumerable.Range(0, concurrency).Select(i => client.GetAsync($"/api/capsas/cap_{i}")));

            responses.Should().OnlyContain(r => r.StatusCode == HttpStatusCode.OK);
            authStub.Count("/api/auth/refresh").Should().Be(1);
            apiStub.Requests.Count(r => r.BearerToken == "new-token").Should().Be(concurrency);
        }

        [Fact]
        public async Task RefreshFailure_ThrowsRefreshErrorWithoutLooping()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.Json(
                HttpStatusCode.Unauthorized,
                "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("never");
            using var client = CreateApiClient(apiStub, auth);

            Func<Task> act = () => client.GetAsync("/api/capsas/cap_1");

            var thrown = await act.Should().ThrowAsync<CapsaraAuthException>();
            thrown.Which.Code.Should().Be("INVALID_REFRESH_TOKEN");
            apiStub.Requests.Should().HaveCount(1);
            authStub.Count("/api/auth/refresh").Should().Be(1);
        }

        [Fact]
        public async Task RefreshFailureWithoutError_ReturnsOriginalUnauthorized()
        {
            var refresher = new FailingRefresher();
            var apiStub = AcceptOnly("never");
            var handler = new AuthHandler(apiStub, () => "old-token", refresher);
            using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            refresher.Calls.Should().Be(1);
            apiStub.Requests.Should().HaveCount(1);
        }

        [Fact]
        public async Task RefreshFailure_WaiterGetsItsOwnError_WhenALaterRefreshClearsTheLastError()
        {
            // The first refresh is refused; while it reports the failure, before its waiter resumes, a second
            // refresh starts, which clears the service's last error and then waits on the server
            var secondAnswer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            var refreshes = 0;
            var authStub = new StubHttpHandler(_ => Interlocked.Increment(ref refreshes) == 1
                ? Task.FromResult(StubHttpHandler.Json(
                    HttpStatusCode.Unauthorized,
                    "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}"))
                : secondAnswer.Task);
            AuthService? auth = null;
            Task<bool>? later = null;
            auth = new AuthService(
                new HttpClient(authStub) { BaseAddress = new Uri(BaseUrl) },
                new AuthServiceOptions { Logger = SdkLogger.Create(_ => later ??= auth!.RefreshAsync()) });
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("never");
            using var client = CreateApiClient(apiStub, auth);

            Func<Task> act = () => client.GetAsync("/api/capsas/cap_1");

            var thrown = await act.Should().ThrowAsync<CapsaraAuthException>();
            thrown.Which.Code.Should().Be("INVALID_REFRESH_TOKEN");
            later.Should().NotBeNull();
            auth.GetLastRefreshError().Should().BeNull("the second refresh cleared it before the waiter resumed");
            apiStub.Requests.Should().HaveCount(1);

            secondAnswer.SetResult(StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            (await later!).Should().BeTrue();
        }

        [Fact]
        public async Task RefreshKey_SameOnEveryResendOfOneRefresh_NewForTheNextRefresh()
        {
            // The first refresh loses its answer, then gets 503, then succeeds; the second succeeds at once
            var attempts = 0;
            var authStub = new StubHttpHandler(_ =>
            {
                var attempt = Interlocked.Increment(ref attempts);
                if (attempt == 1)
                {
                    throw new HttpRequestException("connection reset", new System.IO.IOException("The response ended prematurely."));
                }

                return attempt == 2
                    ? StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}")
                    : StubHttpHandler.TokenResponse("new-token-" + attempt, "refresh-" + attempt);
            });
            var auth = new AuthService(BaseUrl, new AuthServiceOptions
            {
                Transport = authStub,
                Retry = new RetryConfig { Sleeper = RecordedSleeps.NoWait, MaxRetries = 3, BaseDelay = TimeSpan.FromMilliseconds(1), MaxDelay = TimeSpan.FromMilliseconds(5) }
            });
            auth.SetTokens("old-token", "refresh-1");

            (await auth.RefreshAsync()).Should().BeTrue();
            (await auth.RefreshAsync()).Should().BeTrue();

            var keys = authStub.Requests.Select(r => r.IdempotencyKey).ToList();
            keys.Should().HaveCount(4);
            foreach (var key in keys)
            {
                key.Should().MatchRegex("^[A-Za-z0-9_-]{21}[AQgw]$");
                Capsara.SDK.Internal.Crypto.Base64Url.Decode(key!).Should().HaveCount(16);
            }

            keys[1].Should().Be(keys[0]);
            keys[2].Should().Be(keys[0]);
            keys[3].Should().NotBe(keys[0]);
            auth.GetToken().Should().Be("new-token-4");
        }

        [Fact]
        public async Task UnauthorizedAfterRefresh_IsNotRetriedAgain()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("never");
            using var client = CreateApiClient(apiStub, auth);

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            apiStub.Requests.Select(r => r.BearerToken).Should().Equal("old-token", "new-token");
            authStub.Count("/api/auth/refresh").Should().Be(1);
        }

        [Fact]
        public async Task Unauthorized_WithoutRefreshToken_DoesNotRefresh()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetToken("old-token");
            var apiStub = AcceptOnly("new-token");
            using var client = CreateApiClient(apiStub, auth);

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
            authStub.Requests.Should().BeEmpty();
            apiStub.Requests.Should().HaveCount(1);
        }

        [Fact]
        public async Task Unauthorized_PostIsResentWithSameBody()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("new-token");
            using var client = CreateApiClient(apiStub, auth);
            const string json = "{\"ids\":[\"party_1\",\"party_2\"]}";

            var response = await client.PostAsync("/api/party/keys", new StringContent(json, Encoding.UTF8, "application/json"));

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            apiStub.Requests.Should().HaveCount(2);
            var first = apiStub.Requests[0];
            var retry = apiStub.Requests[1];
            retry.Method.Should().Be(HttpMethod.Post);
            retry.Path.Should().Be("/api/party/keys");
            Encoding.UTF8.GetString(retry.Body!).Should().Be(json);
            retry.Body.Should().Equal(first.Body);
            retry.ContentType.Should().Be(first.ContentType);
            retry.BearerToken.Should().Be("new-token");
        }

        [Fact]
        public async Task Unauthorized_BinaryBodyIsResentIntact()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            var apiStub = AcceptOnly("new-token");
            using var client = CreateApiClient(apiStub, auth);
            var body = Enumerable.Range(0, 4096).Select(i => (byte)(i % 251)).ToArray();
            var content = new ByteArrayContent(body);
            content.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=abc");

            var response = await client.PostAsync("/api/capsas", content);

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            apiStub.Requests[1].Body.Should().Equal(body);
            apiStub.Requests[1].ContentType.Should().Be("multipart/form-data; boundary=abc");
        }

        [Fact]
        public async Task Unauthorized_TokenAlreadyRefreshedElsewhere_RetriesWithoutRefreshing()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            // Another request's refresh finishes after this request was sent and before its 401 comes back
            var apiStub = new StubHttpHandler(async r =>
            {
                if (r.BearerToken == "new-token")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, "{\"ok\":true}");
                }

                (await auth.RefreshAsync().ConfigureAwait(false)).Should().BeTrue();
                return StubHttpHandler.Unauthorized();
            });
            using var client = CreateApiClient(apiStub, auth);

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            authStub.Count("/api/auth/refresh").Should().Be(1);
            apiStub.Requests.Select(r => r.BearerToken).Should().Equal("old-token", "new-token");
        }

        [Fact]
        public async Task RefreshShared_ForATokenAnotherRefreshReplaced_DoesNotRefreshAgain()
        {
            var authStub = new StubHttpHandler(_ => StubHttpHandler.TokenResponse("new-token", "refresh-2"));
            var auth = CreateAuthService(authStub);
            auth.SetTokens("old-token", "refresh-1");
            (await auth.RefreshAsync()).Should().BeTrue();

            var outcome = await auth.RefreshSharedAsync("old-token");

            outcome.Refreshed.Should().BeTrue();
            outcome.Error.Should().BeNull();
            authStub.Count("/api/auth/refresh").Should().Be(1);
            auth.GetToken().Should().Be("new-token");
        }

        [Fact]
        public async Task Unauthorized_RefreshThrows_The401IsDisposed()
        {
            var unauthorized = new TrackedContent();
            var apiStub = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = unauthorized });
            var handler = new AuthHandler(apiStub, () => "old-token", new ThrowingRefresher());
            using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

            await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetAsync("/api/capsas/cap_1"));

            unauthorized.Disposed.Should().BeTrue();
        }

        [Fact]
        public async Task Unauthorized_RefreshWaitCancelled_The401IsDisposed()
        {
            var unauthorized = new TrackedContent();
            using var cts = new CancellationTokenSource();
            var apiStub = new StubHttpHandler(_ =>
            {
                cts.CancelAfter(50);
                return new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = unauthorized };
            });
            var handler = new AuthHandler(apiStub, () => "old-token", new NeverRefresher());
            using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAsync("/api/capsas/cap_1", cts.Token));

            unauthorized.Disposed.Should().BeTrue();
        }

        private sealed class TrackedContent : StringContent
        {
            public TrackedContent()
                : base("{\"error\":{\"code\":\"UNAUTHORIZED\"}}", Encoding.UTF8, "application/json")
            {
            }

            public bool Disposed { get; private set; }

            protected override void Dispose(bool disposing)
            {
                Disposed = true;
                base.Dispose(disposing);
            }
        }

        private sealed class ThrowingRefresher : ITokenRefresher
        {
            public bool CanRefresh => true;

            public Task<RefreshOutcome> RefreshSharedAsync(string? sentToken) => Task.FromException<RefreshOutcome>(new InvalidOperationException("refresh broke"));
        }

        private sealed class NeverRefresher : ITokenRefresher
        {
            public bool CanRefresh => true;

            public Task<RefreshOutcome> RefreshSharedAsync(string? sentToken) => new TaskCompletionSource<RefreshOutcome>().Task;
        }

        private sealed class FailingRefresher : ITokenRefresher
        {
            public int Calls;

            public bool CanRefresh => true;

            public Task<RefreshOutcome> RefreshSharedAsync(string? sentToken)
            {
                Interlocked.Increment(ref Calls);
                return Task.FromResult(RefreshOutcome.NotRefreshed);
            }
        }
    }
}
