using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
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
            var refresher = new FailingRefresher();
            var current = "old-token";
            var apiStub = new StubHttpHandler(r =>
            {
                if (r.BearerToken == "new-token")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, "{\"ok\":true}");
                }

                current = "new-token";
                return StubHttpHandler.Unauthorized();
            });
            var handler = new AuthHandler(apiStub, () => current, refresher);
            using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

            var response = await client.GetAsync("/api/capsas/cap_1");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            refresher.Calls.Should().Be(0);
        }

        private sealed class FailingRefresher : ITokenRefresher
        {
            public int Calls;

            public bool CanRefresh => true;

            public Task<bool> RefreshSharedAsync()
            {
                Interlocked.Increment(ref Calls);
                return Task.FromResult(false);
            }

            public Exception? GetLastRefreshError() => null;
        }
    }
}
