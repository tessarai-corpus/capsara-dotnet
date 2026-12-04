using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for AuthService logout: token clearing, refresh-and-retry and real server outcomes.
    /// </summary>
    public class AuthServiceLogoutTests
    {
        private static string Jwt(DateTimeOffset expiresAt)
        {
            static string Encode(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return Encode("{\"alg\":\"none\"}") + "." + Encode($"{{\"exp\":{expiresAt.ToUnixTimeSeconds()}}}") + ".sig";
        }

        private static readonly string ValidAccess = Jwt(DateTimeOffset.UtcNow.AddHours(1));

        private static (AuthService Auth, StubHttpHandler Stub) Create(Func<RecordedRequest, HttpResponseMessage> respond)
        {
            var stub = new StubHttpHandler(respond);
            var http = new HttpClient(stub) { BaseAddress = new Uri("https://api.test.com") };
            return (new AuthService(http), stub);
        }

        private static string BodyOf(RecordedRequest r) => r.Body == null ? string.Empty : Encoding.UTF8.GetString(r.Body);

        [Fact]
        public async Task Logout_Success_SendsRefreshTokenAndReturnsTrue()
        {
            AuthService? captured = null;
            var authenticatedDuringRequest = true;
            var (auth, stub) = Create(r =>
            {
                authenticatedDuringRequest = captured!.IsAuthenticated;
                return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
            });
            captured = auth;
            auth.SetTokens(ValidAccess, "refresh-1");

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            authenticatedDuringRequest.Should().BeFalse("local tokens are cleared before the request");
            var request = stub.Requests.Single();
            request.Path.Should().Be("/api/auth/logout");
            request.BearerToken.Should().Be(ValidAccess);
            BodyOf(request).Should().Contain("\"refreshToken\":\"refresh-1\"");
            auth.GetRefreshToken().Should().BeNull();
        }

        [Fact]
        public async Task Logout_Unauthorized_RefreshesOnceAndRetriesWithNewPair()
        {
            var (auth, stub) = Create(r =>
            {
                if (r.Path == "/api/auth/refresh") return StubHttpHandler.TokenResponse("new-access", "refresh-2");
                return r.BearerToken == ValidAccess ? StubHttpHandler.Unauthorized() : StubHttpHandler.Json(HttpStatusCode.OK, "{}");
            });
            auth.SetTokens(ValidAccess, "refresh-1");

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            stub.Requests.Select(r => r.Path).Should().Equal("/api/auth/logout", "/api/auth/refresh", "/api/auth/logout");
            BodyOf(stub.Requests[1]).Should().Contain("refresh-1");
            stub.Requests[2].BearerToken.Should().Be("new-access");
            BodyOf(stub.Requests[2]).Should().Contain("refresh-2");
            auth.IsAuthenticated.Should().BeFalse("a logout-time refresh is never stored");
            auth.GetRefreshToken().Should().BeNull();
        }

        [Fact]
        public async Task Logout_UnauthorizedAfterRefresh_ThrowsServerError()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.TokenResponse("new-access", "refresh-2")
                : StubHttpHandler.Unauthorized());
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.StatusCode.Should().Be(401);
            ex.Code.Should().Be("UNAUTHORIZED");
            stub.Count("/api/auth/refresh").Should().Be(1);
            stub.Count("/api/auth/logout").Should().Be(2);
        }

        [Fact]
        public async Task Logout_ServerError_ThrowsWithServerCodeWithoutRefresh()
        {
            var (auth, stub) = Create(_ => StubHttpHandler.Json(HttpStatusCode.BadRequest,
                "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Unknown refresh token\"}}"));
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("INVALID_REFRESH_TOKEN");
            ex.StatusCode.Should().Be(400);
            stub.Count("/api/auth/refresh").Should().Be(0);
            auth.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public async Task Logout_LocallyExpiredAccessToken_RefreshesFirst()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.TokenResponse("new-access", "refresh-2")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetTokens(Jwt(DateTimeOffset.UtcNow.AddMinutes(-5)), "refresh-1");

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            stub.Requests.Select(r => r.Path).Should().Equal("/api/auth/refresh", "/api/auth/logout");
            stub.Requests[1].BearerToken.Should().Be("new-access");
        }

        [Fact]
        public async Task Logout_RefreshTokenOnly_RefreshesThenLogsOut()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.TokenResponse("new-access", "refresh-2")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetRefreshToken("refresh-1");

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            stub.Requests.Select(r => r.Path).Should().Equal("/api/auth/refresh", "/api/auth/logout");
        }

        [Fact]
        public async Task Logout_RefreshFails_ThrowsRefreshError()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.Json(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}")
                : StubHttpHandler.Unauthorized());
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("INVALID_REFRESH_TOKEN");
            stub.Count("/api/auth/logout").Should().Be(1);
        }

        [Fact]
        public async Task Logout_AccessTokenOnly_PostsEmptyBody()
        {
            var (auth, stub) = Create(_ => StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetToken(ValidAccess);

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            var request = stub.Requests.Single();
            request.BearerToken.Should().Be(ValidAccess);
            BodyOf(request).Should().Be("{}");
        }

        [Fact]
        public async Task Logout_NoTokens_ReturnsTrueWithoutRequest()
        {
            var (auth, stub) = Create(_ => StubHttpHandler.Json(HttpStatusCode.OK, "{}"));

            var result = await auth.LogoutAsync();

            result.Should().BeTrue();
            stub.Requests.Should().BeEmpty();
        }

        [Fact]
        public async Task Logout_NetworkFailure_ThrowsAuthNetworkError()
        {
            var (auth, _) = Create(_ => throw new HttpRequestException("connection reset"));
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            auth.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public async Task Logout_Timeout_ThrowsAuthNetworkError()
        {
            var (auth, _) = Create(_ => throw new TaskCanceledException("timed out", new TimeoutException()));
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task Logout_RefreshNetworkFailure_ThrowsAuthNetworkError()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? throw new HttpRequestException("connection reset")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetRefreshToken("refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            stub.Count("/api/auth/logout").Should().Be(0);
        }

        [Fact]
        public async Task Logout_RefreshValidationError_ThrowsAuthException()
        {
            var (auth, _) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.Json(HttpStatusCode.BadRequest, "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid\"}}")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetRefreshToken("refresh-1");

            Func<Task> act = () => auth.LogoutAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(400);
        }

        [Fact]
        public async Task Logout_CallerCancels_PropagatesCancellation()
        {
            using var cts = new System.Threading.CancellationTokenSource();
            var auth = new AuthService(new HttpClient(new CancelOnRequestHandler(cts)) { BaseAddress = new Uri("https://api.test.com") });
            auth.SetTokens(ValidAccess, "refresh-1");

            Func<Task> act = () => auth.LogoutAsync(cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
            auth.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public async Task Logout_AccessTokenExpiringWithin30Seconds_RefreshesFirst()
        {
            var (auth, stub) = Create(r => r.Path == "/api/auth/refresh"
                ? StubHttpHandler.TokenResponse("new-access", "refresh-2")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetTokens(Jwt(DateTimeOffset.UtcNow.AddSeconds(10)), "refresh-1");

            await auth.LogoutAsync();

            stub.Requests.Select(r => r.Path).Should().Equal("/api/auth/refresh", "/api/auth/logout");
            stub.Requests[1].BearerToken.Should().Be("new-access");
        }

        [Fact]
        public async Task Logout_AccessTokenValidBeyondBuffer_DoesNotRefresh()
        {
            var (auth, stub) = Create(_ => StubHttpHandler.Json(HttpStatusCode.OK, "{}"));
            auth.SetTokens(Jwt(DateTimeOffset.UtcNow.AddSeconds(90)), "refresh-1");

            await auth.LogoutAsync();

            stub.Requests.Select(r => r.Path).Should().Equal("/api/auth/logout");
        }

        [Fact]
        public async Task Logout_EmitsLogoutEventAfterRequestCompletes()
        {
            var requestDone = false;
            var doneAtEvent = (bool?)null;
            var (auth, _) = Create(_ =>
            {
                requestDone = true;
                return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
            });
            auth.SetTokens(ValidAccess, "refresh-1");
            auth.AuthStateChanged += (_, e) =>
            {
                if (e.Event == "logout") doneAtEvent = requestDone;
            };

            await auth.LogoutAsync();

            doneAtEvent.Should().BeTrue();
        }

        [Fact]
        public async Task Logout_ServerError_StillEmitsLogoutEvent()
        {
            var events = 0;
            var (auth, _) = Create(_ => StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{\"error\":{\"code\":\"INTERNAL\",\"message\":\"x\"}}"));
            auth.SetTokens(ValidAccess, "refresh-1");
            auth.AuthStateChanged += (_, e) =>
            {
                if (e.Event == "logout") events++;
            };

            Func<Task> act = () => auth.LogoutAsync();

            await act.Should().ThrowAsync<CapsaraAuthException>();
            events.Should().Be(1);
        }

        [Theory]
        [InlineData("setTokens")]
        [InlineData("setToken")]
        [InlineData("setRefreshToken")]
        public async Task Refresh_TokensReplacedWhileInFlight_DoesNotOverwrite(string setter)
        {
            var release = new TaskCompletionSource<bool>();
            var stub = new StubHttpHandler(async r =>
            {
                await release.Task.ConfigureAwait(false);
                return StubHttpHandler.TokenResponse("late-access", "late-refresh");
            });
            var auth = new AuthService(new HttpClient(stub) { BaseAddress = new Uri("https://api.test.com") });
            auth.SetTokens(ValidAccess, "refresh-1");

            var refresh = auth.RefreshAsync();
            var replacement = Jwt(DateTimeOffset.UtcNow.AddHours(2));
            switch (setter)
            {
                case "setTokens": auth.SetTokens(replacement, "refresh-new"); break;
                case "setToken": auth.SetToken(replacement); break;
                default: auth.SetRefreshToken("refresh-new"); break;
            }

            release.SetResult(true);
            var refreshed = await refresh;

            refreshed.Should().BeFalse();
            auth.GetToken().Should().NotBe("late-access");
            auth.GetRefreshToken().Should().NotBe("late-refresh");
        }

        [Fact]
        public async Task Refresh_LoginWhileInFlight_DoesNotOverwrite()
        {
            var release = new TaskCompletionSource<bool>();
            var stub = new StubHttpHandler(async r =>
            {
                if (r.Path == "/api/auth/refresh")
                {
                    await release.Task.ConfigureAwait(false);
                    return StubHttpHandler.TokenResponse("late-access", "late-refresh");
                }

                return StubHttpHandler.Json(HttpStatusCode.OK, TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse("party_login")));
            });
            var auth = new AuthService(new HttpClient(stub) { BaseAddress = new Uri("https://api.test.com") });
            auth.SetTokens(ValidAccess, "refresh-1");

            var refresh = auth.RefreshAsync();
            var login = await auth.LoginAsync(new Capsara.SDK.Models.AuthCredentials { PartyId = "party_login", Password = "secret" });
            release.SetResult(true);
            var refreshed = await refresh;

            refreshed.Should().BeFalse();
            auth.GetToken().Should().Be(login.AccessToken);
        }

        [Fact]
        public async Task Logout_DuringInFlightRefresh_TokensAreNotRestored()
        {
            var release = new TaskCompletionSource<bool>();
            var stub = new StubHttpHandler(async r =>
            {
                if (r.Path == "/api/auth/refresh")
                {
                    await release.Task.ConfigureAwait(false);
                    return StubHttpHandler.TokenResponse("late-access", "late-refresh");
                }

                return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
            });
            var auth = new AuthService(new HttpClient(stub) { BaseAddress = new Uri("https://api.test.com") });
            auth.SetTokens(ValidAccess, "refresh-1");

            var refresh = auth.RefreshAsync();
            await auth.LogoutAsync();
            release.SetResult(true);
            var refreshed = await refresh;

            refreshed.Should().BeFalse();
            auth.IsAuthenticated.Should().BeFalse();
            auth.GetRefreshToken().Should().BeNull();
        }
    }
}
