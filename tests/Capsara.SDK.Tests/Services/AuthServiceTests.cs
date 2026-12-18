using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for AuthService authentication and token management.
    /// </summary>
    public class AuthServiceTests : IDisposable
    {
        private readonly string _baseUrl = "https://api.test.com";

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public AuthServiceTests()
        {
        }

        public void Dispose()
        {
        }

        #region Token Management Tests

        [Fact]
        public void SetToken_SetsAccessToken()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetToken("test-token");

            // Assert
            authService.GetToken().Should().Be("test-token");
            authService.IsAuthenticated.Should().BeTrue();
        }

        [Fact]
        public void SetRefreshToken_SetsRefreshToken()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetRefreshToken("refresh-token");

            // Assert
            authService.GetRefreshToken().Should().Be("refresh-token");
            authService.CanRefresh.Should().BeTrue();
        }

        [Fact]
        public void SetTokens_SetsBothTokens()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetTokens("access-token", "refresh-token");

            // Assert
            authService.GetToken().Should().Be("access-token");
            authService.GetRefreshToken().Should().Be("refresh-token");
            authService.IsAuthenticated.Should().BeTrue();
            authService.CanRefresh.Should().BeTrue();
        }

        [Fact]
        public void SetTokens_WithNullRefresh_OnlyStoresAccess()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetTokens("access-token", null!);

            // Assert
            authService.GetToken().Should().Be("access-token");
            authService.GetRefreshToken().Should().BeNull();
            authService.CanRefresh.Should().BeFalse();
        }

        #endregion

        #region JWT Token Expiration Tests

        [Fact]
        public void IsTokenExpired_WithNoToken_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act & Assert
            authService.IsTokenExpired().Should().BeTrue();
        }

        [Fact]
        public void IsTokenExpired_WithValidJwtToken_ReturnsFalse()
        {
            // Arrange
            var authService = CreateAuthService();

            // Create a JWT with exp in the future (1 hour from now)
            var expiry = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
            var payload = Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{{\"exp\":{expiry}}}"))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
            var token = $"header.{payload}.signature";

            authService.SetToken(token);

            // Act & Assert
            authService.IsTokenExpired().Should().BeFalse();
        }

        [Fact]
        public void IsTokenExpired_WithExpiredJwtToken_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();

            // Create a JWT with exp in the past
            var expiry = DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds();
            var payload = Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{{\"exp\":{expiry}}}"))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
            var token = $"header.{payload}.signature";

            authService.SetToken(token);

            // Act & Assert
            authService.IsTokenExpired().Should().BeTrue();
        }

        [Fact]
        public void IsTokenExpired_WithBuffer_ExpiresEarly()
        {
            // Arrange
            var authService = CreateAuthService();

            // Create a JWT that expires in 20 seconds
            var expiry = DateTimeOffset.UtcNow.AddSeconds(20).ToUnixTimeSeconds();
            var payload = Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{{\"exp\":{expiry}}}"))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
            var token = $"header.{payload}.signature";

            authService.SetToken(token);

            // Act & Assert
            authService.IsTokenExpired(bufferSeconds: 30).Should().BeTrue(); // With 30s buffer, should be expired
            authService.IsTokenExpired(bufferSeconds: 10).Should().BeFalse(); // With 10s buffer, should not be expired
        }

        [Fact]
        public void IsTokenExpired_WithMalformedToken_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();
            authService.SetToken("not-a-valid-jwt");

            // Act & Assert
            authService.IsTokenExpired().Should().BeTrue();
        }

        [Fact]
        public void IsTokenExpired_WithTokenMissingExp_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();

            // Create a JWT without exp claim
            var payload = Convert.ToBase64String(
                Encoding.UTF8.GetBytes("{\"sub\":\"user123\"}"))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
            var token = $"header.{payload}.signature";

            authService.SetToken(token);

            // Act & Assert
            authService.IsTokenExpired().Should().BeTrue();
        }

        #endregion

        #region Authentication State Tests

        [Fact]
        public void NewAuthService_IsNotAuthenticated()
        {
            // Arrange
            var authService = CreateAuthService();

            // Assert
            authService.IsAuthenticated.Should().BeFalse();
            authService.CanRefresh.Should().BeFalse();
            authService.GetToken().Should().BeNull();
            authService.GetRefreshToken().Should().BeNull();
        }

        [Fact]
        public void IsAuthenticated_WithToken_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetToken("any-token");

            // Assert
            authService.IsAuthenticated.Should().BeTrue();
        }

        [Fact]
        public void CanRefresh_WithRefreshToken_ReturnsTrue()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetTokens("access-token", "refresh-token");

            // Assert
            authService.CanRefresh.Should().BeTrue();
        }

        [Fact]
        public void CanRefresh_WithoutRefreshToken_ReturnsFalse()
        {
            // Arrange
            var authService = CreateAuthService();

            // Act
            authService.SetToken("access-token");

            // Assert
            authService.CanRefresh.Should().BeFalse();
        }

        [Fact]
        public async Task RefreshAsync_WithoutRefreshToken_ReturnsFalse()
        {
            // Arrange
            var authService = CreateAuthService();
            authService.SetToken("access-token-only"); // No refresh token

            // Act - This doesn't make a network call because there's no refresh token
            var result = await authService.RefreshAsync();

            // Assert
            result.Should().BeFalse();
        }

        #endregion

        #region AuthCredentials Model Tests

        [Fact]
        public void AuthCredentials_StoresValues()
        {
            // Act
            var credentials = new AuthCredentials("party_V1StGXR8_Z5jdHi6B-myT", "password123");

            // Assert
            credentials.PartyId.Should().Be("party_V1StGXR8_Z5jdHi6B-myT");
            credentials.Password.Should().Be("password123");
        }

        [Fact]
        public void AuthCredentials_SerializesToJson()
        {
            // Arrange
            var credentials = new AuthCredentials("party_V1StGXR8_Z5jdHi6B-myT", "password123");

            // Act
            var json = JsonSerializer.Serialize(credentials, JsonOptions);
            var deserialized = JsonSerializer.Deserialize<AuthCredentials>(json, JsonOptions);

            // Assert
            deserialized.Should().NotBeNull();
            deserialized!.PartyId.Should().Be("party_V1StGXR8_Z5jdHi6B-myT");
            deserialized.Password.Should().Be("password123");
        }

        #endregion

        #region AuthResponse Model Tests

        [Fact]
        public void AuthResponse_DeserializesFromJson()
        {
            // Arrange
            var json = @"{
                ""accessToken"": ""test-access-token"",
                ""refreshToken"": ""test-refresh-token"",
                ""expiresIn"": 3600,
                ""party"": {
                    ""id"": ""party_123"",
                    ""email"": ""test@example.com"",
                    ""name"": ""Test User"",
                    ""kind"": ""user""
                }
            }";

            // Act
            var response = JsonSerializer.Deserialize<AuthResponse>(json, JsonOptions);

            // Assert
            response.Should().NotBeNull();
            response!.AccessToken.Should().Be("test-access-token");
            response.RefreshToken.Should().Be("test-refresh-token");
            response.ExpiresIn.Should().Be(3600);
            response.Party.Should().NotBeNull();
            response.Party!.Id.Should().Be("party_123");
            response.Party.Email.Should().Be("test@example.com");
        }

        [Fact]
        public void AuthResponse_DefaultValues_AreCorrect()
        {
            // Act
            var response = new AuthResponse();

            // Assert
            response.AccessToken.Should().BeNullOrEmpty();
            response.RefreshToken.Should().BeNullOrEmpty();
            response.ExpiresIn.Should().Be(0);
        }

        #endregion

        #region AuthStateChangedEventArgs Tests

        [Fact]
        public void AuthStateChangedEventArgs_StoresValues()
        {
            // Act
            var args = new AuthStateChangedEventArgs(true, "login");

            // Assert
            args.IsAuthenticated.Should().BeTrue();
            args.Event.Should().Be("login");
        }

        [Theory]
        [InlineData(true, "login")]
        [InlineData(false, "logout")]
        [InlineData(true, "refresh")]
        [InlineData(false, "expired")]
        public void AuthStateChangedEventArgs_AcceptsVariousStates(bool isAuthenticated, string eventType)
        {
            // Act
            var args = new AuthStateChangedEventArgs(isAuthenticated, eventType);

            // Assert
            args.IsAuthenticated.Should().Be(isAuthenticated);
            args.Event.Should().Be(eventType);
        }

        #endregion

        #region PartyInfo Model Tests

        [Fact]
        public void PartyInfo_DeserializesFromJson()
        {
            // Arrange
            var json = @"{
                ""id"": ""party_123"",
                ""email"": ""test@example.com"",
                ""name"": ""Test User"",
                ""kind"": ""user""
            }";

            // Act
            var party = JsonSerializer.Deserialize<PartyInfo>(json, JsonOptions);

            // Assert
            party.Should().NotBeNull();
            party!.Id.Should().Be("party_123");
            party.Email.Should().Be("test@example.com");
            party.Name.Should().Be("Test User");
            party.Kind.Should().Be("user");
        }

        #endregion

        #region Login Error Mapping Tests

        [Theory]
        [InlineData("{\"party\":{\"id\":\"p\",\"email\":\"e\",\"name\":\"n\",\"kind\":\"k\"},\"accessToken\":\"a\",\"expiresIn\":900}")]
        [InlineData("{\"accessToken\":\"a\",\"refreshToken\":\"\",\"expiresIn\":900}")]
        [InlineData("{\"refreshToken\":\"r\",\"expiresIn\":900}")]
        [InlineData("\"ok\"")]
        [InlineData("[]")]
        public async Task LoginAsync_BodyMissingAccessOrRefreshToken_ThrowsInvalidResponse(string body)
        {
            // The server always sends both tokens; a body without them is malformed, the same rule in every SDK
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login").Respond("application/json", body);
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            var ex = await Assert.ThrowsAsync<CapsaraAuthException>(
                () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "pw" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(AuthService.InvalidAuthResponseMessage);
            authService.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public async Task RefreshAsync_BodyWithoutRefreshToken_StoresInvalidResponseAndKeepsTokens()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/refresh")
                .Respond("application/json", "{\"accessToken\":\"a2\",\"expiresIn\":900}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);
            authService.SetTokens("a1", "r1");

            var refreshed = await authService.RefreshAsync();

            refreshed.Should().BeFalse();
            var error = authService.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>().Which;
            error.Code.Should().Be("INVALID_RESPONSE");
            error.Message.Should().Be(AuthService.InvalidAuthResponseMessage);
            authService.GetToken().Should().Be("a1");
            authService.GetRefreshToken().Should().Be("r1");
        }

        [Fact]
        public async Task LoginAsync_AuthenticationFailed_ThrowsInvalidCredentials()
        {
            // Arrange
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login")
                .Respond(HttpStatusCode.Unauthorized, "application/json",
                    "{\"error\":{\"code\":\"AUTHENTICATION_FAILED\",\"message\":\"Invalid party ID or password\"}}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            // Act
            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "wrong" });

            // Assert
            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("AUTHENTICATION_FAILED");
            ex.StatusCode.Should().Be(401);
            ex.Message.Should().Be("Invalid party ID or password");
            authService.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public async Task LoginAsync_ValidationError_ThrowsNonAuthException()
        {
            // Arrange
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login")
                .Respond(HttpStatusCode.BadRequest, "application/json",
                    "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid request\"}}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            // Act
            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "bad", Password = "pw" });

            // Assert
            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Should().NotBeOfType<CapsaraAuthException>();
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(400);
            ex.Message.Should().Be("Invalid request");
        }

        [Fact]
        public async Task LoginAsync_BadRequestOtherCode_ThrowsAuthException()
        {
            // Arrange
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login")
                .Respond(HttpStatusCode.BadRequest, "application/json",
                    "{\"error\":{\"code\":\"PASSWORD_EXPIRED\",\"message\":\"Password expired\"}}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            // Act
            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "pw" });

            // Assert
            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("PASSWORD_EXPIRED");
            ex.StatusCode.Should().Be(400);
            ex.Message.Should().Be("Password expired");
        }

        [Fact]
        public async Task LoginAsync_NetworkFailure_ThrowsAuthNetworkError()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login").Throw(new HttpRequestException("connection refused"));
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "pw" });

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task LoginAsync_Timeout_ThrowsAuthNetworkError()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/login").Throw(new TaskCanceledException("timed out", new TimeoutException()));
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);

            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "pw" });

            var ex = (await act.Should().ThrowAsync<CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task LoginAsync_CallerCancels_PropagatesCancellation()
        {
            using var cts = new System.Threading.CancellationTokenSource();
            var authService = new AuthService(new HttpClient(new CancelOnRequestHandler(cts)) { BaseAddress = new Uri("https://api.test.com") });

            var act = () => authService.LoginAsync(new AuthCredentials { PartyId = "party_abc", Password = "pw" }, cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }

        [Fact]
        public async Task RefreshAsync_NetworkFailure_StoresAuthNetworkError()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/refresh").Throw(new HttpRequestException("connection reset"));
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);
            authService.SetRefreshToken("refresh-1");

            var refreshed = await authService.RefreshAsync();

            refreshed.Should().BeFalse();
            var error = authService.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>().Subject;
            error.Code.Should().Be("NETWORK_ERROR");
            error.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task RefreshAsync_ValidationError_StoresAuthException()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/refresh")
                .Respond(HttpStatusCode.BadRequest, "application/json", "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid\"}}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);
            authService.SetRefreshToken("refresh-1");

            await authService.RefreshAsync();

            var error = authService.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>().Subject;
            error.Code.Should().Be("VALIDATION_ERROR");
            error.StatusCode.Should().Be(400);
        }

        [Fact]
        public async Task RefreshAsync_UnparseableSuccessBody_StoresAuthException()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/auth/refresh").Respond("application/json", "not json");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var authService = new AuthService(http);
            authService.SetRefreshToken("refresh-1");

            await authService.RefreshAsync();

            authService.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>();
        }

        #endregion

        private AuthService CreateAuthService()
        {
            return new AuthService(_baseUrl, new AuthServiceOptions());
        }
    }
}
