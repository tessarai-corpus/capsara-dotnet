using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for authentication state management, credential validation, and token state.
    /// </summary>
    public class AuthGoldenTests
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        #region Client Authentication State Tests

        [Fact]
        public void NewClient_IsNotAuthenticated()
        {
            // Arrange & Act
            using var client = new CapsaraClient("https://api.test.com");

            // Assert
            client.IsAuthenticated.Should().BeFalse();
        }

        [Fact]
        public void NewClient_WithAccessToken_IsAuthenticated()
        {
            // Arrange
            var options = new CapsaraClientOptions { AccessToken = "mock-token" };

            // Act
            using var client = new CapsaraClient("https://api.test.com", options);

            // Assert
            client.IsAuthenticated.Should().BeTrue();
        }

        [Fact]
        public void Constructor_NullBaseUrl_Throws()
        {
            // Act & Assert
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => new CapsaraClient(null!));
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("Missing required argument: baseUrl");
        }

        [Fact]
        public void Constructor_WithOptions_DoesNotThrow()
        {
            // Arrange
            var options = new CapsaraClientOptions
            {
                ExpectedIssuer = "test-issuer",
                ExpectedAudience = "test-audience",
                MaxBatchSize = 50
            };

            // Act
            using var client = new CapsaraClient("https://api.test.com", options);

            // Assert
            client.Should().NotBeNull();
        }

        #endregion

        #region Credential Validation Tests

        [Fact]
        public void AuthCredentials_DefaultConstructor_SetsEmptyStrings()
        {
            // Act
            var credentials = new AuthCredentials();

            // Assert
            credentials.PartyId.Should().Be(string.Empty);
            credentials.Password.Should().Be(string.Empty);
        }

        [Fact]
        public void AuthCredentials_ParameterizedConstructor_SetsValues()
        {
            // Act
            var credentials = new AuthCredentials("party_V1StGXR8_Z5jdHi6B-myT", "secureP@ssw0rd");

            // Assert
            credentials.PartyId.Should().Be("party_V1StGXR8_Z5jdHi6B-myT");
            credentials.Password.Should().Be("secureP@ssw0rd");
        }

        [Fact]
        public void AuthCredentials_SerializesCorrectly()
        {
            // Arrange
            var credentials = new AuthCredentials("party_V1StGXR8_Z5jdHi6B-myT", "password123");

            // Act
            var json = JsonSerializer.Serialize(credentials, JsonOptions);

            // Assert
            json.Should().Contain("\"partyId\":\"party_V1StGXR8_Z5jdHi6B-myT\"");
            json.Should().NotContain("email");
            json.Should().Contain("\"password\":\"password123\"");
        }

        [Fact]
        public void AuthCredentials_DeserializesCorrectly()
        {
            // Arrange
            var json = "{\"partyId\":\"party_V1StGXR8_Z5jdHi6B-myT\",\"password\":\"pass\"}";

            // Act
            var credentials = JsonSerializer.Deserialize<AuthCredentials>(json, JsonOptions);

            // Assert
            credentials.Should().NotBeNull();
            credentials!.PartyId.Should().Be("party_V1StGXR8_Z5jdHi6B-myT");
            credentials.Password.Should().Be("pass");
        }

        #endregion

        #region AuthResponse Model Tests

        [Fact]
        public void AuthResponse_DefaultConstructor_SetsDefaults()
        {
            // Act
            var response = new AuthResponse();

            // Assert
            response.Party.Should().NotBeNull();
            response.AccessToken.Should().Be(string.Empty);
            response.RefreshToken.Should().Be(string.Empty);
            response.ExpiresIn.Should().Be(0);
        }

        [Fact]
        public void AuthResponse_DeserializesFromJson()
        {
            // Arrange
            var json = JsonSerializer.Serialize(new
            {
                party = new { id = "party_123", email = "test@test.com", name = "Test", kind = "user" },
                accessToken = "jwt-token",
                refreshToken = "refresh-token",
                expiresIn = 3600
            }, JsonOptions);

            // Act
            var response = JsonSerializer.Deserialize<AuthResponse>(json, JsonOptions);

            // Assert
            response.Should().NotBeNull();
            response!.Party.Id.Should().Be("party_123");
            response.AccessToken.Should().Be("jwt-token");
            response.RefreshToken.Should().Be("refresh-token");
            response.ExpiresIn.Should().Be(3600);
        }

        [Fact]
        public void PartyInfo_DeserializesAllFields()
        {
            // Arrange
            var json = JsonSerializer.Serialize(new
            {
                id = "party_abc",
                email = "alice@example.com",
                name = "Alice",
                kind = "user"
            }, JsonOptions);

            // Act
            var party = JsonSerializer.Deserialize<PartyInfo>(json, JsonOptions);

            // Assert
            party.Should().NotBeNull();
            party!.Id.Should().Be("party_abc");
            party.Email.Should().Be("alice@example.com");
            party.Name.Should().Be("Alice");
            party.Kind.Should().Be("user");
        }

        [Fact]
        public void PartyInfo_IgnoresKeyMembersAnOlderServerSent()
        {
            // The auth response no longer carries the party's key; a response that still has one reads as before
            var json = "{\"id\":\"party_abc\",\"email\":\"a@example.com\",\"name\":\"Alice\",\"kind\":\"user\",\"publicKeyFingerprint\":\"abc123\",\"publicKeyBundle\":{}}";

            var party = JsonSerializer.Deserialize<PartyInfo>(json, JsonOptions);

            party!.Id.Should().Be("party_abc");
        }

        #endregion

        #region SetPrivateKey Tests

        [Fact]
        public void SetPrivateKey_NullPrivateKey_Throws()
        {
            // Arrange
            using var client = new CapsaraClient("https://api.test.com");

            // Act & Assert
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => client.SetPrivateKey(null!));
            Assert.Equal("VALIDATION_ERROR", ex.Code);
            Assert.Equal("Missing required argument: privateKey", ex.Message);
            Assert.Equal(0, ex.StatusCode);
        }

        [Fact]
        public void SetPrivateKey_GarbageKey_ThrowsInvalidPrivateKey()
        {
            using var client = new CapsaraClient("https://api.test.com");

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => client.SetPrivateKey("not a key"));

            Assert.Equal("INVALID_PRIVATE_KEY", ex.Code);
            Assert.Equal(Capsara.SDK.Internal.Crypto.SuiteCodes.MessageFor(Capsara.SDK.Internal.Crypto.SuiteCodes.InvalidPrivateKey), ex.Message);
        }

        [Fact]
        public void AddPreviousPrivateKey_GarbageKey_ThrowsInvalidPrivateKey()
        {
            using var client = new CapsaraClient("https://api.test.com");

            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => client.AddPreviousPrivateKey(string.Empty));

            Assert.Equal("INVALID_PRIVATE_KEY", ex.Code);
            Assert.Equal(Capsara.SDK.Internal.Crypto.SuiteCodes.MessageFor(Capsara.SDK.Internal.Crypto.SuiteCodes.InvalidPrivateKey), ex.Message);
        }

        [Fact]
        public void Constructor_InvalidPreviousPrivateKeyOption_ThrowsInvalidPrivateKey()
        {
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => new CapsaraClient(
                "https://api.test.com",
                new CapsaraClientOptions { PreviousPrivateKeys = new[] { "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----" } }));

            Assert.Equal("INVALID_PRIVATE_KEY", ex.Code);
            Assert.Equal(0, ex.StatusCode);
        }

        [Fact]
        public async Task CreateCapsaBuilderAsync_WithoutIdentity_Throws()
        {
            // Arrange
            using var client = new CapsaraClient("https://api.test.com");

            // Act & Assert
            await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => client.CreateCapsaBuilderAsync());
        }

        #endregion
    }
}
