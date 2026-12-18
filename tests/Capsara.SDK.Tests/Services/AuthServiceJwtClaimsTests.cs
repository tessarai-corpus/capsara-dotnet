using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// The JWT issuer/audience check against the shared parity vectors: a mismatch is reported through
    /// the logger, never fails the call, and a malformed token never throws.
    /// </summary>
    public class AuthServiceJwtClaimsTests
    {
        private const string BaseUrl = "https://api.test.local";

        /// <summary>The name of every case in the fixture's jwt section.</summary>
        public static IEnumerable<object[]> CaseNames()
        {
            using var vectors = ParityVectors.Load();
            foreach (var vectorCase in vectors.RootElement.GetProperty("jwt").GetProperty("cases").EnumerateArray())
            {
                yield return new object[] { vectorCase.GetProperty("name").GetString()! };
            }
        }

        private static JsonElement FindCase(JsonDocument vectors, string name)
        {
            return vectors.RootElement.GetProperty("jwt").GetProperty("cases").EnumerateArray()
                .Single(c => c.GetProperty("name").GetString() == name);
        }

        private static string Base64Url(byte[] bytes)
        {
            return Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        private static string Jwt(byte[] payload)
        {
            var header = Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
            return $"{header}.{Base64Url(payload)}.sig";
        }

        /// <summary>The payload segment as JSON text; raw fields are spliced in verbatim so parsers cannot mangle them.</summary>
        private static string PayloadText(JsonElement vectorCase)
        {
            if (vectorCase.TryGetProperty("payload", out var payload))
            {
                return payload.GetRawText();
            }

            var members = new List<string>();
            if (vectorCase.TryGetProperty("expRaw", out var expRaw))
            {
                members.Add("\"exp\":" + expRaw.GetString());
            }
            else if (!vectorCase.TryGetProperty("exp", out var exp))
            {
                members.Add("\"exp\":" + DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
            }
            else if (!(exp.TryGetProperty("omit", out var omit) && omit.GetBoolean()))
            {
                members.Add("\"exp\":" + exp.GetProperty("value").GetRawText());
            }

            if (vectorCase.TryGetProperty("issRaw", out var issRaw))
            {
                members.Add("\"iss\":" + issRaw.GetString());
            }
            else if (vectorCase.TryGetProperty("iss", out var iss))
            {
                members.Add("\"iss\":" + iss.GetRawText());
            }

            if (vectorCase.TryGetProperty("audRaw", out var audRaw))
            {
                members.Add("\"aud\":" + audRaw.GetString());
            }
            else if (vectorCase.TryGetProperty("aud", out var aud))
            {
                members.Add("\"aud\":" + aud.GetRawText());
            }

            return "{" + string.Join(",", members) + "}";
        }

        private static string TokenFor(JsonElement vectorCase)
        {
            var header = Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
            var payload = Base64Url(Encoding.UTF8.GetBytes(PayloadText(vectorCase)));
            var signature = vectorCase.TryGetProperty("signature", out var sig) ? sig.GetString() : "sig";
            return $"{header}.{payload}.{signature}";
        }

        private static string TokenWith(string iss, string aud)
        {
            return Jwt(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
            {
                ["exp"] = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds(),
                ["iss"] = iss,
                ["aud"] = aud
            }));
        }

        /// <summary>Whether the case carries the standard one-hour expiry, so the token must not read as expired.</summary>
        private static bool HasStandardExpiry(JsonElement vectorCase)
        {
            return !vectorCase.TryGetProperty("payload", out _)
                && !vectorCase.TryGetProperty("exp", out _)
                && !vectorCase.TryGetProperty("expRaw", out _);
        }

        /// <summary>When the case pins an expiry, the service must hold exactly it (or none when the vector says null).</summary>
        private static void AssertExpiry(AuthService service, JsonElement vectorCase)
        {
            if (!vectorCase.TryGetProperty("expectedExpiresAtMs", out var expected))
            {
                return;
            }

            var field = typeof(AuthService).GetField("_tokenExpiresAt", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var actual = (long?)field.GetValue(service);
            if (expected.ValueKind == JsonValueKind.Null)
            {
                actual.Should().BeNull();
            }
            else
            {
                actual.Should().Be(expected.GetInt64());
            }
        }

        private static List<string> ExpectedMessages(JsonElement vectorCase)
        {
            return vectorCase.GetProperty("messages").EnumerateArray().Select(m => m.GetString()!).ToList();
        }

        private static AuthService ServiceLoggingTo(List<string> messages, string? expectedIssuer = null)
        {
            return new AuthService(BaseUrl, new AuthServiceOptions
            {
                ExpectedIssuer = expectedIssuer,
                Logger = SdkLogger.Create(messages.Add)
            });
        }

        private static string LoginResponse(string accessToken)
        {
            return JsonSerializer.Serialize(new
            {
                party = new { id = "party_1", email = "p@example.com", name = "P", kind = "user" },
                accessToken,
                refreshToken = "refresh-1",
                expiresIn = 900
            });
        }

        private static string RefreshResponse(string accessToken)
        {
            return JsonSerializer.Serialize(new { accessToken, refreshToken = "refresh-2", expiresIn = 900 });
        }

        private static AuthService ServiceOver(string loginBody, string refreshBody, List<string> messages)
        {
            var stub = new StubHttpHandler(r => StubHttpHandler.Json(
                HttpStatusCode.OK, r.Path == "/api/auth/refresh" ? refreshBody : loginBody));
            var http = new HttpClient(stub) { BaseAddress = new Uri(BaseUrl + "/") };
            return new AuthService(http, new AuthServiceOptions { Logger = SdkLogger.Create(messages.Add) });
        }

        /// <summary>The fixture's expected values are the SDK defaults.</summary>
        [Fact]
        public void TheSharedExpectedValuesAreTheDefaults()
        {
            using var vectors = ParityVectors.Load();
            var jwt = vectors.RootElement.GetProperty("jwt");
            jwt.GetProperty("expectedIssuer").GetString().Should().Be("capsara.api");
            jwt.GetProperty("expectedAudience").GetString().Should().Be("capsara.api:app");
        }

        /// <summary>SetToken reports exactly the fixture's messages for each case.</summary>
        /// <param name="name">The fixture case.</param>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public void SetToken_ReportsExactlyTheFixtureMessages(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = FindCase(vectors, name);
            var messages = new List<string>();
            var service = ServiceLoggingTo(messages);

            service.SetToken(TokenFor(vectorCase));

            messages.Should().Equal(ExpectedMessages(vectorCase));
            service.IsAuthenticated.Should().BeTrue();
            if (HasStandardExpiry(vectorCase))
            {
                service.IsTokenExpired().Should().BeFalse();
            }

            AssertExpiry(service, vectorCase);
        }

        /// <summary>SetTokens reports exactly the fixture's messages for each case.</summary>
        /// <param name="name">The fixture case.</param>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public void SetTokens_ReportsExactlyTheFixtureMessages(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = FindCase(vectors, name);
            var messages = new List<string>();
            var service = ServiceLoggingTo(messages);

            service.SetTokens(TokenFor(vectorCase), "refresh-1");

            messages.Should().Equal(ExpectedMessages(vectorCase));
            service.IsAuthenticated.Should().BeTrue();
            service.CanRefresh.Should().BeTrue();
            if (HasStandardExpiry(vectorCase))
            {
                service.IsTokenExpired().Should().BeFalse();
            }

            AssertExpiry(service, vectorCase);
        }

        /// <summary>Login checks the issued token even when the response carries expiresIn.</summary>
        /// <param name="name">The fixture case.</param>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public async Task Login_WithExpiresIn_ReportsExactlyTheFixtureMessages(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = FindCase(vectors, name);
            var token = TokenFor(vectorCase);
            var messages = new List<string>();
            var service = ServiceOver(LoginResponse(token), "{}", messages);

            await service.LoginAsync(new AuthCredentials("party_1", "pw"));

            messages.Should().Equal(ExpectedMessages(vectorCase));
            service.GetToken().Should().Be(token);
            service.IsTokenExpired().Should().BeFalse();
        }

        /// <summary>Refresh checks the issued token even when the response carries expiresIn.</summary>
        /// <param name="name">The fixture case.</param>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public async Task Refresh_WithExpiresIn_ReportsExactlyTheFixtureMessages(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = FindCase(vectors, name);
            var token = TokenFor(vectorCase);
            var messages = new List<string>();
            var service = ServiceOver("{}", RefreshResponse(token), messages);
            service.SetTokens(TokenWith("capsara.api", "capsara.api:app"), "refresh-1");

            var refreshed = await service.RefreshAsync();

            refreshed.Should().BeTrue();
            messages.Should().Equal(ExpectedMessages(vectorCase));
            service.GetToken().Should().Be(token);
            service.IsTokenExpired().Should().BeFalse();
        }

        /// <summary>The ExpectedIssuer option is compared, not just stored.</summary>
        [Fact]
        public void ComparesAgainstTheConfiguredIssuer()
        {
            var messages = new List<string>();
            var service = ServiceLoggingTo(messages, expectedIssuer: "custom");

            service.SetToken(TokenWith("capsara.api", "capsara.api:app"));

            messages.Should().Equal("JWT issuer mismatch: expected 'custom', got 'capsara.api'");
            service.IsAuthenticated.Should().BeTrue();
        }

        /// <summary>The client options reach the auth service and its logger.</summary>
        [Fact]
        public void ReachesTheClientLoggerThroughTheAccessTokenOption()
        {
            var messages = new List<string>();
            var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions
            {
                AccessToken = TokenWith("capsara.api", "capsara.api:app"),
                ExpectedAudience = "custom:aud",
                Logger = messages.Add
            });

            messages.Should().Equal("JWT audience mismatch: expected 'custom:aud', got 'capsara.api:app'");
            client.IsAuthenticated.Should().BeTrue();
        }

        /// <summary>Login decodes the issued token when the response carries no expiresIn.</summary>
        [Fact]
        public async Task Login_DecodesTheTokenWhenTheResponseCarriesNoExpiresIn()
        {
            var issued = TokenWith("other", "capsara.api:app");
            var body = "{\"party\":{\"id\":\"party_1\",\"email\":\"p@example.com\",\"name\":\"P\",\"kind\":\"user\"},"
                + "\"accessToken\":\"" + issued + "\",\"refreshToken\":\"refresh-1\"}";
            var messages = new List<string>();
            var service = ServiceOver(body, "{}", messages);

            await service.LoginAsync(new AuthCredentials("party_1", "pw"));

            messages.Should().Equal("JWT issuer mismatch: expected 'capsara.api', got 'other'");
            service.GetToken().Should().Be(issued);
            service.IsTokenExpired().Should().BeFalse();
        }

        /// <summary>With no logger the check stays silent and never throws.</summary>
        [Fact]
        public void NoLogger_StaysSilentAndNeverThrows()
        {
            var service = new AuthService(BaseUrl, new AuthServiceOptions());

            var act = () => service.SetToken(TokenWith("other", "other"));

            act.Should().NotThrow();
            service.IsAuthenticated.Should().BeTrue();
        }
    }
}
