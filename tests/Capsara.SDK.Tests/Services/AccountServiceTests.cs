using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for AccountService API operations.
    /// </summary>
    public class AccountServiceTests : IDisposable
    {
        private readonly MockHttpMessageHandler _mockHttp;
        private readonly HttpClient _httpClient;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public AccountServiceTests()
        {
            _mockHttp = new MockHttpMessageHandler();
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        /// <summary>What the server answers a registered key with: a bundle it holds and a fingerprint.</summary>
        private static string KeyAnswer(string fingerprint) =>
            "{\"publicKeyBundle\":" + JsonSerializer.Serialize(TestKeys.Secondary.PublicKeyBundle) + ",\"publicKeyFingerprint\":\"" + fingerprint + "\"}";

        private static string KeyResponse(TestKey key, string bundleMember = "publicKeyBundle") =>
            "{\"" + bundleMember + "\":" + JsonSerializer.Serialize(key.PublicKeyBundle) + ",\"publicKeyFingerprint\":\"" + key.Fingerprint + "\"}";

        private static string BodyOf(HttpRequestMessage request) =>
            request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();

        #region GetCurrentPublicKey Tests

        [Fact]
        public async Task GetCurrentPublicKeyAsync_WithValidKey_ReturnsPublicKeyInfo()
        {
            var key = TestKeys.Primary;
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond("application/json", KeyResponse(key));

            var result = await CreateAccountService().GetCurrentPublicKeyAsync();

            result.Should().NotBeNull();
            result!.PublicKeyBundle.Should().NotBeNull();
            result.PublicKeyBundle!.MlKem1024PublicKey.Should().Be(key.PublicKeyBundle.MlKem1024PublicKey);
            result.PublicKeyBundle.Fingerprint().Should().Be(key.Fingerprint);
            result.KeyFingerprint.Should().Be(key.Fingerprint);
            result.IsActive.Should().BeTrue();
        }

        [Theory]
        [InlineData("{\"publicKeyBundle\":null,\"publicKeyFingerprint\":null}")]
        [InlineData("{\"publicKeyFingerprint\":null}")]
        [InlineData("{}")]
        public async Task GetCurrentPublicKeyAsync_ServerReportsNoKey_ReturnsNull(string body)
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond("application/json", body);

            var result = await CreateAccountService().GetCurrentPublicKeyAsync();

            result.Should().BeNull();
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_KeyUnderTheOldPublicKeyName_ReadsAsNoKey()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond("application/json", "{\"publicKey\":\"-----BEGIN PUBLIC KEY-----\",\"publicKeyFingerprint\":\"f\"}");

            var result = await CreateAccountService().GetCurrentPublicKeyAsync();

            result.Should().BeNull();
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_NotFound_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond(HttpStatusCode.NotFound, "application/json", "{\"error\":{\"code\":\"PARTY_NOT_FOUND\",\"message\":\"Party not found\"}}");

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("PARTY_NOT_FOUND");
            ex.StatusCode.Should().Be(404);
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_ServerError_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond(HttpStatusCode.InternalServerError);

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("HTTP_500");
            ex.StatusCode.Should().Be(500);
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_NetworkError_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Throw(new HttpRequestException("Network error"));

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            (await act.Should().ThrowAsync<CapsaraException>()).Which.Code.Should().Be("NETWORK_ERROR");
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_UnparseableBody_ThrowsInvalidResponse()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond("application/json", "not json");

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            (await act.Should().ThrowAsync<CapsaraException>()).Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Theory]
        [InlineData("[]")]
        [InlineData("\"ok\"")]
        [InlineData("")]
        public async Task GetCurrentPublicKeyAsync_BodyThatIsNotAnObject_ThrowsInvalidResponse(string body)
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond("application/json", body);

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            (await act.Should().ThrowAsync<CapsaraException>()).Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_DuplicateMemberInsideTheBundle_ThrowsInvalidPublicKey()
        {
            var text = KeyResponse(TestKeys.Primary);
            var member = "\"suite\":\"CAPSARA-PQ1\"";
            var duplicated = text.Replace(member, member + "," + member);
            duplicated.Should().NotBe(text);
            _mockHttp.When(HttpMethod.Get, "*/api/account/key").Respond("application/json", duplicated);

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("INVALID_PUBLIC_KEY");
            ex.Message.Should().Be(SuiteCodes.MessageFor(SuiteCodes.InvalidPublicKey));
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_DuplicateMemberElsewhere_ThrowsValidationError()
        {
            var text = KeyResponse(TestKeys.Primary);
            var duplicated = "{\"publicKeyFingerprint\":\"x\"," + text.Substring(1);
            _mockHttp.When(HttpMethod.Get, "*/api/account/key").Respond("application/json", duplicated);

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("Invalid JSON: duplicate member name.");
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_BytesThatAreNotValidUtf8_ThrowsInvalidResponse()
        {
            var bytes = new byte[] { 0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d };
            _mockHttp.When(HttpMethod.Get, "*/api/account/key")
                .Respond(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task GetCurrentPublicKeyAsync_UnpairedSurrogateEscapeElsewhere_ThrowsValidationErrorWithTheNotUnicodeMessage()
        {
            var text = KeyResponse(TestKeys.Primary);
            var escaped = "{\"note\":\"\\ud800\"," + text.Substring(1);
            _mockHttp.When(HttpMethod.Get, "*/api/account/key").Respond("application/json", escaped);

            Func<Task> act = () => CreateAccountService().GetCurrentPublicKeyAsync();

            var ex = (await act.Should().ThrowAsync<CapsaraException>()).Which;
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("Invalid JSON: text is not well-formed Unicode.");
        }

        #endregion

        #region AddPublicKey Tests

        [Fact]
        public async Task AddPublicKeyAsync_WithValidKey_ReturnsPublicKeyInfo()
        {
            var key = TestKeys.Primary;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond("application/json", KeyResponse(key));

            var result = await CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint);

            result.Should().NotBeNull();
            result.PublicKeyBundle!.MlDsa87PublicKey.Should().Be(key.PublicKeyBundle.MlDsa87PublicKey);
            result.KeyFingerprint.Should().Be(key.Fingerprint);
            result.IsActive.Should().BeTrue();
        }

        [Fact]
        public async Task AddPublicKeyAsync_SendsTheBundleAsAnObjectWithItsFingerprintAndNoPublicKeyMember()
        {
            var key = TestKeys.Primary;
            string? body = null;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(request =>
            {
                body = BodyOf(request);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(KeyResponse(key), System.Text.Encoding.UTF8, "application/json")
                };
            });

            await CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint);

            using var document = JsonDocument.Parse(body!);
            var root = document.RootElement;
            root.GetProperty("publicKeyBundle").ValueKind.Should().Be(JsonValueKind.Object);
            root.GetProperty("publicKeyBundle").GetProperty("suite").GetString().Should().Be("CAPSARA-PQ1");
            root.GetProperty("publicKeyBundle").GetProperty("mlKem1024PublicKey").GetString().Should().Be(key.PublicKeyBundle.MlKem1024PublicKey);
            root.GetProperty("publicKeyFingerprint").GetString().Should().Be(key.Fingerprint);
            root.TryGetProperty("publicKey", out _).Should().BeFalse();
            root.TryGetProperty("reason", out _).Should().BeFalse();
        }

        [Theory]
        [InlineData("Key rotation", true)]
        [InlineData("", false)]
        [InlineData(null, false)]
        public async Task AddPublicKeyAsync_Reason_IsSentOnlyWhenGiven(string? reason, bool sent)
        {
            var key = TestKeys.Primary;
            string? body = null;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(request =>
            {
                body = BodyOf(request);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(KeyResponse(key), System.Text.Encoding.UTF8, "application/json")
                };
            });

            await CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint, reason);

            using var document = JsonDocument.Parse(body!);
            document.RootElement.TryGetProperty("reason", out var value).Should().Be(sent);
            if (sent) value.GetString().Should().Be(reason);
        }

        [Fact]
        public async Task AddPublicKeyAsync_ResponseWithoutBundle_IsAMalformedResponseNamingTheBundle()
        {
            var key = TestKeys.Primary;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond("application/json", "{}");

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(() => CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("member").GetString().Should().Be("publicKeyBundle");
        }

        [Fact]
        public async Task AddPublicKeyAsync_NullBundle_Throws()
        {
            Func<Task> act = () => CreateAccountService().AddPublicKeyAsync(null!, "f");

            await act.Should().ThrowAsync<ArgumentNullException>();
        }

        [Fact]
        public async Task AddPublicKeyAsync_InvalidKey_ThrowsException()
        {
            var errorResponse = TestHelpers.CreateErrorResponse("INVALID_PUBLIC_KEY", "Invalid public key format");

            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond(HttpStatusCode.BadRequest, "application/json", errorResponse);

            var exception = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => CreateAccountService().AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "invalid-fingerprint"));

            exception.StatusCode.Should().Be(400);
            exception.Code.Should().Be("INVALID_PUBLIC_KEY");
        }

        [Fact]
        public async Task AddPublicKeyAsync_DuplicateMemberInsideTheResponseBundle_ThrowsInvalidPublicKey()
        {
            var key = TestKeys.Primary;
            var text = KeyResponse(key);
            var member = "\"suite\":\"CAPSARA-PQ1\"";
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond("application/json", text.Replace(member, member + "," + member));

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint));

            ex.Code.Should().Be("INVALID_PUBLIC_KEY");
        }

        [Fact]
        public async Task AddPublicKeyAsync_DuplicateMemberElsewhereInTheResponse_ThrowsValidationError()
        {
            var key = TestKeys.Primary;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond("application/json", "{\"publicKeyFingerprint\":\"x\"," + KeyResponse(key).Substring(1));

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("Invalid JSON: duplicate member name.");
        }

        [Fact]
        public async Task AddPublicKeyAsync_ResponseThatIsNotJson_ThrowsInvalidResponse()
        {
            var key = TestKeys.Primary;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond("application/json", "not json");

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => CreateAccountService().AddPublicKeyAsync(key.PublicKeyBundle, key.Fingerprint));

            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task AddPublicKeyAsync_Unauthorized_ThrowsException()
        {
            // Arrange
            var errorResponse = TestHelpers.CreateErrorResponse("UNAUTHORIZED", "Not authenticated");

            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond(HttpStatusCode.Unauthorized, "application/json", errorResponse);

            var service = CreateAccountService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => service.AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "fingerprint"));

            exception.StatusCode.Should().Be(401);
        }

        [Fact]
        public async Task AddPublicKeyAsync_NetworkError_ThrowsException()
        {
            // Arrange
            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateAccountService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => service.AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "fingerprint"));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        #endregion

        #region GetKeyHistory Tests

        [Fact]
        public async Task GetKeyHistoryAsync_ReadsKeyHistoryEntries()
        {
            // Arrange: the API's shape, newest first, current key not included
            const string body = "{\"keyHistory\":[" +
                "{\"keyFingerprint\":\"bbbb\",\"rotatedAt\":\"2026-11-02T00:00:00.000Z\",\"rotatedBy\":\"party_a\",\"reason\":\"scheduled\",\"envelopesAffected\":12}," +
                "{\"keyFingerprint\":\"aaaa\",\"rotatedAt\":\"2026-10-01T00:00:00.000Z\",\"rotatedBy\":\"party_a\",\"envelopesAffected\":0}" +
                "],\"total\":2}";

            _mockHttp.When(HttpMethod.Get, "*/api/account/key/history")
                .Respond("application/json", body);

            var service = CreateAccountService();

            // Act
            var result = await service.GetKeyHistoryAsync();

            // Assert
            result.Should().HaveCount(2);
            result[0].KeyFingerprint.Should().Be("bbbb");
            result[0].RotatedAt.Should().Be("2026-11-02T00:00:00.000Z");
            result[0].RotatedBy.Should().Be("party_a");
            result[0].Reason.Should().Be("scheduled");
            result[0].EnvelopesAffected.Should().Be(12);
            result[1].KeyFingerprint.Should().Be("aaaa");
            result[1].Reason.Should().BeNull();
        }

        [Fact]
        public async Task GetKeyHistoryAsync_EmptyHistory_ReturnsEmptyArray()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key/history")
                .Respond("application/json", "{\"keyHistory\":[],\"total\":0}");

            var service = CreateAccountService();

            var result = await service.GetKeyHistoryAsync();

            result.Should().BeEmpty();
        }

        [Fact]
        public async Task GetKeyHistoryAsync_ServerError_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key/history")
                .Respond(HttpStatusCode.InternalServerError, "application/json",
                    "{\"error\":{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"An unexpected error occurred\"}}");

            var service = CreateAccountService();

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(() => service.GetKeyHistoryAsync());

            ex.Code.Should().Be("INTERNAL_SERVER_ERROR");
            ex.StatusCode.Should().Be(500);
        }

        [Fact]
        public async Task GetKeyHistoryAsync_Unauthorized_Throws()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key/history")
                .Respond(HttpStatusCode.Unauthorized, "application/json",
                    "{\"error\":{\"code\":\"INVALID_TOKEN\",\"message\":\"Token expired\"}}");

            var service = CreateAccountService();

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(() => service.GetKeyHistoryAsync());

            ex.Code.Should().Be("INVALID_TOKEN");
        }

        [Fact]
        public async Task GetKeyHistoryAsync_NetworkError_ThrowsNetworkError()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/account/key/history")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateAccountService();

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(() => service.GetKeyHistoryAsync());

            ex.Code.Should().Be("NETWORK_ERROR");
        }

        #endregion

        #region RotateKey Tests

        [Fact]
        public async Task RotateKeyAsync_GeneratesNewBundleAndRegistersIt()
        {
            string? body = null;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(request =>
            {
                body = BodyOf(request);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(KeyAnswer("from-server"), System.Text.Encoding.UTF8, "application/json")
                };
            });

            var result = await CreateAccountService().RotateKeyAsync();

            result.KeyBundle.Should().NotBeNull();
            result.KeyBundle.PublicKeyBundle.Should().NotBeNull();
            result.KeyBundle.PrivateKeyBundle.Should().NotBeNullOrEmpty();
            result.KeyBundle.PublicKeyFingerprint.Should().Be(result.KeyBundle.PublicKeyBundle.Fingerprint());
            result.ServerInfo.Should().NotBeNull();
            result.ServerInfo.KeyFingerprint.Should().Be("from-server");
            using var document = JsonDocument.Parse(body!);
            document.RootElement.GetProperty("publicKeyFingerprint").GetString().Should().Be(result.KeyBundle.PublicKeyFingerprint);
            document.RootElement.GetProperty("publicKeyBundle").GetProperty("mlKem1024PublicKey").GetString()
                .Should().Be(result.KeyBundle.PublicKeyBundle.MlKem1024PublicKey);
        }

        [Fact]
        public async Task RotateKeyAsync_ServerError_ThrowsException()
        {
            // Arrange
            var errorResponse = TestHelpers.CreateErrorResponse("SERVER_ERROR", "Internal server error");

            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond(HttpStatusCode.InternalServerError, "application/json", errorResponse);

            var service = CreateAccountService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAccountException>(
                () => service.RotateKeyAsync());

            exception.StatusCode.Should().Be(500);
        }

        [Fact]
        public async Task RotateKeyAsync_CallbackGetsKeyBundleBeforeRegistration()
        {
            var posts = 0;
            var postsSeenByCallback = -1;
            GeneratedKeyBundle? handed = null;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(_ =>
            {
                posts++;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(KeyAnswer("fp"), System.Text.Encoding.UTF8, "application/json")
                };
            });

            var result = await CreateAccountService().RotateKeyAsync(new RotateKeyOptions
            {
                OnKeyBundleGenerated = keyBundle =>
                {
                    postsSeenByCallback = posts;
                    handed = keyBundle;
                    return Task.CompletedTask;
                }
            });

            postsSeenByCallback.Should().Be(0);
            posts.Should().Be(1);
            handed.Should().BeSameAs(result.KeyBundle);
        }

        [Fact]
        public async Task RotateKeyAsync_RegistrationFails_CallbackStillHadKeyBundle()
        {
            _mockHttp.When(HttpMethod.Post, "*/api/account/key")
                .Respond(HttpStatusCode.ServiceUnavailable, "application/json", TestHelpers.CreateErrorResponse("SERVICE_UNAVAILABLE", "Down"));
            GeneratedKeyBundle? handed = null;

            Func<Task> act = () => CreateAccountService().RotateKeyAsync(new RotateKeyOptions
            {
                OnKeyBundleGenerated = keyBundle =>
                {
                    handed = keyBundle;
                    return Task.CompletedTask;
                }
            });

            await act.Should().ThrowAsync<CapsaraException>();
            handed.Should().NotBeNull();
            handed!.PrivateKeyBundle.Should().NotBeNullOrEmpty();
            KeyBundles.LoadPrivateBundle(handed.PrivateKeyBundle).Dispose();
        }

        [Fact]
        public async Task RotateKeyAsync_CallbackThrows_NothingRegistered()
        {
            var posts = 0;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(_ =>
            {
                posts++;
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

            Func<Task> act = () => CreateAccountService().RotateKeyAsync(new RotateKeyOptions
            {
                OnKeyBundleGenerated = _ => throw new InvalidOperationException("vault unavailable")
            });

            await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("vault unavailable");
            posts.Should().Be(0);
        }

        [Theory]
        [InlineData("compromised", "\"reason\":\"compromised\"")]
        [InlineData("", null)]
        public async Task RotateKeyAsync_Reason_IsSentOnlyWhenGiven(string reason, string? expected)
        {
            string? body = null;
            _mockHttp.When(HttpMethod.Post, "*/api/account/key").Respond(request =>
            {
                body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(KeyAnswer("f"), System.Text.Encoding.UTF8, "application/json")
                };
            });

            await CreateAccountService().RotateKeyAsync(new RotateKeyOptions { Reason = reason });

            if (expected == null)
            {
                body.Should().NotContain("reason");
            }
            else
            {
                body.Should().Contain(expected);
            }
        }

        #endregion

        private AccountService CreateAccountService()
        {
            return new AccountService(_httpClient);
        }
    }
}
