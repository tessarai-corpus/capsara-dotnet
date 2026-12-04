using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for DownloadService file download operations.
    /// </summary>
    public class DownloadServiceTests : IDisposable
    {
        private readonly MockHttpMessageHandler _mockHttp;
        private readonly MockHttpMessageHandler _mockBlobHttp;
        private readonly HttpClient _httpClient;
        private readonly HttpClient _blobHttpClient;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public DownloadServiceTests()
        {
            _mockHttp = new MockHttpMessageHandler();
            _mockBlobHttp = new MockHttpMessageHandler();
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
            _blobHttpClient = new HttpClient(_mockBlobHttp) { BaseAddress = new Uri("https://storage.test.com/") };
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _blobHttpClient.Dispose();
            _mockHttp.Dispose();
            _mockBlobHttp.Dispose();
        }

        #region Blob Retry Tests

        [Fact]
        public async Task DownloadEncryptedFileAsync_Blob429WithHint_RetriesAfterHint()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond("application/json", JsonSerializer.Serialize(new { fileId, downloadUrl = "https://storage.test.com/blob?sig=1", expiresAt = "x" }, JsonOptions));
            var blobCalls = 0;
            _mockBlobHttp.When(HttpMethod.Get, "https://storage.test.com/blob*").Respond(_ =>
            {
                if (++blobCalls == 1)
                {
                    var limited = new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent(string.Empty) };
                    limited.Headers.TryAddWithoutValidation("Retry-After", "0.5");
                    return limited;
                }

                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 1, 2, 3 }) };
            });
            var sleeps = new RecordedSleeps();
            using var blob = HttpClientFactory.CreateForBlob(null, _mockBlobHttp, new RetryConfig { Sleeper = sleeps.Sleeper, BaseDelay = TimeSpan.FromMilliseconds(1) });
            var service = new DownloadService(_httpClient, blob);

            var data = await service.DownloadEncryptedFileAsync(capsaId, fileId);

            data.Should().Equal(1, 2, 3);
            blobCalls.Should().Be(2);
            sleeps.Delays.Should().Equal(TimeSpan.FromMilliseconds(500));
        }

        [Fact]
        public async Task DownloadEncryptedFileAsync_Blob503Exhausted_ThrowsDownloadFailed()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond("application/json", JsonSerializer.Serialize(new { fileId, downloadUrl = "https://storage.test.com/blob?sig=1", expiresAt = "x" }, JsonOptions));
            var blobCalls = 0;
            _mockBlobHttp.When(HttpMethod.Get, "https://storage.test.com/blob*").Respond(_ =>
            {
                blobCalls++;
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = new StringContent(string.Empty) };
            });
            using var blob = HttpClientFactory.CreateForBlob(null, _mockBlobHttp, new RetryConfig { Sleeper = RecordedSleeps.NoWait, BaseDelay = TimeSpan.FromMilliseconds(1), MaxRetries = 2 });

            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => new DownloadService(_httpClient, blob).DownloadEncryptedFileAsync(capsaId, fileId));

            exception.Code.Should().Be("DOWNLOAD_FAILED");
            blobCalls.Should().Be(3);
        }

        #endregion

        #region GetFileDownloadUrl Tests

        [Fact]
        public async Task GetFileDownloadUrlAsync_ReturnsSignedUrl()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var expectedUrl = $"https://storage.test.com/files/{fileId}?sig=abc123";

            var response = new
            {
                fileId,
                downloadUrl = expectedUrl,
                expiresAt = DateTimeOffset.UtcNow.AddHours(1).ToString("o")
            };

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateDownloadService();

            // Act
            var (downloadUrl, expiresAt) = await service.GetFileDownloadUrlAsync(capsaId, fileId);

            // Assert
            downloadUrl.Should().Be(expectedUrl);
            expiresAt.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_WithCustomExpiration_SetsQueryParam()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var expectedUrl = "https://storage.test.com/files/test";

            var response = new { fileId, downloadUrl = expectedUrl, expiresAt = "2024-01-01T00:00:00Z" };

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateDownloadService();

            // Act
            var (downloadUrl, _) = await service.GetFileDownloadUrlAsync(capsaId, fileId, expiresInMinutes: 120);

            // Assert
            downloadUrl.Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_ExpirationAbove60_ClampsTo60()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var response = new { fileId, downloadUrl = "https://storage.test.com/files/test", expiresAt = "2024-01-01T00:00:00Z" };

            // Only a request carrying expires=60 matches; anything else gets the mock's default 404.
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download")
                .WithExactQueryString("expires=60")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateDownloadService();

            // Act
            var (downloadUrl, _) = await service.GetFileDownloadUrlAsync(capsaId, fileId, expiresInMinutes: 120);

            // Assert
            downloadUrl.Should().Be("https://storage.test.com/files/test");
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_FileNotFound_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = "file_nonexistent.enc";
            var errorResponse = TestHelpers.CreateErrorResponse("FILE_NOT_FOUND", "File not found");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be("FILE_NOT_FOUND");
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_CapsaNotFound_ThrowsException()
        {
            // Arrange
            var capsaId = "capsa_nonexistentnonexistent";
            var fileId = TestHelpers.GenerateFileId();
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_NOT_FOUND", "Capsa not found");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be("ENVELOPE_NOT_FOUND");
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_AccessDenied_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var errorResponse = TestHelpers.CreateErrorResponse("ACCESS_DENIED", "Access denied");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.Forbidden, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be("ACCESS_DENIED");
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_CapsaDeleted_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_DELETED", "Capsa is deleted");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.Gone, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be("ENVELOPE_DELETED");
        }

        [Fact]
        public async Task GetFileDownloadUrlAsync_NetworkError_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        #endregion

        #region DownloadEncryptedFile Tests

        [Fact]
        public async Task DownloadEncryptedFileAsync_FileNotFound_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = "file_nonexistent.enc";
            var errorResponse = TestHelpers.CreateErrorResponse("FILE_NOT_FOUND", "File not found");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.DownloadEncryptedFileAsync(capsaId, fileId));

            exception.Code.Should().Be("FILE_NOT_FOUND");
        }

        #endregion

        #region Expiration Validation Tests

        [Fact]
        public async Task GetFileDownloadUrlAsync_InvalidExpiration_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var errorResponse = TestHelpers.CreateErrorResponse("INVALID_EXPIRATION", "Expiration must be between 1 and 1440 minutes");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.BadRequest, "application/json", errorResponse);

            var service = CreateDownloadService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetFileDownloadUrlAsync(capsaId, fileId, expiresInMinutes: 0));

            exception.Code.Should().Be("INVALID_EXPIRATION");
        }

        #endregion

        [Theory]
        [InlineData("ENVELOPE_EXPIRED")]
        [InlineData("FILE_EXPIRED")]
        public async Task GetFileDownloadUrlAsync_Gone410_ThrowsCapsaExceptionWithCode(string code)
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var body = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"Expired\",\"details\":{{\"fileId\":\"{fileId}\",\"expiredAt\":\"2026-11-01T00:00:00.000Z\"}}}}}}";

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*")
                .Respond(HttpStatusCode.Gone, "application/json", body);

            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => CreateDownloadService().GetFileDownloadUrlAsync(capsaId, fileId));

            exception.Code.Should().Be(code);
            exception.StatusCode.Should().Be(410);
            exception.Details!.Value.GetProperty("fileId").GetString().Should().Be(fileId);
            exception.Details.Value.GetProperty("expiredAt").GetString().Should().Be("2026-11-01T00:00:00.000Z");
        }

        private DownloadService CreateDownloadService()
        {
            return new DownloadService(_httpClient, _blobHttpClient);
        }
    }
}
