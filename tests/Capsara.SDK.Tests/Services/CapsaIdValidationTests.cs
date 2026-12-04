using System;
using System.Net.Http;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// A capsa or file ID is checked before it is placed in a URL path: a malformed value is a
    /// VALIDATION_ERROR and no request is made.
    /// </summary>
    public class CapsaIdValidationTests : IDisposable
    {
        private const string ValidCapsaId = "capsa_AbC123_-AbC123_-AbC123";
        private const string ValidFileId = "file_AbC123_-.enc";

        private readonly MockHttpMessageHandler _mockHttp = new();
        private readonly HttpClient _httpClient;

        /// <summary>Makes a client whose every request is counted.</summary>
        public CapsaIdValidationTests()
        {
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
            _mockHttp.Fallback.Respond(System.Net.HttpStatusCode.InternalServerError);
        }

        /// <summary>Disposes the client and handler.</summary>
        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        /// <summary>Capsa IDs that are not capsa IDs, among them path and query injections.</summary>
        public static readonly TheoryData<string> BadCapsaIds = new()
        {
            "",
            "capsa_short",
            "capsa_AbC123_-AbC123_-AbC12",
            "capsa_AbC123_-AbC123_-AbC1234",
            "Capsa_AbC123_-AbC123_-AbC123",
            "capsa_AbC123_-AbC123_-AbC12/",
            "capsa_AbC123_-AbC123_-AbC12?",
            "capsa_AbC123_-AbC123_-AbC12#",
            "../capsas",
            "capsa_AbC123_-AbC123_-AbC123\n",
            "capsa_AbC123_-AbC123_-AbC123/files/x",
        };

        /// <summary>File IDs that are not file IDs.</summary>
        public static readonly TheoryData<string> BadFileIds = new()
        {
            "",
            "file_abc",
            "file_.enc",
            "file_a/b.enc",
            "file_a?b.enc",
            "file_a#b.enc",
            "..",
            "file_abc.enc\n",
            "file_" + "a" + ".enc/..",
        };

        private void NoRequestWasMade() => _mockHttp.GetMatchCount(_mockHttp.Fallback).Should().Be(0);

        /// <summary>A bad ID is refused before the GET.</summary>
        [Theory]
        [MemberData(nameof(BadCapsaIds))]
        public async Task GetCapsaAsync_BadId_IsValidationErrorWithoutARequest(string id)
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new CapsaService(_httpClient).GetCapsaAsync(id));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A bad ID is refused before the DELETE.</summary>
        [Theory]
        [MemberData(nameof(BadCapsaIds))]
        public async Task DeleteCapsaAsync_BadId_IsValidationErrorWithoutARequest(string id)
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new CapsaService(_httpClient).DeleteCapsaAsync(id));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A bad ID is refused before the audit GET.</summary>
        [Theory]
        [MemberData(nameof(BadCapsaIds))]
        public async Task GetAuditEntriesAsync_BadId_IsValidationErrorWithoutARequest(string id)
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new AuditService(_httpClient).GetAuditEntriesAsync(id));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A bad ID is refused before the audit POST.</summary>
        [Theory]
        [MemberData(nameof(BadCapsaIds))]
        public async Task CreateAuditEntryAsync_BadId_IsValidationErrorWithoutARequest(string id)
        {
            var entry = new CreateAuditEntryRequest { Action = AuditActions.Accessed };

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new AuditService(_httpClient).CreateAuditEntryAsync(id, entry));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A bad capsa ID is refused before the download URL request.</summary>
        [Theory]
        [MemberData(nameof(BadCapsaIds))]
        public async Task GetFileDownloadUrlAsync_BadCapsaId_IsValidationErrorWithoutARequest(string id)
        {
            var service = new DownloadService(_httpClient, _httpClient);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.GetFileDownloadUrlAsync(id, ValidFileId));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A bad file ID is refused before the download URL request.</summary>
        [Theory]
        [MemberData(nameof(BadFileIds))]
        public async Task GetFileDownloadUrlAsync_BadFileId_IsValidationErrorWithoutARequest(string id)
        {
            var service = new DownloadService(_httpClient, _httpClient);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.GetFileDownloadUrlAsync(ValidCapsaId, id));

            ex.Code.Should().Be("VALIDATION_ERROR");
            NoRequestWasMade();
        }

        /// <summary>A file ID over 100 characters is refused.</summary>
        [Fact]
        public async Task GetFileDownloadUrlAsync_FileIdOver100Characters_IsValidationError()
        {
            var service = new DownloadService(_httpClient, _httpClient);
            var longId = "file_" + new string('a', 92) + ".enc";

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.GetFileDownloadUrlAsync(ValidCapsaId, longId));

            longId.Length.Should().Be(101);
            ex.Code.Should().Be("VALIDATION_ERROR");
        }

        /// <summary>Well-formed IDs go through to the request.</summary>
        [Fact]
        public async Task WellFormedIds_ReachTheServer()
        {
            _mockHttp.Clear();
            _mockHttp.Expect(HttpMethod.Delete, $"*/api/capsas/{ValidCapsaId}").Respond(System.Net.HttpStatusCode.NoContent);
            _mockHttp.Expect(HttpMethod.Get, $"*/api/capsas/{ValidCapsaId}/files/{ValidFileId}/download*")
                .Respond("application/json", "{\"fileId\":\"" + ValidFileId + "\",\"downloadUrl\":\"https://storage.test.com/b\",\"expiresAt\":\"x\"}");

            await new CapsaService(_httpClient).DeleteCapsaAsync(ValidCapsaId);
            var (url, _) = await new DownloadService(_httpClient, _httpClient).GetFileDownloadUrlAsync(ValidCapsaId, ValidFileId);

            url.Should().Be("https://storage.test.com/b");
            _mockHttp.VerifyNoOutstandingExpectation();
        }
    }
}
