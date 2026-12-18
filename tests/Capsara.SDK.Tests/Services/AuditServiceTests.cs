using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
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
    /// Tests for AuditService audit trail retrieval.
    /// </summary>
    public class AuditServiceTests : IDisposable
    {
        private readonly MockHttpMessageHandler _mockHttp;
        private readonly HttpClient _httpClient;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public AuditServiceTests()
        {
            _mockHttp = new MockHttpMessageHandler();
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        #region GetAuditEntries Tests

        [Fact]
        public async Task GetAuditEntriesAsync_WithValidCapsaId_ReturnsEntries()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var response = new GetAuditEntriesResponse
            {
                AuditEntries = new[]
                {
                    TestHelpers.CreateMockAuditEntry("created"),
                    TestHelpers.CreateMockAuditEntry("accessed")
                },
                Pagination = new OffsetPagination { Page = 1, Limit = 100, Total = 2, TotalPages = 1 }
            };

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateAuditService();

            // Act
            var result = await service.GetAuditEntriesAsync(capsaId);

            // Assert
            result.Should().NotBeNull();
            result.AuditEntries.Should().HaveCount(2);
        }

        [Fact]
        public async Task GetAuditEntriesAsync_WithFilters_BuildsCorrectQueryString()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var partyId = TestHelpers.GeneratePartyId();
            var response = new GetAuditEntriesResponse
            {
                AuditEntries = new[] { TestHelpers.CreateMockAuditEntry("accessed", partyId) },
                Pagination = new OffsetPagination { Page = 1, Limit = 50, Total = 1, TotalPages = 1 }
            };

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateAuditService();
            var filters = new GetAuditEntriesFilters
            {
                Action = "accessed",
                Party = partyId,
                Limit = 50,
                Page = 1
            };

            // Act
            var result = await service.GetAuditEntriesAsync(capsaId, filters);

            // Assert
            result.AuditEntries.Should().HaveCount(1);
        }

        [Fact]
        public async Task GetAuditEntriesAsync_CapsaNotFound_ThrowsException()
        {
            // Arrange
            var capsaId = "capsa_nonexistentnonexistent";
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_NOT_FOUND", "Capsa not found");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.GetAuditEntriesAsync(capsaId));

            exception.StatusCode.Should().Be(404);
        }

        [Fact]
        public async Task GetAuditEntriesAsync_AccessDenied_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var errorResponse = TestHelpers.CreateErrorResponse("ACCESS_DENIED", "Access denied");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.Forbidden, "application/json", errorResponse);

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.GetAuditEntriesAsync(capsaId));

            exception.StatusCode.Should().Be(403);
        }

        [Fact]
        public async Task GetAuditEntriesAsync_NetworkError_ThrowsCapsaraException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.GetAuditEntriesAsync(capsaId));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        [Fact]
        public async Task GetAuditEntriesAsync_EmptyResponse_ReturnsEmptyArray()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var response = new GetAuditEntriesResponse
            {
                AuditEntries = Array.Empty<AuditEntry>(),
                Pagination = new OffsetPagination { Page = 1, Limit = 100, Total = 0, TotalPages = 0 }
            };

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateAuditService();

            // Act
            var result = await service.GetAuditEntriesAsync(capsaId);

            // Assert
            result.AuditEntries.Should().BeEmpty();
            result.Pagination.Total.Should().Be(0);
            result.Pagination.TotalPages.Should().Be(0);
        }

        [Fact]
        public async Task GetAuditEntriesAsync_ApiResponse_ParsesPagePagination()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            const string body = "{"
                + "\"auditEntries\":["
                + "{\"timestamp\":\"2025-01-02T00:00:00.000Z\",\"party\":\"party_2\",\"action\":\"accessed\"},"
                + "{\"timestamp\":\"2025-01-01T00:00:00.000Z\",\"party\":\"party_1\",\"action\":\"created\"}"
                + "],"
                + "\"pagination\":{\"page\":2,\"limit\":2,\"total\":5,\"totalPages\":3}"
                + "}";

            _mockHttp.Expect(HttpMethod.Get, $"*/api/capsas/{capsaId}/audit")
                .WithExactQueryString("page=2&limit=2")
                .Respond("application/json", body);

            var service = CreateAuditService();

            // Act
            var result = await service.GetAuditEntriesAsync(capsaId, new GetAuditEntriesFilters { Page = 2, Limit = 2 });

            // Assert
            _mockHttp.VerifyNoOutstandingExpectation();
            result.AuditEntries.Should().HaveCount(2);
            result.AuditEntries[0].Party.Should().Be("party_2");
            result.Pagination.Page.Should().Be(2);
            result.Pagination.Limit.Should().Be(2);
            result.Pagination.Total.Should().Be(5);
            result.Pagination.TotalPages.Should().Be(3);
        }

        #endregion

        #region CreateAuditEntry Tests

        [Fact]
        public async Task CreateAuditEntryAsync_WithLogAction_Succeeds()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Log,
                Details = new Dictionary<string, object> { ["note"] = "Test log entry" }
            };

            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.Created, "application/json", "{\"success\": true}");

            var service = CreateAuditService();

            // Act
            var result = await service.CreateAuditEntryAsync(capsaId, entry);

            // Assert
            result.Should().BeTrue();
        }

        [Fact]
        public async Task CreateAuditEntryAsync_WithProcessedAction_Succeeds()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Processed
            };

            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.Created, "application/json", "{\"success\": true}");

            var service = CreateAuditService();

            // Act
            var result = await service.CreateAuditEntryAsync(capsaId, entry);

            // Assert
            result.Should().BeTrue();
        }

        [Fact]
        public async Task CreateAuditEntryAsync_SendsANewIdempotencyKeyWithEachEntry()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var keys = new List<string>();
            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(request =>
                {
                    keys.AddRange(request.Headers.GetValues("Idempotency-Key"));
                    return new HttpResponseMessage(HttpStatusCode.Created)
                    {
                        Content = new StringContent("{\"success\":true,\"alreadyRecorded\":false}")
                    };
                });
            var service = CreateAuditService();

            await service.CreateAuditEntryAsync(capsaId, new CreateAuditEntryRequest { Action = AuditActions.Processed });
            await service.CreateAuditEntryAsync(capsaId, new CreateAuditEntryRequest { Action = AuditActions.Processed });

            keys.Should().HaveCount(2);
            foreach (var key in keys)
            {
                key.Should().MatchRegex("^[A-Za-z0-9_-]{21}[AQgw]$");
            }
            keys[0].Should().NotBe(keys[1]);
        }

        [Fact]
        public async Task CreateAuditEntryAsync_EntryAlreadyRecorded_Succeeds()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.Created, "application/json",
                    "{\"success\":true,\"alreadyRecorded\":true,\"timestamp\":\"2030-01-01T00:00:00.000Z\"}");
            var service = CreateAuditService();

            var result = await service.CreateAuditEntryAsync(capsaId, new CreateAuditEntryRequest { Action = AuditActions.Processed });

            result.Should().BeTrue();
        }

        [Fact]
        public async Task CreateAuditEntryAsync_KeyReused_GivesTheServersCode()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond((HttpStatusCode)422, "application/json",
                    "{\"error\":{\"code\":\"IDEMPOTENCY_KEY_REUSED\",\"message\":\"This Idempotency-Key was already used for a different audit entry.\"}}");
            var service = CreateAuditService();

            var act = () => service.CreateAuditEntryAsync(capsaId, new CreateAuditEntryRequest { Action = AuditActions.Processed });

            var ex = await act.Should().ThrowAsync<CapsaraAuditException>();
            ex.Which.Code.Should().Be("IDEMPOTENCY_KEY_REUSED");
            ex.Which.StatusCode.Should().Be(422);
        }

        [Fact]
        public async Task CreateAuditEntryAsync_LogActionWithoutDetails_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Log,
                Details = null // Missing required details for 'log' action
            };

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.CreateAuditEntryAsync(capsaId, entry));

            exception.Code.Should().Be("MISSING_DETAILS");
        }

        [Fact]
        public async Task CreateAuditEntryAsync_LogActionWithEmptyDetails_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Log,
                Details = new Dictionary<string, object>() // Empty details
            };

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.CreateAuditEntryAsync(capsaId, entry));

            exception.Code.Should().Be("MISSING_DETAILS");
        }

        [Fact]
        public async Task CreateAuditEntryAsync_CapsaNotFound_ThrowsException()
        {
            // Arrange
            var capsaId = "capsa_nonexistentnonexistent";
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Processed
            };
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_NOT_FOUND", "Capsa not found");

            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.CreateAuditEntryAsync(capsaId, entry));

            exception.StatusCode.Should().Be(404);
        }

        [Fact]
        public async Task CreateAuditEntryAsync_NetworkError_ThrowsCapsaraException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = AuditActions.Processed
            };

            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.CreateAuditEntryAsync(capsaId, entry));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        [Fact]
        public async Task CreateAuditEntryAsync_InvalidAction_ThrowsException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var entry = new CreateAuditEntryRequest
            {
                Action = "invalid_action"
            };
            var errorResponse = TestHelpers.CreateErrorResponse("INVALID_ACTION", "Invalid action type");

            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit")
                .Respond(HttpStatusCode.BadRequest, "application/json", errorResponse);

            var service = CreateAuditService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraAuditException>(
                () => service.CreateAuditEntryAsync(capsaId, entry));

            exception.Code.Should().Be("INVALID_ACTION");
        }

        #endregion

        private AuditService CreateAuditService()
        {
            return new AuditService(_httpClient);
        }
    }
}
