using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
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
    /// Tests for CapsaService envelope CRUD operations.
    /// </summary>
    public class CapsaServiceTests : IDisposable
    {
        private readonly MockHttpMessageHandler _mockHttp;
        private readonly HttpClient _httpClient;

        // Serialized the way the server sends a list: camelCase, and fields it has no value for are omitted
        // (the server never writes null for nextCursor, prevCursor or expiresAt)
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };

        public CapsaServiceTests()
        {
            _mockHttp = new MockHttpMessageHandler();
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);

        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        private const string Creator = "party_creator";
        private const string Recipient = "party_recipient";

        private static async Task<(BuiltCapsa Built, JsonObject Response)> BuiltResponseAsync(bool withFile = false)
        {
            var built = await TestHelpers.BuildCapsaAsync(
                Creator,
                TestKeys.Primary,
                Recipient,
                TestKeys.Secondary,
                structured: new System.Collections.Generic.Dictionary<string, object> { ["claim"] = "C-1" },
                files: withFile
                    ? new[] { new FileInput { Filename = "a.txt", Data = new byte[] { 1, 2, 3, 4, 5 } } }
                    : null);
            return (built, TestHelpers.ResponseObjectFor(built, Creator, TestKeys.Primary, Recipient));
        }

        private void ServeCapsa(string capsaId, string text) =>
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}").Respond("application/json", text);

        private void ServeCapsa(string capsaId, byte[] bytes) =>
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}").Respond(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(bytes)
            });

        #region GetCapsa Tests

        [Fact]
        public async Task GetCapsaAsync_WithValidId_ReturnsCapsa()
        {
            var (built, response) = await BuiltResponseAsync();
            var capsaId = built.Capsa.PackageId;
            ServeCapsa(capsaId, response.ToJsonString());

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.Should().NotBeNull();
            result.Id.Should().Be(capsaId);
            result.Creator.Should().Be(Creator);
        }

        [Fact]
        public async Task GetCapsaAsync_ReturnsTheTypedCapsaWithItsPostQuantumMembers()
        {
            var (built, response) = await BuiltResponseAsync(withFile: true);
            var capsaId = built.Capsa.PackageId;
            ServeCapsa(capsaId, response.ToJsonString());

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.Version.Should().Be("3.0.0");
            result.Suite.Should().Be("CAPSARA-PQ1");
            result.KeyCommitment.Should().NotBeNullOrEmpty();
            result.KeyCommitment.Should().Be(response["keyCommitment"]!.GetValue<string>());
            result.Signatures.Select(x => x.Algorithm).Should().BeEquivalentTo("ML-DSA-87", "ECDSA-P384-SHA384");
            result.Signatures.Should().OnlyContain(x => x.Signature.Length > 0);
            result.CreatorSigningKeys.Should().NotBeNull();
            result.CreatorSigningKeys!.MlDsa87PublicKey.Should().Be(TestKeys.Primary.PublicKeyBundle.MlDsa87PublicKey);
            result.CreatorSigningKeys.EcdsaP384PublicKey.Should().Be(TestKeys.Primary.PublicKeyBundle.EcdsaP384PublicKey);
            result.CreatorSigningKeys.EncryptionKeysHash.Should().MatchRegex("^[0-9a-f]{64}$");
            result.Keychain.Digests.Should().NotBeNull();
            result.Keychain.Digests!.Length.Should().Be(built.Capsa.Keychain.Keys.Length);
            result.Keychain.Keys.Should().ContainSingle();
            var entry = result.Keychain.Keys[0];
            entry.Party.Should().Be(Recipient);
            entry.KemCiphertext.Should().NotBeNullOrEmpty();
            entry.Salt.Should().NotBeNullOrEmpty();
            entry.EncryptedKey.Should().NotBeNullOrEmpty();
            entry.IV.Should().NotBeNullOrEmpty();
            result.Files.Should().ContainSingle();
            result.Files[0].Size.Should().BeGreaterThan(0);
            result.TotalSize.Should().Be(result.Files[0].Size);
        }

        [Theory]
        [InlineData("{0}.0")]
        [InlineData("{0}e0")]
        public async Task GetCapsaAsync_FileSizeWrittenAsAnotherNumberForm_ReadsAsTheSameWholeNumber(string form)
        {
            var (built, response) = await BuiltResponseAsync(withFile: true);
            var capsaId = built.Capsa.PackageId;
            var size = built.Capsa.Files[0].Size;
            var text = response.ToJsonString();
            var written = text.Replace("\"size\":" + size, "\"size\":" + string.Format(form, size));
            written.Should().NotBe(text);
            ServeCapsa(capsaId, written);

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.Files[0].Size.Should().Be(size);
        }

        [Fact]
        public async Task GetCapsaAsync_FileSizeWrittenWithAnExponent_ReadsAsTheSameWholeNumber()
        {
            // 1000.0 and 1e3 are the same size as 1000
            var (built, response) = await BuiltResponseAsync(withFile: true);
            var capsaId = built.Capsa.PackageId;
            var size = built.Capsa.Files[0].Size;
            var text = response.ToJsonString();
            foreach (var form in new[] { "1000.0", "1e3" })
            {
                var written = text.Replace("\"size\":" + size, "\"size\":" + form);
                written.Should().NotBe(text);
                using var mockHttp = new MockHttpMessageHandler();
                mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}").Respond("application/json", written);

                var result = await new CapsaService(TestHelpers.CreateMockHttpClient(mockHttp)).GetCapsaAsync(capsaId);

                result.Files[0].Size.Should().Be(1000, form);
            }
        }

        [Fact]
        public async Task GetCapsaAsync_WithNonExistentId_ThrowsCapsaNotFound()
        {
            // Arrange
            var capsaId = "capsa_nonexistentnonexistent";
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_NOT_FOUND", "Capsa not found");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetCapsaAsync(capsaId));

            exception.Code.Should().Be("ENVELOPE_NOT_FOUND");
            exception.StatusCode.Should().Be(404);
        }

        [Fact]
        public async Task GetCapsaAsync_WithAccessDenied_ThrowsAccessDenied()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var errorResponse = TestHelpers.CreateErrorResponse("ACCESS_DENIED", "You do not have access to this capsa");

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.Forbidden, "application/json", errorResponse);

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetCapsaAsync(capsaId));

            exception.Code.Should().Be("ACCESS_DENIED");
            exception.StatusCode.Should().Be(403);
        }

        [Fact]
        public async Task GetCapsaAsync_NetworkError_ThrowsCapsaraException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.GetCapsaAsync(capsaId));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        [Fact]
        public async Task GetCapsaAsync_ReturnsAllCapsaFields()
        {
            var (built, response) = await BuiltResponseAsync(withFile: true);
            var capsaId = built.Capsa.PackageId;
            ServeCapsa(capsaId, response.ToJsonString());

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.Id.Should().Be(capsaId);
            result.Creator.Should().Be(Creator);
            result.Files.Should().HaveCount(1);
            result.Files[0].FileId.Should().Be(built.Capsa.Files[0].FileId);
            result.Files[0].Hash.Should().Be(built.Capsa.Files[0].Hash);
            result.EncryptedSubject.Should().Be(built.Capsa.EncryptedSubject);
            result.SubjectIV.Should().Be(built.Capsa.SubjectIV);
            result.SubjectAuthTag.Should().Be(built.Capsa.SubjectAuthTag);
            result.EncryptedStructured.Should().Be(built.Capsa.EncryptedStructured);
            result.EncryptedBody.Should().Be(built.Capsa.EncryptedBody);
            result.TotalSize.Should().Be(built.Capsa.Files[0].Size);
            result.CreatedAt.Should().Be(TestHelpers.ResponseTimestamp);
            result.Status.Should().Be(CapsaStatus.Active);
        }

        [Fact]
        public async Task GetCapsaAsync_DoesNotVerifyTheCapsa()
        {
            // The service hands back what the server sent; verifying and opening it is the decryptor's job
            var (built, response) = await BuiltResponseAsync();
            var capsaId = built.Capsa.PackageId;
            response["keyCommitment"] = "tampered";
            ServeCapsa(capsaId, response.ToJsonString());

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.KeyCommitment.Should().Be("tampered");
        }

        [Fact]
        public async Task GetCapsaAsync_BodyThatIsNotAnObject_ThrowsInvalidResponseWithTheCapsaId()
        {
            foreach (var body in new[] { "null", "[]", "\"x\"", "5", "not json", "" })
            {
                using var mockHttp = new MockHttpMessageHandler();
                mockHttp.When(HttpMethod.Get, "*/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA").Respond("application/json", body);

                var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(
                    () => new CapsaService(TestHelpers.CreateMockHttpClient(mockHttp)).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

                ex.Code.Should().Be("INVALID_RESPONSE", body);
                ex.StatusCode.Should().Be(0, body);
                ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_AAAAAAAAAAAAAAAAAAAAAA", body);
            }
        }

        public static System.Collections.Generic.IEnumerable<object[]> DuplicateMemberCases()
        {
            yield return new object[] { "the capsa itself", "VALIDATION_ERROR" };
            yield return new object[] { "metadata", "VALIDATION_ERROR" };
            yield return new object[] { "a keychain entry", "VALIDATION_ERROR" };
            yield return new object[] { "creatorSigningKeys", "INVALID_PUBLIC_KEY" };
            yield return new object[] { "a signatures element", "INVALID_SIGNATURE_SET" };
        }

        private static string WithDuplicate(string valid, string where) => where switch
        {
            "the capsa itself" => "{\"createdAt\":\"x\"," + valid.Substring(1),
            "metadata" => valid.Replace("\"metadata\":{", "\"metadata\":{\"label\":\"first\","),
            "a keychain entry" => valid.Replace("\"party\":\"" + Recipient + "\"", "\"party\":\"" + Recipient + "\",\"party\":\"party_other\""),
            "creatorSigningKeys" => valid.Replace("\"creatorSigningKeys\":{", "\"creatorSigningKeys\":{\"encryptionKeysHash\":\"00\","),
            "a signatures element" => valid.Replace("\"algorithm\":\"ML-DSA-87\"", "\"algorithm\":\"ML-DSA-87\",\"algorithm\":\"ECDSA-P384-SHA384\""),
            _ => throw new ArgumentException(where),
        };

        [Theory]
        [MemberData(nameof(DuplicateMemberCases))]
        public async Task GetCapsaAsync_DuplicateMemberName_IsRefusedWithTheCodeOfTheObjectThatHoldsIt(string where, string code)
        {
            var built = await TestHelpers.BuildCapsaAsync(
                Creator, TestKeys.Primary, Recipient, TestKeys.Secondary,
                configure: b => b.EditMetadata(m => m.Label = "label"));
            var valid = TestHelpers.ResponseJsonFor(built, Creator, TestKeys.Primary, Recipient);
            var capsaId = built.Capsa.PackageId;
            var text = WithDuplicate(valid, where);
            text.Should().NotBe(valid, where);
            JsonDocument.Parse(text).Dispose(); // a parser that resolves duplicates would accept it
            ServeCapsa(capsaId, text);

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => CreateCapsaService().GetCapsaAsync(capsaId));

            ex.Code.Should().Be(code, where);
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(code switch
            {
                "VALIDATION_ERROR" => "Invalid JSON: duplicate member name.",
                _ => SuiteCodes.MessageFor(code),
            });
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(capsaId);
        }

        [Fact]
        public async Task GetCapsaAsync_SameTextWithoutTheDuplicate_IsAccepted()
        {
            var (built, response) = await BuiltResponseAsync();
            var capsaId = built.Capsa.PackageId;
            ServeCapsa(capsaId, response.ToJsonString());

            var result = await CreateCapsaService().GetCapsaAsync(capsaId);

            result.Id.Should().Be(capsaId);
        }

        [Fact]
        public async Task GetCapsaAsync_UnpairedSurrogateInAValue_IsValidationError()
        {
            var (built, response) = await BuiltResponseAsync();
            var capsaId = built.Capsa.PackageId;
            var text = response.ToJsonString();
            var written = text.Replace("\"status\":\"active\"", "\"status\":\"\\ud800\"");
            written.Should().NotBe(text);
            ServeCapsa(capsaId, written);

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => CreateCapsaService().GetCapsaAsync(capsaId));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task GetCapsaAsync_BytesThatAreNotValidUtf8_IsValidationError()
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes("{\"id\":\"").Concat(new byte[] { 0xff, 0xfe }).Concat(System.Text.Encoding.UTF8.GetBytes("\"}")).ToArray();
            ServeCapsa("capsa_AAAAAAAAAAAAAAAAAAAAAA", bytes);

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => CreateCapsaService().GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_AAAAAAAAAAAAAAAAAAAAAA");
        }

        #endregion

        #region ListCapsas Tests

        [Fact]
        public void CapsaListFilters_HasNoLegalHoldFilter()
        {
            typeof(CapsaListFilters).GetProperty("HasLegalHold").Should().BeNull();
        }

        [Theory]
        [InlineData("null")]
        [InlineData("[1]")]
        [InlineData("<html>gateway</html>")]
        [InlineData("{\"pagination\":{\"limit\":5}}")]
        [InlineData("{\"capsas\":\"capsa_1\"}")]
        [InlineData("{\"capsas\":[\"capsa_2\"]}")]
        [InlineData("{\"capsas\":[{\"createdAt\":\"t\",\"creator\":\"p\"}]}")]
        [InlineData("{\"capsas\":[{\"id\":\"\",\"createdAt\":\"t\",\"creator\":\"p\"}]}")]
        [InlineData("{\"capsas\":[{\"id\":\"capsa_2\",\"creator\":\"p\"}]}")]
        [InlineData("{\"capsas\":[{\"id\":\"capsa_2\",\"createdAt\":\"t\"}]}")]
        [InlineData("{\"capsas\":[{\"id\":\"capsa_2\",\"createdAt\":\"t\",\"creator\":\"p\",\"status\":1}]}")]
        [InlineData("{\"capsas\":[{\"id\":\"capsa_2\",\"createdAt\":\"t\",\"creator\":\"p\",\"expiresAt\":5}]}")]
        [InlineData("{\"capsas\":[],\"pagination\":[]}")]
        [InlineData("{\"capsas\":[],\"pagination\":{\"limit\":\"20\"}}")]
        [InlineData("{\"capsas\":[],\"pagination\":{\"hasMore\":\"yes\"}}")]
        public async Task ListCapsasAsync_BodyOrItemNotTheServerShape_FailsTheWholeCallWithInvalidResponse(string body)
        {
            // Nothing is dropped or defaulted silently: the same rule in every SDK
            _mockHttp.When(HttpMethod.Get, "*/api/capsas").Respond("application/json", body);
            var service = CreateCapsaService();

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => service.ListCapsasAsync());

            using var vectors = ParityVectors.Load();
            var invalidResponse = vectors.RootElement.GetProperty("invalidResponse");
            ex.Code.Should().Be(invalidResponse.GetProperty("code").GetString());
            ex.StatusCode.Should().Be(invalidResponse.GetProperty("statusCode").GetInt32());
            ex.Message.Should().Be(invalidResponse.GetProperty("listMessage").GetString());
            ex.Message.Should().Be(CapsaService.InvalidListResponseMessage);
        }

        [Fact]
        public async Task ListCapsasAsync_PaginationRule_AppliesToTheSharedVectors()
        {
            // A missing or null pagination, or a null field inside it, counts as absent (defaults, the
            // caller's limit kept); a limit that is not a non-negative integer, or a field of the wrong
            // type, is INVALID_RESPONSE
            using var vectors = ParityVectors.Load();
            var listPagination = vectors.RootElement.GetProperty("listPagination");
            var filters = new CapsaListFilters { Limit = listPagination.GetProperty("callerLimit").GetInt32() };

            foreach (var accepted in listPagination.GetProperty("accepted").EnumerateArray())
            {
                var name = accepted.GetProperty("name").GetString();
                using var mockHttp = new MockHttpMessageHandler();
                mockHttp.When(HttpMethod.Get, "*/api/capsas*").Respond("application/json", accepted.GetProperty("body").GetRawText());

                var result = await new CapsaService(TestHelpers.CreateMockHttpClient(mockHttp)).ListCapsasAsync(filters);

                result.Pagination.Limit.Should().Be(accepted.GetProperty("limit").GetInt32(), name);
                result.Pagination.HasMore.Should().Be(accepted.GetProperty("hasMore").GetBoolean(), name);
                result.Pagination.NextCursor.Should().Be(accepted.GetProperty("nextCursor").GetString(), name);
                result.Pagination.PrevCursor.Should().Be(accepted.GetProperty("prevCursor").GetString(), name);
            }

            foreach (var rejected in listPagination.GetProperty("rejected").EnumerateArray())
            {
                var name = rejected.GetProperty("name").GetString();
                using var mockHttp = new MockHttpMessageHandler();
                mockHttp.When(HttpMethod.Get, "*/api/capsas*").Respond("application/json", rejected.GetProperty("body").GetRawText());

                var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => new CapsaService(TestHelpers.CreateMockHttpClient(mockHttp)).ListCapsasAsync(filters));

                ex.Code.Should().Be("INVALID_RESPONSE", name);
                ex.StatusCode.Should().Be(0, name);
                ex.Message.Should().Be(listPagination.GetProperty("message").GetString(), name);
            }
        }

        [Fact]
        public async Task ListCapsasAsync_DateFilterNotRfc3339_IsValidationErrorBeforeAnyRequest()
        {
            // The same rule and vectors as a capsa's expiration; VALIDATION_ERROR, status 0, no request
            using var vectors = ParityVectors.Load();
            var dates = vectors.RootElement.GetProperty("dates");
            var rule = dates.GetProperty("rule").GetString();
            var service = CreateCapsaService();

            foreach (var name in new[] { "startDate", "endDate", "expiringBefore" })
            {
                foreach (var rejected in dates.GetProperty("rejected").EnumerateArray())
                {
                    var text = rejected.GetString()!;
                    var filters = new CapsaListFilters
                    {
                        StartDate = name == "startDate" ? text : null,
                        EndDate = name == "endDate" ? text : null,
                        ExpiringBefore = name == "expiringBefore" ? text : null
                    };

                    var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.ListCapsasAsync(filters));

                    ex.Code.Should().Be("VALIDATION_ERROR", $"{name} {text}");
                    ex.StatusCode.Should().Be(0, $"{name} {text}");
                    ex.Message.Should().Be($"Invalid {name}: {text}. {rule}", $"{name} {text}");
                }
            }
            _mockHttp.GetMatchCount(_mockHttp.Fallback).Should().Be(0);
        }

        [Fact]
        public async Task ListCapsasAsync_NullStatusAndMissingPagination_AreAccepted()
        {
            _mockHttp.When(HttpMethod.Get, "*/api/capsas")
                .Respond("application/json", "{\"capsas\":[{\"id\":\"capsa_1\",\"createdAt\":\"t\",\"creator\":\"p\",\"status\":null}]}");
            var service = CreateCapsaService();

            var result = await service.ListCapsasAsync(new CapsaListFilters { Limit = 5 });

            result.Capsas.Should().HaveCount(1);
            result.Capsas[0].Status.Should().BeNull();
            result.Pagination.Limit.Should().Be(5);
            result.Pagination.HasMore.Should().BeFalse();
        }

        [Fact]
        public async Task ListCapsasAsync_WithNoFilters_ReturnsAllCapsas()
        {
            // Arrange
            var response = new CapsaListResponse
            {
                Capsas = new[]
                {
                    new CapsaSummary { Id = "pkg_1", CreatedAt = "2025-01-01T00:00:00.000Z", Creator = "party_c", Status = CapsaStatus.Active },
                    new CapsaSummary { Id = "pkg_2", CreatedAt = "2025-01-02T00:00:00.000Z", Creator = "party_c", Status = CapsaStatus.Active }
                },
                Pagination = new CursorPagination { Limit = 20, HasMore = false }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();

            // Act
            var result = await service.ListCapsasAsync();

            // Assert
            result.Should().NotBeNull();
            result.Capsas.Should().HaveCount(2);
            result.Pagination.HasMore.Should().BeFalse();
        }

        [Fact]
        public async Task ListCapsasAsync_WithStatusFilter_BuildsCorrectQueryString()
        {
            // Arrange
            var response = new CapsaListResponse
            {
                Capsas = Array.Empty<CapsaSummary>(),
                Pagination = new CursorPagination { Limit = 20, HasMore = false }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .WithQueryString("status", "active")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();
            var filters = new CapsaListFilters { Status = CapsaStatus.Active };

            // Act
            var result = await service.ListCapsasAsync(filters);

            // Assert
            result.Should().NotBeNull();
        }

        [Fact]
        public async Task ListCapsasAsync_WithPagination_BuildsCorrectQueryString()
        {
            // Arrange
            var response = new CapsaListResponse
            {
                Capsas = Array.Empty<CapsaSummary>(),
                Pagination = new CursorPagination
                {
                    Limit = 50,
                    HasMore = true,
                    NextCursor = "next-cursor-123"
                }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();
            var filters = new CapsaListFilters { Limit = 50, After = "cursor-abc" };

            // Act
            var result = await service.ListCapsasAsync(filters);

            // Assert
            result.Pagination.Limit.Should().Be(50);
            result.Pagination.HasMore.Should().BeTrue();
            result.Pagination.NextCursor.Should().Be("next-cursor-123");
        }

        [Fact]
        public async Task ListCapsasAsync_WithCreatedByFilter_BuildsCorrectQueryString()
        {
            // Arrange
            var creatorId = TestHelpers.GeneratePartyId();
            var response = new CapsaListResponse
            {
                Capsas = new[] { new CapsaSummary { Id = "pkg_1", CreatedAt = "2025-01-01T00:00:00.000Z", Creator = creatorId } },
                Pagination = new CursorPagination { Limit = 20, HasMore = false }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();
            var filters = new CapsaListFilters { CreatedBy = creatorId };

            // Act
            var result = await service.ListCapsasAsync(filters);

            // Assert
            result.Capsas.Should().HaveCount(1);
            result.Capsas[0].Creator.Should().Be(creatorId);
        }

        [Fact]
        public async Task ListCapsasAsync_WithDateRangeFilters_BuildsCorrectQueryString()
        {
            // Arrange
            var response = new CapsaListResponse
            {
                Capsas = Array.Empty<CapsaSummary>(),
                Pagination = new CursorPagination { Limit = 20, HasMore = false }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();
            var filters = new CapsaListFilters
            {
                StartDate = "2024-01-01T00:00:00Z",
                EndDate = "2024-12-31T23:59:59Z"
            };

            // Act
            var result = await service.ListCapsasAsync(filters);

            // Assert
            result.Should().NotBeNull();
        }

        [Fact]
        public async Task ListCapsasAsync_ServerError_ThrowsCapsaException()
        {
            // Arrange
            var errorResponse = TestHelpers.CreateErrorResponse("INTERNAL_ERROR", "Server error");

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .Respond(HttpStatusCode.InternalServerError, "application/json", errorResponse);

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.ListCapsasAsync());

            exception.StatusCode.Should().Be(500);
        }

        [Fact]
        public async Task ListCapsasAsync_EmptyResponse_ReturnsEmptyArray()
        {
            // Arrange
            var response = new CapsaListResponse
            {
                Capsas = Array.Empty<CapsaSummary>(),
                Pagination = new CursorPagination { Limit = 20, HasMore = false }
            };

            _mockHttp.When(HttpMethod.Get, "*/api/capsas*")
                .Respond("application/json", JsonSerializer.Serialize(response, JsonOptions));

            var service = CreateCapsaService();

            // Act
            var result = await service.ListCapsasAsync();

            // Assert
            result.Capsas.Should().BeEmpty();
        }

        #endregion

        #region DeleteCapsa Tests

        [Fact]
        public async Task DeleteCapsaAsync_WithValidId_Succeeds()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();

            _mockHttp.When(HttpMethod.Delete, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.NoContent);

            var service = CreateCapsaService();

            // Act & Assert
            await service.Invoking(s => s.DeleteCapsaAsync(capsaId))
                .Should().NotThrowAsync();
        }

        [Fact]
        public async Task DeleteCapsaAsync_WithNonExistentId_ThrowsCapsaNotFound()
        {
            // Arrange
            var capsaId = "capsa_nonexistentnonexistent";
            var errorResponse = TestHelpers.CreateErrorResponse("ENVELOPE_NOT_FOUND", "Capsa not found");

            _mockHttp.When(HttpMethod.Delete, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.NotFound, "application/json", errorResponse);

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.DeleteCapsaAsync(capsaId));

            exception.Code.Should().Be("ENVELOPE_NOT_FOUND");
        }

        [Fact]
        public async Task DeleteCapsaAsync_AccessDenied_ThrowsAccessDenied()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();
            var errorResponse = TestHelpers.CreateErrorResponse("ACCESS_DENIED", "Cannot delete this capsa");

            _mockHttp.When(HttpMethod.Delete, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.Forbidden, "application/json", errorResponse);

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.DeleteCapsaAsync(capsaId));

            exception.Code.Should().Be("ACCESS_DENIED");
            exception.StatusCode.Should().Be(403);
        }

        [Fact]
        public async Task DeleteCapsaAsync_AlreadyDeleted_Succeeds()
        {
            // Arrange: the creator's repeat delete gets the first delete's success
            var capsaId = TestHelpers.GenerateCapsaId();
            _mockHttp.When(HttpMethod.Delete, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.OK, "application/json",
                    "{\"id\":\"" + capsaId + "\",\"lifecycle\":{\"status\":\"soft_deleted\",\"softDeletedAt\":\"2030-01-01T00:00:00.000Z\"},"
                    + "\"message\":\"Envelope was already marked for deletion.\",\"alreadyDeleted\":true}");

            var service = CreateCapsaService();

            // Act & Assert
            await service.Invoking(s => s.DeleteCapsaAsync(capsaId))
                .Should().NotThrowAsync();
        }

        [Fact]
        public async Task DeleteCapsaAsync_NetworkError_ThrowsCapsaraException()
        {
            // Arrange
            var capsaId = TestHelpers.GenerateCapsaId();

            _mockHttp.When(HttpMethod.Delete, $"*/api/capsas/{capsaId}")
                .Throw(new HttpRequestException("Network error"));

            var service = CreateCapsaService();

            // Act & Assert
            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => service.DeleteCapsaAsync(capsaId));

            exception.Code.Should().Be("NETWORK_ERROR");
        }

        #endregion

        #region Expired / deleted

        [Theory]
        [InlineData("ENVELOPE_EXPIRED", "expired", "expiredAt")]
        [InlineData("ENVELOPE_DELETED", "soft_deleted", "deletedAt")]
        public async Task GetCapsaAsync_Gone410_ThrowsCapsaExceptionWithCodeAndDetails(string code, string status, string dateField)
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var body = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"Capsa is no longer available\",\"details\":{{\"status\":\"{status}\",\"{dateField}\":\"2026-11-01T00:00:00.000Z\"}}}}}}";

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.Gone, "application/json", body);

            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => CreateCapsaService().GetCapsaAsync(capsaId));

            exception.Code.Should().Be(code);
            exception.StatusCode.Should().Be(410);
            exception.Details!.Value.GetProperty("status").GetString().Should().Be(status);
            exception.Details.Value.GetProperty(dateField).GetString().Should().Be("2026-11-01T00:00:00.000Z");
        }

        [Fact]
        public async Task GetCapsaAsync_NonObjectErrorBody_ThrowsCapsaExceptionNotInvalidOperation()
        {
            var capsaId = TestHelpers.GenerateCapsaId();

            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}")
                .Respond(HttpStatusCode.Gone, "application/json", "{\"error\":\"Capsa envelope has expired\",\"code\":\"EXPIRED\"}");

            var exception = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => CreateCapsaService().GetCapsaAsync(capsaId));

            exception.Code.Should().Be("HTTP_410");
            exception.StatusCode.Should().Be(410);
        }

        #endregion

        private CapsaService CreateCapsaService()
        {
            return new CapsaService(_httpClient);
        }
    }
}
