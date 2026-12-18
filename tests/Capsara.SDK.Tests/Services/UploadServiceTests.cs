using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Moq;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for UploadService batch envelope upload operations.
    /// Uses the shared key fixture so key bundles are generated once per test run.
    /// </summary>
    [Collection("SharedKeys")]
    public class UploadServiceTests : IDisposable
    {
        private readonly TestKey _primaryKey;
        private readonly TestKey _secondaryKey;
        private readonly System.Collections.Generic.List<IDisposable> _disposables = new();
        private bool _disposed;

        public UploadServiceTests(SharedKeyFixture fixture)
        {
            _primaryKey = fixture.PrimaryKey;
            _secondaryKey = fixture.SecondaryKey;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;

            foreach (var disposable in _disposables)
            {
                disposable.Dispose();
            }
            _disposables.Clear();
        }

        private MockHttpMessageHandler CreateMockHandler()
        {
            var handler = new MockHttpMessageHandler();
            _disposables.Add(handler);
            return handler;
        }

        private HttpClient CreateHttpClient(MockHttpMessageHandler handler, string baseUrl = "https://api.test.com")
        {
            var client = handler.ToHttpClient();
            client.BaseAddress = new Uri(baseUrl);
            _disposables.Add(client);
            return client;
        }

        #region Helper Methods

        private CapsaBuilder CreateMockBuilder(int fileCount = 1)
        {
            // Create a real builder using shared key fixture
            var creatorId = TestHelpers.GeneratePartyId();

            var builder = new CapsaBuilder(creatorId, _primaryKey.PrivateKeyBundle);
            builder.AddRecipient(TestHelpers.GeneratePartyId());

            for (int i = 0; i < fileCount; i++)
            {
                builder.AddFile(new FileInput
                {
                    Filename = $"file_{i}.txt",
                    Data = Encoding.UTF8.GetBytes($"Content for file {i}")
                });
            }

            return builder;
        }

        private KeyService CreateMockKeyService(MockHttpMessageHandler mockHttp)
        {
            // KeyService requires specific constructor pattern - use shared keys
            var mockPartyResponse = new
            {
                parties = new[]
                {
                    new
                    {
                        id = "party_creator",
                        publicKeyBundle = _primaryKey.PublicKeyBundle,
                        fingerprint = _primaryKey.Fingerprint
                    },
                    new
                    {
                        id = "party_recipient",
                        publicKeyBundle = _secondaryKey.PublicKeyBundle,
                        fingerprint = _secondaryKey.Fingerprint
                    }
                }
            };

            mockHttp
                .When(HttpMethod.Post, "*/api/party/keys")
                .Respond("application/json", JsonSerializer.Serialize(mockPartyResponse));

            return new KeyService(
                "https://api.test.com",
                () => "test-token",
                new KeyServiceOptions
                {
                    Retry = new RetryConfig { MaxRetries = 0 }
                });
        }

        #endregion

        #region Validation Tests

        [Fact]
        public async Task SendCapsasAsync_NoCapsasProvided_Throws()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);

            var keyService = CreateMockKeyService(mockHttp);
            var uploadService = new UploadService(httpClient, keyService);

            // Act & Assert
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => uploadService.SendCapsasAsync(Array.Empty<CapsaBuilder>(), "creator_123"));

            ex.Message.Should().Contain("No capsas provided");
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Details.Should().BeNull();
        }

        [Fact]
        public async Task SendCapsasAsync_MoreThan500Capsas_Throws()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);

            var keyService = CreateMockKeyService(mockHttp);
            var uploadService = new UploadService(httpClient, keyService);

            var builders = new CapsaBuilder[501];
            for (int i = 0; i < 501; i++)
            {
                builders[i] = CreateMockBuilder();
            }

            // Act & Assert
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => uploadService.SendCapsasAsync(builders, "creator_123"));

            ex.Message.Should().Contain("500 capsas");
        }

        [Fact]
        public async Task SendCapsasAsync_CapsaWithoutRecipient_ThrowsBeforeSending()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);

            var keyService = CreateMockKeyService(mockHttp);
            var uploadService = new UploadService(httpClient, keyService);

            var noRecipient = new CapsaBuilder(TestHelpers.GeneratePartyId(), _primaryKey.PrivateKeyBundle);
            noRecipient.AddFile(new FileInput { Filename = "a.txt", Data = Encoding.UTF8.GetBytes("a") });

            // Act & Assert
            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => uploadService.SendCapsasAsync(new[] { CreateMockBuilder(), noRecipient }, "creator_123"));

            ex.Message.Should().Be("Capsa at index 1 has no recipient. Call addRecipient() with the party this capsa is sent to.");
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("index").GetInt32().Should().Be(1);
        }

        [Fact]
        public async Task SendCapsasAsync_ReleasedBuilder_RefusedAsReleasedBeforeSending()
        {
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);
            var keyService = CreateMockKeyService(mockHttp);
            var uploadService = new UploadService(httpClient, keyService);

            var released = new CapsaBuilder(TestHelpers.GeneratePartyId(), _primaryKey.PrivateKeyBundle);
            released.AddRecipient("party_recipient");
            released.Dispose();

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => uploadService.SendCapsasAsync(new[] { CreateMockBuilder(), released }, "creator_123"));

            ex.Code.Should().Be("BUILDER_RELEASED");
            ex.Message.Should().Be("This builder was released and cannot be used: create a new one.");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public void CapsaBuilder_ExceedsFileLimit_Throws()
        {
            // Validates that CapsaBuilder enforces MaxFilesPerCapsa. An explicit limit is
            // supplied so the test exercises the rule rather than whatever the default
            // happens to be.
            // The UploadService has a separate MAX_FILES_PER_BATCH of 500 for batching across capsas

            // Arrange - use shared key fixture
            var creatorId = TestHelpers.GeneratePartyId();
            var limits = SystemLimits.Default;
            limits.MaxFilesPerCapsa = 100;
            var builder = new CapsaBuilder(creatorId, _primaryKey.PrivateKeyBundle, limits);
            builder.AddRecipient(TestHelpers.GeneratePartyId());

            // Add files up to the limit (100)
            for (int i = 0; i < 100; i++)
            {
                builder.AddFile(new FileInput
                {
                    Filename = $"file_{i}.txt",
                    Data = Encoding.UTF8.GetBytes($"Content for file {i}")
                });
            }

            // Act & Assert - 101st file should throw
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() =>
                builder.AddFile(new FileInput
                {
                    Filename = "file_101.txt",
                    Data = Encoding.UTF8.GetBytes("This should fail")
                }));

            ex.Message.Should().Contain("100");
        }

        #endregion

        #region SendResult Model Tests

        [Fact]
        public void SendResult_DefaultValues_AreCorrect()
        {
            // Act
            var result = new SendResult();

            // Assert
            result.BatchId.Should().Be(string.Empty);
            result.Successful.Should().Be(0);
            result.Failed.Should().Be(0);
            result.Created.Should().BeEmpty();
            result.Errors.Should().BeNull();
        }

        [Fact]
        public void SendResult_WithValues_StoresCorrectly()
        {
            // Arrange & Act
            var result = new SendResult
            {
                BatchId = "batch_123",
                Successful = 5,
                Failed = 2,
                Created = new[]
                {
                    new CreatedCapsa { PackageId = "pkg_1", Index = 0 },
                    new CreatedCapsa { PackageId = "pkg_2", Index = 1 }
                },
                Errors = new[]
                {
                    new SendFailure { Index = 2, PackageId = "pkg_3", Error = "Validation failed" }
                }
            };

            // Assert
            result.BatchId.Should().Be("batch_123");
            result.Successful.Should().Be(5);
            result.Failed.Should().Be(2);
            result.Created.Should().HaveCount(2);
            result.Errors.Should().HaveCount(1);
        }

        [Fact]
        public void CreatedCapsa_DefaultValues_AreCorrect()
        {
            // Act
            var created = new CreatedCapsa();

            // Assert
            created.PackageId.Should().Be(string.Empty);
            created.Index.Should().Be(0);
            created.CreatedAt.Should().Be(string.Empty);
            created.RecipientKeyFingerprints.Should().BeEmpty();
        }

        [Fact]
        public void SendError_DefaultValues_AreCorrect()
        {
            // Act
            var error = new SendFailure();

            // Assert
            error.Index.Should().Be(0);
            error.PackageId.Should().Be(string.Empty);
            error.Error.Should().Be(string.Empty);
        }

        #endregion

        #region JSON Deserialization Tests

        [Fact]
        public void SendResult_DeserializesFromJson()
        {
            // Arrange
            var json = @"{
                ""batchId"": ""batch_abc"",
                ""successful"": 3,
                ""failed"": 1,
                ""created"": [
                    { ""packageId"": ""pkg_1"", ""index"": 0 },
                    { ""packageId"": ""pkg_2"", ""index"": 1 },
                    { ""packageId"": ""pkg_3"", ""index"": 2 }
                ],
                ""errors"": [
                    { ""index"": 3, ""packageId"": ""pkg_4"", ""code"": ""SIGNATURE_INVALID"", ""message"": ""Failed to process"" }
                ]
            }";

            var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

            // Act
            var result = JsonSerializer.Deserialize<SendResult>(json, options);

            // Assert
            result.Should().NotBeNull();
            result!.BatchId.Should().Be("batch_abc");
            result.Successful.Should().Be(3);
            result.Failed.Should().Be(1);
            result.Created.Should().HaveCount(3);
            result.Created[0].PackageId.Should().Be("pkg_1");
            result.Errors.Should().HaveCount(1);
            result.Errors![0].Error.Should().Be("Failed to process");
            result.Errors[0].Code.Should().Be("SIGNATURE_INVALID");
        }

        [Fact]
        public void SendResult_DeserializesMinimalJson()
        {
            // Arrange
            var json = @"{
                ""batchId"": ""batch_123"",
                ""successful"": 1,
                ""failed"": 0,
                ""created"": [{ ""packageId"": ""pkg_1"", ""index"": 0 }]
            }";

            var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

            // Act
            var result = JsonSerializer.Deserialize<SendResult>(json, options);

            // Assert
            result.Should().NotBeNull();
            result!.BatchId.Should().Be("batch_123");
            result.Successful.Should().Be(1);
            result.Failed.Should().Be(0);
            result.Created.Should().HaveCount(1);
            result.Errors.Should().BeNull();
        }

        #endregion

        #region Constructor Tests

        [Fact]
        public void UploadService_NullHttpClient_Throws()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var keyService = CreateMockKeyService(mockHttp);

            // Act & Assert
            Assert.Throws<ArgumentNullException>(() =>
                new UploadService(null!, keyService));
        }

        [Fact]
        public void UploadService_NullKeyService_Throws()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);

            // Act & Assert
            Assert.Throws<ArgumentNullException>(() =>
                new UploadService(httpClient, null!));
        }

        [Fact]
        public void UploadService_WithValidParameters_CreatesInstance()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);
            var keyService = CreateMockKeyService(mockHttp);

            // Act
            var service = new UploadService(httpClient, keyService);

            // Assert
            service.Should().NotBeNull();
        }

        [Fact]
        public void UploadService_WithCustomMaxBatchSize_CreatesInstance()
        {
            // Arrange
            var mockHttp = CreateMockHandler();
            var httpClient = CreateHttpClient(mockHttp);
            var keyService = CreateMockKeyService(mockHttp);

            // Act
            var service = new UploadService(httpClient, keyService, maxBatchSize: 50);

            // Assert
            service.Should().NotBeNull();
        }

        #endregion

        #region MultiStatus Response Tests

        [Fact]
        public void MultiStatusResponse_ParsesCounts()
        {
            // Arrange
            var json = @"{
                ""batchId"": ""batch_123"",
                ""successful"": 2,
                ""failed"": 1,
                ""created"": [
                    { ""packageId"": ""pkg_1"", ""index"": 0 },
                    { ""packageId"": ""pkg_2"", ""index"": 1 }
                ],
                ""errors"": [
                    { ""index"": 2, ""packageId"": ""pkg_3"", ""error"": ""Validation failed"" }
                ]
            }";

            var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

            // Act
            var result = JsonSerializer.Deserialize<SendResult>(json, options);

            // Assert
            result.Should().NotBeNull();
            result.Successful.Should().Be(2);
            result.Failed.Should().Be(1);
        }

        #endregion
    }
}
