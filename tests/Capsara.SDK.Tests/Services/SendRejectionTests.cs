using System;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Per-capsa rejection reporting for SendCapsasAsync over a stubbed transport.
    /// </summary>
    [Collection("SharedKeys")]
    public class SendRejectionTests
    {
        private const string BaseUrl = "https://api.test.com";

        private readonly TestKey _key;
        private readonly string _creatorId = TestHelpers.GeneratePartyId();
        private readonly string _agentId = TestHelpers.GeneratePartyId();
        private readonly string _vendorId = TestHelpers.GeneratePartyId();

        public SendRejectionTests(SharedKeyFixture fixture)
        {
            _key = fixture.PrimaryKey;
        }

        [Fact]
        public async Task AllCapsasRejected_KeepsEachCapsasCode()
        {
            var transport = CreateTransport((HttpStatusCode)422,
                "{\"success\":false,\"successful\":0,\"failed\":2,\"created\":[],\"errors\":[" +
                "{\"index\":0,\"code\":\"KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED\",\"message\":\"Exactly one principal is required\"}," +
                "{\"index\":1,\"code\":\"DELEGATE_PRINCIPAL_MISMATCH\",\"message\":\"Delegate acts for another party\"}]}");
            using var client = await CreateClientAsync(transport);

            var result = await client.SendCapsasAsync(new[]
            {
                await CreateBuilderAsync(client, _agentId),
                await CreateBuilderAsync(client, _vendorId)
            });

            result.Failed.Should().Be(2);
            result.Errors.Should().HaveCount(2);
            result.Errors![0].Index.Should().Be(0);
            result.Errors[0].Code.Should().Be("KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED");
            result.Errors[0].Error.Should().Be("Exactly one principal is required");
            result.Errors[1].Index.Should().Be(1);
            result.Errors[1].Code.Should().Be("DELEGATE_PRINCIPAL_MISMATCH");
        }

        [Fact]
        public async Task RejectedRequest_CarriesServerCode()
        {
            var transport = CreateTransport(HttpStatusCode.BadRequest,
                "{\"error\":{\"code\":\"DELEGATE_PRINCIPAL_MISMATCH\",\"message\":\"Delegate acts for another party\"}}");
            using var client = await CreateClientAsync(transport);

            var result = await client.SendCapsasAsync(new[] { await CreateBuilderAsync(client, _agentId) });

            result.Errors.Should().ContainSingle();
            result.Errors![0].Code.Should().Be("DELEGATE_PRINCIPAL_MISMATCH");
            result.Errors[0].Error.Should().Be("Delegate acts for another party");
        }

        [Fact]
        public async Task MixedBatch_PassesThroughPerCapsaCode()
        {
            var transport = CreateTransport((HttpStatusCode)207,
                "{\"batchId\":\"batch_1\",\"successful\":1,\"failed\":1," +
                "\"created\":[{\"packageId\":\"capsa_1\",\"index\":0,\"createdAt\":\"2026-01-01T00:00:00Z\"}]," +
                "\"errors\":[{\"index\":1,\"packageId\":\"capsa_2\",\"message\":\"Delegate acts for another party\"," +
                "\"code\":\"DELEGATE_PRINCIPAL_MISMATCH\"}]}");
            using var client = await CreateClientAsync(transport);

            var result = await client.SendCapsasAsync(new[]
            {
                await CreateBuilderAsync(client, _agentId),
                await CreateBuilderAsync(client, _vendorId)
            });

            result.Successful.Should().Be(1);
            result.Errors.Should().ContainSingle();
            result.Errors![0].Index.Should().Be(1);
            result.Errors[0].Code.Should().Be("DELEGATE_PRINCIPAL_MISMATCH");
        }

        private StubHttpHandler CreateTransport(HttpStatusCode uploadStatus, string uploadBody)
        {
            var keysJson = TestHelpers.ToJson(new
            {
                parties = new[]
                {
                    TestHelpers.CreateMockPartyKey(_creatorId, _key),
                    TestHelpers.CreateMockPartyKey(_agentId, _key),
                    TestHelpers.CreateMockPartyKey(_vendorId, _key)
                }
            });
            var loginJson = TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse(_creatorId));

            return new StubHttpHandler(r =>
            {
                if (r.Path == "/api/auth/login")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, loginJson);
                }
                if (r.Path == "/api/party/keys")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, keysJson);
                }
                if (r.Path == "/api/capsas")
                {
                    return StubHttpHandler.Json(uploadStatus, uploadBody);
                }
                return StubHttpHandler.Json(HttpStatusCode.NotFound, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"Not found\"}}");
            });
        }

        private async Task<CapsaraClient> CreateClientAsync(StubHttpHandler transport)
        {
            var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport });
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(_key.PrivateKeyBundle);
            return client;
        }

        private static async Task<CapsaBuilder> CreateBuilderAsync(CapsaraClient client, string recipientId)
        {
            var builder = await client.CreateCapsaBuilderAsync();
            builder.ExpiresAt = DateTimeOffset.UtcNow.AddDays(30);
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "note.txt", Data = Encoding.UTF8.GetBytes("hello") });
            return builder;
        }
    }
}
