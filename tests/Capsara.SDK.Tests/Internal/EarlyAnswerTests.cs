using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// A send the server answers before it has read the whole body gets that answer, with the server's status
    /// and code, rather than a network error; a stale party graph answered that way still leads to the rebuild.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public class EarlyAnswerTests
    {
        private const string Keys = "POST /api/party/keys";

        [Fact]
        public async Task EarlyRefusal_IsTheServersCode()
        {
            var script = JsonDocument.Parse(
                "[{\"status\":403,\"early\":true,\"body\":{\"error\":{\"code\":\"CREATOR_MISMATCH\",\"message\":\"Creator does not match\"}}}]").RootElement;

            var (result, served) = await SendLargeAsync(script);

            result.Created.Should().BeEmpty();
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("CREATOR_MISMATCH");
            error.Error.Should().Be("Creator does not match");
            served.Should().Equal("POST /api/capsas");
        }

        [Fact]
        public async Task EarlyStaleGraph_IsRebuiltAndSentAgain()
        {
            var script = JsonDocument.Parse(
                "[{\"status\":409,\"early\":true,\"body\":{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Outdated\"}}}," +
                "{\"status\":201,\"body\":{\"success\":true,\"created\":[{\"index\":0,\"packageId\":\"capsa_x\"}],\"errors\":[]}}]").RootElement;

            var (result, served) = await SendLargeAsync(script);

            result.Errors.Should().BeNull();
            result.Created.Should().ContainSingle().Which.PackageId.Should().Be("capsa_x");
            served.Should().Equal("POST /api/capsas", "POST /api/capsas");
        }

#if NET6_0_OR_GREATER
        // .NET Framework's HTTP stack has no hook to read an answer while it writes the body: there the early
        // answer is read only when it has not been reset away
        [Theory]
        [InlineData(413, "REQUEST_TOO_LARGE")]
        [InlineData(503, "SERVICE_UNAVAILABLE")]
        public async Task EarlyRefusal_ThenAClosedConnection_IsTheServersCode(int status, string code)
        {
            // The server stops reading after its answer and closes the connection while the body is still going out
            var script = JsonDocument.Parse(
                "[{\"status\":" + status + ",\"early\":\"close\",\"headers\":{\"Connection\":\"close\"},\"body\":{\"error\":{\"code\":\"" + code + "\",\"message\":\"Refused\"}}}]").RootElement;

            var (result, served) = await SendLargeAsync(script, 16 * 1024 * 1024);

            result.Created.Should().BeEmpty();
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be(code);
            served.Should().Equal("POST /api/capsas");
        }

        [Fact]
        public async Task EarlyUnauthorized_ThenAClosedConnection_IsRefreshedAndSentAgain()
        {
            var script = JsonDocument.Parse(
                "[{\"status\":401,\"early\":\"close\",\"headers\":{\"Connection\":\"close\"},\"body\":{\"error\":{\"code\":\"INVALID_TOKEN\",\"message\":\"Invalid authentication token\"}}}," +
                "{\"status\":201,\"body\":{\"success\":true,\"created\":[{\"index\":0,\"packageId\":\"capsa_x\"}],\"errors\":[]}}]").RootElement;

            var refresher = new CountingRefresher();
            var (result, served) = await SendLargeAsync(script, 16 * 1024 * 1024, refresher);

            result.Errors.Should().BeNull();
            result.Created.Should().ContainSingle().Which.PackageId.Should().Be("capsa_x");
            refresher.Refreshes.Should().Be(1);
            served.Should().Equal("POST /api/capsas", "POST /api/capsas");
        }
#endif

        /// <summary>Sends one capsa with a file of random bytes (4 MiB by default) through the real HTTP stack to the fault server.</summary>
        private static async Task<(SendResult Result, IReadOnlyList<string> Served)> SendLargeAsync(
            JsonElement script, int size = 4 * 1024 * 1024, ITokenRefresher? refresher = null)
        {
            var parties = JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = "party_creator", publicKeyBundle = TestKeys.Primary.PublicKeyBundle, fingerprint = TestKeys.Primary.Fingerprint },
                    new { id = "party_recipient", publicKeyBundle = TestKeys.Secondary.PublicKeyBundle, fingerprint = TestKeys.Secondary.Fingerprint },
                },
            });
            using var server = new TransportFaultServer(script, new Dictionary<string, (int Status, string Body)> { [Keys] = (200, parties) });
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);
            using var client = HttpClientFactory.Create(
                server.Origin, refresher == null ? null : () => "access-1", null, new RetryConfig { MaxRetries = 0 }, refresher: refresher, transport: handler);
            var service = new UploadService(client, new KeyService(client));

            var builder = new CapsaBuilder("party_creator", TestKeys.Primary.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient("party_recipient");
            var bytes = new byte[size];
            using (var random = RandomNumberGenerator.Create())
            {
                random.GetBytes(bytes);
            }

            builder.AddFile(new FileInput { Filename = "large.bin", Data = bytes });
            var result = await service.SendCapsasAsync(new[] { builder }, "party_creator");
            return (result, server.Served);
        }

        private sealed class CountingRefresher : ITokenRefresher
        {
            public int Refreshes;

            public bool CanRefresh => true;

            public Task<RefreshOutcome> RefreshSharedAsync(string? sentToken)
            {
                System.Threading.Interlocked.Increment(ref Refreshes);
                return Task.FromResult(RefreshOutcome.Succeeded);
            }
        }
    }
}
