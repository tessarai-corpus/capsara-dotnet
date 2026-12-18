using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// No request follows a redirect: a 3xx is an answer like any other, on API calls, sends and blob
    /// downloads alike, and nothing is sent again.
    /// </summary>
    public class RedirectTests
    {
        [Fact]
        public void EveryConnectionPool_FollowsNoRedirect()
        {
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);

#if NET6_0_OR_GREATER
            ((SocketsHttpHandler)handler).AllowAutoRedirect.Should().BeFalse();
#else
            var inner = (HttpClientHandler)((ConnectGuardHandler)handler).InnerHandler!;
            inner.AllowAutoRedirect.Should().BeFalse();
#endif
        }

        [Theory]
        [InlineData(301)]
        [InlineData(302)]
        [InlineData(303)]
        [InlineData(307)]
        [InlineData(308)]
        public async Task ApiCall_GetsTheRedirectItself(int status)
        {
            using var server = new TransportFaultServer(Script(status, "/api/elsewhere"));
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);
            using var client = HttpClientFactory.Create(server.Origin, null, null, NoRetries(), transport: handler);

            using var response = await client.GetAsync("api/thing");

            ((int)response.StatusCode).Should().Be(status);
            server.Served.Should().Equal("GET /api/thing");
        }

        [Theory]
        [InlineData(302)]
        [InlineData(307)]
        [InlineData(308)]
        public async Task Send_RedirectFailsEveryCapsaWithTheStatus_AndIsNotResent(int status)
        {
            var parties = JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = "party_creator", publicKeyBundle = TestKeys.Primary.PublicKeyBundle, fingerprint = TestKeys.Primary.Fingerprint },
                    new { id = "party_recipient", publicKeyBundle = TestKeys.Secondary.PublicKeyBundle, fingerprint = TestKeys.Secondary.Fingerprint },
                },
            });
            var script = JsonDocument.Parse(
                "[{\"status\":" + status + ",\"headers\":{\"Location\":\"/api/capsas2\"},\"text\":\"<html><body>Moved</body></html>\"}]").RootElement;
            using var server = new TransportFaultServer(script, new Dictionary<string, (int Status, string Body)> { ["POST /api/party/keys"] = (200, parties) });
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);
            using var client = HttpClientFactory.Create(server.Origin, null, null, NoRetries(), transport: handler);
            var service = new UploadService(client, new KeyService(client));

            var result = await service.SendCapsasAsync(new[] { Builder(), Builder() }, "party_creator");

            result.Created.Should().BeEmpty();
            result.Errors!.Should().HaveCount(2).And.OnlyContain(e => e.Code == "HTTP_" + status);
            server.Served.Should().Equal("POST /api/capsas");
        }

        [Fact]
        public async Task BlobDownload_GetsTheRedirectItself()
        {
            using var server = new TransportFaultServer(Script(302, "$blobUrl"));
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);
            using var blob = HttpClientFactory.CreateForBlob(null, handler, NoRetries());

            using var response = await blob.GetAsync(server.BlobUrl);

            response.StatusCode.Should().Be(HttpStatusCode.Redirect);
            // "$blobUrl" in a script header stands for the signed URL of the blob
            response.Headers.Location.Should().Be(new Uri(server.BlobUrl));
            server.Served.Should().Equal("GET /container/blob.enc");
        }

        [Fact]
        public async Task ScriptText_IsSentVerbatimAsHtml()
        {
            var script = JsonDocument.Parse("[{\"status\":502,\"text\":\"<html>Bad gateway</html>\"}]").RootElement;
            using var server = new TransportFaultServer(script);
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);
            using var client = HttpClientFactory.Create(server.Origin, null, null, NoRetries(), transport: handler);

            using var response = await client.GetAsync("api/thing");

            ((int)response.StatusCode).Should().Be(502);
            response.Content.Headers.ContentType!.MediaType.Should().Be("text/html");
            (await response.Content.ReadAsStringAsync()).Should().Be("<html>Bad gateway</html>");
        }

        private static JsonElement Script(int status, string location) =>
            JsonDocument.Parse("[{\"status\":" + status + ",\"headers\":{\"Location\":" + JsonSerializer.Serialize(location) + "}}]").RootElement;

        private static RetryConfig NoRetries() => new RetryConfig { MaxRetries = 0 };

        private static CapsaBuilder Builder()
        {
            var builder = new CapsaBuilder("party_creator", TestKeys.Primary.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient("party_recipient");
            builder.WithSubject("s");
            return builder;
        }
    }
}
