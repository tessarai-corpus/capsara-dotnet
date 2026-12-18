using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// Every API response body is read under one limit, 4194304 bytes, success and error alike, and nothing
    /// is set aside in advance for the length a response states.
    /// </summary>
    public class ResponseBodyLimitTests
    {
        private const int Limit = 4194304;
        private const string BaseUrl = "https://api.test.com";
        private const string TooLargeMessage = "The server's response is larger than 4194304 bytes.";

        [Fact]
        public async Task StatedLengthPastWhatCanBeHeld_IsNotSetAside()
        {
            var content = new ClaimedLengthContent(Encoding.ASCII.GetBytes("0123456789"), int.MaxValue);

            var bytes = await BufferedBody.ReadAsync(content, null, null, CancellationToken.None);

            bytes.Should().Equal(Encoding.ASCII.GetBytes("0123456789"));
        }

#if NET6_0_OR_GREATER
        [Fact]
        public async Task StatedLengthOfOneGibibyte_AllocatesOnlyWhatArrives()
        {
            var content = new ClaimedLengthContent(new byte[1000], 1L << 30);
            var before = GC.GetTotalAllocatedBytes(true);

            var bytes = await BufferedBody.ReadAsync(content, null, null, CancellationToken.None);

            bytes.Should().HaveCount(1000);
            (GC.GetTotalAllocatedBytes(true) - before).Should().BeLessThan(16L * 1024 * 1024);
        }
#endif

        [Theory]
        [InlineData(200, true)]
        [InlineData(200, false)]
        [InlineData(500, true)]
        [InlineData(500, false)]
        [InlineData(404, false)]
        public async Task ApiBodyOneByteOverTheLimit_IsInvalidResponse(int status, bool stated)
        {
            var stub = new StubHttpHandler(_ => Respond(status, Limit + 1, stated));
            using var client = HttpClientFactory.Create(BaseUrl, null, null, NoRetries(), transport: stub);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => client.GetAsync("api/limits"));

            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(TooLargeMessage);
            ex.Details.Should().BeNull();
        }

        [Theory]
        [InlineData(200)]
        [InlineData(500)]
        public async Task ApiBodyAtTheLimit_IsRead(int status)
        {
            var stub = new StubHttpHandler(_ => Respond(status, Limit, false));
            using var client = HttpClientFactory.Create(BaseUrl, null, null, NoRetries(), transport: stub);

            using var response = await client.GetAsync("api/limits");

            (await response.Content.ReadAsByteArrayAsync()).Should().HaveCount(Limit);
        }

        [Fact]
        public async Task ServiceBodyOverTheLimit_IsInvalidResponseNotANetworkError()
        {
            var stub = new StubHttpHandler(_ => Respond(200, Limit + 1, true));
            using var client = HttpClientFactory.Create(BaseUrl, null, null, NoRetries(), transport: stub);
            var keys = new KeyService(client);

            var ex = await Assert.ThrowsAnyAsync<CapsaraException>(() => keys.FetchPartyKeysAsync(new[] { "party_a" }, CancellationToken.None));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Message.Should().Be(TooLargeMessage);
        }

        [Fact]
        public async Task OversizeBodyIsNotRetried()
        {
            var stub = new StubHttpHandler(_ => Respond(503, Limit + 1, true));
            using var client = HttpClientFactory.Create(BaseUrl, null, null, new RetryConfig { MaxRetries = 3, Sleeper = RecordedSleeps.NoWait }, transport: stub);

            await Assert.ThrowsAsync<CapsaraException>(() => client.GetAsync("api/limits"));

            stub.Requests.Should().HaveCount(1);
        }

        [Fact]
        public async Task BlobContent_KeepsItsOwnLimitOnly()
        {
            var stub = new StubHttpHandler(_ => Respond(200, Limit + 1, true));
            using var blob = HttpClientFactory.CreateForBlob(null, stub, NoRetries());

            using var response = await blob.GetAsync("https://blob.test/container/a.enc");

            (await response.Content.ReadAsByteArrayAsync()).Should().HaveCount(Limit + 1);
        }

        [Theory]
        [InlineData(201)]
        [InlineData(422)]
        [InlineData(503)]
        public async Task SendAnswerOverTheLimit_FailsEveryCapsaOfTheRequest(int status)
        {
            var parties = JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = "party_creator", publicKeyBundle = TestKeys.Primary.PublicKeyBundle, fingerprint = TestKeys.Primary.Fingerprint },
                    new { id = "party_recipient", publicKeyBundle = TestKeys.Secondary.PublicKeyBundle, fingerprint = TestKeys.Secondary.Fingerprint },
                },
            });
            var stub = new StubHttpHandler(request => request.Path.EndsWith("/api/party/keys", StringComparison.Ordinal)
                ? StubHttpHandler.Json(HttpStatusCode.OK, parties)
                : Respond(status, Limit + 1, false));
            using var client = HttpClientFactory.Create(BaseUrl, null, null, NoRetries(), transport: stub);
            var service = new UploadService(client, new KeyService(client));

            var result = await service.SendCapsasAsync(new[] { Builder(), Builder() }, "party_creator");

            result.Created.Should().BeEmpty();
            result.Errors!.Should().HaveCount(2).And.OnlyContain(e => e.Code == "INVALID_RESPONSE" && e.Error == TooLargeMessage);
        }

        private static CapsaBuilder Builder()
        {
            var builder = new CapsaBuilder("party_creator", TestKeys.Primary.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient("party_recipient");
            builder.WithSubject("s");
            return builder;
        }

        private static RetryConfig NoRetries() => new RetryConfig { MaxRetries = 0 };

        /// <summary>A response of the given size, with or without a Content-Length.</summary>
        private static HttpResponseMessage Respond(int status, int size, bool stated)
        {
            var bytes = Enumerable.Repeat((byte)0x7B, size).ToArray();
            return new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = stated ? new ByteArrayContent(bytes) : new ClaimedLengthContent(bytes, null),
            };
        }

        /// <summary>Content whose stated length is whatever the test says, and whose stream is the real bytes.</summary>
        private sealed class ClaimedLengthContent : HttpContent
        {
            private readonly byte[] _bytes;

            public ClaimedLengthContent(byte[] bytes, long? claimed)
            {
                _bytes = bytes;
                Headers.ContentLength = claimed;
            }

            protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new MemoryStream(_bytes, false));

            protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => stream.WriteAsync(_bytes, 0, _bytes.Length);

            protected override bool TryComputeLength(out long length)
            {
                length = 0;
                return false;
            }
        }
    }
}
