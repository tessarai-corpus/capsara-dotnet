using System;
using System.Net;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>The send reads the limits again past the client's cache, and what it reads becomes the cached limits.</summary>
    public class CapsaraClientLimitsRefreshTests
    {
        [Fact]
        public async Task LimitsReadAgain_ComeFromTheServerPastTheCache_AndReplaceTheCachedLimits()
        {
            var creatorId = TestHelpers.GeneratePartyId();
            var reads = 0;
            var transport = new StubHttpHandler(r =>
            {
                if (r.Path == "/api/auth/login")
                {
                    return Task.FromResult(StubHttpHandler.Json(HttpStatusCode.OK, TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse(creatorId))));
                }

                if (r.Path == "/api/limits")
                {
                    reads++;
                    return Task.FromResult(StubHttpHandler.Json(HttpStatusCode.OK, "{\"maxFilesPerRequest\":" + (reads == 1 ? 500 : 150) + "}"));
                }

                return Task.FromResult(StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{}"));
            });
            using var client = new CapsaraClient("https://api.test.com", new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });
            await client.LoginAsync(new AuthCredentials(creatorId, "pw"));
            (await client.GetLimitsAsync()).MaxFilesPerRequest.Should().Be(500);

            var upload = (UploadService)typeof(CapsaraClient).GetField("_uploadService", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
            var refresh = (Func<CancellationToken, Task<SystemLimits>>?)typeof(UploadService)
                .GetField("_refreshLimits", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(upload);

            refresh.Should().NotBeNull();
            (await refresh!(CancellationToken.None)).MaxFilesPerRequest.Should().Be(150);
            (await client.GetLimitsAsync()).MaxFilesPerRequest.Should().Be(150);
            reads.Should().Be(2);
        }
    }
}
