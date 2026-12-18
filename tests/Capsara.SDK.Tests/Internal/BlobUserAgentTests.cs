using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>A blob request carries the SDK's own User-Agent, with the caller's suffix, as in every SDK.</summary>
    public class BlobUserAgentTests
    {
        [Theory]
        [InlineData(null)]
        [InlineData("MyApp/1.0")]
        public async Task BlobRequest_CarriesTheSdksUserAgent(string? suffix)
        {
            var stub = new StubHttpHandler((Func<RecordedRequest, HttpResponseMessage>)(_ => new HttpResponseMessage(HttpStatusCode.OK)));
            using var blob = HttpClientFactory.CreateForBlob(null, stub, new RetryConfig { MaxRetries = 0 }, suffix);

            using var response = await blob.GetAsync("https://blob.test.invalid/files/blob.enc?sig=x");

            var userAgent = stub.Requests.Should().ContainSingle().Subject.UserAgent;
            userAgent.Should().Be(SdkVersion.BuildUserAgent(suffix));
            userAgent.Should().StartWith("Capsara-SDK-dotnet/");
            if (suffix != null)
            {
                userAgent.Should().EndWith(") " + suffix);
            }
        }
    }
}
