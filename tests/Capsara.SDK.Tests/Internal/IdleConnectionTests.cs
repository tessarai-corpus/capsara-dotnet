using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// A pooled connection left unused for 60 seconds is closed, before the API server closes it after 72, the
    /// same limit in every SDK.
    /// </summary>
    public class IdleConnectionTests
    {
        [Fact]
        public void IdleLimit_IsBelowTheServers()
        {
            HttpClientFactory.IdleConnectionTimeout.Should().Be(TimeSpan.FromSeconds(60));
            HttpClientFactory.IdleConnectionTimeout.Should().BeLessThan(TimeSpan.FromSeconds(72));
        }

#if NET6_0_OR_GREATER
        [Fact]
        public void SharedPool_ClosesIdleConnectionsAtTheLimit()
        {
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);

            ((SocketsHttpHandler)handler).PooledConnectionIdleTimeout.Should().Be(HttpClientFactory.IdleConnectionTimeout);
        }
#else
        [Fact]
        public async Task SharedPool_ClosesIdleConnectionsAtTheLimit()
        {
            var uri = new Uri("http://idle-limit.test.invalid/api/limits");
            var point = ServicePointManager.FindServicePoint(uri);
            point.MaxIdleTime = 100000;
            using var guard = new ConnectGuardHandler(
                new StubHttpHandler((Func<RecordedRequest, HttpResponseMessage>)(_ => new HttpResponseMessage(HttpStatusCode.OK))),
                TimeSpan.FromSeconds(30));
            using var client = new HttpClient(guard);

            using var response = await client.GetAsync(uri);

            ServicePointManager.FindServicePoint(uri).MaxIdleTime.Should().Be(60000);
        }
#endif
    }
}
