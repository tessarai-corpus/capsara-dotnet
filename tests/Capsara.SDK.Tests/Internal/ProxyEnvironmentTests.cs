using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// Tests that set the proxy variables of this process. They run on their own, after the parallel
    /// collections, so no other test constructs a client while the variables are set.
    /// </summary>
    [CollectionDefinition(Name, DisableParallelization = true)]
    public class ProcessEnvironmentCollection
    {
        /// <summary>Collection name for [Collection] attributes.</summary>
        public const string Name = "ProcessEnvironment";
    }

    /// <summary>The client reads its proxy when it is constructed, and a proxy it cannot reach is a network error.</summary>
    [Collection(ProcessEnvironmentCollection.Name)]
    public sealed class ProxyEnvironmentTests : IDisposable
    {
        private static readonly string[] Names = { "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy" };

        private readonly string?[] _saved = new string?[Names.Length];

        public ProxyEnvironmentTests()
        {
            for (var i = 0; i < Names.Length; i++)
            {
                _saved[i] = Environment.GetEnvironmentVariable(Names[i]);
                Environment.SetEnvironmentVariable(Names[i], null);
            }
        }

        public void Dispose()
        {
            for (var i = 0; i < Names.Length; i++)
            {
                Environment.SetEnvironmentVariable(Names[i], _saved[i]);
            }
        }

        [Fact]
        public void AProxyTheSdkCannotUse_RefusesTheClient_WithoutShowingTheValue()
        {
            Environment.SetEnvironmentVariable("HTTPS_PROXY", "socks5://user:s3cretPass@proxy.local:1080");

            var refusal = Assert.Throws<CapsaraException>(() => new CapsaraClient("https://api.example.test"));

            refusal.Code.Should().Be("VALIDATION_ERROR");
            refusal.Message.Should().Be("The proxy in HTTPS_PROXY cannot be used: it must be an http:// URL with a host name, such as http://proxy.example.com:8080.");
            refusal.ToString().Should().NotContain("s3cretPass");
            System.Text.Json.JsonSerializer.Serialize(refusal.Details).Should().Contain("INVALID_PROXY");
        }

        [Fact]
        public async Task AProxyThatCannotBeReached_IsANetworkError_AndNeverADirectConnection()
        {
            var closed = new TcpListener(IPAddress.Loopback, 0);
            closed.Start();
            var closedPort = ((IPEndPoint)closed.LocalEndpoint).Port;
            closed.Stop();
            var api = new TcpListener(IPAddress.Loopback, 0);
            api.Start();
            try
            {
                var apiPort = ((IPEndPoint)api.LocalEndpoint).Port;
                Environment.SetEnvironmentVariable("HTTP_PROXY", "http://127.0.0.1:" + closedPort);
#if NET6_0_OR_GREATER
                var baseUrl = "http://127.0.0.1:" + apiPort;
#else
                // .NET Framework never sends a request for a loopback address through a proxy, so the API is a
                // name that cannot be reached directly either
                var baseUrl = "http://capsara-proxy-test.invalid:" + apiPort;
#endif
                using var client = new CapsaraClient(
                    baseUrl,
                    new CapsaraClientOptions { AccessToken = "token", Retry = new RetryConfig { MaxRetries = 0 } });

                var refusal = await Assert.ThrowsAnyAsync<CapsaraException>(() => client.GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

                refusal.Code.Should().Be("NETWORK_ERROR");
                api.Pending().Should().BeFalse("no request may go to the API directly");
            }
            finally
            {
                api.Stop();
            }
        }
    }
}
