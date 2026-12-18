using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// Every request uses the proxy the environment names (HTTPS_PROXY, HTTP_PROXY, NO_PROXY and their
    /// lower-case forms), never the system proxy.
    /// </summary>
    public class EnvironmentProxyTests
    {
        private static ProxySettings Settings(params (string Name, string Value)[] variables)
        {
            var named = variables.ToDictionary(v => v.Name, v => v.Value, StringComparer.Ordinal);
            return ProxySettings.From(name => named.TryGetValue(name, out var value) ? value : null);
        }

        [Fact]
        public void NoVariables_NoProxy()
        {
            var settings = Settings();

            settings.UsesProxy.Should().BeFalse();
            settings.ProxyFor(new Uri("https://api.capsara.com/")).Should().BeNull();
        }

        [Fact]
        public void EachSchemeHasItsOwnProxy()
        {
            var settings = Settings(("HTTPS_PROXY", "http://secure.proxy:3128"), ("HTTP_PROXY", "http://plain.proxy:8080"));

            settings.ProxyFor(new Uri("https://api.capsara.com/x")).Should().Be(new Uri("http://secure.proxy:3128"));
            settings.ProxyFor(new Uri("http://api.capsara.com/x")).Should().Be(new Uri("http://plain.proxy:8080"));
        }

        [Fact]
        public void AnHttpsUrlWithOnlyAnHttpProxy_GoesDirectly()
        {
            var settings = Settings(("HTTP_PROXY", "http://plain.proxy:8080"));

            settings.ProxyFor(new Uri("https://api.capsara.com/x")).Should().BeNull();
        }

        [Fact]
        public void UpperCaseWins_LowerCaseIsRead()
        {
            Settings(("HTTPS_PROXY", "http://upper:1"), ("https_proxy", "http://lower:2")).HttpsProxy.Should().Be(new Uri("http://upper:1"));
            Settings(("https_proxy", "http://lower:2")).HttpsProxy.Should().Be(new Uri("http://lower:2"));
            Settings(("HTTPS_PROXY", " "), ("https_proxy", "http://lower:2")).HttpsProxy.Should().Be(new Uri("http://lower:2"));
            Settings(("http_proxy", "http://lower:3")).HttpProxy.Should().Be(new Uri("http://lower:3"));
            Settings(("NO_PROXY", "upper.test"), ("no_proxy", "lower.test")).NoProxy.Should().Equal("upper.test");
            Settings(("no_proxy", "lower.test")).NoProxy.Should().Equal("lower.test");
        }

        [Theory]
        [InlineData("https://proxy.local:3128")]
        [InlineData("socks5://user:s3cretPass@proxy.local:1080")]
        [InlineData("ftp://proxy.local")]
        [InlineData("http://[bad")]
        [InlineData("not a url")]
        [InlineData("http://")]
        [InlineData("proxy.local:port")]
        [InlineData("://")]
        [InlineData("http://proxy.local:99999")]
        [InlineData("http://:3128")]
        public void AProxyThatIsNotAnHttpUrlWithAHost_IsRefusedNamingTheVariable(string value)
        {
            foreach (var name in new[] { "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy" })
            {
                var refusal = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => Settings((name, value)));

                refusal.Code.Should().Be("VALIDATION_ERROR");
                refusal.Message.Should().Be("The proxy in " + name + " cannot be used: it must be an http:// URL with a host name, such as http://proxy.example.com:8080.");
                refusal.ToString().Should().NotContain("s3cretPass");
            }
        }

        [Fact]
        public void AValueWithoutAScheme_IsAnHttpProxy()
        {
            Settings(("HTTPS_PROXY", "proxy.local:3128")).HttpsProxy.Should().Be(new Uri("http://proxy.local:3128"));
        }

        [Theory]
        [InlineData("example.com", "example.com", true)]
        [InlineData("example.com", "api.example.com", true)]
        [InlineData(".example.com", "api.example.com", true)]
        [InlineData(".example.com", "example.com", true)]
        [InlineData("example.com", "badexample.com", false)]
        [InlineData("other.test, example.com", "API.Example.COM", true)]
        [InlineData(" other.test ,, ", "api.example.com", false)]
        [InlineData("*", "api.example.com", true)]
        [InlineData("other.test,*", "api.example.com", true)]
        public void NoProxy_HostsAndDomainSuffixesGoDirectly(string noProxy, string host, bool direct)
        {
            var settings = Settings(("HTTPS_PROXY", "http://proxy.local:3128"), ("NO_PROXY", noProxy));

            (settings.ProxyFor(new Uri("https://" + host + "/x")) == null).Should().Be(direct);
        }

        [Fact]
        public void NoProxyStar_MeansNoProxyAtAll()
        {
            Settings(("HTTPS_PROXY", "http://proxy.local:3128"), ("NO_PROXY", "*")).UsesProxy.Should().BeFalse();
        }

        [Fact]
        public void APoolWithoutAProxy_UsesNoSystemProxy()
        {
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), ProxySettings.None);

#if NET6_0_OR_GREATER
            var sockets = (SocketsHttpHandler)handler;
            sockets.UseProxy.Should().BeFalse();
            sockets.Proxy.Should().BeNull();
#else
            var inner = (HttpClientHandler)((ConnectGuardHandler)handler).InnerHandler!;
            inner.UseProxy.Should().BeFalse();
            inner.Proxy.Should().BeNull();
#endif
        }

        [Fact]
        public void APoolWithAProxy_UsesThatProxy()
        {
            var settings = Settings(("HTTPS_PROXY", "http://proxy.local:3128"));
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), settings);

#if NET6_0_OR_GREATER
            var sockets = (SocketsHttpHandler)handler;
            sockets.UseProxy.Should().BeTrue();
            sockets.Proxy.Should().BeOfType<EnvironmentProxy>().Which.Settings.Should().BeSameAs(settings);
#else
            var inner = (HttpClientHandler)((ConnectGuardHandler)handler).InnerHandler!;
            inner.UseProxy.Should().BeTrue();
            inner.Proxy.Should().BeOfType<EnvironmentProxy>().Which.Settings.Should().BeSameAs(settings);
#endif
        }

        [Fact]
        public void PoolsAreSharedPerProxySetting()
        {
            var timeout = TimeSpan.FromSeconds(13);
            var one = HttpClientFactory.SharedHandlerFor(timeout, Settings(("HTTPS_PROXY", "http://proxy.local:3128")));

            HttpClientFactory.SharedHandlerFor(timeout, Settings(("HTTPS_PROXY", "http://proxy.local:3128"))).Should().BeSameAs(one);
            HttpClientFactory.SharedHandlerFor(timeout, Settings(("HTTPS_PROXY", "http://proxy.local:3129"))).Should().NotBeSameAs(one);
            HttpClientFactory.SharedHandlerFor(timeout, ProxySettings.None).Should().NotBeSameAs(one);
        }

        [Fact]
        public async Task AnHttpRequest_GoesThroughHttpProxy()
        {
            using var proxy = new RecordingProxy();
            var settings = Settings(("HTTP_PROXY", proxy.Url));
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), settings);
            using var client = HttpClientFactory.Create("http://capsara-proxy-test.invalid", null, null, new RetryConfig { MaxRetries = 0 }, transport: handler);

            using var response = await client.GetAsync("api/thing");

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            proxy.RequestLines.Should().Equal("GET http://capsara-proxy-test.invalid/api/thing HTTP/1.1");
        }

        [Fact]
        public async Task AnHttpsRequest_TunnelsThroughHttpsProxy()
        {
            using var proxy = new RecordingProxy();
            var settings = Settings(("HTTPS_PROXY", proxy.Url));
            using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(30), settings);
            using var client = HttpClientFactory.Create("https://capsara-proxy-test.invalid", null, null, new RetryConfig { MaxRetries = 0 }, transport: handler);

            // The proxy refuses the tunnel, so the request fails; what matters is that it asked the proxy
            await Assert.ThrowsAnyAsync<Exception>(() => client.GetAsync("api/thing"));

            proxy.RequestLines.Should().Equal("CONNECT capsara-proxy-test.invalid:443 HTTP/1.1");
        }

        /// <summary>A proxy that records the request line of each request: a tunnel is refused, any other request answered 200.</summary>
        private sealed class RecordingProxy : IDisposable
        {
            private readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly List<string> _lines = new List<string>();

            public RecordingProxy()
            {
                _listener.Start();
                _ = Task.Run(AcceptAsync);
            }

            public string Url => "http://127.0.0.1:" + ((IPEndPoint)_listener.LocalEndpoint).Port;

            public IReadOnlyList<string> RequestLines
            {
                get
                {
                    lock (_lines)
                    {
                        return _lines.ToList();
                    }
                }
            }

            public void Dispose() => _listener.Stop();

            private async Task AcceptAsync()
            {
                while (true)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync();
                    }
                    catch (Exception ex) when (ex is ObjectDisposedException || ex is SocketException || ex is InvalidOperationException)
                    {
                        return;
                    }

                    _ = Task.Run(() => ServeAsync(client));
                }
            }

            private async Task ServeAsync(TcpClient client)
            {
                using (client)
                {
                    try
                    {
                        var stream = client.GetStream();
                        var head = new StringBuilder();
                        var buffer = new byte[1];
                        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                        {
                            if (await stream.ReadAsync(buffer, 0, 1) == 0)
                            {
                                return;
                            }

                            head.Append((char)buffer[0]);
                        }

                        var line = head.ToString().Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                        lock (_lines)
                        {
                            _lines.Add(line);
                        }

                        var answer = line.StartsWith("CONNECT ", StringComparison.Ordinal)
                            ? "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            : "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                        var bytes = Encoding.ASCII.GetBytes(answer);
                        await stream.WriteAsync(bytes, 0, bytes.Length);
                        await stream.FlushAsync();
                    }
                    catch (Exception ex) when (ex is System.IO.IOException || ex is SocketException || ex is ObjectDisposedException)
                    {
                    }
                }
            }
        }
    }
}
