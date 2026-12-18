using System;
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
    /// A connection that closes before any byte of the response: the HTTP stack of .NET resends a request
    /// without content on its own. Each attempt of the SDK's policy must be one request on the wire.
    /// </summary>
    public class HiddenResendTests
    {
        /// <summary>A server that reads each request and resets the connection, counting the requests.</summary>
        private sealed class ResettingServer : IDisposable
        {
            private readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly CancellationTokenSource _stop = new CancellationTokenSource();
            private int _requests;

            public ResettingServer()
            {
                _listener.Start();
                _ = Task.Run(AcceptAsync);
            }

            public int Requests => Volatile.Read(ref _requests);

            public string Origin => "http://127.0.0.1:" + ((IPEndPoint)_listener.LocalEndpoint).Port;

            private async Task AcceptAsync()
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                        return;
                    }
                    _ = Task.Run(() => ServeAsync(client));
                }
            }

            private async Task ServeAsync(TcpClient client)
            {
                try
                {
                    var stream = client.GetStream();
                    var buffer = new byte[8192];
                    var head = new StringBuilder();
                    while (!head.ToString().Contains("\r\n\r\n"))
                    {
                        var read = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                        if (read == 0)
                        {
                            return;
                        }
                        head.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    }
                    Interlocked.Increment(ref _requests);
                    client.Client.LingerState = new LingerOption(true, 0);
                }
                finally
                {
                    client.Close();
                }
            }

            public void Dispose()
            {
                _stop.Cancel();
                _listener.Stop();
            }
        }

        private static RetryConfig NoRetries() => new RetryConfig { MaxRetries = 0 };

        [Theory]
        [InlineData("GET")]
        [InlineData("DELETE")]
        public async Task A_request_whose_connection_resets_before_the_response_is_sent_once(string method)
        {
            using var server = new ResettingServer();
            using var client = HttpClientFactory.Create(server.Origin, null, null, NoRetries());

            Func<Task> act = () => client.SendAsync(new HttpRequestMessage(new HttpMethod(method), "api/x"));

            await act.Should().ThrowAsync<Exception>();
            await Task.Delay(200);
#if NET6_0_OR_GREATER
            server.Requests.Should().Be(1);
#else
            // The .NET Framework stack resends an idempotent GET once on its own, with no setting to stop it: a
            // recorded platform difference. A DELETE is never resent.
            if (method == "DELETE")
            {
                server.Requests.Should().Be(1);
            }
            else
            {
                server.Requests.Should().BeInRange(1, 2);
            }
#endif
        }

        [Fact]
        public async Task A_blob_download_whose_connection_resets_before_the_response_is_sent_once()
        {
            using var server = new ResettingServer();
            using var client = HttpClientFactory.CreateForBlob(null, null, NoRetries());

            Func<Task> act = () => client.GetAsync(server.Origin + "/container/blob.enc");

            await act.Should().ThrowAsync<Exception>();
            await Task.Delay(200);
#if NET6_0_OR_GREATER
            server.Requests.Should().Be(1);
#else
            // The .NET Framework stack resends an idempotent GET once on its own and offers no setting to stop it;
            // a recorded platform difference, never more than that one resend
            server.Requests.Should().BeInRange(1, 2);
#endif
        }
    }
}
