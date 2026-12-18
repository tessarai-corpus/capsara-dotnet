using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// A send whose connection is not made within the connect timeout fails with NETWORK_ERROR, never
    /// UPLOAD_TIMEOUT, and is not sent again. UPLOAD_TIMEOUT stays the upload's own idle timeout.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public class ConnectTimeoutTests
    {
        private const string CreatorId = "party_creator";
        private const string RecipientId = "party_recipient";
        private const string NetworkErrorMessage = "Network error: Unable to reach the API";

#if NET6_0_OR_GREATER
        [Fact]
        public async Task SocketsHandlerConnectTimeout_OnASend_IsNetworkErrorAndNotRetried()
        {
            var connects = 0;
            using var transport = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(200),
                // A connection that is never made: only the handler's own connect timeout ends it
                ConnectCallback = async (context, token) =>
                {
                    Interlocked.Increment(ref connects);
                    await Task.Delay(Timeout.Infinite, token);
                    throw new InvalidOperationException("unreachable");
                },
            };

            var watch = Stopwatch.StartNew();
            var result = await SendThroughAsync(transport, TimeSpan.FromSeconds(60));

            AssertNetworkError(result);
            connects.Should().Be(1);
            watch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(20));
        }

        [Fact]
        public async Task ConnectTimeoutCancellation_OnASend_IsNetworkError()
        {
            // The shape of this stack's connect timeout: a cancellation caused by a timeout
            var transport = new StubHttpHandler((Func<RecordedRequest, HttpResponseMessage>)(_ => throw new TaskCanceledException(
                "The connection attempt timed out", new TimeoutException("A connection could not be established within the configured ConnectTimeout."))));

            var result = await SendThroughAsync(transport, TimeSpan.FromSeconds(60));

            AssertNetworkError(result);
        }

        [Fact]
        public async Task SocketsHandlerConnectTimeout_OnAGet_IsRetried()
        {
            var connects = 0;
            using var transport = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(200),
                ConnectCallback = async (context, token) =>
                {
                    Interlocked.Increment(ref connects);
                    await Task.Delay(Timeout.Infinite, token);
                    throw new InvalidOperationException("unreachable");
                },
            };
            using var client = new HttpClient(new RetryHandler(transport, new RetryConfig { MaxRetries = 2, Sleeper = RecordedSleeps.NoWait }, TimeSpan.FromSeconds(60)));

            var act = () => client.GetAsync("http://api.test.invalid/api/limits");

            await act.Should().ThrowAsync<Exception>();
            connects.Should().Be(3);
        }
#endif

        public static TheoryData<string, string, int> ConnectTimeoutRetries => new()
        {
            { "GET", "cancellation", 3 },
            { "DELETE", "cancellation", 3 },
            { "POST", "cancellation", 1 },
            { "GET", "guard", 3 },
            { "DELETE", "guard", 3 },
            { "POST", "guard", 1 },
        };

        /// <summary>
        /// A connect timeout, in the shape of either stack, is retried on GET and DELETE and logged as a timeout,
        /// as in every SDK; a POST that creates something is not sent again.
        /// </summary>
        [Theory]
        [MemberData(nameof(ConnectTimeoutRetries))]
        public async Task ConnectTimeout_IsRetriedOnlyOnARepeatableRequest(string method, string shape, int attempts)
        {
            var transport = new StubHttpHandler((Func<RecordedRequest, HttpResponseMessage>)(_ =>
            {
                var timeout = new TimeoutException("A connection could not be established in time.");
                if (shape == "guard")
                {
                    throw new HttpRequestException("A connection could not be established in time.", timeout);
                }

                throw new TaskCanceledException("The connection attempt timed out", timeout);
            }));
            var messages = new System.Collections.Concurrent.ConcurrentQueue<string>();
            var config = new RetryConfig
            {
                MaxRetries = 2,
                Sleeper = RecordedSleeps.NoWait,
                EnableLogging = true,
                Logger = messages.Enqueue,
            };
            using var client = new HttpClient(new RetryHandler(transport, config, TimeSpan.FromSeconds(60)));
            using var request = new HttpRequestMessage(new HttpMethod(method), "http://api.test.invalid/api/capsas/capsa_1");

            var act = () => client.SendAsync(request);

            await act.Should().ThrowAsync<Exception>();
            transport.Requests.Should().HaveCount(attempts);
            messages.Should().HaveCount(attempts - 1);
            messages.Where(message => !message.Contains(" for timeout - ")).Should().BeEmpty();
        }

        [Fact]
        public async Task GuardedConnectionNotMadeInTime_OnASend_IsNetworkErrorAndNotRetried()
        {
            var inner = new NeverConnects();
            using var guard = new ConnectGuardHandler(inner, TimeSpan.FromMilliseconds(200));

            var watch = Stopwatch.StartNew();
            var result = await SendThroughAsync(guard, TimeSpan.FromSeconds(60));

            AssertNetworkError(result);
            inner.Attempts.Should().Be(1);
            watch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(20));
        }

        [Fact]
        public async Task GuardedBodyThatStartedInTime_IsNotCutByTheConnectTimeout()
        {
            using var guard = new ConnectGuardHandler(new ReadsBodyThenAnswers(TimeSpan.FromMilliseconds(700)), TimeSpan.FromMilliseconds(200));

            var result = await SendThroughAsync(guard, TimeSpan.FromSeconds(60));

            result.Errors.Should().BeNull();
            result.Created.Should().ContainSingle();
        }

        [Fact]
        public async Task RealStack_SlowAnswerAfterTheConnection_IsNotAConnectTimeout()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var served = Task.Run(async () =>
            {
                using var accepted = await listener.AcceptTcpClientAsync();
                var stream = accepted.GetStream();
                _ = await stream.ReadAsync(new byte[65536], 0, 65536);
                await Task.Delay(3500);
                var answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                await stream.WriteAsync(answer, 0, answer.Length);
                await stream.FlushAsync();
            });
            try
            {
                // The pool every client uses, under a connect timeout shorter than the answer takes. Not much
                // shorter: on the .NET Framework stack the bound also covers the stack's first-use setup
                using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(2), ProxySettings.None);
                using var client = new HttpClient(handler);
                using var body = new StringContent("{\"a\":1}", Encoding.UTF8, "application/json");

                using var response = await client.PostAsync("http://127.0.0.1:" + port + "/api/capsas", body);

                response.StatusCode.Should().Be(HttpStatusCode.OK);
                await served;
            }
            finally
            {
                listener.Stop();
            }
        }

        [Fact]
        public async Task RealStack_RequestsWaitingForABusyPool_AreNotConnectTimeouts()
        {
            const int requests = 12;
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var arrived = 0;
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var connections = new System.Collections.Concurrent.ConcurrentBag<TcpClient>();
            var serving = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        var accepted = await listener.AcceptTcpClientAsync();
                        connections.Add(accepted);
                        _ = Task.Run(() => ServeHeldAsync(accepted, () => Interlocked.Increment(ref arrived), release.Task));
                    }
                }
                catch (InvalidOperationException)
                {
                }
                catch (SocketException)
                {
                }
            });
            try
            {
                // Every pooled connection is held by an answer that takes longer than the connect timeout. The
                // requests past the pool's limit wait for a connection; the wait is not a connect timeout
                using var handler = HttpClientFactory.CreateSharedHandler(TimeSpan.FromSeconds(2), ProxySettings.None);
                using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
                var sends = Enumerable.Range(0, requests).Select(async index =>
                {
                    using var body = new StringContent("{\"n\":" + index + "}", Encoding.UTF8, "application/json");
                    using var response = await client.PostAsync("http://127.0.0.1:" + port + "/api/capsas", body);
                    return response.StatusCode;
                }).ToList();

                var deadline = Stopwatch.StartNew();
                while (Volatile.Read(ref arrived) < 10 && deadline.Elapsed < TimeSpan.FromSeconds(20))
                {
                    await Task.Delay(50);
                }

                Volatile.Read(ref arrived).Should().BeGreaterOrEqualTo(10);
                await Task.Delay(TimeSpan.FromSeconds(3.5));
                Volatile.Read(ref arrived).Should().Be(10, "the limit of connections to one server is kept");
                release.TrySetResult(true);

                var all = Task.WhenAll(sends);
                (await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(60)))).Should().BeSameAs(all, "every request ends");
                var statuses = await all;

                statuses.Should().AllBeEquivalentTo(HttpStatusCode.OK);
                Volatile.Read(ref arrived).Should().Be(requests);
            }
            finally
            {
                release.TrySetResult(true);
                listener.Stop();
                foreach (var connection in connections)
                {
                    connection.Close();
                }

                await serving;
            }
        }

        /// <summary>Answers each request on a connection once <paramref name="release"/> completes, keeping the connection.</summary>
        private static async Task ServeHeldAsync(TcpClient accepted, Action onRequest, Task release)
        {
            using (accepted)
            {
                var stream = accepted.GetStream();
                var buffer = new byte[65536];
                var pending = new StringBuilder();
                try
                {
                    while (true)
                    {
                        // One request: the head, then as many body bytes as it states
                        int headEnd;
                        while ((headEnd = pending.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
                        {
                            var read = await stream.ReadAsync(buffer, 0, buffer.Length);
                            if (read == 0)
                            {
                                return;
                            }

                            pending.Append(Encoding.ASCII.GetString(buffer, 0, read));
                        }

                        var head = pending.ToString(0, headEnd);
                        var length = head.Split(new[] { "\r\n" }, StringSplitOptions.None)
                            .Where(line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                            .Select(line => int.Parse(line.Substring("Content-Length:".Length).Trim(), System.Globalization.CultureInfo.InvariantCulture))
                            .FirstOrDefault();
                        while (pending.Length < headEnd + 4 + length)
                        {
                            var read = await stream.ReadAsync(buffer, 0, buffer.Length);
                            if (read == 0)
                            {
                                return;
                            }

                            pending.Append(Encoding.ASCII.GetString(buffer, 0, read));
                        }

                        pending.Remove(0, headEnd + 4 + length);
                        onRequest();
                        await release;
                        var answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        await stream.WriteAsync(answer, 0, answer.Length);
                        await stream.FlushAsync();
                    }
                }
                catch (IOException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        [Fact]
        public async Task GuardedRequestWithoutBody_IsLeftToItsOwnTimeout()
        {
            using var guard = new ConnectGuardHandler(new ReadsBodyThenAnswers(TimeSpan.FromMilliseconds(500)), TimeSpan.FromMilliseconds(100));
            using var client = new HttpClient(guard);

            using var response = await client.GetAsync("http://api.test.invalid/api/limits");

            response.StatusCode.Should().Be(HttpStatusCode.Created);
        }

        [Fact]
        public async Task GuardedRequest_KeepsItsBodyAndHeaders()
        {
            var inner = new ReadsBodyThenAnswers(TimeSpan.Zero);
            using var guard = new ConnectGuardHandler(inner, TimeSpan.FromSeconds(5));
            using var client = new HttpClient(guard);
            using var body = new StringContent("{\"a\":1}", Encoding.UTF8, "application/json");

            using var response = await client.PostAsync("http://api.test.invalid/api/x", body);

            inner.Body.Should().Be("{\"a\":1}");
            inner.ContentType.Should().Be("application/json; charset=utf-8");
            inner.ContentLength.Should().Be(7);
        }

        [Fact]
        public async Task UploadIdleTimeout_IsStillUploadTimeout()
        {
            var result = await SendThroughAsync(new ReadsBodyThenAnswers(Timeout.InfiniteTimeSpan), TimeSpan.FromMilliseconds(300));

            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("UPLOAD_TIMEOUT");
        }

        private static void AssertNetworkError(SendResult result)
        {
            result.Created.Should().BeEmpty();
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("NETWORK_ERROR");
            error.Error.Should().Be(NetworkErrorMessage);
        }

        /// <summary>Sends one capsa through the transport under test; the party keys come from elsewhere.</summary>
        private static async Task<SendResult> SendThroughAsync(HttpMessageHandler transport, TimeSpan uploadTimeout)
        {
            using var keysMock = new MockHttpMessageHandler();
            keysMock.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = CreatorId, publicKeyBundle = TestKeys.Primary.PublicKeyBundle, fingerprint = TestKeys.Primary.Fingerprint },
                    new { id = RecipientId, publicKeyBundle = TestKeys.Secondary.PublicKeyBundle, fingerprint = TestKeys.Secondary.Fingerprint },
                },
            }));
            using var keysHttp = TestHelpers.CreateMockHttpClient(keysMock);
            using var http = HttpClientFactory.Create(
                "http://api.test.invalid",
                null,
                null,
                new RetryConfig { MaxRetries = 3, Sleeper = RecordedSleeps.NoWait },
                transport: transport);
            var service = new UploadService(http, new KeyService(keysHttp), uploadTimeout: uploadTimeout);

            var builder = new CapsaBuilder(CreatorId, TestKeys.Primary.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient(RecipientId);
            builder.WithSubject("s");
            return await service.SendCapsasAsync(new[] { builder }, CreatorId);
        }

        /// <summary>A transport whose connection is never made: it never asks for the body and waits until cancelled.</summary>
        private sealed class NeverConnects : HttpMessageHandler
        {
            private int _attempts;

            public int Attempts => Volatile.Read(ref _attempts);

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref _attempts);
                await Task.Delay(Timeout.Infinite, cancellationToken);
                throw new InvalidOperationException("unreachable");
            }
        }

        /// <summary>A transport that reads the whole body at once, then waits before it answers 201 for the first capsa.</summary>
        private sealed class ReadsBodyThenAnswers : HttpMessageHandler
        {
            private readonly TimeSpan _wait;

            public ReadsBodyThenAnswers(TimeSpan wait)
            {
                _wait = wait;
            }

            public string? Body { get; private set; }

            public string? ContentType { get; private set; }

            public long? ContentLength { get; private set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (request.Content != null)
                {
                    using var sink = new MemoryStream();
                    await request.Content.CopyToAsync(sink);
                    Body = Encoding.UTF8.GetString(sink.ToArray());
                    ContentType = request.Content.Headers.ContentType?.ToString();
                    ContentLength = request.Content.Headers.ContentLength;
                }

                if (_wait != TimeSpan.Zero)
                {
                    await Task.Delay(_wait, cancellationToken);
                }

                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent(
                        "{\"success\":true,\"created\":[{\"index\":0,\"packageId\":\"capsa_0\"}],\"errors\":[]}",
                        Encoding.UTF8,
                        "application/json"),
                };
            }
        }
    }
}
