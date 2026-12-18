using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>
    /// A connect timeout for an HTTP stack that has none of its own (the .NET Framework one). A request with a
    /// body is abandoned when its body has not started to go out within the connect timeout: the stack asks
    /// for the body only once the connection is made. The failure is a connection failure, an
    /// <see cref="HttpRequestException"/> caused by a <see cref="TimeoutException"/>, which is retried only on a
    /// repeatable request, as on every stack. It is not a cancellation: that stack's HttpClient replaces a cancellation with one that has no cause.
    /// A request without a body is left to its attempt timeout.
    /// <para>
    /// The guard also keeps the limit of <see cref="MaxConnectionsPerServer"/> connections to one server, so
    /// that the inner stack never makes a request wait for a free connection: a request waits here for its
    /// turn, and its connect timeout starts only when it has one. A wait for a busy pool is therefore never
    /// reported as a connect timeout. A turn ends when the response's body has been read or disposed, which
    /// is when the inner stack frees the connection.
    /// </para>
    /// </summary>
    internal sealed class ConnectGuardHandler : DelegatingHandler
    {
        /// <summary>The most requests to one server at a time, the limit the other SDKs keep too.</summary>
        internal const int MaxConnectionsPerServer = 10;

        private readonly TimeSpan _connectTimeout;
        private readonly IWebProxy? _proxy;
        private readonly ConcurrentDictionary<string, SemaphoreSlim> _turns = new(StringComparer.OrdinalIgnoreCase);

        /// <param name="innerHandler">The stack that sends each request.</param>
        /// <param name="connectTimeout">The connect timeout.</param>
        /// <param name="proxy">The proxy the inner stack sends through, or null for none.</param>
        public ConnectGuardHandler(HttpMessageHandler innerHandler, TimeSpan connectTimeout, IWebProxy? proxy = null)
            : base(innerHandler)
        {
            _connectTimeout = connectTimeout;
            _proxy = proxy;
        }

        /// <summary>The message of the failure for a connection not made within the connect timeout.</summary>
        internal static string ConnectTimeoutMessage(TimeSpan connectTimeout) =>
            string.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                "A connection could not be established within the connect timeout of {0} seconds.",
                connectTimeout.TotalSeconds);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            KeepIdleLimit(request.RequestUri);
            var turns = TurnsFor(request.RequestUri);
            await turns.WaitAsync(cancellationToken).ConfigureAwait(false);
            var turn = new Turn(turns);
            try
            {
                var response = await SendInTurnAsync(request, cancellationToken).ConfigureAwait(false);
                if (response.Content == null)
                {
                    turn.End();
                }
                else
                {
                    response.Content = new TurnContent(response.Content, turn);
                }

                return response;
            }
            catch
            {
                turn.End();
                throw;
            }
        }

        /// <summary>
        /// Holds the connections this stack keeps to the request's server (or its proxy) to the SDK's idle limit.
        /// This stack keeps the limit per server, process-wide, and forgets it when it drops an unused server's
        /// entry, so it is set again on every request.
        /// </summary>
        private void KeepIdleLimit(Uri? uri)
        {
#if NETFRAMEWORK
            if (uri == null || !uri.IsAbsoluteUri)
            {
                return;
            }

            var limit = (int)HttpClientFactory.IdleConnectionTimeout.TotalMilliseconds;
            var point = ServicePointManager.FindServicePoint(uri, _proxy);
            if (point.MaxIdleTime != limit)
            {
                point.MaxIdleTime = limit;
            }
#else
            _ = uri;
            _ = _proxy;
#endif
        }

        private SemaphoreSlim TurnsFor(Uri? uri)
        {
            var server = uri != null && uri.IsAbsoluteUri ? uri.GetLeftPart(UriPartial.Authority) : string.Empty;
            return _turns.GetOrAdd(server, _ => new SemaphoreSlim(MaxConnectionsPerServer, MaxConnectionsPerServer));
        }

        private async Task<HttpResponseMessage> SendInTurnAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content;
            var bounded = _connectTimeout > TimeSpan.Zero && _connectTimeout.TotalMilliseconds <= int.MaxValue;
            if (body == null || !bounded)
            {
                return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }

            using var connect = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            request.Content = new StartedContent(body, () => Disarm(connect));
            connect.CancelAfter(_connectTimeout);
            try
            {
                return await base.SendAsync(request, connect.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested && connect.IsCancellationRequested)
            {
                var message = ConnectTimeoutMessage(_connectTimeout);
                throw new HttpRequestException(message, new TimeoutException(message, ex));
            }
            finally
            {
                request.Content = body;
            }
        }

        private static void Disarm(CancellationTokenSource connect)
        {
            try
            {
                connect.CancelAfter(Timeout.InfiniteTimeSpan);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        /// <summary>One request's hold on a connection to its server, given back once.</summary>
        private sealed class Turn
        {
            private SemaphoreSlim? _turns;

            public Turn(SemaphoreSlim turns)
            {
                _turns = turns;
            }

            public void End() => Interlocked.Exchange(ref _turns, null)?.Release();
        }

        /// <summary>A response's body that ends the request's turn when it has been read or disposed.</summary>
        private sealed class TurnContent : HttpContent
        {
            private readonly HttpContent _body;
            private readonly Turn _turn;

            public TurnContent(HttpContent body, Turn turn)
            {
                _body = body;
                _turn = turn;
                foreach (var header in body.Headers)
                {
                    Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }

            protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            {
                try
                {
                    await _body.CopyToAsync(stream).ConfigureAwait(false);
                }
                finally
                {
                    _turn.End();
                }
            }

            protected override async Task<Stream> CreateContentReadStreamAsync()
            {
                var inner = await _body.ReadAsStreamAsync().ConfigureAwait(false);
                return new TurnStream(inner, _turn);
            }

            protected override bool TryComputeLength(out long length)
            {
                var stated = _body.Headers.ContentLength;
                length = stated ?? 0;
                return stated.HasValue;
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _turn.End();
                    _body.Dispose();
                }

                base.Dispose(disposing);
            }
        }

        /// <summary>A response's body stream that ends the request's turn at its end or when disposed.</summary>
        private sealed class TurnStream : Stream
        {
            private readonly Stream _inner;
            private readonly Turn _turn;

            public TurnStream(Stream inner, Turn turn)
            {
                _inner = inner;
                _turn = turn;
            }

            public override bool CanRead => _inner.CanRead;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => _inner.Length;

            public override long Position
            {
                get => _inner.Position;
                set => throw new NotSupportedException();
            }

            public override int Read(byte[] buffer, int offset, int count) => Ended(_inner.Read(buffer, offset, count));

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                Ended(await _inner.ReadAsync(buffer, offset, count, cancellationToken).ConfigureAwait(false));

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _turn.End();
                    _inner.Dispose();
                }

                base.Dispose(disposing);
            }

            private int Ended(int read)
            {
                if (read == 0)
                {
                    _turn.End();
                }

                return read;
            }
        }

        /// <summary>The request's body, reporting the moment it starts to go out.</summary>
        private sealed class StartedContent : HttpContent
        {
            private readonly HttpContent _body;
            private Action? _onStart;

            public StartedContent(HttpContent body, Action onStart)
            {
                _body = body;
                _onStart = onStart;
                foreach (var header in body.Headers)
                {
                    if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }

            protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            {
                Interlocked.Exchange(ref _onStart, null)?.Invoke();
                return _body.CopyToAsync(stream);
            }

            protected override bool TryComputeLength(out long length)
            {
                var stated = _body.Headers.ContentLength;
                length = stated ?? 0;
                return stated.HasValue;
            }
        }
    }
}
