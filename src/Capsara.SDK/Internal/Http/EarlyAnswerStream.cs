#if NET6_0_OR_GREATER
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>
    /// The connection of the HTTP stack, above TLS, which keeps an answer the server sends before it has read the
    /// whole request. The stack writes a request's whole body before it reads the answer. A server that answers
    /// early (a 401, 413, 429 or 503 while a large upload is still going out) and then closes the connection fails
    /// the write, and the reset that closes it throws away an answer nobody has read yet. So this stream keeps a
    /// read of the connection posted, and holds what arrives until the stack reads it: an answer is taken off the
    /// connection as soon as it arrives. When a write then fails after bytes of an answer came in during that
    /// request, the rest of the request is dropped and the stack goes on to read the answer. Otherwise the write
    /// fails as before. A write once that answer has been read fails again, so the connection is not used for
    /// another request.
    /// </summary>
    internal sealed class EarlyAnswerStream : Stream
    {
        // Bytes held for the stack at most; past them nothing more is read until it reads
        private const int HeldLimit = 256 * 1024;
        private const int ChunkSize = 16 * 1024;

        // How long a failed write waits for the read in progress to say whether an answer came in
        private static readonly TimeSpan AnswerWait = TimeSpan.FromSeconds(5);

        private readonly Stream _inner;
        private readonly object _gate = new object();
        private readonly Queue<byte[]> _held = new Queue<byte[]>();
        private int _firstOffset;
        private int _heldBytes;
        private long _received;
        private long _receivedAtRequest;
        private bool _inRequest;
        private Task? _pump;
        private TaskCompletionSource<bool>? _waiter;
        private ExceptionDispatchInfo? _failure;
        private bool _ended;
        private bool _dropping;
        private bool _answerTaken;
        private bool _disposed;

        internal EarlyAnswerStream(Stream inner)
        {
            _inner = inner;
        }

        /// <summary>The handler's plaintext filter: the connection, after TLS when there is TLS, in this stream.</summary>
        internal static ValueTask<Stream> Wrap(SocketsHttpPlaintextStreamFilterContext context, CancellationToken cancellationToken) =>
            new ValueTask<Stream>(new EarlyAnswerStream(context.PlaintextStream));

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
            if (!Dropping())
            {
                _inner.Flush();
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Dropping() ? Task.CompletedTask : _inner.FlushAsync(cancellationToken);
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ValidateBufferArguments(buffer, offset, count);
            return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        /// <summary>
        /// Reads what the connection holds: first what has been taken off it, then what arrives. A read the stack
        /// asks for while it waits (a zero-byte read) returns once bytes are held. A failure of the connection is
        /// raised only after every byte that arrived before it has been read.
        /// </summary>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task arrival;
                lock (_gate)
                {
                    if (_heldBytes > 0)
                    {
                        return buffer.Length == 0 ? 0 : Take(buffer.Span);
                    }

                    _failure?.Throw();
                    if (_ended)
                    {
                        return 0;
                    }

                    // Waited for before the reads start: one that ends at once wakes it
                    arrival = Arrival();
                    StartPump();
                }

                await arrival.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ValidateBufferArguments(buffer, offset, count);
            return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Dropping())
            {
                return;
            }

            lock (_gate)
            {
                // The first write after an answer was read starts a request: only bytes from here on answer it
                if (!_inRequest)
                {
                    _inRequest = true;
                    _receivedAtRequest = _received;
                }

                // A read stays posted while the request goes out, so an early answer is taken when it arrives
                StartPump();
            }

            try
            {
                await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException) when (!cancellationToken.IsCancellationRequested)
            {
                if (!await AnswerArrivedAsync(cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                lock (_gate)
                {
                    _disposed = true;
                    _held.Clear();
                    _heldBytes = 0;
                    _firstOffset = 0;
                    _failure ??= ExceptionDispatchInfo.Capture(new ObjectDisposedException(nameof(EarlyAnswerStream)));
                    Arrived();
                }

                _inner.Dispose();
            }

            base.Dispose(disposing);
        }

        /// <summary>
        /// True while the rest of a request whose write failed after an answer arrived is dropped. A write once
        /// that answer has been read starts another request, and fails as the closed connection does.
        /// </summary>
        private bool Dropping()
        {
            lock (_gate)
            {
                if (!_dropping)
                {
                    return false;
                }

                if (_answerTaken)
                {
                    throw new IOException("The server closed the connection after its answer.");
                }

                return true;
            }
        }

        /// <summary>Moves held bytes into the buffer; called under the gate with bytes held.</summary>
        private int Take(Span<byte> buffer)
        {
            var taken = 0;
            while (taken < buffer.Length && _held.Count > 0)
            {
                var chunk = _held.Peek();
                var count = Math.Min(chunk.Length - _firstOffset, buffer.Length - taken);
                chunk.AsSpan(_firstOffset, count).CopyTo(buffer.Slice(taken));
                taken += count;
                _heldBytes -= count;
                _firstOffset += count;
                if (_firstOffset == chunk.Length)
                {
                    _held.Dequeue();
                    _firstOffset = 0;
                }
            }

            // Reading the answer ends the request
            _inRequest = false;
            if (_dropping)
            {
                _answerTaken = true;
            }

            // Room again: the next read of the connection is posted
            StartPump();
            return taken;
        }

        /// <summary>Ends when bytes arrive or the connection ends or fails. Called under the gate.</summary>
        private Task Arrival()
        {
            _waiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            return _waiter.Task;
        }

        /// <summary>Wakes whoever waits for bytes. Called under the gate.</summary>
        private void Arrived()
        {
            var waiter = _waiter;
            _waiter = null;
            waiter?.TrySetResult(true);
        }

        /// <summary>
        /// The reads of the connection in progress, or new ones; null when the connection has ended or failed, or
        /// enough is held. Called under the gate.
        /// </summary>
        private Task? StartPump()
        {
            if (_pump != null || _failure != null || _ended || _disposed || _heldBytes >= HeldLimit)
            {
                return _pump;
            }

            var pump = PumpAsync();
            // Reads that ended at once have already recorded what they read; reads still going are the pump until
            // they end, which happens under this gate and so not before the pump is recorded here
            if (!pump.IsCompleted)
            {
                _pump = pump;
            }

            return pump;
        }

        /// <summary>Reads the connection into the held bytes until it ends or fails, or enough is held.</summary>
        private async Task PumpAsync()
        {
            while (true)
            {
                int room;
                lock (_gate)
                {
                    room = Math.Min(ChunkSize, HeldLimit - _heldBytes);
                }

                var chunk = new byte[room];
                int read;
                try
                {
                    read = await _inner.ReadAsync(chunk.AsMemory(), CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    lock (_gate)
                    {
                        _failure = ExceptionDispatchInfo.Capture(ex);
                        _pump = null;
                        Arrived();
                    }

                    return;
                }

                lock (_gate)
                {
                    if (_disposed)
                    {
                        _pump = null;
                        return;
                    }

                    if (read == 0)
                    {
                        _ended = true;
                        _pump = null;
                        Arrived();
                        return;
                    }

                    _held.Enqueue(read == chunk.Length ? chunk : chunk.AsSpan(0, read).ToArray());
                    _heldBytes += read;
                    _received += read;
                    Arrived();
                    if (_heldBytes >= HeldLimit)
                    {
                        _pump = null;
                        return;
                    }
                }
            }
        }

        /// <summary>
        /// True, and the rest of the request dropped, when bytes of an answer came in during this request before
        /// its write failed. Waits a short time for the read in progress to end, as a write fails on a reset at
        /// about the time the read does.
        /// </summary>
        private async Task<bool> AnswerArrivedAsync(CancellationToken cancellationToken)
        {
            var waited = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                Task arrival;
                lock (_gate)
                {
                    if (_received > _receivedAtRequest)
                    {
                        _dropping = true;
                        return true;
                    }

                    if (_failure != null || _ended || _pump == null)
                    {
                        return false;
                    }

                    arrival = Arrival();
                }

                var left = AnswerWait - waited.Elapsed;
                if (left <= TimeSpan.Zero)
                {
                    return false;
                }

                try
                {
                    await arrival.WaitAsync(left, cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    return false;
                }
            }
        }
    }
}
#endif
