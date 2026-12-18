using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// A retry sleeper that records every delay it is asked to wait and returns at once, so a retry
    /// test asserts the delays instead of waiting for them.
    /// </summary>
    public sealed class RecordedSleeps
    {
        private readonly object _lock = new();
        private readonly List<TimeSpan> _delays = new();

        /// <summary>A sleeper that waits for nothing and records nothing.</summary>
        public static Func<TimeSpan, CancellationToken, Task> NoWait { get; } = (_, cancellationToken) =>
            cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

        /// <summary>The delays asked for so far, in order.</summary>
        public IReadOnlyList<TimeSpan> Delays
        {
            get
            {
                lock (_lock)
                {
                    return _delays.ToList();
                }
            }
        }

        /// <summary>Action run on every sleep, after the delay is recorded; a test uses it to cancel at that moment.</summary>
        public Action<CancellationToken>? OnSleep { get; set; }

        /// <summary>The sleeper to put into a retry configuration.</summary>
        public Func<TimeSpan, CancellationToken, Task> Sleeper => SleepAsync;

        private Task SleepAsync(TimeSpan delay, CancellationToken cancellationToken)
        {
            lock (_lock)
            {
                _delays.Add(delay);
            }

            OnSleep?.Invoke(cancellationToken);
            return cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;
        }
    }

    /// <summary>
    /// A clock a test sets and moves by hand, for the cache and limits seams that take a clock.
    /// </summary>
    public sealed class FakeClock
    {
        private long _ticks;

        /// <summary>Initializes a new instance of the <see cref="FakeClock"/> class at a fixed start.</summary>
        public FakeClock()
        {
            _ticks = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).UtcTicks;
        }

        /// <summary>The current time of the clock.</summary>
        public DateTimeOffset Now => new DateTimeOffset(Interlocked.Read(ref _ticks), TimeSpan.Zero);

        /// <summary>The clock as the function the seams take.</summary>
        public Func<DateTimeOffset> Clock => () => Now;

        /// <summary>Move the clock forward.</summary>
        /// <param name="by">How far.</param>
        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
    }

    /// <summary>
    /// Waiting that needs no timer: a task that stays pending until a token is cancelled.
    /// </summary>
    public static class TimeTestHelpers
    {
        /// <summary>Returns a task that completes as cancelled when the token is cancelled, and never otherwise.</summary>
        /// <param name="cancellationToken">The token to wait for.</param>
        /// <returns>The pending task.</returns>
        public static Task UntilCancelledAsync(CancellationToken cancellationToken)
        {
            var source = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            cancellationToken.Register(() => source.TrySetCanceled(cancellationToken));
            return source.Task;
        }
    }

    /// <summary>
    /// A transport that cancels a caller's token the moment a request arrives and then hangs until
    /// that token cancels the request: a caller who cancels during a request, without any timer.
    /// </summary>
    public sealed class CancelOnRequestHandler : HttpMessageHandler
    {
        private readonly CancellationTokenSource _caller;

        /// <summary>Initializes a new instance of the <see cref="CancelOnRequestHandler"/> class.</summary>
        /// <param name="caller">The source whose token the caller passed; it is cancelled when a request arrives.</param>
        public CancelOnRequestHandler(CancellationTokenSource caller)
        {
            _caller = caller;
        }

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            _caller.Cancel();
            await TimeTestHelpers.UntilCancelledAsync(cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException("The request was not cancelled.");
        }
    }
}
