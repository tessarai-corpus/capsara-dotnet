using System;
using System.Diagnostics;
using System.Threading;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>
    /// Cancels one attempt when nothing has moved for its timeout. Each check reads the last activity when it runs,
    /// so activity reported just before a check is never lost to a timer that had already fired.
    /// </summary>
    internal sealed class IdleWatch : IDisposable
    {
        private static readonly Stopwatch Clock = Stopwatch.StartNew();

        private readonly CancellationTokenSource _attempt;
        private readonly IdleClock _clock;
        private readonly Timer _timer;
        private readonly object _gate = new object();
        private long _due;
        private bool _disposed;

        /// <summary>Starts watching; the start counts as activity.</summary>
        public IdleWatch(CancellationTokenSource attempt, TimeSpan timeout)
        {
            _attempt = attempt;
            var now = Now;
            _clock = new IdleClock(timeout.Ticks, now);
            lock (_gate)
            {
                _due = now + _clock.FirstDelay;
                _timer = new Timer(_ => Check(), null, Timeout.Infinite, Timeout.Infinite);
                _timer.Change(Delay(_clock.FirstDelay), Timeout.InfiniteTimeSpan);
            }
        }

        private static long Now => Clock.Elapsed.Ticks;

        /// <summary>Records that bytes moved.</summary>
        public void Touch() => _clock.Touch(Now);

        /// <inheritdoc />
        public void Dispose()
        {
            lock (_gate)
            {
                _disposed = true;
                _timer.Dispose();
            }
        }

        // A timer takes at most int.MaxValue milliseconds on .NET Framework (and 2^32 - 2 on .NET): a longer limit
        // is checked again when the timer fires, as any early check is
        private static readonly long MaxTimerTicks = int.MaxValue * TimeSpan.TicksPerMillisecond;

        private static TimeSpan Delay(long ticks) =>
            TimeSpan.FromTicks(Math.Min(MaxTimerTicks, Math.Max(TimeSpan.TicksPerMillisecond, ticks)));

        private void Check()
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                var now = Now;
                var next = _clock.Check(_due, now);
                if (next != IdleClock.Idle)
                {
                    _due = now + next;
                    _timer.Change(Delay(next), Timeout.InfiniteTimeSpan);
                    return;
                }
            }

            try
            {
                _attempt.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }
}
