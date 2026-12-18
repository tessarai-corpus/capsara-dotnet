using System;
using System.Threading;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>
    /// The clock of an idle timeout: how long nothing has moved, checked a few times per window. Times are in ticks.
    /// </summary>
    /// <remarks>
    /// Time in which this process could not run does not count as idle. After a pause of the whole process (a
    /// garbage collection, a starved thread pool, a suspended machine) the check and the transport wake together,
    /// and the check could otherwise run first and fail a transfer whose next bytes were already waiting. A check
    /// that runs late measures the pause by its own lateness and moves the last activity forward by that much. As
    /// the checks come a quarter of the window apart, any pause long enough to matter makes one of them late.
    /// </remarks>
    internal sealed class IdleClock
    {
        /// <summary>What <see cref="Check"/> returns when the idle time has passed.</summary>
        internal const long Idle = -1;

        private readonly long _idle;
        private readonly long _step;
        private long _lastActivity;

        /// <summary>Starts the clock; <paramref name="now"/> counts as activity.</summary>
        public IdleClock(long idle, long now)
        {
            _idle = idle;
            _step = Math.Max(1, idle / 4);
            _lastActivity = now;
        }

        /// <summary>The delay to the first check.</summary>
        public long FirstDelay => Math.Min(_step, _idle);

        /// <summary>Records that bytes moved at <paramref name="now"/>.</summary>
        public void Touch(long now)
        {
            var last = Interlocked.Read(ref _lastActivity);
            while (now > last)
            {
                var seen = Interlocked.CompareExchange(ref _lastActivity, now, last);
                if (seen == last)
                {
                    return;
                }

                last = seen;
            }
        }

        /// <summary>Runs one check: <see cref="Idle"/> when nothing has moved for the idle time, otherwise the delay to the next check.</summary>
        /// <param name="due">When the check was meant to run.</param>
        /// <param name="now">When it runs.</param>
        public long Check(long due, long now)
        {
            var late = now - due;
            if (late > 0)
            {
                var last = Interlocked.Read(ref _lastActivity);
                while (true)
                {
                    var moved = Math.Min(now, last + late);
                    var seen = Interlocked.CompareExchange(ref _lastActivity, moved, last);
                    if (seen == last)
                    {
                        break;
                    }

                    last = seen;
                }
            }

            var quiet = now - Interlocked.Read(ref _lastActivity);
            if (quiet >= _idle)
            {
                return Idle;
            }

            return Math.Max(1, Math.Min(_step, _idle - quiet));
        }
    }
}
