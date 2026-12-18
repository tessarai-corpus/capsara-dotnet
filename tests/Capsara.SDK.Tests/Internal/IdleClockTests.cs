using Capsara.SDK.Internal.Http;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>The idle clock on a clock the test drives: no real time passes here.</summary>
    public class IdleClockTests
    {
        private const long Ms = 10_000L;

        [Fact]
        public void NothingMovingForTheWindow_IsIdle()
        {
            var clock = new IdleClock(600 * Ms, 0);

            clock.FirstDelay.Should().Be(150 * Ms);
            clock.Check(150 * Ms, 150 * Ms).Should().BePositive();
            clock.Check(300 * Ms, 300 * Ms).Should().BePositive();
            clock.Check(450 * Ms, 450 * Ms).Should().Be(150 * Ms);
            clock.Check(600 * Ms, 600 * Ms).Should().Be(IdleClock.Idle);
        }

        [Fact]
        public void BytesThatKeepMoving_AreNeverIdle()
        {
            var clock = new IdleClock(600 * Ms, 0);

            var at = clock.FirstDelay;
            for (var i = 0; i < 40; i++)
            {
                if (i % 2 == 0)
                {
                    clock.Touch(at);
                }

                var next = clock.Check(at, at);
                next.Should().BePositive();
                at += next;
            }
        }

        [Fact]
        public void APauseOfTheWholeProcess_DoesNotCountAsIdle()
        {
            // Bytes moved at 5 ms; the process then froze from 250 ms to 605 ms, while the next bytes were on their
            // way. The check due at 300 ms runs at 605 ms, before the transport has handed those bytes over.
            var clock = new IdleClock(600 * Ms, 0);
            clock.Touch(5 * Ms);
            clock.Check(150 * Ms, 150 * Ms).Should().BePositive();

            clock.Check(300 * Ms, 605 * Ms).Should().BePositive();

            clock.Touch(606 * Ms);
            clock.Check(755 * Ms, 755 * Ms).Should().BePositive();
        }

        [Fact]
        public void APause_DoesNotHideARealStall()
        {
            var clock = new IdleClock(600 * Ms, 0);
            clock.Check(150 * Ms, 150 * Ms).Should().BePositive();
            // The 300 ms pause is forgiven; the quiet before and after it still adds up to the window
            clock.Check(300 * Ms, 600 * Ms).Should().BePositive();
            var at = 600 * Ms;
            var next = clock.Check(at, at);
            while (next != IdleClock.Idle)
            {
                at += next;
                next = clock.Check(at, at);
            }

            at.Should().Be(900 * Ms);
        }

        [Fact]
        public void ALateCheck_NeverMovesTheLastActivityPastTheTimeItRuns()
        {
            var clock = new IdleClock(600 * Ms, 0);
            clock.Touch(590 * Ms);
            clock.Check(150 * Ms, 700 * Ms).Should().BePositive();
            clock.Touch(650 * Ms);
            clock.Check(1_240 * Ms, 1_240 * Ms).Should().BePositive();
            clock.Check(1_300 * Ms, 1_300 * Ms).Should().Be(IdleClock.Idle);
        }

        [Fact]
        public void ActivityReportedBeforeACheckRuns_IsNeverLost()
        {
            // The check was due at 600 ms, when nothing had moved for the window, but bytes moved before it ran:
            // a timer that has fired does not end an attempt that is moving again
            var clock = new IdleClock(600 * Ms, 0);
            clock.Check(150 * Ms, 150 * Ms);
            clock.Check(300 * Ms, 300 * Ms);
            clock.Check(450 * Ms, 450 * Ms);
            clock.Touch(601 * Ms);

            clock.Check(600 * Ms, 602 * Ms).Should().BePositive();
        }
    }
}
