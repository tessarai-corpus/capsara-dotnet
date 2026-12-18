using System;
using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// Defaults every caller shares cannot be changed by one of them: each default is a new instance every
    /// time it is read, so changing one changes nothing for the next caller.
    /// </summary>
    public class SharedDefaultsTests
    {
        [Fact]
        public void TheDefaultLimitsAreANewInstanceEachTime()
        {
            var first = SystemLimits.Default;
            first.MaxFileSize = 1;

            SystemLimits.Default.Should().NotBeSameAs(first);
            SystemLimits.Default.MaxFileSize.Should().Be(52428800);
        }

        [Fact]
        public void TheTimeoutAndRetryDefaultsAreANewInstanceEachTime()
        {
            var timeouts = HttpTimeoutConfig.Default;
            timeouts.ApiTimeout = TimeSpan.FromMilliseconds(1);
            var retry = RetryConfig.Default;
            retry.MaxRetries = 99;

            HttpTimeoutConfig.Default.Should().NotBeSameAs(timeouts);
            HttpTimeoutConfig.Default.ApiTimeout.Should().Be(TimeSpan.FromMinutes(12));
            RetryConfig.Default.Should().NotBeSameAs(retry);
            RetryConfig.Default.MaxRetries.Should().Be(3);
        }
    }
}
