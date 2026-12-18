using System;
using System.IO;
using Capsara.SDK.Internal.Utils;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>Keeping a signed download URL out of what a caller can read from a failure.</summary>
    public class UrlTextTests
    {
        private const string DownloadUrl = "https://blob.test/container/blob.enc?sv=2024&sig=SECRETSIGNATURE";

        [Fact]
        public void WithoutUrls_ReplacesAUrlAndTheQuery()
        {
            var cleaned = UrlText.WithoutUrls("GET " + DownloadUrl + " failed; sv=2024&sig=SECRETSIGNATURE again", DownloadUrl);

            cleaned.Should().NotContain("://");
            cleaned.Should().NotContain("sig=");
            cleaned.Should().NotContain("SECRETSIGNATURE");
        }

        [Fact]
        public void WithoutUrls_LeavesTextWithoutThemAsItIs()
        {
            UrlText.WithoutUrls("The connection was reset", DownloadUrl).Should().Be("The connection was reset");
        }

        [Fact]
        public void WithoutUrls_ReturnsAFailureThatNamesNoUrlAsTheSameInstance()
        {
            var failure = new IOException("The connection was reset");

            UrlText.WithoutUrls(failure, DownloadUrl).Should().BeSameAs(failure);
        }

        [Fact]
        public void WithoutUrls_ReplacesAFailureWhoseInnerExceptionQuotesTheUrl()
        {
            var failure = new InvalidOperationException("The request failed", new IOException("Could not reach " + DownloadUrl));

            var cleaned = UrlText.WithoutUrls(failure, DownloadUrl);

            cleaned.Should().BeOfType<IOException>();
            cleaned.InnerException.Should().BeNull();
            cleaned.Message.Should().NotContain(DownloadUrl);
            cleaned.Message.Should().NotContain("sig=");
        }
    }
}
