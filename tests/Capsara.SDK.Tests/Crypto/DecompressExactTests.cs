using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using Capsara.SDK.Internal.Crypto;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>Tests for CompressionProvider.DecompressExact: output of exactly the stated size, or nothing.</summary>
    public class DecompressExactTests
    {
        private static readonly byte[] Content = Encoding.UTF8.GetBytes(new string('x', 1000));

        private static byte[] Gzip(byte[] data) => CompressionProvider.Compress(data).CompressedData;

        [Fact]
        public void DecompressExact_ExactSize_GivesTheContent()
        {
            CompressionProvider.DecompressExact(Gzip(Content), Content.Length).Should().Equal(Content);
        }

        [Fact]
        public void DecompressExact_ExpectedSizeLonger_IsNull()
        {
            CompressionProvider.DecompressExact(Gzip(Content), Content.Length + 1).Should().BeNull();
            CompressionProvider.DecompressExact(Gzip(Content), Content.Length * 2).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_ExpectedSizeShorter_IsNull()
        {
            CompressionProvider.DecompressExact(Gzip(Content), Content.Length - 1).Should().BeNull();
            CompressionProvider.DecompressExact(Gzip(Content), 1).Should().BeNull();
            CompressionProvider.DecompressExact(Gzip(Content), 0).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_NotGzip_IsNull()
        {
            CompressionProvider.DecompressExact(Encoding.UTF8.GetBytes("this is not gzip data at all"), 10).Should().BeNull();
            CompressionProvider.DecompressExact(new byte[100], 100).Should().BeNull();
            CompressionProvider.DecompressExact(Array.Empty<byte>(), 1).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_TruncatedGzip_IsNull()
        {
            var gzip = Gzip(Content);

            CompressionProvider.DecompressExact(gzip.Take(gzip.Length / 2).ToArray(), Content.Length).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_ExpectedSizeNegativeOrTooLargeToHold_IsNull()
        {
            var gzip = Gzip(Content);

            CompressionProvider.DecompressExact(gzip, -1).Should().BeNull();
            CompressionProvider.DecompressExact(gzip, int.MaxValue).Should().BeNull();
            CompressionProvider.DecompressExact(gzip, long.MaxValue).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_StopsReadingOncePastTheExpectedSize()
        {
            // 20 MiB of zeros gzips to a few kilobytes; asking for 10 bytes must not produce the 20 MiB
            var bomb = Gzip(new byte[20 * 1024 * 1024]);

            bomb.Length.Should().BeLessThan(100 * 1024);
            CompressionProvider.DecompressExact(bomb, 10).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_LargerThanOneReadBuffer_IsExact()
        {
            var big = Enumerable.Range(0, 300_000).Select(i => (byte)(i % 251)).ToArray();

            CompressionProvider.DecompressExact(Gzip(big), big.Length).Should().Equal(big);
            CompressionProvider.DecompressExact(Gzip(big), big.Length - 1).Should().BeNull();
            CompressionProvider.DecompressExact(Gzip(big), big.Length + 1).Should().BeNull();
        }

        [Fact]
        public void DecompressExact_NullInput_Throws()
        {
            Assert.Throws<ArgumentNullException>(() => CompressionProvider.DecompressExact(null!, 1));
        }

        [Fact]
        public void DecompressExact_GzipOfNothing_GivesAnEmptyArrayForSizeZero()
        {
            var gzip = CompressionProvider.Compress(Array.Empty<byte>()).CompressedData;

            gzip.Should().NotBeEmpty();
            CompressionProvider.DecompressExact(gzip, 0).Should().NotBeNull().And.BeEmpty();
        }

        [Fact]
        public void DecompressExact_NoBytesAtAll_IsNull()
        {
            CompressionProvider.DecompressExact(Array.Empty<byte>(), 0).Should().BeNull();
        }
    }
}
