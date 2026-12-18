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
    /// <summary>
    /// The gzip decoder gives the same answer on every target: every member is decoded, and a
    /// cut or wrong trailer or bytes after the last member are refused.
    /// </summary>
    public class GzipDecoderTests
    {
        private static byte[] Gzip(string text) => CompressionProvider.Compress(Encoding.UTF8.GetBytes(text)).CompressedData;

        private static byte[] Join(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

        private static byte[]? Exact(byte[] gzip, int size) => CompressionProvider.DecompressExact(gzip, size);

        /// <summary>Concatenated members decode to the concatenated content.</summary>
        [Fact]
        public void TwoMembers_DecodeToBothContents()
        {
            var data = Join(Gzip("hello"), Gzip("world"));

            Exact(data, 10).Should().Equal(Encoding.UTF8.GetBytes("helloworld"));
        }

        /// <summary>The size must cover every member, not the first only.</summary>
        [Fact]
        public void TwoMembers_ExpectedSizeOfTheFirstOnly_IsNull()
        {
            Exact(Join(Gzip("hello"), Gzip("world")), 5).Should().BeNull();
        }

        /// <summary>An empty member among others contributes nothing.</summary>
        [Fact]
        public void EmptyMemberBetweenMembers_IsAccepted()
        {
            var data = Join(Gzip("ab"), Gzip(string.Empty), Gzip("cd"));

            Exact(data, 4).Should().Equal(Encoding.UTF8.GetBytes("abcd"));
        }

        /// <summary>Any byte after the last member is refused.</summary>
        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        [InlineData(10)]
        public void TrailingBytes_AreRefused(int count)
        {
            var data = Join(Gzip("hello"), new byte[count]);

            Exact(data, 5).Should().BeNull();
        }

        /// <summary>Text after the last member is refused.</summary>
        [Fact]
        public void TrailingText_IsRefused()
        {
            Exact(Join(Gzip("hello"), Encoding.UTF8.GetBytes("trailer")), 5).Should().BeNull();
        }

        /// <summary>A trailer cut anywhere is refused.</summary>
        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        [InlineData(5)]
        [InlineData(7)]
        [InlineData(8)]
        public void TruncatedTrailer_IsRefused(int cut)
        {
            var gzip = Gzip("hello world");

            Exact(gzip.Take(gzip.Length - cut).ToArray(), 11).Should().BeNull();
        }

        /// <summary>A wrong CRC is refused.</summary>
        [Fact]
        public void WrongCrc_IsRefused()
        {
            var gzip = Gzip("hello world");
            gzip[gzip.Length - 8] ^= 0xff;

            Exact(gzip, 11).Should().BeNull();
        }

        /// <summary>A wrong stored size is refused.</summary>
        [Fact]
        public void WrongStoredSize_IsRefused()
        {
            var gzip = Gzip("hello world");
            gzip[gzip.Length - 4] ^= 0x01;

            Exact(gzip, 11).Should().BeNull();
        }

        /// <summary>A second member that is cut is refused.</summary>
        [Fact]
        public void SecondMemberTruncated_IsRefused()
        {
            var second = Gzip("world");
            var data = Join(Gzip("hello"), second.Take(second.Length - 3).ToArray());

            Exact(data, 10).Should().BeNull();
        }

        /// <summary>Not gzip, empty, and a cut header are refused.</summary>
        [Fact]
        public void NotGzip_IsRefused()
        {
            Exact(Array.Empty<byte>(), 0).Should().BeNull();
            Exact(new byte[] { 0x1f }, 0).Should().BeNull();
            Exact(new byte[] { 0x1f, 0x8b, 0x08 }, 0).Should().BeNull();
            Exact(Encoding.UTF8.GetBytes("plain text, not gzip"), 5).Should().BeNull();
        }

        /// <summary>The decoder reads what the framework's compressor writes, large and small, and stored blocks.</summary>
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(1000)]
        [InlineData(300000)]
        public void RoundTripsWhatTheCompressorWrites(int size)
        {
            var random = new Random(7);
            var data = new byte[size];
            for (var i = 0; i < size; i++) data[i] = (byte)(i % 3 == 0 ? random.Next(256) : i % 7);

            var gzip = CompressionProvider.Compress(data).CompressedData;

            Exact(gzip, size).Should().Equal(data);
        }

        /// <summary>Incompressible data, which the compressor stores in stored blocks, decodes.</summary>
        [Fact]
        public void IncompressibleData_RoundTrips()
        {
            var data = new byte[70000];
            new Random(11).NextBytes(data);

            Exact(CompressionProvider.Compress(data).CompressedData, data.Length).Should().Equal(data);
        }

        /// <summary>A header with a file name, a comment and extra data is skipped.</summary>
        [Fact]
        public void HeaderWithNameCommentAndExtra_Decodes()
        {
            var plain = CompressionProvider.Compress(Encoding.UTF8.GetBytes("hello")).CompressedData;
            // Rebuild the header: flags FEXTRA, FNAME, FCOMMENT, then the original deflate body and trailer
            var body = plain.Skip(10).ToArray();
            var header = new byte[] { 0x1f, 0x8b, 8, 4 | 8 | 16, 0, 0, 0, 0, 0, 255 };
            var extra = new byte[] { 2, 0, 9, 9 };
            var name = Encoding.ASCII.GetBytes("a.txt\0");
            var comment = Encoding.ASCII.GetBytes("note\0");

            Exact(Join(header, extra, name, comment, body), 5).Should().Equal(Encoding.UTF8.GetBytes("hello"));
        }

        /// <summary>Output past the limit is refused without being produced.</summary>
        [Fact]
        public void OutputOverTheLimit_IsRefused()
        {
            var gzip = CompressionProvider.Compress(new byte[100000]).CompressedData;

            GzipDecoder.Decode(gzip, 1000).Should().BeNull();
            GzipDecoder.Decode(gzip, 100000).Should().HaveCount(100000);
        }

        /// <summary>The plain Decompress reads every member and throws on a cut trailer.</summary>
        [Fact]
        public void Decompress_ReadsEveryMemberAndThrowsOnACutTrailer()
        {
            var data = Join(Gzip("hello"), Gzip("world"));

            Encoding.UTF8.GetString(CompressionProvider.Decompress(data)).Should().Be("helloworld");
            Action cut = () => CompressionProvider.Decompress(data.Take(data.Length - 2).ToArray());
            cut.Should().Throw<InvalidDataException>();
        }
    }
}
