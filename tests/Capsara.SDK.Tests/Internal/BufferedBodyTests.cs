using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>Reading a response body under a length limit.</summary>
    public class BufferedBodyTests
    {
        [Fact]
        public async Task ReadAsync_ReturnsABodyExactlyAtTheLimit()
        {
            var content = new StreamContent(new MemoryStream(new byte[64]));

            var bytes = await BufferedBody.ReadAsync(content, 64, null, CancellationToken.None);

            bytes.Length.Should().Be(64);
        }

        [Fact]
        public async Task ReadAsync_RefusesABodyOneByteOverTheLimit()
        {
            var content = new StreamContent(new MemoryStream(new byte[65]));

            Func<Task> read = () => BufferedBody.ReadAsync(content, 64, null, CancellationToken.None);

            await read.Should().ThrowAsync<BodyTooLongException>();
        }

        [Fact]
        public async Task ReadAsync_RefusesAStatedLengthOverTheLimitBeforeReading()
        {
            var content = new StreamContent(new ThrowingStream());
            content.Headers.ContentLength = 65;

            Func<Task> read = () => BufferedBody.ReadAsync(content, 64, null, CancellationToken.None);

            await read.Should().ThrowAsync<BodyTooLongException>();
        }

        [Fact]
        public async Task ReadAsync_ReadsEverythingWithoutALimit()
        {
            var content = new StreamContent(new MemoryStream(new byte[200000]));

            var bytes = await BufferedBody.ReadAsync(content, null, null, CancellationToken.None);

            bytes.Length.Should().Be(200000);
        }

        [Fact]
        public async Task ReadAsync_ReportsEachChunk()
        {
            var content = new StreamContent(new MemoryStream(new byte[200000]));
            var chunks = 0;

            await BufferedBody.ReadAsync(content, null, () => chunks++, CancellationToken.None);

            // 200000 bytes arrive in pieces of 81920
            chunks.Should().Be(3);
        }

        /// <summary>A stream that fails the test if anything reads it.</summary>
        private sealed class ThrowingStream : Stream
        {
            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count) =>
                throw new InvalidOperationException("The body was read.");

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                throw new InvalidOperationException("The body was read.");

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
