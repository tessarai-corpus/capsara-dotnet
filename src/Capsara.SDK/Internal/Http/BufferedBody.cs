using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>A response body longer than the limit it was read under.</summary>
    internal sealed class BodyTooLongException : Exception
    {
        public BodyTooLongException(long limit)
            : base($"The response body is longer than {limit} bytes")
        {
            Limit = limit;
        }

        /// <summary>The limit that was passed, in bytes.</summary>
        public long Limit { get; }

        /// <summary>True when the exception or one of its inner exceptions is a body over its limit.</summary>
        public static bool IsIn(Exception? exception)
        {
            for (var current = exception; current != null; current = current.InnerException)
            {
                if (current is BodyTooLongException)
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>A response body that has been read whole into memory.</summary>
    internal sealed class BufferedContent : ByteArrayContent
    {
        public BufferedContent(byte[] bytes)
            : base(bytes)
        {
            Bytes = bytes;
        }

        /// <summary>The body.</summary>
        public byte[] Bytes { get; }
    }

    /// <summary>
    /// Reads a response body from its stream, counting the bytes as they arrive. The moment the count
    /// passes the limit the transfer is abandoned: nothing longer is ever buffered.
    /// </summary>
    internal static class BufferedBody
    {
        private const int ChunkSize = 81920;

        /// <summary>
        /// Replaces the response's content with the same bytes held in memory.
        /// </summary>
        /// <param name="response">The response, read no further than its headers.</param>
        /// <param name="maxLength">The largest body accepted, in bytes; null for no limit.</param>
        /// <param name="onChunk">Called after each chunk has arrived.</param>
        /// <param name="cancellationToken">Abandons the read.</param>
        /// <exception cref="BodyTooLongException">The body is longer than <paramref name="maxLength"/>.</exception>
        public static async Task BufferAsync(
            HttpResponseMessage response,
            long? maxLength,
            Action? onChunk,
            CancellationToken cancellationToken)
        {
            var content = response.Content;
            if (content == null || content is BufferedContent)
            {
                return;
            }

            var bytes = await ReadAsync(content, maxLength, onChunk, cancellationToken).ConfigureAwait(false);
            var buffered = new BufferedContent(bytes);
            foreach (var header in content.Headers)
            {
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                buffered.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            response.Content = buffered;
            content.Dispose();
        }

        /// <summary>Reads a body whole, stopping the moment it passes the limit.</summary>
        /// <param name="content">The body.</param>
        /// <param name="maxLength">The largest body accepted, in bytes; null for no limit.</param>
        /// <param name="onChunk">Called after each chunk has arrived.</param>
        /// <param name="cancellationToken">Abandons the read.</param>
        /// <exception cref="BodyTooLongException">The body is longer than <paramref name="maxLength"/>.</exception>
        public static async Task<byte[]> ReadAsync(
            HttpContent content,
            long? maxLength,
            Action? onChunk,
            CancellationToken cancellationToken)
        {
            if (content is BufferedContent already)
            {
                if (maxLength.HasValue && already.Bytes.LongLength > maxLength.Value)
                {
                    throw new BodyTooLongException(maxLength.Value);
                }

                return already.Bytes;
            }

            var stated = content.Headers.ContentLength;
            if (maxLength.HasValue && stated.HasValue && stated.Value > maxLength.Value)
            {
                throw new BodyTooLongException(maxLength.Value);
            }

            // The buffer grows as bytes arrive: a stated length is a claim, and nothing is set aside for it
            using var received = new MemoryStream();
            using var stream = await content.ReadAsStreamAsync().ConfigureAwait(false);
            var chunk = new byte[ChunkSize];
            while (true)
            {
                var read = await stream.ReadAsync(chunk, 0, chunk.Length, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                if (maxLength.HasValue && received.Length + read > maxLength.Value)
                {
                    throw new BodyTooLongException(maxLength.Value);
                }

                received.Write(chunk, 0, read);
                onChunk?.Invoke();
            }

            return received.ToArray();
        }
    }
}
