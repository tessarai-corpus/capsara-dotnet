using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Byte content that reports each written chunk, so an idle timeout can be extended while data flows.</summary>
    internal sealed class ActivityContent : HttpContent
    {
        internal const int ChunkSize = 64 * 1024;

        private readonly IReadOnlyList<byte[]> _pieces;

        /// <summary>Content that writes <paramref name="pieces"/> one after another, without joining them.</summary>
        public ActivityContent(IReadOnlyList<byte[]> pieces)
        {
            _pieces = pieces ?? throw new ArgumentNullException(nameof(pieces));
        }

        /// <summary>The pieces this content writes, in order.</summary>
        internal IReadOnlyList<byte[]> Pieces => _pieces;

        /// <summary>Called after each chunk is written to the request stream.</summary>
        public Action? OnActivity { get; set; }

        /// <summary>New content over the same bytes and headers whose activity reports through this instance.</summary>
        public ActivityContent Copy()
        {
            var copy = new ActivityContent(_pieces) { OnActivity = () => OnActivity?.Invoke() };
            foreach (var header in Headers)
            {
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            return copy;
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            foreach (var piece in _pieces)
            {
                for (int offset = 0; offset < piece.Length; offset += ChunkSize)
                {
                    var count = Math.Min(ChunkSize, piece.Length - offset);
                    await stream.WriteAsync(piece, offset, count).ConfigureAwait(false);
                    OnActivity?.Invoke();
                }
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            foreach (var piece in _pieces)
            {
                length += piece.LongLength;
            }

            return true;
        }
    }
}
