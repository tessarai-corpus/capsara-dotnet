using System;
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

        private readonly byte[] _body;

        public ActivityContent(byte[] body)
        {
            _body = body ?? throw new ArgumentNullException(nameof(body));
        }

        /// <summary>Called after each chunk is written to the request stream.</summary>
        public Action? OnActivity { get; set; }

        /// <summary>New content over the same bytes and headers whose activity reports through this instance.</summary>
        public ActivityContent Copy()
        {
            var copy = new ActivityContent(_body) { OnActivity = () => OnActivity?.Invoke() };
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
            for (int offset = 0; offset < _body.Length; offset += ChunkSize)
            {
                var count = Math.Min(ChunkSize, _body.Length - offset);
                await stream.WriteAsync(_body, offset, count).ConfigureAwait(false);
                OnActivity?.Invoke();
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _body.Length;
            return true;
        }
    }
}
