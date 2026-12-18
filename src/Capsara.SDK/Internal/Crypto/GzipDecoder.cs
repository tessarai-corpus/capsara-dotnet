using System;
using Org.BouncyCastle.Utilities.Zlib;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// Gzip decoder that behaves the same on every target. The framework's own gzip stream stops at
    /// the first member on .NET Framework and ignores a cut trailer and trailing bytes on both
    /// targets, so the members, trailers and bounds are read here. The header, the trailer and the
    /// checks are this class's own; the deflate data of each member is inflated by the zlib port in
    /// BouncyCastle, which reports where the member's data ends.
    /// </summary>
    /// <remarks>
    /// The data is one or more complete members, back to back. A member whose size or CRC trailer is
    /// cut short or wrong, bytes after the last member, and output beyond the size limit are all
    /// refused.
    /// </remarks>
    internal static class GzipDecoder
    {
        private const int ChunkSize = 65536;

        private static readonly uint[] CrcTable = BuildCrcTable();

        /// <summary>
        /// Decode gzip data whose output is exactly <paramref name="expectedSize"/> bytes.
        /// </summary>
        /// <param name="data">The gzip bytes.</param>
        /// <param name="expectedSize">The size the output must come to.</param>
        /// <returns>The output, or null when the data is not well-formed gzip or the output is not that size.</returns>
        public static byte[]? DecodeExact(byte[] data, long expectedSize)
        {
            if (expectedSize < 0 || expectedSize > int.MaxValue - 1) return null;
            var output = Decode(data, expectedSize + 1);
            return output != null && output.Length == expectedSize ? output : null;
        }

        /// <summary>
        /// Decode gzip data to at most <paramref name="limit"/> bytes of output.
        /// </summary>
        /// <param name="data">The gzip bytes.</param>
        /// <param name="limit">The most output allowed.</param>
        /// <returns>The output, or null when the data is not well-formed gzip or the output passes the limit.</returns>
        public static byte[]? Decode(byte[] data, long limit)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (limit < 0 || limit > int.MaxValue) return null;

            var state = new State(data, (int)limit);
            if (data.Length == 0) return null;

            while (state.Pos < data.Length)
            {
                if (!ReadMember(state)) return null;
            }

            var result = new byte[state.OutLen];
            Buffer.BlockCopy(state.Out, 0, result, 0, state.OutLen);
            return result;
        }

        private static bool ReadMember(State s)
        {
            var d = s.Src;
            var start = s.Pos;
            if (d.Length - start < 10) return false;
            if (d[start] != 0x1f || d[start + 1] != 0x8b || d[start + 2] != 8) return false;
            var flags = d[start + 3];
            var p = start + 10;

            if ((flags & 4) != 0)
            {
                if (d.Length - p < 2) return false;
                var extra = d[p] | (d[p + 1] << 8);
                p += 2;
                if (d.Length - p < extra) return false;
                p += extra;
            }

            if ((flags & 8) != 0 && !SkipZeroTerminated(d, ref p)) return false;
            if ((flags & 16) != 0 && !SkipZeroTerminated(d, ref p)) return false;

            if ((flags & 2) != 0)
            {
                if (d.Length - p < 2) return false;
                var stated = d[p] | (d[p + 1] << 8);
                var actual = Crc(0, d, start, p - start) & 0xffff;
                if (stated != actual) return false;
                p += 2;
            }

            s.Pos = p;
            var memberOutStart = s.OutLen;

            if (!Inflate(s)) return false;

            // The trailer starts where the deflate data ended
            if (d.Length - s.Pos < 8) return false;
            var crc = (uint)(d[s.Pos] | (d[s.Pos + 1] << 8) | (d[s.Pos + 2] << 16) | (d[s.Pos + 3] << 24));
            var size = (uint)(d[s.Pos + 4] | (d[s.Pos + 5] << 8) | (d[s.Pos + 6] << 16) | (d[s.Pos + 7] << 24));
            s.Pos += 8;

            var produced = s.OutLen - memberOutStart;
            if (size != (uint)produced) return false;
            if (crc != Crc(0, s.Out, memberOutStart, produced)) return false;
            return true;
        }

        private static bool SkipZeroTerminated(byte[] d, ref int p)
        {
            while (p < d.Length)
            {
                if (d[p++] == 0) return true;
            }

            return false;
        }

        /// <summary>Inflates one member's deflate data from the current position, leaving the position just after it.</summary>
        private static bool Inflate(State s)
        {
            var zs = new ZStream();
            if (zs.inflateInit(true) != JZlib.Z_OK) return false;
            try
            {
                zs.next_in = s.Src;
                zs.next_in_index = s.Pos;
                zs.avail_in = s.Src.Length - s.Pos;
                var chunk = new byte[ChunkSize];
                while (true)
                {
                    // One byte past the limit is room enough to see that the output would pass it
                    var room = (int)Math.Min(chunk.Length, (long)s.Limit - s.OutLen + 1);
                    zs.next_out = chunk;
                    zs.next_out_index = 0;
                    zs.avail_out = room;
                    var inBefore = zs.next_in_index;
                    var result = zs.inflate(JZlib.Z_NO_FLUSH);
                    var produced = room - zs.avail_out;
                    if (result != JZlib.Z_OK && result != JZlib.Z_STREAM_END) return false;
                    if (produced > 0)
                    {
                        if (!Reserve(s, produced)) return false;
                        Buffer.BlockCopy(chunk, 0, s.Out, s.OutLen, produced);
                        s.OutLen += produced;
                    }

                    if (result == JZlib.Z_STREAM_END)
                    {
                        s.Pos = zs.next_in_index;
                        return true;
                    }

                    if (produced == 0 && zs.next_in_index == inBefore) return false;
                }
            }
            finally
            {
                zs.free();
            }
        }

        private static bool Reserve(State s, int extra)
        {
            var needed = (long)s.OutLen + extra;
            if (needed > s.Limit) return false;
            if (needed > s.Out.Length)
            {
                var size = Math.Max(needed, Math.Min((long)s.Out.Length * 2, s.Limit));
                Array.Resize(ref s.Out, (int)size);
            }

            return true;
        }

        private static uint Crc(uint crc, byte[] data, int offset, int count)
        {
            var c = ~crc;
            for (var i = 0; i < count; i++) c = CrcTable[(c ^ data[offset + i]) & 0xff] ^ (c >> 8);
            return ~c;
        }

        private static uint[] BuildCrcTable()
        {
            var table = new uint[256];
            for (uint n = 0; n < 256; n++)
            {
                var c = n;
                for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xedb88320u ^ (c >> 1) : c >> 1;
                table[n] = c;
            }

            return table;
        }

        private sealed class State
        {
            public readonly byte[] Src;
            public readonly int Limit;
            public byte[] Out;
            public int OutLen;
            public int Pos;

            public State(byte[] src, int limit)
            {
                Src = src;
                Limit = limit;
                Out = new byte[(int)Math.Min((long)limit, Math.Max((long)src.Length * 4, 256))];
            }
        }
    }
}
