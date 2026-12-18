using System;
using System.IO;
using System.IO.Compression;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// Gzip compression/decompression applied before encryption.
    /// </summary>
    internal static class CompressionProvider
    {
        /// <summary>
        /// Below 150 bytes, gzip header overhead negates compression benefit.
        /// </summary>
        private const int MinCompressionSize = 150;

        /// <summary>Determine if data should be compressed based on size.</summary>
        public static bool ShouldCompress(int size)
        {
            return size >= MinCompressionSize;
        }

        /// <summary>Size of each sample the dense-data check reads, and the smallest data it looks at.</summary>
        internal const int SampleSize = 16384;

        /// <summary>
        /// The highest score a sample can have and still count as dense: 7.5 bits of entropy per byte.
        /// The score is the sum of count * log2(count) over the 256 byte values, scaled by 65536, and a
        /// lower score means a flatter spread of byte values.
        /// </summary>
        internal const long DenseScoreLimit = 6979321856L;

        /// <summary>
        /// count * floor(log2(count) * 65536), for a count of at most one sample. Whole-number
        /// arithmetic only, so each SDK reaches the same value for the same count.
        /// </summary>
        internal static long ScoreTerm(int count)
        {
            if (count < 2) return 0;

            var exponent = 0;
            while ((count >> (exponent + 1)) != 0) exponent++;

            // The count scaled into [2^40, 2^41); each squaring yields the next bit of the logarithm. At
            // 40 bits the bits are exact for every count up to one sample (the term table test checks each).
            long x = (long)count << (40 - exponent);
            long fraction = 0;
            for (var bit = 0; bit < 16; bit++)
            {
                x = SquareShifted(x);
                fraction <<= 1;
                if (x >= (1L << 41))
                {
                    fraction |= 1;
                    x >>= 1;
                }
            }

            return count * (((long)exponent << 16) + fraction);
        }

        /// <summary>floor(x * x / 2^40) for x below 2^41, in parts so that no step passes 2^63.</summary>
        private static long SquareShifted(long x)
        {
            var high = x >> 20;
            var low = x & 0xFFFFF;
            return high * high + ((((high * low) << 21) + (low * low)) >> 40);
        }

        /// <summary>The score of the one sample of data that starts at <paramref name="offset"/>.</summary>
        internal static long SampleScore(byte[] data, int offset)
        {
            var counts = new int[256];
            for (var at = offset; at < offset + SampleSize; at++)
            {
                counts[data[at]]++;
            }

            long score = 0;
            foreach (var count in counts)
            {
                score += ScoreTerm(count);
            }

            return score;
        }

        /// <summary>
        /// Whether data looks already compressed or encrypted, so that gzip is not worth trying. Three
        /// samples are read, at the start, the middle and the end, and the data is dense when at least
        /// two of them are. Data shorter than one sample is never dense.
        /// </summary>
        internal static bool LooksDense(byte[] data)
        {
            if (data.Length < SampleSize) return false;

            var last = data.Length - SampleSize;
            var dense = 0;
            foreach (var offset in new[] { 0, last / 2, last })
            {
                if (SampleScore(data, offset) <= DenseScoreLimit) dense++;
            }

            return dense >= 2;
        }

        /// <summary>A gzip member with no content: header, one empty final block, and a zero CRC and size.</summary>
        private static byte[] EmptyMember() => new byte[]
        {
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255,
            0x03, 0x00,
            0, 0, 0, 0, 0, 0, 0, 0
        };

        /// <summary>Compress data using gzip.</summary>
        public static CompressionResult Compress(byte[] data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));

            // The framework writes nothing at all for no input, which is not a gzip: empty data gets the empty member
            if (data.Length == 0)
            {
                var empty = EmptyMember();
                return new CompressionResult(empty, 0, empty.Length, "gzip");
            }

            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.Optimal))
            {
                gzip.Write(data, 0, data.Length);
            }

            byte[] compressed = output.ToArray();

            return new CompressionResult(
                compressedData: compressed,
                originalSize: data.Length,
                compressedSize: compressed.Length,
                compressionAlgorithm: "gzip"
            );
        }

        /// <summary>Decompress gzip data: one or more whole members and nothing after them.</summary>
        public static byte[] Decompress(byte[] compressedData)
        {
            if (compressedData == null) throw new ArgumentNullException(nameof(compressedData));

            return GzipDecoder.Decode(compressedData, int.MaxValue)
                ?? throw new InvalidDataException("The data is not well-formed gzip.");
        }

        /// <summary>
        /// Decompress gzip data that must come to exactly <paramref name="expectedSize"/> bytes.
        /// Reading stops as soon as the output would pass that size, so a small blob can never
        /// expand beyond what was expected. Every member is decoded, on every target, and bytes
        /// after the last member or a cut or wrong size or CRC trailer are refused. Null when the
        /// data is not gzip or the output is shorter or longer than expected.
        /// </summary>
        public static byte[]? DecompressExact(byte[] compressedData, long expectedSize)
        {
            if (compressedData == null) throw new ArgumentNullException(nameof(compressedData));

            return GzipDecoder.DecodeExact(compressedData, expectedSize);
        }

        /// <summary>
        /// Compress data only if it results in size reduction. Data that already looks compressed or
        /// encrypted is not gzipped at all.
        /// </summary>
        public static CompressionResult CompressIfBeneficial(byte[] data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));

            if (!ShouldCompress(data.Length) || LooksDense(data))
            {
                return new CompressionResult(
                    compressedData: data,
                    originalSize: data.Length,
                    compressedSize: data.Length,
                    compressionAlgorithm: null,
                    wasCompressed: false
                );
            }

            var result = Compress(data);

            // Only use compression if it actually reduces size
            if (result.CompressedSize >= result.OriginalSize)
            {
                return new CompressionResult(
                    compressedData: data,
                    originalSize: data.Length,
                    compressedSize: data.Length,
                    compressionAlgorithm: null,
                    wasCompressed: false
                );
            }

            return result;
        }
    }

    /// <summary>Result of compression operation.</summary>
    internal sealed class CompressionResult
    {
        /// <summary>Compressed data (or original if compression was not beneficial).</summary>
        public byte[] CompressedData { get; }

        public int OriginalSize { get; }
        public int CompressedSize { get; }

        /// <summary>Algorithm used ("gzip") or null if not compressed.</summary>
        public string? CompressionAlgorithm { get; }

        public bool WasCompressed { get; }

        public CompressionResult(
            byte[] compressedData,
            int originalSize,
            int compressedSize,
            string? compressionAlgorithm,
            bool wasCompressed = true)
        {
            CompressedData = compressedData ?? throw new ArgumentNullException(nameof(compressedData));
            OriginalSize = originalSize;
            CompressedSize = compressedSize;
            CompressionAlgorithm = compressionAlgorithm;
            WasCompressed = wasCompressed && compressionAlgorithm != null;
        }
    }
}
