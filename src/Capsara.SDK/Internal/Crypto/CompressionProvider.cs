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

        /// <summary>Compress data only if it results in size reduction.</summary>
        public static CompressionResult CompressIfBeneficial(byte[] data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));

            if (!ShouldCompress(data.Length))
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
