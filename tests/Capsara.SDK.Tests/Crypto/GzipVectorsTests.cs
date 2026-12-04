using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Crypto
{
    /// <summary>
    /// The gzip-only-if-smaller rule against the shared parity vectors: data of at least the threshold
    /// size is gzipped, and the gzip is kept only when it is smaller than the original.
    /// </summary>
    [Collection("SharedKeys")]
    public class GzipVectorsTests
    {
        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;

        /// <summary>Takes the shared keys used by the builder check.</summary>
        public GzipVectorsTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
        }

        /// <summary>The name of every case in the fixture's gzip section.</summary>
        public static IEnumerable<object[]> CaseNames()
        {
            using var vectors = ParityVectors.Load();
            foreach (var vectorCase in vectors.RootElement.GetProperty("gzip").GetProperty("cases").EnumerateArray())
            {
                yield return new object[] { vectorCase.GetProperty("name").GetString()! };
            }
        }

        private static (byte[] Data, bool Compressed) LoadCase(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = vectors.RootElement.GetProperty("gzip").GetProperty("cases").EnumerateArray()
                .Single(c => c.GetProperty("name").GetString() == name);
            byte[] data;
            if (vectorCase.GetProperty("kind").GetString() == "repeat")
            {
                data = Enumerable.Repeat((byte)vectorCase.GetProperty("byte").GetInt32(), vectorCase.GetProperty("length").GetInt32()).ToArray();
            }
            else
            {
                data = Convert.FromBase64String(vectorCase.GetProperty("data").GetString()!);
            }

            return (data, vectorCase.GetProperty("compressed").GetBoolean());
        }

        /// <summary>Each vector is compressed or sent plain exactly as the fixture says.</summary>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public void CompressIfBeneficial_MatchesVector(string name)
        {
            var (data, expectCompressed) = LoadCase(name);

            var result = CompressionProvider.CompressIfBeneficial(data);

            result.WasCompressed.Should().Be(expectCompressed);
            result.OriginalSize.Should().Be(data.Length);
            if (expectCompressed)
            {
                result.CompressionAlgorithm.Should().Be("gzip");
                result.CompressedData.Length.Should().BeLessThan(data.Length);
            }
            else
            {
                result.CompressionAlgorithm.Should().BeNull();
                result.CompressedData.Should().Equal(data);
            }
        }

        /// <summary>The random vector really is incompressible: its gzip is at least as large.</summary>
        [Fact]
        public void RandomVector_IsIncompressible()
        {
            var (data, _) = LoadCase("random 1 KiB");

            CompressionProvider.Compress(data).CompressedSize.Should().BeGreaterThanOrEqualTo(data.Length);
        }

        /// <summary>A built capsa carries the random file plain, with no compression metadata.</summary>
        [Fact]
        public async Task BuildAsync_RandomFile_HasNoCompressionMetadata()
        {
            var (data, _) = LoadCase("random 1 KiB");
            var creatorId = TestHelpers.GeneratePartyId();
            var recipientId = TestHelpers.GeneratePartyId();
            var builder = new CapsaBuilder(creatorId, _creatorKey.PrivateKeyBundle);
            builder.ExpiresAt = DateTimeOffset.UtcNow.AddDays(30);
            builder.AddRecipient(recipientId);
            builder.AddFile(data, "random.bin", "application/octet-stream");

            var built = await builder.BuildAsync(new[]
            {
                TestHelpers.CreateMockPartyKey(creatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(recipientId, _recipientKey)
            });

            var file = built.Capsa.Files.Single();
            file.Compressed.Should().BeNull();
            file.CompressionAlgorithm.Should().BeNull();
            file.OriginalSize.Should().BeNull();
        }
    }
}
