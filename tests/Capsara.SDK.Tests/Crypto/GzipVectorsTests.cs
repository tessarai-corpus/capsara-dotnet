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
    /// size is gzipped, and the gzip is kept only when it is smaller than the original. Data that
    /// already looks compressed or encrypted is not gzipped at all.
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
            var (data, compressed, _) = LoadFullCase(name);
            return (data, compressed);
        }

        private static (byte[] Data, bool Compressed, string Precheck) LoadFullCase(string name)
        {
            using var vectors = ParityVectors.Load();
            var vectorCase = vectors.RootElement.GetProperty("gzip").GetProperty("cases").EnumerateArray()
                .Single(c => c.GetProperty("name").GetString() == name);
            var data = ParityVectors.GzipCaseData(vectors.RootElement, vectorCase);
            return (data, vectorCase.GetProperty("compressed").GetBoolean(), vectorCase.GetProperty("precheck").GetString()!);
        }

        /// <summary>The dense-data check says of each vector what the fixture says.</summary>
        [Theory]
        [MemberData(nameof(CaseNames))]
        public void LooksDense_MatchesVector(string name)
        {
            var (data, _, precheck) = LoadFullCase(name);

            precheck.Should().BeOneOf("none", "skip", "try");
            (data.Length < CompressionProvider.SampleSize).Should().Be(precheck == "none");
            CompressionProvider.LooksDense(data).Should().Be(precheck == "skip");
        }

        /// <summary>Dense data is left alone even when gzip would have made it smaller.</summary>
        [Fact]
        public void DenseData_IsLeftAloneEvenWhenGzipWouldShrinkIt()
        {
            var (data, _) = LoadCase("sample at the limit");

            CompressionProvider.Compress(data).CompressedSize.Should().BeLessThan(data.Length);
            CompressionProvider.CompressIfBeneficial(data).WasCompressed.Should().BeFalse();
        }

        /// <summary>Each score term equals the fixture's point.</summary>
        [Fact]
        public void ScoreTerm_MatchesEachPoint()
        {
            using var vectors = ParityVectors.Load();
            var points = vectors.RootElement.GetProperty("gzip").GetProperty("entropy").GetProperty("points");

            points.GetArrayLength().Should().BePositive();
            foreach (var point in points.EnumerateArray())
            {
                CompressionProvider.ScoreTerm(point[0].GetInt32()).Should().Be(point[1].GetInt64());
            }
        }

        /// <summary>The score terms of every count up to one sample hash to the fixture's value.</summary>
        [Fact]
        public void ScoreTerms_OfEveryCountHashToTheVectorValue()
        {
            using var vectors = ParityVectors.Load();
            var table = new byte[(CompressionProvider.SampleSize + 1) * 8];
            for (var count = 0; count <= CompressionProvider.SampleSize; count++)
            {
                var term = CompressionProvider.ScoreTerm(count);
                for (var at = 0; at < 8; at++)
                {
                    table[(count * 8) + at] = (byte)(term >> (56 - (8 * at)));
                }
            }

            using var sha = System.Security.Cryptography.SHA256.Create();
            var hex = BitConverter.ToString(sha.ComputeHash(table)).Replace("-", string.Empty).ToLowerInvariant();

            hex.Should().Be(vectors.RootElement.GetProperty("gzip").GetProperty("entropy").GetProperty("tableSha256").GetString());
        }

        /// <summary>Each named window scores as the fixture says, on either side of the limit.</summary>
        [Fact]
        public void NamedWindows_ScoreAsTheVectorsSay()
        {
            using var vectors = ParityVectors.Load();
            var entropy = vectors.RootElement.GetProperty("gzip").GetProperty("entropy");
            var scores = entropy.GetProperty("scores");
            foreach (var window in entropy.GetProperty("windows").EnumerateObject())
            {
                window.Value.GetArrayLength().Should().Be(256);
                var data = ParityVectors.WindowBytes(window.Value);
                data.Length.Should().Be(CompressionProvider.SampleSize);
                CompressionProvider.SampleScore(data, 0).Should().Be(scores.GetProperty(window.Name).GetInt64());
            }

            scores.GetProperty("at").GetInt64().Should().Be(CompressionProvider.DenseScoreLimit);
            scores.GetProperty("above").GetInt64().Should().BeGreaterThan(CompressionProvider.DenseScoreLimit);
        }

        /// <summary>The fixture states the rule the code applies.</summary>
        [Fact]
        public void Vectors_StateTheRuleTheCodeApplies()
        {
            using var vectors = ParityVectors.Load();
            var entropy = vectors.RootElement.GetProperty("gzip").GetProperty("entropy");

            entropy.GetProperty("sampleSize").GetInt32().Should().Be(CompressionProvider.SampleSize);
            entropy.GetProperty("limit").GetInt64().Should().Be(CompressionProvider.DenseScoreLimit);
            entropy.GetProperty("samplesNeeded").GetInt32().Should().Be(2);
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
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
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
