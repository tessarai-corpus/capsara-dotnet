using System.IO;
using System.Text;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Runs the shared safe file name vectors against DecryptedFileResult.
    /// </summary>
    public class SafeFilenameTests
    {
        [Fact]
        public void Vectors_AreLoaded()
        {
            SafeFilenameVectors.All.Count.Should().BeGreaterThanOrEqualTo(25);
        }

        [Theory]
        [MemberData(nameof(SafeFilenameVectors.SafeNames), MemberType = typeof(SafeFilenameVectors))]
        public void SanitizeFilename_MatchesVector(string name, string input, string expected)
        {
            var result = DecryptedFileResult.SanitizeFilename(input);

            result.Should().Be(expected, name);
            Encoding.UTF8.GetByteCount(result).Should().BeLessThanOrEqualTo(255);
        }

        [Theory]
        [MemberData(nameof(SafeFilenameVectors.SafeNames), MemberType = typeof(SafeFilenameVectors))]
        public void SafeFilename_MatchesVector(string name, string input, string expected)
        {
            var result = new DecryptedFileResult { Filename = input };

            result.Filename.Should().Be(input);
            result.SafeFilename.Should().Be(expected, name);
        }

        [Theory]
        [MemberData(nameof(SafeFilenameVectors.SafeNames), MemberType = typeof(SafeFilenameVectors))]
        public void SafeFilename_StaysInsideTargetDirectory(string name, string input, string expected)
        {
            var dir = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "capsara-downloads"));
            var safe = DecryptedFileResult.SanitizeFilename(input);
            var target = Path.GetFullPath(Path.Combine(dir, safe));

            safe.Should().Be(expected, name);
            Path.GetDirectoryName(target).Should().Be(dir, name);
        }

        [Fact]
        public void SanitizeFilename_Null_IsAMissingArgument()
        {
            var ex = Assert.Throws<Capsara.SDK.Exceptions.CapsaraException>(() => DecryptedFileResult.SanitizeFilename(null!));

            ex.Message.Should().Be("Missing required argument: name");
        }
    }
}
