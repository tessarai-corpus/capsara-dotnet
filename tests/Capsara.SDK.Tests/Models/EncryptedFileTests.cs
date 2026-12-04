using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Models
{
    /// <summary>Tests for the defaults of the encrypted file model.</summary>
    public class EncryptedFileTests
    {
        /// <summary>The hash algorithm of a file whose response omits it is SHA-256, the one written by every builder.</summary>
        [Fact]
        public void HashAlgorithm_Default_IsSha256()
        {
            new EncryptedFile().HashAlgorithm.Should().Be("SHA-256");
        }

        /// <summary>A response that omits the member reads as SHA-256.</summary>
        [Fact]
        public void HashAlgorithm_OmittedInJson_ReadsAsSha256()
        {
            var file = System.Text.Json.JsonSerializer.Deserialize<EncryptedFile>("{\"fileId\":\"file_a.enc\"}");

            file!.HashAlgorithm.Should().Be("SHA-256");
        }
    }
}
