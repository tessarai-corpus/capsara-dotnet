using System;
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

        /// <summary>The server always writes the member, so a file without it is not read.</summary>
        [Fact]
        public void HashAlgorithm_OmittedInJson_IsNotRead()
        {
            const string complete = "{\"fileId\":\"file_a.enc\",\"encryptedFilename\":\"e\",\"filenameIV\":\"f\",\"filenameAuthTag\":\"t\","
                + "\"iv\":\"i\",\"authTag\":\"a\",\"mimetype\":\"text/plain\",\"size\":5,\"hash\":\"h\",\"hashAlgorithm\":\"SHA-256\"}";
            const string omitted = "{\"fileId\":\"file_a.enc\",\"encryptedFilename\":\"e\",\"filenameIV\":\"f\",\"filenameAuthTag\":\"t\","
                + "\"iv\":\"i\",\"authTag\":\"a\",\"mimetype\":\"text/plain\",\"size\":5,\"hash\":\"h\"}";

            System.Text.Json.JsonSerializer.Deserialize<EncryptedFile>(complete)!.HashAlgorithm.Should().Be("SHA-256");
            Action read = () => System.Text.Json.JsonSerializer.Deserialize<EncryptedFile>(omitted);
            read.Should().Throw<System.Text.Json.JsonException>();
        }
    }
}
