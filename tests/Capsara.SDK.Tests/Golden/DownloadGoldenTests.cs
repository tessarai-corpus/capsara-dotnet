using System;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for file download: file metadata validation, decryption of the blob and of the name, missing tag.
    /// </summary>
    [Collection("SharedKeys")]
    public class DownloadGoldenTests
    {
        private const string CapsaId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
        private const string FileId = "file_AAAAAAAAAAAAAAAA.enc";

        #region File Metadata Tests

        [Fact]
        public void EncryptedFile_DefaultValues_AreValid()
        {
            var file = new EncryptedFile();

            file.FileId.Should().Be(string.Empty);
            file.EncryptedFilename.Should().Be(string.Empty);
            file.IV.Should().Be(string.Empty);
            file.AuthTag.Should().Be(string.Empty);
            file.Mimetype.Should().Be(string.Empty);
            file.Hash.Should().Be(string.Empty);
            file.Size.Should().Be(0);
            file.Compressed.Should().BeNull();
            file.OriginalSize.Should().BeNull();
            file.CompressionAlgorithm.Should().BeNull();
        }

        private static async Task<Capsara.SDK.Builder.BuiltCapsa> BuildWithFileAsync(string filename, byte[] data, bool? compress = null)
        {
            return await TestHelpers.BuildCapsaAsync(
                "party_creator",
                TestKeys.Primary,
                "party_recipient",
                TestKeys.Secondary,
                files: new[] { new FileInput { Filename = filename, Data = data, Compress = compress } });
        }

        [Fact]
        public async Task BuildAsync_FileMetadata_HasRequiredFields()
        {
            var built = await BuildWithFileAsync("report.pdf", new byte[500]);

            var file = built.Capsa.Files[0];
            file.FileId.Should().NotBeNullOrEmpty();
            file.EncryptedFilename.Should().NotBeNullOrEmpty();
            file.FilenameIV.Should().NotBeNullOrEmpty();
            file.FilenameAuthTag.Should().NotBeNullOrEmpty();
            file.IV.Should().NotBeNullOrEmpty();
            file.AuthTag.Should().NotBeNullOrEmpty();
            file.Hash.Should().MatchRegex("^[0-9a-f]{64}$");
            file.HashAlgorithm.Should().Be("SHA-256");
            file.Size.Should().BeGreaterThan(0);
            file.Mimetype.Should().Be("application/octet-stream");
        }

        [Fact]
        public async Task BuildAsync_CompressedFile_TracksTheOriginalSize()
        {
            var built = await BuildWithFileAsync("data.bin", new byte[500], compress: true);

            var file = built.Capsa.Files[0];
            file.Compressed.Should().BeTrue();
            file.CompressionAlgorithm.Should().Be("gzip");
            file.OriginalSize.Should().Be(500);
            file.Size.Should().BeLessThan(500);
        }

        [Fact]
        public async Task BuildAsync_FileSentWithoutCompression_HasNoCompressionMembers()
        {
            var built = await BuildWithFileAsync("data.bin", new byte[500], compress: false);

            var file = built.Capsa.Files[0];
            file.Compressed.Should().NotBe(true);
            file.CompressionAlgorithm.Should().BeNull();
            file.OriginalSize.Should().BeNull();
            file.Size.Should().Be(500);
        }

        #endregion

        #region File Decryption Tests

        private static (byte[] Key, byte[] Blob, VerifiedFile File) Encrypt(byte[] content, bool compressed, long? originalSize = null)
        {
            using var aes = AesGcmProviderFactory.Create();
            var key = SecureMemory.GenerateRandomBytes(32);
            var encrypted = aes.Encrypt(content, key, SecureMemory.GenerateRandomBytes(12));
            var file = new VerifiedFile
            {
                Size = encrypted.Ciphertext.Length,
                Hash = HashProvider.ComputeHash(encrypted.Ciphertext),
                IV = Base64Url.Encode(encrypted.IvBytes),
                AuthTag = Base64Url.Encode(encrypted.AuthTagBytes),
                Compressed = compressed,
                OriginalSize = originalSize,
            };
            return (key, encrypted.Ciphertext, file);
        }

        [Fact]
        public void DecryptFileBlob_WithValidData_ReturnsOriginal()
        {
            var originalData = Encoding.UTF8.GetBytes("Original file content");
            var (key, blob, file) = Encrypt(originalData, compressed: false);

            var decrypted = CapsaDecryptor.DecryptFileBlob(key, file, blob, CapsaId, FileId, CapsaDecryptor.DefaultMaxDecompressedSize);

            decrypted.Should().Equal(originalData);
        }

        [Fact]
        public void DecryptFileBlob_WithCompression_DecompressesAfterDecryption()
        {
            // Compress then encrypt (matching the send workflow)
            var originalData = Encoding.UTF8.GetBytes(new string('A', 1000));
            var compressed = CompressionProvider.Compress(originalData);
            var (key, blob, file) = Encrypt(compressed.CompressedData, compressed: true, originalSize: originalData.Length);

            var decrypted = CapsaDecryptor.DecryptFileBlob(key, file, blob, CapsaId, FileId, CapsaDecryptor.DefaultMaxDecompressedSize);

            decrypted.Should().Equal(originalData);
        }

        [Fact]
        public void DecryptFilename_WithValidData_ReturnsOriginalFilename()
        {
            using var aes = AesGcmProviderFactory.Create();
            var masterKey = SecureMemory.GenerateRandomBytes(32);
            var iv = SecureMemory.GenerateRandomBytes(12);
            var encResult = aes.Encrypt(Encoding.UTF8.GetBytes("secret-document.pdf"), masterKey, iv);

            var filename = CapsaDecryptor.DecryptFilename(
                Base64Url.Encode(encResult.Ciphertext),
                masterKey,
                Base64Url.Encode(encResult.IvBytes),
                Base64Url.Encode(encResult.AuthTagBytes));

            filename.Should().Be("secret-document.pdf");
        }

        #endregion

        #region Missing AuthTag Tests

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        public void DecryptFileBlob_MissingAuthTag_IsDownloadFailed(string? tag)
        {
            var (key, blob, file) = Encrypt(Encoding.UTF8.GetBytes("content"), compressed: false);
            file.AuthTag = tag!;

            var ex = Assert.Throws<CapsaraCapsaException>(() =>
                CapsaDecryptor.DecryptFileBlob(key, file, blob, CapsaId, FileId, CapsaDecryptor.DefaultMaxDecompressedSize));

            ex.Code.Should().Be("DOWNLOAD_FAILED");
            ex.StatusCode.Should().Be(0);
        }

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        public void DecryptFilename_MissingAuthTag_Throws(string? tag)
        {
            var masterKey = SecureMemory.GenerateRandomBytes(32);
            var encryptedFilename = Base64Url.Encode(new byte[32]);
            var iv = Base64Url.Encode(SecureMemory.GenerateRandomBytes(12));

            var ex = Assert.Throws<InvalidOperationException>(() =>
                CapsaDecryptor.DecryptFilename(encryptedFilename, masterKey, iv, tag!));

            ex.Message.Should().Contain("Failed to decrypt filename");
        }

        #endregion
    }
}
