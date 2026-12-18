using System.Collections.Generic;

namespace Capsara.SDK.Models
{
    /// <summary>A capsa opened with its files, as <see cref="CapsaraClient.GetCapsaWithFilesAsync(string, System.Threading.CancellationToken)"/> returns it.</summary>
    public sealed class CapsaWithFiles
    {
        internal CapsaWithFiles(DecryptedCapsa capsa, IReadOnlyList<DecryptedFileResult> files, IReadOnlyList<FailedFile> failedFiles)
        {
            Capsa = capsa;
            Files = files;
            FailedFiles = failedFiles;
        }

        /// <summary>The verified, decrypted capsa.</summary>
        public DecryptedCapsa Capsa { get; }

        /// <summary>The files that were downloaded and decrypted, in the order the capsa lists them.</summary>
        public IReadOnlyList<DecryptedFileResult> Files { get; }

        /// <summary>The files that could not be had, in the order the capsa lists them.</summary>
        public IReadOnlyList<FailedFile> FailedFiles { get; }
    }

    /// <summary>A file <see cref="CapsaraClient.GetCapsaWithFilesAsync(string, System.Threading.CancellationToken)"/> could not download, and why.</summary>
    public sealed class FailedFile
    {
        internal FailedFile(string fileId, string code, string message)
        {
            FileId = fileId;
            Code = code;
            Message = message;
        }

        /// <summary>The file's ID.</summary>
        public string FileId { get; }

        /// <summary>
        /// FILE_EXPIRED for a file past its own expiry; FILE_HASH_MISMATCH or DOWNLOAD_FAILED for bytes that are
        /// not the signed ones or cannot be fetched or decrypted.
        /// </summary>
        public string Code { get; }

        /// <summary>What went wrong, in words.</summary>
        public string Message { get; }
    }
}
