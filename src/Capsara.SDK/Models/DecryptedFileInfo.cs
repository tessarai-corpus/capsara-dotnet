namespace Capsara.SDK.Models
{
    /// <summary>A file written to a stream by DownloadFileToAsync: everything but the bytes.</summary>
    public sealed class DecryptedFileInfo
    {
        internal DecryptedFileInfo(string filename, string safeFilename, long size, string[]? onBehalfOf)
        {
            Filename = filename;
            SafeFilename = safeFilename;
            Size = size;
            OnBehalfOf = onBehalfOf;
        }

        /// <summary>The file name exactly as the sender supplied it; untrusted, see <see cref="DecryptedFileResult.Filename"/>.</summary>
        public string Filename { get; }

        /// <summary>The file name made safe to write to disk; see <see cref="DecryptedFileResult.SafeFilename"/>.</summary>
        public string SafeFilename { get; }

        /// <summary>Bytes written to the stream.</summary>
        public long Size { get; }

        /// <summary>For a delegate: whom the server recorded this download for, as on <see cref="DecryptedFileResult.OnBehalfOf"/>.</summary>
        public string[]? OnBehalfOf { get; }
    }
}
