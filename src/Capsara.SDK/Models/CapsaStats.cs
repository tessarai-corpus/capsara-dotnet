namespace Capsara.SDK.Models
{
    /// <summary>Size figures of a decrypted capsa.</summary>
    public sealed class CapsaStats
    {
        internal CapsaStats(long totalSize, int fileCount, string? lastAccessedAt)
        {
            TotalSize = totalSize;
            FileCount = fileCount;
            LastAccessedAt = lastAccessedAt;
        }

        /// <summary>Total size of all files in bytes: the sum of the signed file sizes.</summary>
        public long TotalSize { get; }

        /// <summary>How many files the capsa holds.</summary>
        public int FileCount { get; }

        /// <summary>When the capsa was last opened (ISO 8601), when the server states it.</summary>
        public string? LastAccessedAt { get; }
    }
}
