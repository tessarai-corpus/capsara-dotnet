using System;
using System.Collections.Generic;
using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// Decrypted capsa with accessible content and file metadata.
    /// </summary>
    public sealed class DecryptedCapsa : IDisposable
    {
        private byte[]? _masterKey;
        private bool _disposed;

        /// <summary>
        /// Capsa identifier
        /// </summary>
        public string Id { get; init; } = string.Empty;

        /// <summary>
        /// Creator party ID
        /// </summary>
        public string Creator { get; init; } = string.Empty;

        /// <summary>
        /// Fingerprint of the creator key bundle both signatures were verified against. Compare it
        /// with a fingerprint obtained from the creator to know which key signed this capsa.
        /// </summary>
        public string CreatorKeyFingerprint { get; init; } = string.Empty;

        /// <summary>Capsa format version: "3.0.0".</summary>
        public string Version { get; init; } = string.Empty;

        /// <summary>Cryptographic suite: "CAPSARA-PQ1".</summary>
        public string Suite { get; init; } = string.Empty;

        /// <summary>
        /// Creation timestamp (ISO 8601)
        /// </summary>
        public string CreatedAt { get; init; } = string.Empty;

        /// <summary>
        /// Last update timestamp (ISO 8601)
        /// </summary>
        public string UpdatedAt { get; init; } = string.Empty;

        /// <summary>Lifecycle status exactly as the server sent it, or null when missing.</summary>
        public string? Status { get; init; }

        /// <summary>Parsed lifecycle status, or null when the status is missing or not a known value.</summary>
        public CapsaStatus? ParsedStatus => CapsaStatusExtensions.FromApiString(Status);

        /// <summary>
        /// Decrypted subject
        /// </summary>
        public string? Subject { get; init; }

        /// <summary>
        /// Decrypted body/message
        /// </summary>
        public string? Body { get; init; }

        /// <summary>
        /// Decrypted structured data
        /// </summary>
        public Dictionary<string, object>? Structured { get; init; }

        /// <summary>Decrypted structured data as any JSON value (object, array or scalar).</summary>
        public System.Text.Json.JsonElement? StructuredJson { get; init; }

        /// <summary>
        /// Encrypted file metadata (files are still encrypted)
        /// </summary>
        public EncryptedFile[] Files { get; init; } = Array.Empty<EncryptedFile>();

        /// <summary>
        /// Access control settings
        /// </summary>
        public CapsaAccessControl AccessControl { get; init; } = new();

        /// <summary>
        /// Keychain entries
        /// </summary>
        public CapsaKeychain Keychain { get; init; } = new();

        /// <summary>
        /// The creator's two signatures, both already verified
        /// </summary>
        public CapsaSignature[] Signatures { get; init; } = Array.Empty<CapsaSignature>();

        /// <summary>
        /// Public metadata (unencrypted)
        /// </summary>
        public CapsaMetadata? Metadata { get; init; }

        /// <summary>
        /// Total size of all files in bytes: the sum of the signed file sizes
        /// </summary>
        public long TotalSize { get; init; }

        /// <summary>
        /// File count
        /// </summary>
        public int FileCount => Files.Length;

        /// <summary>
        /// Original encrypted capsa
        /// </summary>
        public Capsa EncryptedCapsa { get; init; } = new();

        /// <summary>
        /// Get the decrypted master key for file decryption.
        ///
        /// SECURITY: This key is only valid for THIS capsa.
        /// Call Dispose() when done to zero the memory.
        /// </summary>
        internal byte[] GetMasterKey()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(DecryptedCapsa));
            if (_masterKey == null)
                throw new InvalidOperationException("Master key not available");
            return _masterKey;
        }

        /// <summary>
        /// Set the master key (internal use only)
        /// </summary>
        internal void SetMasterKey(byte[] key)
        {
            _masterKey = key;
        }

        /// <summary>Copy of this capsa that owns a separate copy of the master key.</summary>
        internal DecryptedCapsa CopyWithOwnKey()
        {
            var copy = new DecryptedCapsa
            {
                Id = Id,
                Creator = Creator,
                CreatorKeyFingerprint = CreatorKeyFingerprint,
                Version = Version,
                Suite = Suite,
                CreatedAt = CreatedAt,
                UpdatedAt = UpdatedAt,
                Status = Status,
                Subject = Subject,
                Body = Body,
                Structured = Structured,
                StructuredJson = StructuredJson,
                Files = Files,
                AccessControl = AccessControl,
                Keychain = Keychain,
                Signatures = Signatures,
                Metadata = Metadata,
                TotalSize = TotalSize,
                EncryptedCapsa = EncryptedCapsa
            };
            copy.SetMasterKey((byte[])GetMasterKey().Clone());
            return copy;
        }

        /// <summary>
        /// Clear the master key from memory.
        /// </summary>
        public void ClearMasterKey()
        {
            if (_masterKey != null)
            {
                SecureMemory.ClearBuffer(_masterKey);
                _masterKey = null;
            }
        }

        /// <summary>
        /// Dispose and clear master key
        /// </summary>
        public void Dispose()
        {
            if (!_disposed)
            {
                ClearMasterKey();
                _disposed = true;
            }
        }
    }
}
