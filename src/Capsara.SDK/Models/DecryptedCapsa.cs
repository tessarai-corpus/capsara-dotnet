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

        /// <summary>Made by the SDK when it decrypts a capsa.</summary>
        internal DecryptedCapsa()
        {
        }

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

        /// <summary>What verifying this capsa established, before it was decrypted.</summary>
        public CapsaVerification Verification { get; init; } = new CapsaVerification(string.Empty, string.Empty, string.Empty, string.Empty);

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

        /// <summary>Lifecycle status, or null when missing; a status this SDK does not know is <see cref="CapsaStatus.Unknown"/>.</summary>
        public CapsaStatus? Status { get; init; }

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

        /// <summary>
        /// Encrypted file metadata (files are still encrypted)
        /// </summary>
        public EncryptedFile[] Files { get; init; } = Array.Empty<EncryptedFile>();

        /// <summary>
        /// For a delegate: the recipients the server recorded this open for, as it stated them.
        /// Empty when it recorded none (a delegate of several recipients that did not say whom it
        /// acted for). Null for a party that is not a delegate on the capsa.
        /// </summary>
        public string[]? OnBehalfOf { get; internal set; }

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

        /// <summary>Size figures: the total of the signed file sizes, the file count and the last access.</summary>
        public CapsaStats Stats { get; init; } = new CapsaStats(0, 0, null);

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
                Verification = Verification,
                Version = Version,
                Suite = Suite,
                CreatedAt = CreatedAt,
                UpdatedAt = UpdatedAt,
                Status = Status,
                Subject = Subject,
                Body = Body,
                Structured = Structured,
                Files = Files,
                OnBehalfOf = OnBehalfOf,
                AccessControl = AccessControl,
                Keychain = Keychain,
                Signatures = Signatures,
                Metadata = Metadata,
                Stats = Stats,
                EncryptedCapsa = EncryptedCapsa
            };
            copy.SetMasterKey((byte[])GetMasterKey().Clone());
            return copy;
        }

        /// <summary>
        /// Overwrites and drops this object's copy of the capsa's master key. The client keeps its own
        /// cached copy, which later downloads use, until ClearCache() or Dispose().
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
