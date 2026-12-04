#if NETFRAMEWORK

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// AES-256-GCM on .NET Framework 4.8 through Windows CNG (bcrypt.dll), which the runtime does not expose.
    /// Same inputs, outputs and exceptions as the .NET 8 <c>NativeAesGcmProvider</c>: 32-byte key, 12-byte IV,
    /// 16-byte tag, ciphertext the length of the plaintext, <see cref="CryptographicException"/> when the tag
    /// does not verify (and no plaintext is ever returned or left in memory in that case).
    /// </summary>
    internal sealed class CngAesGcmProvider : IAesGcmProvider
    {
        private const int KeySizeBytes = 32;   // 256 bits
        private const int IvSizeBytes = 12;    // 96 bits (GCM standard)
        private const int TagSizeBytes = 16;   // 128 bits

        /// <summary>
        /// One AES-GCM algorithm provider for the process. CNG algorithm handles are thread-safe and opening one
        /// is the expensive step, so it is shared and never closed; key handles are per call. Set by
        /// <see cref="Algorithm"/>; a failed open is not cached, so the next call tries again.
        /// </summary>
        private static BCryptInterop.SafeAlgorithmHandle? _algorithm;

        private bool _disposed;

        /// <summary>The shared algorithm handle, opened on first use. Two racing openers keep one and close the other.</summary>
        private static BCryptInterop.SafeAlgorithmHandle Algorithm()
        {
            var existing = Volatile.Read(ref _algorithm);
            if (existing != null) return existing;

            var opened = OpenAlgorithm();
            var winner = Interlocked.CompareExchange(ref _algorithm, opened, null);
            if (winner != null)
            {
                opened.Dispose();
                return winner;
            }
            return opened;
        }

        /// <inheritdoc />
        public AesEncryptionResult Encrypt(byte[] plaintext, byte[] key)
        {
            ThrowIfDisposed();

            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (key.Length != KeySizeBytes)
                throw new ArgumentException($"Key must be {KeySizeBytes} bytes (256 bits)", nameof(key));

            byte[] iv = SecureMemory.GenerateRandomBytes(IvSizeBytes);
            return EncryptCore(plaintext, key, iv);
        }

        /// <inheritdoc />
        public AesEncryptionResult Encrypt(byte[] plaintext, byte[] key, byte[] iv)
        {
            ThrowIfDisposed();

            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (iv == null) throw new ArgumentNullException(nameof(iv));
            if (key.Length != KeySizeBytes)
                throw new ArgumentException($"Key must be {KeySizeBytes} bytes (256 bits)", nameof(key));
            if (iv.Length != IvSizeBytes)
                throw new ArgumentException($"IV must be {IvSizeBytes} bytes (96 bits)", nameof(iv));

            return EncryptCore(plaintext, key, iv);
        }

        /// <inheritdoc />
        public byte[] Decrypt(string ciphertext, byte[] key, string iv, string authTag)
        {
            ThrowIfDisposed();

            if (string.IsNullOrEmpty(ciphertext)) throw new ArgumentNullException(nameof(ciphertext));
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (string.IsNullOrEmpty(iv)) throw new ArgumentNullException(nameof(iv));
            if (string.IsNullOrEmpty(authTag)) throw new ArgumentNullException(nameof(authTag));

            byte[] ciphertextBytes = Base64Url.Decode(ciphertext);
            byte[] ivBytes = Base64Url.Decode(iv);
            byte[] tagBytes = Base64Url.Decode(authTag);

            return Decrypt(ciphertextBytes, key, ivBytes, tagBytes);
        }

        /// <inheritdoc />
        public byte[] Decrypt(byte[] ciphertext, byte[] key, byte[] iv, byte[] authTag)
        {
            ThrowIfDisposed();

            if (ciphertext == null) throw new ArgumentNullException(nameof(ciphertext));
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (iv == null) throw new ArgumentNullException(nameof(iv));
            if (authTag == null) throw new ArgumentNullException(nameof(authTag));

            if (key.Length != KeySizeBytes)
                throw new ArgumentException($"Key must be {KeySizeBytes} bytes (256 bits)", nameof(key));
            if (iv.Length != IvSizeBytes)
                throw new ArgumentException($"IV must be {IvSizeBytes} bytes (96 bits)", nameof(iv));
            if (authTag.Length != TagSizeBytes)
                throw new ArgumentException($"Auth tag must be {TagSizeBytes} bytes (128 bits)", nameof(authTag));

            byte[] plaintext = new byte[ciphertext.Length];
            var nonce = GCHandle.Alloc(iv, GCHandleType.Pinned);
            var tag = GCHandle.Alloc(authTag, GCHandleType.Pinned);
            try
            {
                using (var keyHandle = ImportKey(key))
                {
                    var info = NewInfo(nonce, tag);
                    int status = BCryptInterop.BCryptDecrypt(
                        keyHandle, ciphertext, ciphertext.Length, ref info, IntPtr.Zero, 0,
                        plaintext, plaintext.Length, out int written, 0);

                    if (status == BCryptInterop.StatusAuthTagMismatch)
                    {
                        SecureMemory.Clear(plaintext);
                        throw new CryptographicException(
                            "The computed authentication tag did not match the input authentication tag.");
                    }
                    if (status != BCryptInterop.StatusSuccess)
                    {
                        SecureMemory.Clear(plaintext);
                        throw Failure("BCryptDecrypt", status);
                    }
                    if (written != plaintext.Length)
                    {
                        SecureMemory.Clear(plaintext);
                        throw new CryptographicException(
                            $"AES-GCM decryption produced {written} bytes; expected {plaintext.Length}.");
                    }
                }
            }
            finally
            {
                nonce.Free();
                tag.Free();
            }

            return plaintext;
        }

        private static AesEncryptionResult EncryptCore(byte[] plaintext, byte[] key, byte[] iv)
        {
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] authTag = new byte[TagSizeBytes];
            var nonce = GCHandle.Alloc(iv, GCHandleType.Pinned);
            var tag = GCHandle.Alloc(authTag, GCHandleType.Pinned);
            try
            {
                using (var keyHandle = ImportKey(key))
                {
                    var info = NewInfo(nonce, tag);
                    int status = BCryptInterop.BCryptEncrypt(
                        keyHandle, plaintext, plaintext.Length, ref info, IntPtr.Zero, 0,
                        ciphertext, ciphertext.Length, out int written, 0);

                    if (status != BCryptInterop.StatusSuccess)
                        throw Failure("BCryptEncrypt", status);
                    if (written != ciphertext.Length)
                        throw new CryptographicException(
                            $"AES-GCM encryption produced {written} bytes; expected {ciphertext.Length}.");
                }
            }
            finally
            {
                nonce.Free();
                tag.Free();
            }

            return new AesEncryptionResult(ciphertext, iv, authTag);
        }

        /// <summary>
        /// An AES-GCM provider with the chaining mode set. Called by <see cref="Algorithm"/>, normally once.
        /// </summary>
        private static BCryptInterop.SafeAlgorithmHandle OpenAlgorithm()
        {
            int status = BCryptInterop.BCryptOpenAlgorithmProvider(
                out var algorithm, BCryptInterop.AesAlgorithm, null, 0);
            if (status != BCryptInterop.StatusSuccess)
                throw Failure("BCryptOpenAlgorithmProvider", status);

            try
            {
                // The property value is a null-terminated UTF-16 string, length including the terminator
                byte[] mode = Encoding.Unicode.GetBytes(BCryptInterop.ChainModeGcm + "\0");
                status = BCryptInterop.BCryptSetProperty(
                    algorithm, BCryptInterop.ChainingModeProperty, mode, mode.Length, 0);
                if (status != BCryptInterop.StatusSuccess)
                    throw Failure("BCryptSetProperty", status);
            }
            catch
            {
                algorithm.Dispose();
                throw;
            }

            return algorithm;
        }

        /// <summary>A CNG key object for the 32-byte key; CNG allocates and later wipes the key object itself.</summary>
        private static BCryptInterop.SafeKeyHandle ImportKey(byte[] key)
        {
            int status = BCryptInterop.BCryptGenerateSymmetricKey(
                Algorithm(), out var keyHandle, IntPtr.Zero, 0, key, key.Length, 0);
            if (status != BCryptInterop.StatusSuccess)
            {
                keyHandle?.Dispose();
                throw Failure("BCryptGenerateSymmetricKey", status);
            }
            return keyHandle;
        }

        private static BCryptInterop.AuthenticatedCipherModeInfo NewInfo(GCHandle nonce, GCHandle tag)
        {
            return new BCryptInterop.AuthenticatedCipherModeInfo
            {
                Size = Marshal.SizeOf<BCryptInterop.AuthenticatedCipherModeInfo>(),
                InfoVersion = BCryptInterop.AuthModeInfoVersion,
                Nonce = nonce.AddrOfPinnedObject(),
                NonceLength = IvSizeBytes,
                Tag = tag.AddrOfPinnedObject(),
                TagLength = TagSizeBytes
            };
        }

        private static CryptographicException Failure(string function, int status)
        {
            return new CryptographicException($"{function} failed with NTSTATUS 0x{status:X8}.");
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(CngAesGcmProvider));
        }

        public void Dispose()
        {
            _disposed = true;
        }
    }
}

#endif
