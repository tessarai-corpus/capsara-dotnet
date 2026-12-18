#if NETFRAMEWORK

using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// Every P/Invoke into Windows CNG (bcrypt.dll) the SDK makes, in one place. Used only by
    /// <see cref="CngAesGcmProvider"/> on .NET Framework 4.8, where the runtime has no AES-GCM class.
    /// Handles are <see cref="SafeHandle"/> subclasses so a provider or key is released exactly once, even when
    /// a call throws.
    /// </summary>
    internal static class BCryptInterop
    {
        private const string Library = "bcrypt.dll";

        /// <summary>BCRYPT_AES_ALGORITHM.</summary>
        public const string AesAlgorithm = "AES";

        /// <summary>BCRYPT_CHAINING_MODE property name.</summary>
        public const string ChainingModeProperty = "ChainingMode";

        /// <summary>BCRYPT_CHAIN_MODE_GCM property value.</summary>
        public const string ChainModeGcm = "ChainingModeGCM";

        /// <summary>NTSTATUS STATUS_SUCCESS.</summary>
        public const int StatusSuccess = 0;

        /// <summary>NTSTATUS STATUS_AUTH_TAG_MISMATCH: the GCM tag did not verify.</summary>
        public const int StatusAuthTagMismatch = unchecked((int)0xC000A002);

        /// <summary>BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO.dwInfoVersion, BCRYPT_INIT_AUTH_MODE_INFO sets 1.</summary>
        public const int AuthModeInfoVersion = 1;

        /// <summary>
        /// BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO. Field order and widths match bcrypt.h; the runtime's sequential
        /// layout gives the same alignment as the C compiler on x86 and x64.
        /// </summary>
        [StructLayout(LayoutKind.Sequential)]
        public struct AuthenticatedCipherModeInfo
        {
            /// <summary>cbSize: size of this structure in bytes.</summary>
            public int Size;
            /// <summary>dwInfoVersion.</summary>
            public int InfoVersion;
            /// <summary>pbNonce.</summary>
            public IntPtr Nonce;
            /// <summary>cbNonce.</summary>
            public int NonceLength;
            /// <summary>pbAuthData (additional authenticated data; the SDK sends none).</summary>
            public IntPtr AuthData;
            /// <summary>cbAuthData.</summary>
            public int AuthDataLength;
            /// <summary>pbTag: written on encrypt, read on decrypt.</summary>
            public IntPtr Tag;
            /// <summary>cbTag.</summary>
            public int TagLength;
            /// <summary>pbMacContext (chained calls only; unused).</summary>
            public IntPtr MacContext;
            /// <summary>cbMacContext.</summary>
            public int MacContextLength;
            /// <summary>cbAAD (chained calls only; unused).</summary>
            public int AadLength;
            /// <summary>cbData (chained calls only; unused).</summary>
            public long DataLength;
            /// <summary>dwFlags.</summary>
            public int Flags;
        }

        /// <summary>A BCRYPT_ALG_HANDLE, closed with BCryptCloseAlgorithmProvider.</summary>
        public sealed class SafeAlgorithmHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            /// <summary>Created by the marshaller for an out parameter.</summary>
            public SafeAlgorithmHandle() : base(ownsHandle: true)
            {
            }

            /// <inheritdoc />
            protected override bool ReleaseHandle()
            {
                return BCryptCloseAlgorithmProvider(handle, 0) == StatusSuccess;
            }
        }

        /// <summary>A BCRYPT_KEY_HANDLE, destroyed with BCryptDestroyKey (which also wipes the key material CNG holds).</summary>
        public sealed class SafeKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            /// <summary>Created by the marshaller for an out parameter.</summary>
            public SafeKeyHandle() : base(ownsHandle: true)
            {
            }

            /// <inheritdoc />
            protected override bool ReleaseHandle()
            {
                return BCryptDestroyKey(handle) == StatusSuccess;
            }
        }

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern int BCryptOpenAlgorithmProvider(
            out SafeAlgorithmHandle phAlgorithm,
            string pszAlgId,
            string? pszImplementation,
            int dwFlags);

        [DllImport(Library, ExactSpelling = true)]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, int dwFlags);

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern int BCryptSetProperty(
            SafeHandle hObject,
            string pszProperty,
            byte[] pbInput,
            int cbInput,
            int dwFlags);

        [DllImport(Library, ExactSpelling = true)]
        public static extern int BCryptGenerateSymmetricKey(
            SafeAlgorithmHandle hAlgorithm,
            out SafeKeyHandle phKey,
            IntPtr pbKeyObject,
            int cbKeyObject,
            byte[] pbSecret,
            int cbSecret,
            int dwFlags);

        [DllImport(Library, ExactSpelling = true)]
        private static extern int BCryptDestroyKey(IntPtr hKey);

        [DllImport(Library, ExactSpelling = true)]
        public static extern int BCryptEncrypt(
            SafeKeyHandle hKey,
            byte[] pbInput,
            int cbInput,
            ref AuthenticatedCipherModeInfo pPaddingInfo,
            IntPtr pbIV,
            int cbIV,
            byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            int dwFlags);

        [DllImport(Library, ExactSpelling = true)]
        public static extern int BCryptDecrypt(
            SafeKeyHandle hKey,
            byte[] pbInput,
            int cbInput,
            ref AuthenticatedCipherModeInfo pPaddingInfo,
            IntPtr pbIV,
            int cbIV,
            byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            int dwFlags);
    }
}

#endif
