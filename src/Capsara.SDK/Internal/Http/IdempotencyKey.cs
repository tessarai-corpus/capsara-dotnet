namespace Capsara.SDK.Internal.Http
{
    /// <summary>The Idempotency-Key that makes a resent request safe: the token refresh and the audit entry carry one.</summary>
    internal static class IdempotencyKey
    {
        /// <summary>The name of the header that lets the server answer a resent request again rather than act on it twice.</summary>
        internal const string Header = "Idempotency-Key";

        /// <summary>
        /// A new key for one logical call: 16 random bytes in base64url with no padding, 22 characters. Every resend
        /// of that call carries the same key, and the next call gets a new one.
        /// </summary>
        /// <returns>The key.</returns>
        internal static string New() => Crypto.Base64Url.Encode(Crypto.SecureMemory.GenerateRandomBytes(16));
    }
}
