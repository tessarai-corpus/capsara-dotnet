using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Capsara.SDK.Exceptions
{
    /// <summary>Thrown for capsa operations (send, get, decrypt, delete, file download).</summary>
    public class CapsaraCapsaException : CapsaraException
    {
        /// <summary>The capsa is not what its creator signed: a signature does not verify, or the response is not the capsa requested.</summary>
        public const string SignatureVerificationFailedCode = "SIGNATURE_VERIFICATION_FAILED";

        /// <summary>The capsa carries no creator signing keys to verify against.</summary>
        public const string SignatureKeyMissingCode = "SIGNATURE_KEY_MISSING";

        /// <summary>
        /// A key bundle's stated fingerprint (a party record while building; the creator's keychain entry while
        /// receiving) is not the fingerprint computed from the bundle. The server's registration code, shared by
        /// every SDK.
        /// </summary>
        public const string FingerprintMismatchCode = "FINGERPRINT_MISMATCH";

        /// <summary>The one message for that refusal, in every SDK.</summary>
        public const string FingerprintMismatchMessage = "Public key fingerprint does not match the public key.";

        /// <summary>No configured private key bundle matches the caller's keychain entry.</summary>
        public const string PrivateKeyNotAvailableCode = "PRIVATE_KEY_NOT_AVAILABLE";

        /// <summary>Create a CapsaraCapsaException with full error details.</summary>
        /// <param name="message">Error message.</param>
        /// <param name="code">Error code.</param>
        /// <param name="statusCode">HTTP status code (0 for client-side errors).</param>
        /// <param name="details">Additional error details.</param>
        /// <param name="responseBody">Raw API response body.</param>
        /// <param name="innerException">Inner exception.</param>
        /// <param name="retryAfter">Seconds to wait before retrying.</param>
        /// <param name="requestId">Server request identifier.</param>
        public CapsaraCapsaException(
            string message,
            string code,
            int statusCode,
            JsonElement? details = null,
            string? responseBody = null,
            Exception? innerException = null,
            double? retryAfter = null,
            string? requestId = null)
            : base(message, code, statusCode, details, responseBody, innerException, retryAfter, requestId)
        {
        }

        /// <summary>The caller has no usable keychain entry in the capsa.</summary>
        public const string NotInKeychainCode = "NOT_IN_KEYCHAIN";

        /// <summary>The caller's keychain entry carries no encrypted key (for example a delegated recipient).</summary>
        public const string NoEncryptedKeyCode = "NO_ENCRYPTED_KEY";

        /// <summary>Blob fetch, decryption or decompression of a file failed.</summary>
        public const string DownloadFailedCode = "DOWNLOAD_FAILED";

        /// <summary>File download from blob storage, its decryption or its decompression failed.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="cause">Underlying failure.</param>
        public static CapsaraCapsaException DownloadFailed(
            string capsaId,
            string fileId,
            Exception? cause = null)
        {
            var causeMessage = cause == null || string.IsNullOrEmpty(cause.Message) ? "Unknown error" : cause.Message;

            return new CapsaraCapsaException(
                $"Failed to download file {fileId} from capsa {capsaId}: {causeMessage}",
                DownloadFailedCode,
                0,
                ToDetails(new Dictionary<string, string>
                {
                    ["capsaId"] = capsaId,
                    ["fileId"] = fileId,
                    ["originalError"] = causeMessage
                }),
                null,
                cause);
        }

        /// <summary>Capsa request failed without an HTTP response (connection error or timeout).</summary>
        /// <param name="innerException">The underlying network exception.</param>
        public static new CapsaraCapsaException NetworkError(Exception innerException)
        {
            return new CapsaraCapsaException(
                NetworkErrorMessage,
                NetworkErrorCode,
                0,
                OriginalErrorDetails(innerException),
                null,
                innerException);
        }

        /// <summary>One of the suite's fixed errors about a capsa: the code's one message, with the capsa ID in details.</summary>
        private static CapsaraCapsaException Fixed(string code, string capsaId)
        {
            return new CapsaraCapsaException(
                Internal.Crypto.SuiteCodes.MessageFor(code),
                code,
                0,
                ToDetails(new Dictionary<string, string> { ["capsaId"] = capsaId }));
        }

        /// <summary>The caller has no keychain entry (own or as a delegate) in the capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException NotInKeychain(string capsaId) => Fixed(NotInKeychainCode, capsaId);

        /// <summary>The caller's keychain entry has no encrypted key.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException NoEncryptedKey(string capsaId) => Fixed(NoEncryptedKeyCode, capsaId);

        /// <summary>The requested file is not in the capsa.</summary>
        public const string FileNotFoundCode = "FILE_NOT_FOUND";

        /// <summary>The caller's wrapped master key or its IV is not a valid value of the suite.</summary>
        public const string InvalidEncryptedKeyCode = "INVALID_ENCRYPTED_KEY";

        /// <summary>The master key could not be unwrapped with the selected private key bundle, or is not the one the capsa commits to.</summary>
        public const string KeyDecryptionFailedCode = "KEY_DECRYPTION_FAILED";

        /// <summary>Subject, body or structured data could not be decrypted or parsed.</summary>
        public const string ContentDecryptionFailedCode = "CONTENT_DECRYPTION_FAILED";

        /// <summary>The requested file is not in the capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        public static CapsaraCapsaException FileNotFound(string capsaId, string fileId)
        {
            return new CapsaraCapsaException(
                $"File {fileId} not found in capsa {capsaId}",
                FileNotFoundCode,
                0,
                ToDetails(new Dictionary<string, string> { ["capsaId"] = capsaId, ["fileId"] = fileId }));
        }

        internal static CapsaraCapsaException InvalidDownloadUrlResponse(string capsaId, string fileId)
        {
            return new CapsaraCapsaException(
                $"The server returned an unexpected download response body for file {fileId} in capsa {capsaId}.",
                InvalidResponseCode,
                0,
                ToDetails(new Dictionary<string, string> { ["capsaId"] = capsaId, ["fileId"] = fileId }));
        }

        /// <summary>A 2xx download-URL answer that is an object with a member missing or of the wrong type.</summary>
        internal static CapsaraCapsaException InvalidDownloadUrlResponse(string capsaId, string fileId, string member)
        {
            return new CapsaraCapsaException(
                $"The server returned an unexpected download response body for file {fileId} in capsa {capsaId}.",
                InvalidResponseCode,
                0,
                ToDetails(new Dictionary<string, string> { ["capsaId"] = capsaId, ["fileId"] = fileId, ["reason"] = "MALFORMED_RESPONSE", ["member"] = member }));
        }

        /// <summary>A 2xx capsa response whose body is not a JSON object.</summary>
        internal static CapsaraCapsaException InvalidCapsaResponse(string capsaId, Exception? cause = null)
        {
            return new CapsaraCapsaException(
                $"Invalid capsa response for capsa {capsaId}",
                InvalidResponseCode,
                0,
                ToDetails(new Dictionary<string, string> { ["capsaId"] = capsaId }),
                null,
                cause);
        }

        /// <summary>Signature check failed for a capsa. The message is the same whichever signature failed.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException SignatureVerificationFailed(string capsaId) => Fixed(SignatureVerificationFailedCode, capsaId);

        /// <summary>
        /// The one message a caller sees for a public key bundle that is not valid, in every SDK and on the
        /// server. No library text is ever part of it.
        /// </summary>
        public const string InvalidPublicKeyMessage = "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.";

        /// <summary>The code a caller sees for a public key bundle that is not valid, in every SDK.</summary>
        public const string InvalidPublicKeyCode = "INVALID_PUBLIC_KEY";

        /// <summary>
        /// The creator signing keys on the capsa cannot be used. The same code, status and message in every SDK.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException InvalidPublicKey(string capsaId) => Fixed(InvalidPublicKeyCode, capsaId);

        /// <summary>Capsa response carries no creator signing keys.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException SignatureKeyMissing(string capsaId) => Fixed(SignatureKeyMissingCode, capsaId);

        /// <summary>
        /// The fingerprint the capsa states for its creator's key bundle (the creator's keychain entry) is not the
        /// one computed from the creator signing keys.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        public static CapsaraCapsaException FingerprintMismatch(string capsaId) => Fixed(FingerprintMismatchCode, capsaId);

        /// <summary>No configured private key bundle matches the keychain entry's fingerprint.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fingerprint">The fingerprint of the caller's entry, when an entry was found.</param>
        public static CapsaraCapsaException PrivateKeyNotAvailable(string capsaId, string? fingerprint = null)
        {
            var details = new Dictionary<string, string> { ["capsaId"] = capsaId };
            if (fingerprint != null) details["fingerprint"] = fingerprint;
            return new CapsaraCapsaException(
                Internal.Crypto.SuiteCodes.MessageFor(PrivateKeyNotAvailableCode),
                PrivateKeyNotAvailableCode,
                0,
                ToDetails(details));
        }

        /// <summary>Create a capsa exception from an HTTP error response; the server code is kept verbatim.</summary>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <param name="innerException">Inner exception.</param>
        public static new CapsaraCapsaException FromHttpResponse(
            HttpStatusCode statusCode,
            string? responseBody,
            Exception? innerException = null)
        {
            return Create(ParseApiError(statusCode, responseBody), responseBody, innerException);
        }

        /// <summary>Create a capsa exception from an HTTP error response, including its headers and reason phrase.</summary>
        /// <param name="response">HTTP response.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT, when the response is null.</exception>
        public static new CapsaraCapsaException FromHttpResponse(HttpResponseMessage response, string? responseBody)
        {
            Internal.Utils.Arguments.Require("response", response);
            return Create(ParseApiError(response, responseBody), responseBody, null);
        }

        private static CapsaraCapsaException Create(ApiErrorInfo error, string? responseBody, Exception? innerException)
        {
            return new CapsaraCapsaException(
                error.Message,
                error.Code,
                error.StatusCode,
                error.Details,
                responseBody,
                innerException,
                error.RetryAfter,
                error.RequestId);
        }
    }
}
