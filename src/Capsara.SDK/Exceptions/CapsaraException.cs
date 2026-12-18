using System;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Capsara.SDK.Internal.Http;

namespace Capsara.SDK.Exceptions
{
    /// <summary>Base exception for all Capsara SDK errors.</summary>
    public class CapsaraException : Exception
    {
        /// <summary>Server error code verbatim, or an SDK code for client-side errors.</summary>
        public string Code { get; }

        /// <summary>HTTP status code (0 for client-side errors).</summary>
        public int StatusCode { get; }

        /// <summary>Raw error details from the API (object, array or string).</summary>
        public JsonElement? Details { get; }

        /// <summary>Raw API response body (for debugging).</summary>
        public string? ResponseBody { get; }

        /// <summary>Seconds to wait before retrying (fraction kept), if the server sent it.</summary>
        public double? RetryAfter { get; }

        /// <summary>Server request identifier, if sent.</summary>
        public string? RequestId { get; }

        /// <summary>Create a CapsaraException with full error details.</summary>
        /// <param name="message">Error message.</param>
        /// <param name="code">Error code.</param>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="details">Additional error details.</param>
        /// <param name="responseBody">Raw API response body.</param>
        /// <param name="innerException">Inner exception.</param>
        /// <param name="retryAfter">Seconds to wait before retrying.</param>
        /// <param name="requestId">Server request identifier.</param>
        public CapsaraException(
            string message,
            string code,
            int statusCode,
            JsonElement? details = null,
            string? responseBody = null,
            Exception? innerException = null,
            double? retryAfter = null,
            string? requestId = null)
            : base(message, innerException)
        {
            Code = code;
            StatusCode = statusCode;
            Details = details;
            RetryAfter = retryAfter;
            RequestId = requestId;
            ResponseBody = responseBody != null && responseBody.Length > 1024
                ? responseBody.Substring(0, 1024) + "...[truncated]"
                : responseBody;
        }

        /// <summary>Create a CapsaraException with a message only.</summary>
        /// <param name="message">Error message.</param>
        public CapsaraException(string message)
            : this(message, "UNKNOWN_ERROR", 0)
        {
        }

        /// <summary>Create a CapsaraException wrapping another exception.</summary>
        /// <param name="message">Error message.</param>
        /// <param name="innerException">Inner exception.</param>
        public CapsaraException(string message, Exception innerException)
            : this(message, "UNKNOWN_ERROR", 0, null, null, innerException)
        {
        }

        /// <summary>Create a CapsaraException from an HTTP error response.</summary>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <param name="innerException">Inner exception.</param>
        public static CapsaraException FromHttpResponse(
            HttpStatusCode statusCode,
            string? responseBody,
            Exception? innerException = null)
        {
            return Create(ParseApiError(statusCode, responseBody), responseBody, innerException);
        }

        /// <summary>Create a CapsaraException from an HTTP error response, including its headers and reason phrase.</summary>
        /// <param name="response">HTTP response.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT, when the response is null.</exception>
        public static CapsaraException FromHttpResponse(HttpResponseMessage response, string? responseBody)
        {
            Internal.Utils.Arguments.Require("response", response);
            return Create(ParseApiError(response, responseBody), responseBody, null);
        }

        private static CapsaraException Create(ApiErrorInfo error, string? responseBody, Exception? innerException)
        {
            return new CapsaraException(
                error.Message,
                error.Code,
                error.StatusCode,
                error.Details,
                responseBody,
                innerException,
                error.RetryAfter,
                error.RequestId);
        }

        /// <summary>Parse an API error from a response message.</summary>
        internal static ApiErrorInfo ParseApiError(HttpResponseMessage response, string? responseBody)
        {
            var error = ParseApiError(response.StatusCode, responseBody, response.Headers, response.ReasonPhrase);
            var hint = response.RequestMessage == null ? null : Internal.Http.RequestOptions.GetWaitHint(response.RequestMessage);
            if (!hint.HasValue)
            {
                return error;
            }

            // The answer that ended the retries asked for a wait: its length, in whole seconds rounded up, is in
            // the details beside whatever the server put there
            var seconds = WholeSeconds(hint.Value);
            return new ApiErrorInfo(error.StatusCode, error.Code, error.Message, WithRetryAfter(error.Details, seconds), seconds, error.RequestId);
        }

        /// <summary>A wait in whole seconds, rounded up; a wait too long for an int is the longest an int holds.</summary>
        internal static int WholeSeconds(double seconds)
        {
            var rounded = Math.Ceiling(seconds);
            return double.IsNaN(rounded) || rounded <= 0 ? 0 : rounded >= int.MaxValue ? int.MaxValue : (int)rounded;
        }

        private static JsonElement WithRetryAfter(JsonElement? details, int seconds)
        {
            using var stream = new System.IO.MemoryStream();
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartObject();
                if (details.HasValue && details.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var member in details.Value.EnumerateObject())
                    {
                        if (member.Name != "retryAfter")
                        {
                            member.WriteTo(writer);
                        }
                    }
                }

                writer.WriteNumber("retryAfter", seconds);
                writer.WriteEndObject();
            }

            using var document = JsonDocument.Parse(stream.ToArray());
            return document.RootElement.Clone();
        }

        /// <summary>Create a CapsaraException for network connectivity failures.</summary>
        /// <param name="innerException">The underlying network exception.</param>
        public static CapsaraException NetworkError(Exception innerException)
        {
            return new CapsaraException(
                NetworkErrorMessage,
                NetworkErrorCode,
                0,
                OriginalErrorDetails(innerException),
                null,
                innerException);
        }

        /// <summary>SDK code for a request that never got an HTTP response.</summary>
        public const string NetworkErrorCode = "NETWORK_ERROR";

        /// <summary>Code of the error for a server that no longer accepts this SDK version. It is never retried.</summary>
        public const string SdkUpgradeRequiredCode = "SDK_UPGRADE_REQUIRED";

        /// <summary>The message of <see cref="SdkUpgradeRequiredCode"/> when the server's response carries none.</summary>
        internal const string SdkUpgradeRequiredMessage =
            "This Capsara SDK version is no longer supported. Upgrade to version 3.2.0 or later.";

        /// <summary>
        /// Whether a response says this SDK version is no longer supported: HTTP 426, or a body whose
        /// error code says so with any status. Such a response is never retried and never triggers a
        /// token refresh: only upgrading the SDK can change the answer.
        /// </summary>
        internal static bool IsSdkUpgradeRequired(HttpStatusCode statusCode, string? responseBody)
        {
            if ((int)statusCode == 426) return true;
            return HasErrorCode(responseBody, SdkUpgradeRequiredCode);
        }

        /// <summary>Code of a 429 for a login that asked for too many things that were not found.</summary>
        internal const string TooManyFailuresCode = "TOO_MANY_FAILURES";

        /// <summary>
        /// Whether a 429 is a block that does not say when it ends: TOO_MANY_FAILURES, read here, with no
        /// wait in the Retry-After header or the body, which the caller has read. A retry would only be
        /// blocked again, so the request fails at once.
        /// </summary>
        internal static bool IsUnendingBlock(HttpStatusCode statusCode, string? responseBody, double? waitHint)
        {
            return (int)statusCode == 429 && !waitHint.HasValue && HasErrorCode(responseBody, TooManyFailuresCode);
        }

        /// <summary>As <see cref="IsUnendingBlock(HttpStatusCode, string?, double?)"/>, reading the response's body, which stays readable afterwards.</summary>
        internal static async System.Threading.Tasks.Task<bool> IsUnendingBlockAsync(HttpResponseMessage response, double? waitHint)
        {
            if ((int)response.StatusCode != 429 || waitHint.HasValue || response.Content == null) return false;
            string body;
            try
            {
                body = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is System.IO.IOException || ex is InvalidOperationException)
            {
                return false;
            }
            return IsUnendingBlock(response.StatusCode, body, waitHint);
        }

        /// <summary>Whether a response body is an error object whose code is the one given.</summary>
        private static bool HasErrorCode(string? responseBody, string code)
        {
            if (string.IsNullOrWhiteSpace(responseBody)) return false;
            try
            {
                using var doc = JsonDocument.Parse(responseBody!);
                return doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty("error", out var error)
                    && error.ValueKind == JsonValueKind.Object
                    && ReadString(error, "code") == code;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        /// <summary>As <see cref="IsSdkUpgradeRequired(HttpStatusCode, string?)"/>, reading the response's body, which stays readable afterwards.</summary>
        internal static async System.Threading.Tasks.Task<bool> IsSdkUpgradeRequiredAsync(HttpResponseMessage response)
        {
            if ((int)response.StatusCode == 426) return true;
            if (response.Content == null) return false;
            string body;
            try
            {
                body = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is System.IO.IOException || ex is InvalidOperationException)
            {
                return false;
            }
            return IsSdkUpgradeRequired(response.StatusCode, body);
        }

        /// <summary>SDK code for a 2xx response whose body cannot be used.</summary>
        public const string InvalidResponseCode = "INVALID_RESPONSE";

        /// <summary>SDK code for a call rejected before any request because an argument is invalid.</summary>
        public const string ValidationErrorCode = "VALIDATION_ERROR";

        /// <summary>SDK code for a call that needs a current private key when none is set.</summary>
        public const string MissingPrivateKeyCode = "MISSING_PRIVATE_KEY";

        /// <summary>SDK code for a call that needs the logged-in party when there is none.</summary>
        public const string NotLoggedInCode = "NOT_LOGGED_IN";

        internal const string NetworkErrorMessage = "Network error: Unable to reach the API";

        /// <summary>Client-side argument check failed; details carry <c>{ index }</c> when the failure is about one capsa.</summary>
        internal static CapsaraException ValidationError(string message, int? index = null, Exception? innerException = null)
        {
            return new CapsaraException(
                message,
                ValidationErrorCode,
                0,
                index.HasValue ? ToDetails(new System.Collections.Generic.Dictionary<string, int> { ["index"] = index.Value }) : null,
                null,
                innerException);
        }

        /// <summary>A required argument that is null: VALIDATION_ERROR, reason MISSING_ARGUMENT, the same in every SDK.</summary>
        internal static CapsaraException MissingArgument(string argument)
        {
            return new CapsaraException(
                "Missing required argument: " + argument,
                ValidationErrorCode,
                0,
                ToDetails(new System.Collections.Generic.Dictionary<string, string> { ["reason"] = "MISSING_ARGUMENT", ["argument"] = argument }),
                null,
                null);
        }

        /// <summary>SDK code for a capsa the builder refuses to build.</summary>
        public const string BuildFailedCode = "BUILD_FAILED";

        /// <summary>The builder refused the capsa; details carry <c>{ reason }</c>.</summary>
        internal static CapsaraException BuildFailed(string message, string reason, Exception? innerException = null)
        {
            return new CapsaraException(
                message,
                BuildFailedCode,
                0,
                ToDetails(new System.Collections.Generic.Dictionary<string, string> { ["reason"] = reason }),
                null,
                innerException);
        }

        /// <summary>SDK code for a capsa with no files, subject, body or structured data.</summary>
        public const string NoContentCode = "NO_CONTENT";

        /// <summary>SDK code for recipient permissions outside the table of the recipient's role.</summary>
        public const string InvalidPermissionsCode = "INVALID_PERMISSIONS";

        /// <summary>SDK code for a file expiry the builder cannot accept.</summary>
        public const string InvalidFileExpirationCode = "INVALID_FILE_EXPIRATION";

        /// <summary>SDK code for a capsa JSON over the size limit.</summary>
        public const string FieldTooLargeCode = "FIELD_TOO_LARGE";

        /// <summary>A refusal with its own code, status 0, and the specific cause in <c>details.reason</c> when there is one.</summary>
        internal static CapsaraException Refusal(string message, string code, string? reason = null)
        {
            return new CapsaraException(
                message,
                code,
                0,
                reason == null ? null : ToDetails(new System.Collections.Generic.Dictionary<string, string> { ["reason"] = reason }));
        }

        /// <summary>No current private key is set.</summary>
        internal static CapsaraException MissingPrivateKey()
        {
            return new CapsaraException("Private key required. Call SetPrivateKey() first.", MissingPrivateKeyCode, 0);
        }

        /// <summary>No party is logged in.</summary>
        internal static CapsaraException NotLoggedIn()
        {
            return new CapsaraException("Creator identity not set. Call LoginAsync() first.", NotLoggedInCode, 0);
        }

        /// <summary>Details object <c>{ originalError }</c> carrying the underlying failure message.</summary>
        internal static JsonElement? OriginalErrorDetails(Exception? cause)
        {
            var message = cause == null || string.IsNullOrEmpty(cause.Message) ? "Unknown network error" : cause.Message;
            return ToDetails(new System.Collections.Generic.Dictionary<string, string> { ["originalError"] = message });
        }

        /// <summary>True for a failure that produced no HTTP response: connection error, I/O error or timeout (not caller cancellation).</summary>
        internal static bool IsTransportFailure(Exception ex, System.Threading.CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
                return false;
            return ex is HttpRequestException || ex is System.IO.IOException || ex is OperationCanceledException;
        }

        /// <summary>Convert a value to a detached JSON element for <see cref="Details"/>.</summary>
        /// <param name="value">Value to serialize, or null.</param>
        /// <returns>JSON element, or null when value is null.</returns>
        protected static JsonElement? ToDetails(object? value)
        {
            if (value == null)
                return null;
            return JsonSerializer.SerializeToElement(value);
        }

        /// <summary>Parse an API error response; never throws.</summary>
        internal static ApiErrorInfo ParseApiError(
            HttpStatusCode statusCode,
            string? responseBody,
            HttpResponseHeaders? headers = null,
            string? reasonPhrase = null)
        {
            string? code = null;
            string? message = null;
            JsonElement? details = null;
            double? retryAfter = null;
            string? requestId = null;

            if (!string.IsNullOrWhiteSpace(responseBody))
            {
                try
                {
                    using var doc = JsonDocument.Parse(responseBody!);
                    var root = doc.RootElement;

                    if (root.ValueKind == JsonValueKind.Object)
                    {
                        if (root.TryGetProperty("error", out var errorElement) &&
                            errorElement.ValueKind == JsonValueKind.Object)
                        {
                            code = ReadString(errorElement, "code");
                            message = ReadString(errorElement, "message");
                            details = ReadRaw(errorElement, "details");
                            retryAfter = ReadSeconds(errorElement, "retryAfter");
                            requestId = ReadString(errorElement, "requestId");
                        }

                        requestId ??= ReadString(root, "requestId");
                    }
                }
                catch (JsonException)
                {
                }
            }

            // The Retry-After header is the wait when there is one, as it is for the retries
            retryAfter = ReadRetryAfterHeader(headers) ?? retryAfter;

            // A server that no longer accepts this SDK version: HTTP 426, or the code with any status
            if ((int)statusCode == 426 || code == SdkUpgradeRequiredCode)
            {
                return new ApiErrorInfo(
                    (int)statusCode,
                    SdkUpgradeRequiredCode,
                    string.IsNullOrEmpty(message) ? SdkUpgradeRequiredMessage : message!,
                    details,
                    retryAfter,
                    requestId);
            }

            var hasCode = !string.IsNullOrEmpty(code);
            return new ApiErrorInfo(
                (int)statusCode,
                hasCode ? code! : $"HTTP_{(int)statusCode}",
                hasCode && !string.IsNullOrEmpty(message)
                    ? message!
                    : (string.IsNullOrEmpty(reasonPhrase) ? StatusText(statusCode) : reasonPhrase!),
                hasCode ? details : null,
                retryAfter,
                requestId);
        }

        private static string? ReadString(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            try
            {
                return value.GetString();
            }
            catch (InvalidOperationException)
            {
                // Text with an unpaired surrogate escape is no usable text
                return null;
            }
        }

        private static JsonElement? ReadRaw(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var value) ||
                value.ValueKind == JsonValueKind.Null ||
                value.ValueKind == JsonValueKind.Undefined)
            {
                return null;
            }

            return value.Clone();
        }

        private static double? ReadSeconds(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var value))
                return null;

            if (value.ValueKind == JsonValueKind.Number &&
                value.TryGetDouble(out var seconds) &&
                !double.IsNaN(seconds) &&
                !double.IsInfinity(seconds) &&
                seconds >= 0)
            {
                return seconds;
            }

            return value.ValueKind == JsonValueKind.String ? DigitsToSeconds(value.GetString()) : null;
        }

        private static double? ReadRetryAfterHeader(HttpResponseHeaders? headers)
        {
            if (headers == null || !headers.TryGetValues("Retry-After", out var values))
                return null;

            foreach (var value in values)
            {
                return DigitsToSeconds(value);
            }

            return null;
        }

        private static double? DigitsToSeconds(string? value)
        {
            if (value == null)
                return null;

            var trimmed = value.Trim();
            if (trimmed.Length == 0)
                return null;

            for (int i = 0; i < trimmed.Length; i++)
            {
                if (trimmed[i] < '0' || trimmed[i] > '9')
                    return null;
            }

            // Digits past the largest double are an endless wait, as .NET Core reads them; .NET Framework's
            // double.Parse throws OverflowException for them
            return double.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
                ? seconds
                : double.PositiveInfinity;
        }

        /// <summary>Reason phrase for a status, e.g. "Service Unavailable".</summary>
        private static string StatusText(HttpStatusCode statusCode)
        {
            switch ((int)statusCode)
            {
                case 207: return "Multi-Status";
                case 422: return "Unprocessable Entity";
                case 429: return "Too Many Requests";
            }

            var name = statusCode.ToString();
            if (name.Length == 0 || char.IsDigit(name[0]))
                return $"HTTP {(int)statusCode}";

            var sb = new StringBuilder(name.Length + 8);
            for (int i = 0; i < name.Length; i++)
            {
                if (i > 0 && char.IsUpper(name[i]))
                    sb.Append(' ');
                sb.Append(name[i]);
            }
            return sb.ToString();
        }
    }

    /// <summary>Fields read from an API error response by the shared parser.</summary>
    internal sealed class ApiErrorInfo
    {
        public ApiErrorInfo(int statusCode, string code, string message, JsonElement? details, double? retryAfter, string? requestId)
        {
            StatusCode = statusCode;
            Code = code;
            Message = message;
            Details = details;
            RetryAfter = retryAfter;
            RequestId = requestId;
        }

        /// <summary>HTTP status code.</summary>
        public int StatusCode { get; }

        /// <summary>Server code verbatim, or HTTP_&lt;status&gt; when the body carried none.</summary>
        public string Code { get; }

        /// <summary>Server message, or the status text when absent.</summary>
        public string Message { get; }

        /// <summary>Raw details value.</summary>
        public JsonElement? Details { get; }

        /// <summary>Retry delay in seconds, from the body or the Retry-After header.</summary>
        public double? RetryAfter { get; }

        /// <summary>Server request identifier.</summary>
        public string? RequestId { get; }
    }
}
