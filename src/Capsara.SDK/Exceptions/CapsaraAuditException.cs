using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Capsara.SDK.Exceptions
{
    /// <summary>Thrown for audit trail operation errors.</summary>
    public class CapsaraAuditException : CapsaraException
    {
        /// <summary>Create a CapsaraAuditException with full error details.</summary>
        /// <param name="message">Error message.</param>
        /// <param name="code">Error code.</param>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="details">Additional error details.</param>
        /// <param name="responseBody">Raw API response body.</param>
        /// <param name="innerException">Inner exception.</param>
        /// <param name="retryAfter">Seconds to wait before retrying.</param>
        /// <param name="requestId">Server request identifier.</param>
        public CapsaraAuditException(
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

        /// <summary>Missing details for the 'log' action (SDK-side validation).</summary>
        public static CapsaraAuditException MissingDetails()
        {
            return new CapsaraAuditException(
                "Audit 'log' action requires details",
                "MISSING_DETAILS",
                0);
        }

        /// <summary>Audit request failed without an HTTP response (connection error or timeout).</summary>
        /// <param name="innerException">The underlying network exception.</param>
        public static new CapsaraAuditException NetworkError(Exception innerException)
        {
            return new CapsaraAuditException(
                NetworkErrorMessage,
                NetworkErrorCode,
                0,
                OriginalErrorDetails(innerException),
                null,
                innerException);
        }

        /// <summary>Create an audit exception from an HTTP error response; the server code is kept verbatim.</summary>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <param name="innerException">Inner exception.</param>
        public static new CapsaraAuditException FromHttpResponse(
            HttpStatusCode statusCode,
            string? responseBody,
            Exception? innerException = null)
        {
            return Create(ParseApiError(statusCode, responseBody), responseBody, innerException);
        }

        /// <summary>Create an audit exception from an HTTP error response, including its headers and reason phrase.</summary>
        /// <param name="response">HTTP response.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT, when the response is null.</exception>
        public static new CapsaraAuditException FromHttpResponse(HttpResponseMessage response, string? responseBody)
        {
            Internal.Utils.Arguments.Require("response", response);
            return Create(ParseApiError(response, responseBody), responseBody, null);
        }

        private static CapsaraAuditException Create(ApiErrorInfo error, string? responseBody, Exception? innerException)
        {
            return new CapsaraAuditException(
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
