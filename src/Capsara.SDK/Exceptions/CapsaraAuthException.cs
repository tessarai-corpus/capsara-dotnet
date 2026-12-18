using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Capsara.SDK.Exceptions
{
    /// <summary>Thrown for login, token refresh, and authorization errors.</summary>
    public class CapsaraAuthException : CapsaraException
    {
        /// <summary>Create a CapsaraAuthException with full error details.</summary>
        /// <param name="message">Error message.</param>
        /// <param name="code">Error code.</param>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="details">Additional error details.</param>
        /// <param name="responseBody">Raw API response body.</param>
        /// <param name="innerException">Inner exception.</param>
        /// <param name="retryAfter">Seconds to wait before retrying.</param>
        /// <param name="requestId">Server request identifier.</param>
        public CapsaraAuthException(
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

        /// <summary>Create an auth exception from an HTTP error response; the server code is kept verbatim.</summary>
        /// <param name="statusCode">HTTP status code.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <param name="innerException">Inner exception.</param>
        public static new CapsaraAuthException FromHttpResponse(
            HttpStatusCode statusCode,
            string? responseBody,
            Exception? innerException = null)
        {
            return Create(ParseApiError(statusCode, responseBody), responseBody, innerException);
        }

        /// <summary>Create an auth exception from an HTTP error response, including its headers and reason phrase.</summary>
        /// <param name="response">HTTP response.</param>
        /// <param name="responseBody">Raw response body.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT, when the response is null.</exception>
        public static new CapsaraAuthException FromHttpResponse(HttpResponseMessage response, string? responseBody)
        {
            Internal.Utils.Arguments.Require("response", response);
            return Create(ParseApiError(response, responseBody), responseBody, null);
        }

        private static CapsaraAuthException Create(ApiErrorInfo error, string? responseBody, Exception? innerException)
        {
            return new CapsaraAuthException(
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
