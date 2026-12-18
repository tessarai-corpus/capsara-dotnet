using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Exceptions
{
    /// <summary>Tests for the exception types and the shared API error parser.</summary>
    public class ExceptionTests
    {
        #region Constructors

        [Fact]
        public void Constructor_MessageOnly_UsesUnknownErrorAndStatusZero()
        {
            var ex = new CapsaraException("boom");

            ex.Message.Should().Be("boom");
            ex.Code.Should().Be("UNKNOWN_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details.Should().BeNull();
            ex.RetryAfter.Should().BeNull();
            ex.RequestId.Should().BeNull();
        }

        [Fact]
        public void Constructor_WithInner_PreservesChain()
        {
            var inner = new InvalidOperationException("root");
            var ex = new CapsaraException("wrapper", inner);

            ex.InnerException.Should().BeSameAs(inner);
            ex.Code.Should().Be("UNKNOWN_ERROR");
        }

        [Fact]
        public void Constructor_Full_SetsEveryField()
        {
            var details = JsonDocument.Parse("{\"a\":1}").RootElement.Clone();
            var ex = new CapsaraException("m", "C", 503, details, "body", null, 7, "req_1");

            ex.Code.Should().Be("C");
            ex.StatusCode.Should().Be(503);
            ex.Details!.Value.GetProperty("a").GetInt32().Should().Be(1);
            ex.ResponseBody.Should().Be("body");
            ex.RetryAfter.Should().Be(7);
            ex.RequestId.Should().Be("req_1");
        }

        [Fact]
        public void Constructor_LongResponseBody_IsTruncated()
        {
            var ex = new CapsaraException("m", "C", 500, null, new string('x', 2000));

            ex.ResponseBody!.Length.Should().Be(1024 + "...[truncated]".Length);
            ex.ResponseBody.Should().EndWith("...[truncated]");
        }

        [Fact]
        public void NetworkError_HasNetworkCodeAndInner()
        {
            var inner = new HttpRequestException("refused");
            var ex = CapsaraException.NetworkError(inner);

            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.InnerException.Should().BeSameAs(inner);
        }

        [Fact]
        public void Subtypes_InheritFromCapsaraException()
        {
            new CapsaraAuthException("m", "C", 401).Should().BeAssignableTo<CapsaraException>();
            new CapsaraCapsaException("m", "C", 404).Should().BeAssignableTo<CapsaraException>();
            new CapsaraAuditException("m", "C", 400).Should().BeAssignableTo<CapsaraException>();
        }

        #endregion

        #region Standard error body

        [Fact]
        public void FromHttpResponse_StandardBody_ReadsCodeMessageDetails()
        {
            var body = "{\"error\":{\"code\":\"CREATOR_MISMATCH\",\"message\":\"Creator mismatch\",\"details\":{\"authenticated\":\"party_a\",\"claimed\":\"party_b\"}}}";

            var ex = CapsaraException.FromHttpResponse(HttpStatusCode.Forbidden, body);

            ex.Code.Should().Be("CREATOR_MISMATCH");
            ex.Message.Should().Be("Creator mismatch");
            ex.StatusCode.Should().Be(403);
            ex.Details!.Value.GetProperty("claimed").GetString().Should().Be("party_b");
            ex.ResponseBody.Should().Be(body);
        }

        [Fact]
        public void FromHttpResponse_DetailsArray_IsKept()
        {
            var body = "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid\",\"details\":[{\"path\":\"action\",\"message\":\"Required\"},{\"path\":\"details\",\"message\":\"Too big\"}]}}";

            var ex = CapsaraAuditException.FromHttpResponse(HttpStatusCode.BadRequest, body);

            ex.Details!.Value.ValueKind.Should().Be(JsonValueKind.Array);
            ex.Details.Value.GetArrayLength().Should().Be(2);
            ex.Details.Value[0].GetProperty("path").GetString().Should().Be("action");
        }

        [Fact]
        public void FromHttpResponse_DetailsString_IsKept()
        {
            var body = "{\"error\":{\"code\":\"X\",\"message\":\"m\",\"details\":\"free text\"}}";

            var ex = CapsaraException.FromHttpResponse(HttpStatusCode.BadRequest, body);

            ex.Details!.Value.GetString().Should().Be("free text");
        }

        [Fact]
        public void FromHttpResponse_DetailsNull_IsNull()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.BadRequest,
                "{\"error\":{\"code\":\"X\",\"message\":\"m\",\"details\":null}}");

            ex.Details.Should().BeNull();
        }

        [Fact]
        public void FromHttpResponse_Expired410_MapsToCapsaExceptionWithDetails()
        {
            var body = "{\"error\":{\"code\":\"ENVELOPE_EXPIRED\",\"message\":\"Capsa has expired\",\"details\":{\"status\":\"expired\",\"expiredAt\":\"2026-11-01T00:00:00.000Z\"}}}";

            var ex = CapsaraCapsaException.FromHttpResponse(HttpStatusCode.Gone, body);

            ex.Should().BeOfType<CapsaraCapsaException>();
            ex.Code.Should().Be("ENVELOPE_EXPIRED");
            ex.StatusCode.Should().Be(410);
            ex.Details!.Value.GetProperty("status").GetString().Should().Be("expired");
            ex.Details.Value.GetProperty("expiredAt").GetString().Should().Be("2026-11-01T00:00:00.000Z");
        }

        [Fact]
        public void FromHttpResponse_Deleted410_KeepsCodeVerbatim()
        {
            var body = "{\"error\":{\"code\":\"ENVELOPE_DELETED\",\"message\":\"Capsa was deleted\",\"details\":{\"status\":\"soft_deleted\",\"deletedAt\":\"2026-11-02T00:00:00.000Z\"}}}";

            var ex = CapsaraCapsaException.FromHttpResponse(HttpStatusCode.Gone, body);

            ex.Code.Should().Be("ENVELOPE_DELETED");
            ex.StatusCode.Should().Be(410);
            ex.Details!.Value.GetProperty("deletedAt").GetString().Should().NotBeNullOrEmpty();
        }

        [Theory]
        [InlineData("ENVELOPE_NOT_FOUND", 404)]
        [InlineData("FILE_NOT_FOUND", 404)]
        [InlineData("ACCESS_DENIED", 403)]
        [InlineData("FILE_TOO_LARGE", 413)]
        [InlineData("ENVELOPE_ALREADY_EXISTS", 409)]
        [InlineData("KEYCHAIN_KEY_OUTDATED", 409)]
        public void CapsaFromHttpResponse_CodesAreVerbatim(string code, int status)
        {
            var body = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"server says\"}}}}";

            var ex = CapsaraCapsaException.FromHttpResponse((HttpStatusCode)status, body);

            ex.Code.Should().Be(code);
            ex.Message.Should().Be("server says");
            ex.StatusCode.Should().Be(status);
        }

        [Theory]
        [InlineData("AUTHENTICATION_FAILED")]
        [InlineData("INVALID_REFRESH_TOKEN")]
        [InlineData("INVALID_TOKEN")]
        public void AuthFromHttpResponse_CodesAndMessagesAreVerbatim(string code)
        {
            var body = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"server says\"}}}}";

            var ex = CapsaraAuthException.FromHttpResponse(HttpStatusCode.Unauthorized, body);

            ex.Should().BeOfType<CapsaraAuthException>();
            ex.Code.Should().Be(code);
            ex.Message.Should().Be("server says");
        }

        [Fact]
        public void FromHttpResponse_RetryAfterInErrorObject_IsRead()
        {
            var body = "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow down\",\"retryAfter\":42}}";

            var ex = CapsaraException.FromHttpResponse((HttpStatusCode)429, body);

            ex.RetryAfter.Should().Be(42);
            ex.Code.Should().Be("RATE_LIMIT_EXCEEDED");
        }

        [Fact]
        public void FromHttpResponse_FractionalRetryAfter_KeepsFraction()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.ServiceUnavailable,
                "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"m\",\"retryAfter\":1.2}}");

            ex.RetryAfter.Should().Be(1.2);
        }

        [Theory]
        [InlineData("\"15\"", 15.0)]
        [InlineData("\" 7 \"", 7.0)]
        [InlineData("0", 0.0)]
        [InlineData("0.25", 0.25)]
        public void FromHttpResponse_BodyRetryAfter_ExposedLikeTs(string value, double expected)
        {
            var ex = CapsaraException.FromHttpResponse(
                (HttpStatusCode)429,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"m\",\"retryAfter\":" + value + "}}");

            ex.RetryAfter.Should().Be(expected);
        }

        [Theory]
        [InlineData("-1")]
        [InlineData("\"1.5\"")]
        [InlineData("\"-3\"")]
        [InlineData("\"soon\"")]
        [InlineData("null")]
        [InlineData("true")]
        public void FromHttpResponse_BodyRetryAfterInvalid_IsNull(string value)
        {
            var ex = CapsaraException.FromHttpResponse(
                (HttpStatusCode)429,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"m\",\"retryAfter\":" + value + "}}");

            ex.RetryAfter.Should().BeNull();
        }

        [Fact]
        public void FromHttpResponse_RequestIdInErrorObject_IsRead()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.InternalServerError,
                "{\"error\":{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"m\",\"requestId\":\"req-abc\"}}");

            ex.RequestId.Should().Be("req-abc");
        }

        [Fact]
        public void FromHttpResponse_RequestIdAtRoot_IsRead()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.InternalServerError,
                "{\"error\":{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"m\"},\"requestId\":\"req-root\"}");

            ex.RequestId.Should().Be("req-root");
        }

        [Fact]
        public void FromHttpResponse_ErrorWithoutCode_UsesHttpStatusCode()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.BadRequest,
                "{\"error\":{\"message\":\"no code here\",\"details\":{\"x\":1}}}");

            ex.Code.Should().Be("HTTP_400");
            ex.Message.Should().Be("Bad Request");
            ex.Details.Should().BeNull();
        }

        [Fact]
        public void FromHttpResponse_EmptyCode_UsesStatusCodeReasonPhraseAndDropsDetails()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.InternalServerError,
                "{\"error\":{\"code\":\"\",\"message\":\"db down\",\"details\":{\"x\":1},\"retryAfter\":2},\"requestId\":\"req_1\"}");

            ex.Code.Should().Be("HTTP_500");
            ex.Message.Should().Be("Internal Server Error");
            ex.Details.Should().BeNull();
            ex.RetryAfter.Should().Be(2);
            ex.RequestId.Should().Be("req_1");
        }

        [Fact]
        public void FromHttpResponse_WithCode_KeepsMessageAndDetails()
        {
            var ex = CapsaraException.FromHttpResponse(
                HttpStatusCode.BadRequest,
                "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"bad\",\"details\":[{\"path\":\"a\"}]}}");

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("bad");
            ex.Details!.Value.ValueKind.Should().Be(System.Text.Json.JsonValueKind.Array);
        }

        #endregion

        #region Non-standard bodies never throw

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not json")]
        [InlineData("<html><body>Bad Gateway</body></html>")]
        [InlineData("[1,2,3]")]
        [InlineData("42")]
        [InlineData("\"just a string\"")]
        [InlineData("null")]
        [InlineData("{\"error\":\"Capsa envelope has expired\",\"code\":\"EXPIRED\"}")]
        [InlineData("{\"error\":[\"a\"]}")]
        [InlineData("{\"message\":\"top-level only\"}")]
        [InlineData("{\"error\":{\"code\":")]
        public void FromHttpResponse_UnusableBody_FallsBackToStatus(string? body)
        {
            var ex = CapsaraCapsaException.FromHttpResponse(HttpStatusCode.BadGateway, body);

            ex.Should().BeOfType<CapsaraCapsaException>();
            ex.Code.Should().Be("HTTP_502");
            ex.Message.Should().Be("Bad Gateway");
            ex.StatusCode.Should().Be(502);
            ex.Details.Should().BeNull();
        }

        [Theory]
        [InlineData(207, "Multi-Status")]
        [InlineData(404, "Not Found")]
        [InlineData(410, "Gone")]
        [InlineData(422, "Unprocessable Entity")]
        [InlineData(429, "Too Many Requests")]
        [InlineData(500, "Internal Server Error")]
        [InlineData(503, "Service Unavailable")]
        [InlineData(599, "HTTP 599")]
        public void FromHttpResponse_NoBody_MessageIsReasonPhrase(int status, string expected)
        {
            var ex = CapsaraException.FromHttpResponse((HttpStatusCode)status, null);

            ex.Code.Should().Be($"HTTP_{status}");
            ex.Message.Should().Be(expected);
        }

        [Fact]
        public void EveryFactory_ToleratesStringErrorBody()
        {
            const string body = "{\"error\":\"Unauthorized\"}";

            CapsaraException.FromHttpResponse(HttpStatusCode.Unauthorized, body).Code.Should().Be("HTTP_401");
            CapsaraAuthException.FromHttpResponse(HttpStatusCode.Unauthorized, body).Code.Should().Be("HTTP_401");
            CapsaraCapsaException.FromHttpResponse(HttpStatusCode.Unauthorized, body).Code.Should().Be("HTTP_401");
            CapsaraAuditException.FromHttpResponse(HttpStatusCode.Unauthorized, body).Code.Should().Be("HTTP_401");
        }

        #endregion

        #region Response message overload

        [Fact]
        public void FromHttpResponseMessage_ReadsRetryAfterHeader()
        {
            using var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(9));

            var ex = CapsaraException.FromHttpResponse(response, "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"m\"}}");

            ex.RetryAfter.Should().Be(9);
        }

        [Fact]
        public void FromHttpResponseMessage_RetryAfterDateHeader_IsNotExposed()
        {
            using var response = new HttpResponseMessage((HttpStatusCode)429);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddSeconds(30));

            var ex = CapsaraException.FromHttpResponse(response, null);

            ex.RetryAfter.Should().BeNull();
        }

        [Theory]
        [InlineData("1.5")]
        [InlineData("-2")]
        [InlineData("later")]
        public void FromHttpResponseMessage_NonDigitHeader_IsNotExposed(string header)
        {
            using var response = new HttpResponseMessage((HttpStatusCode)429);
            response.Headers.TryAddWithoutValidation("Retry-After", header);

            var ex = CapsaraException.FromHttpResponse(response, null);

            ex.RetryAfter.Should().BeNull();
        }

        [Fact]
        public void FromHttpResponseMessage_InvalidBodyHint_FallsBackToDigitHeader()
        {
            using var response = new HttpResponseMessage((HttpStatusCode)429);
            response.Headers.TryAddWithoutValidation("Retry-After", " 12 ");

            var ex = CapsaraException.FromHttpResponse(
                response,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"m\",\"retryAfter\":-5}}");

            ex.RetryAfter.Should().Be(12);
        }

        [Fact]
        public void FromHttpResponseMessage_HeaderRetryAfterWinsOverBody()
        {
            using var response = new HttpResponseMessage((HttpStatusCode)429);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(5));

            var ex = CapsaraAuthException.FromHttpResponse(
                response,
                "{\"error\":{\"code\":\"AUTH_RATE_LIMIT_EXCEEDED\",\"message\":\"m\",\"retryAfter\":900}}");

            ex.Should().BeOfType<CapsaraAuthException>();
            ex.RetryAfter.Should().Be(5);
        }

        [Fact]
        public void FromHttpResponseMessage_UsesResponseReasonPhrase()
        {
            using var response = new HttpResponseMessage(HttpStatusCode.BadGateway) { ReasonPhrase = "Upstream Down" };

            var ex = CapsaraAuditException.FromHttpResponse(response, "<html/>");

            ex.Should().BeOfType<CapsaraAuditException>();
            ex.Code.Should().Be("HTTP_502");
            ex.Message.Should().Be("Upstream Down");
        }

        [Theory]
        [InlineData("base")]
        [InlineData("account")]
        [InlineData("audit")]
        [InlineData("auth")]
        [InlineData("capsa")]
        public void FromHttpResponseMessage_NullResponse_IsMissingArgument(string factory)
        {
            Action act = factory switch
            {
                "base" => () => CapsaraException.FromHttpResponse((HttpResponseMessage)null!, null),
                "account" => () => CapsaraAccountException.FromHttpResponse((HttpResponseMessage)null!, null),
                "audit" => () => CapsaraAuditException.FromHttpResponse((HttpResponseMessage)null!, null),
                "auth" => () => CapsaraAuthException.FromHttpResponse((HttpResponseMessage)null!, null),
                "capsa" => () => CapsaraCapsaException.FromHttpResponse((HttpResponseMessage)null!, null),
                _ => throw new ArgumentOutOfRangeException(nameof(factory), factory, null),
            };

            var ex = act.Should().ThrowExactly<CapsaraException>().Which;
            ex.Code.Should().Be(CapsaraException.ValidationErrorCode);
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("MISSING_ARGUMENT");
            ex.Details.Value.GetProperty("argument").GetString().Should().Be("response");
        }

        #endregion

        #region SDK-local capsa errors

        [Fact]
        public void DownloadFailed_CarriesIdsAndCause()
        {
            var cause = new Exception("status 500");
            var ex = CapsaraCapsaException.DownloadFailed("capsa_1", "file_1.enc", cause);

            ex.Code.Should().Be("DOWNLOAD_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.InnerException.Should().BeSameAs(cause);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
            ex.Details.Value.GetProperty("fileId").GetString().Should().Be("file_1.enc");
            ex.Message.Should().Contain("status 500");
        }

        [Fact]
        public void SignatureVerificationFailed_HasCodeAndStatusZero()
        {
            var ex = CapsaraCapsaException.SignatureVerificationFailed("capsa_1");

            ex.Code.Should().Be("SIGNATURE_VERIFICATION_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be("Signature verification failed.");
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
        }

        [Fact]
        public void SignatureKeyMissing_HasCodeAndFixedMessage()
        {
            var ex = CapsaraCapsaException.SignatureKeyMissing("capsa_1");

            ex.Code.Should().Be("SIGNATURE_KEY_MISSING");
            ex.Message.Should().Be("Capsa has no creator signing keys; its signatures cannot be verified.");
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
        }

        [Fact]
        public void InvalidPublicKey_HasTheOneFixedMessage()
        {
            var ex = CapsaraCapsaException.InvalidPublicKey("capsa_1");

            ex.Code.Should().Be("INVALID_PUBLIC_KEY");
            ex.Message.Should().Be(CapsaraCapsaException.InvalidPublicKeyMessage);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
        }

        [Fact]
        public void FingerprintMismatch_CarriesOnlyTheCapsaId()
        {
            var ex = CapsaraCapsaException.FingerprintMismatch("capsa_1");

            ex.Code.Should().Be("FINGERPRINT_MISMATCH");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(CapsaraCapsaException.FingerprintMismatchMessage);
            var names = ex.Details!.Value.EnumerateObject().Select(p => p.Name).ToArray();
            names.Should().BeEquivalentTo(new[] { "capsaId" });
            ex.Details.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
        }

        [Fact]
        public void PrivateKeyNotAvailable_CarriesOnlyTheCapsaId()
        {
            var ex = CapsaraCapsaException.PrivateKeyNotAvailable("capsa_1");

            ex.Code.Should().Be("PRIVATE_KEY_NOT_AVAILABLE");
            ex.StatusCode.Should().Be(0);
            var names = ex.Details!.Value.EnumerateObject().Select(p => p.Name).ToArray();
            names.Should().BeEquivalentTo(new[] { "capsaId" });
            ex.Details.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
        }

        [Fact]
        public void PrivateKeyNotAvailable_WithTheEntryFingerprint_CarriesBoth()
        {
            var ex = CapsaraCapsaException.PrivateKeyNotAvailable("capsa_1", "ab12");

            var names = ex.Details!.Value.EnumerateObject().Select(p => p.Name).ToArray();
            names.Should().Equal("capsaId", "fingerprint");
            ex.Details.Value.GetProperty("fingerprint").GetString().Should().Be("ab12");
        }

        [Fact]
        public void NotInKeychain_AndNoEncryptedKey_CarryOnlyTheCapsaId()
        {
            foreach (var ex in new[] { CapsaraCapsaException.NotInKeychain("capsa_1"), CapsaraCapsaException.NoEncryptedKey("capsa_1") })
            {
                ex.StatusCode.Should().Be(0);
                ex.Details!.Value.EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo(new[] { "capsaId" });
                ex.Details.Value.GetProperty("capsaId").GetString().Should().Be("capsa_1");
            }
        }

        [Fact]
        public void MissingDetails_IsClientSide()
        {
            var ex = CapsaraAuditException.MissingDetails();

            ex.Code.Should().Be("MISSING_DETAILS");
            ex.StatusCode.Should().Be(0);
        }

        #endregion
    }
}
