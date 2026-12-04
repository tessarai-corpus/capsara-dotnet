using System;
using System.Net;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for the exception hierarchy and the shared error shape:
    /// server codes verbatim, raw details, retryAfter and requestId.
    /// </summary>
    public class ErrorsGoldenTests
    {
        [Fact]
        public void ExceptionHierarchy_CanBeCaughtPolymorphically()
        {
            CapsaraException? caught = null;

            try
            {
                throw CapsaraCapsaException.FromHttpResponse(
                    HttpStatusCode.NotFound,
                    "{\"error\":{\"code\":\"ENVELOPE_NOT_FOUND\",\"message\":\"Capsa not found\"}}");
            }
            catch (CapsaraException ex)
            {
                caught = ex;
            }

            caught.Should().BeOfType<CapsaraCapsaException>();
            caught!.Code.Should().Be("ENVELOPE_NOT_FOUND");
            caught.StatusCode.Should().Be(404);
        }

        [Fact]
        public void StandardBody_AllFieldsSurface()
        {
            var body = "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Too many requests\",\"details\":{\"tier\":\"api\"},\"retryAfter\":60,\"requestId\":\"req_1\"}}";

            var ex = CapsaraException.FromHttpResponse((HttpStatusCode)429, body);

            ex.Code.Should().Be("RATE_LIMIT_EXCEEDED");
            ex.Message.Should().Be("Too many requests");
            ex.StatusCode.Should().Be(429);
            ex.Details!.Value.GetProperty("tier").GetString().Should().Be("api");
            ex.RetryAfter.Should().Be(60);
            ex.RequestId.Should().Be("req_1");
        }

        [Fact]
        public void ValidationError_DetailsArrayPreserved()
        {
            var body = "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid request\",\"details\":[{\"path\":\"limit\",\"message\":\"Too big\"}]}}";

            var ex = CapsaraException.FromHttpResponse(HttpStatusCode.BadRequest, body);

            ex.Details!.Value.ValueKind.Should().Be(JsonValueKind.Array);
            ex.Details.Value[0].GetProperty("path").GetString().Should().Be("limit");
        }

        [Fact]
        public void NonJsonBody_FallsBackToHttpStatusCode()
        {
            var ex = CapsaraException.FromHttpResponse(HttpStatusCode.InternalServerError, "not json");

            ex.Code.Should().Be("HTTP_500");
            ex.Message.Should().Be("Internal Server Error");
            ex.StatusCode.Should().Be(500);
        }

        [Fact]
        public void NetworkError_ContainsNetworkErrorCode()
        {
            var inner = new System.Net.Http.HttpRequestException("Connection refused");

            var exception = CapsaraException.NetworkError(inner);

            exception.Code.Should().Be("NETWORK_ERROR");
            exception.InnerException.Should().BeSameAs(inner);
        }

        [Fact]
        public void DefaultCode_IsUnknownError()
        {
            var exception = new CapsaraException("test");

            exception.Code.Should().Be("UNKNOWN_ERROR");
            exception.StatusCode.Should().Be(0);
        }
    }
}
