using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// How each service maps timeouts, connection failures and unusable 2xx bodies onto SDK errors.
    /// </summary>
    public class ServiceFailureMappingTests
    {
        private const string BaseUrl = "https://api.test.com";

        private static HttpClient RefusingClient() =>
            HttpClientFactory.Create(
                BaseUrl,
                null,
                null,
                new RetryConfig { MaxRetries = 0 },
                transport: new StubHttpHandler((Func<RecordedRequest, HttpResponseMessage>)(_ => throw new HttpRequestException(
                    "refused",
                    new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused)))));

        private static (HttpClient Client, StubHttpHandler Stub) Answering(HttpStatusCode status, string body)
        {
            var stub = new StubHttpHandler(_ => new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
            return (HttpClientFactory.Create(BaseUrl, null, null, new RetryConfig { MaxRetries = 0 }, transport: stub), stub);
        }

        private static void AssertNetworkError(CapsaraException ex, string? originalError = null)
        {
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            var detail = ex.Details!.Value.GetProperty("originalError").GetString();
            detail.Should().NotBeNullOrEmpty();
            if (originalError != null)
            {
                detail.Should().Be(originalError);
            }
        }

        #region Caller cancellation

        [Fact]
        public async Task CallerCancellation_IsNotMappedToNetworkError()
        {
            using var cts = new CancellationTokenSource();
            var client = HttpClientFactory.Create(BaseUrl, null, null, new RetryConfig { MaxRetries = 0 }, transport: new CancelOnRequestHandler(cts));

            Func<Task> act = () => new CapsaService(client).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA", cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }

        #endregion

        #region Connection failures

        [Fact]
        public async Task ConnectionRefused_CarriesOriginalErrorOnEachServiceType()
        {
            AssertNetworkError(await Assert.ThrowsAsync<CapsaraCapsaException>(() => new CapsaService(RefusingClient()).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA")), "refused");
            AssertNetworkError(await Assert.ThrowsAsync<CapsaraAuditException>(() => new AuditService(RefusingClient()).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA")), "refused");
            AssertNetworkError(await Assert.ThrowsAsync<CapsaraAccountException>(() => new AccountService(RefusingClient()).GetKeyHistoryAsync()), "refused");
            AssertNetworkError(await Assert.ThrowsAsync<CapsaraException>(() => new KeyService(RefusingClient()).FetchPartyKeysAsync(new[] { "p" })), "refused");
        }

        [Fact]
        public void NetworkError_Factory_SetsOriginalErrorDetails()
        {
            var ex = CapsaraException.NetworkError(new HttpRequestException("boom"));

            AssertNetworkError(ex, "boom");
        }

        #endregion

        #region Unusable 2xx bodies

        [Theory]
        [InlineData("<html>oops</html>")]
        [InlineData("")]
        [InlineData("null")]
        [InlineData("[1,2]")]
        [InlineData("42")]
        public async Task GetCapsa_NonObjectBody_ThrowsInvalidResponse(string body)
        {
            var (client, _) = Answering(HttpStatusCode.OK, body);

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => new CapsaService(client).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be("capsa_AAAAAAAAAAAAAAAAAAAAAA");
        }

        [Fact]
        public async Task ListCapsas_NonJsonBody_ThrowsInvalidResponse()
        {
            // Nothing is defaulted silently: the same rule in every SDK
            var (client, _) = Answering(HttpStatusCode.OK, "<html>oops</html>");

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(
                () => new CapsaService(client).ListCapsasAsync(new CapsaListFilters { Limit = 5 }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task GetAuditEntries_NonJsonBody_IsInvalidResponse()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "<html>oops</html>");

            var ex = await Assert.ThrowsAsync<CapsaraAuditException>(() => new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Message.Should().Be("The server returned an unexpected audit response body.");
        }

        [Theory]
        [InlineData("<html>oops</html>")]
        [InlineData("null")]
        [InlineData("[]")]
        public async Task AccountCalls_NonObjectBody_ThrowAccountInvalidResponseWithStatusZero(string body)
        {
            var (client, _) = Answering(HttpStatusCode.OK, body);
            var service = new AccountService(client);

            foreach (var call in new Func<Task>[] { () => service.GetCurrentPublicKeyAsync(), () => service.AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "fp"), () => service.GetKeyHistoryAsync() })
            {
                var ex = await Assert.ThrowsAsync<CapsaraAccountException>(call);
                ex.Code.Should().Be("INVALID_RESPONSE");
                ex.StatusCode.Should().Be(0);
                ex.Details.Should().BeNull();
            }
        }

        [Theory]
        [InlineData("{\"publicKeyBundle\":null}")]
        [InlineData("{}")]
        public async Task GetCurrentPublicKey_NoKey_ReturnsNull(string body)
        {
            var (client, _) = Answering(HttpStatusCode.OK, body);

            (await new AccountService(client).GetCurrentPublicKeyAsync()).Should().BeNull();
        }

        [Fact]
        public async Task AccountCalls_ServerError_ThrowAccountTypeWithServerCode()
        {
            var (client, _) = Answering(HttpStatusCode.BadRequest, "{\"error\":{\"code\":\"INVALID_PUBLIC_KEY\",\"message\":\"bad key\"},\"requestId\":\"req_9\"}");

            var ex = await Assert.ThrowsAsync<CapsaraAccountException>(() => new AccountService(client).AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "fp"));

            ex.Code.Should().Be("INVALID_PUBLIC_KEY");
            ex.StatusCode.Should().Be(400);
            ex.Message.Should().Be("bad key");
            ex.RequestId.Should().Be("req_9");
        }

        [Theory]
        [InlineData("<html>oops</html>")]
        [InlineData("null")]
        [InlineData("[]")]
        public async Task PartyKeys_NonObjectBody_ThrowsInvalidResponseWithStatusZero(string body)
        {
            var (client, _) = Answering(HttpStatusCode.OK, body);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new KeyService(client).FetchPartyKeysAsync(new[] { "p1" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
        }

        [Theory]
        [InlineData("{}")]
        [InlineData("{\"parties\":null}")]
        public async Task PartyKeys_ObjectWithoutParties_IsInvalidResponse(string body)
        {
            // The server always sends `parties` as an array (party.service.ts:77-82/:91-96): anything else is not
            // its shape and fails the call, in every SDK alike
            var (client, _) = Answering(HttpStatusCode.OK, body);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new KeyService(client).FetchPartyKeysAsync(new[] { "p1" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task PartyKeys_ServerError_PassesCodeStatusAndMessage()
        {
            var (client, _) = Answering(HttpStatusCode.Forbidden, "{\"error\":{\"code\":\"FORBIDDEN\",\"message\":\"no access\"}}");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new KeyService(client).FetchPartyKeysAsync(new[] { "p1" }));

            ex.Code.Should().Be("FORBIDDEN");
            ex.StatusCode.Should().Be(403);
            ex.Message.Should().Be("no access");
        }

        #endregion

        #region Audit pagination

        [Fact]
        public async Task AuditPagination_MissingFields_AreNull()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[],\"pagination\":{\"page\":2}}");

            var result = await new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");

            result.Pagination.Page.Should().Be(2);
            result.Pagination.Limit.Should().BeNull();
            result.Pagination.Total.Should().BeNull();
            result.Pagination.TotalPages.Should().BeNull();
        }

        [Fact]
        public async Task AuditPagination_NullFieldsAndMissingObject_AreNull()
        {
            var (nulls, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[],\"pagination\":{\"page\":null,\"limit\":null,\"total\":null,\"totalPages\":null}}");
            var (missing, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[]}");

            var withNulls = await new AuditService(nulls).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");
            var withoutObject = await new AuditService(missing).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");

            foreach (var p in new[] { withNulls.Pagination, withoutObject.Pagination })
            {
                p.Page.Should().BeNull();
                p.Limit.Should().BeNull();
                p.Total.Should().BeNull();
                p.TotalPages.Should().BeNull();
            }
        }

        [Fact]
        public async Task AuditPagination_ZeroValues_AreKept()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[],\"pagination\":{\"page\":1,\"limit\":100,\"total\":0,\"totalPages\":0}}");

            var p = (await new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA")).Pagination;

            new int?[] { p.Page, p.Limit, p.Total, p.TotalPages }.Should().Equal(1, 100, 0, 0);
        }

        [Theory]
        [InlineData("5")]
        [InlineData("\"x\"")]
        [InlineData("[1,2]")]
        [InlineData("true")]
        public async Task AuditPagination_NonObject_IsAMalformedResponse(string pagination)
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[{\"timestamp\":\"t\",\"party\":\"p1\",\"action\":\"created\"}],\"pagination\":" + pagination + "}");

            var ex = await Assert.ThrowsAsync<CapsaraAuditException>(() => new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("member").GetString().Should().Be("pagination");
        }

        [Fact]
        public async Task AuditPagination_Null_IsAllNullAndEntriesKept()
        {
            var pagination = "null";
            var (client, _) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[{\"timestamp\":\"t\",\"party\":\"p1\",\"action\":\"created\"}],\"pagination\":" + pagination + "}");

            var result = await new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");

            result.AuditEntries.Should().ContainSingle().Which.Party.Should().Be("p1");
            result.Pagination.Should().NotBeNull();
            new int?[] { result.Pagination.Page, result.Pagination.Limit, result.Pagination.Total, result.Pagination.TotalPages }
                .Should().Equal(null, null, null, null);
        }

        [Fact]
        public async Task AuditPagination_ObjectWithUnknownFieldsBeforeEntries_EntriesKept()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"pagination\":{\"nested\":[1]},\"auditEntries\":[{\"timestamp\":\"t\",\"party\":\"p1\",\"action\":\"created\"}]}");

            var result = await new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");

            result.AuditEntries.Should().ContainSingle();
            result.Pagination.Page.Should().BeNull();
        }

        #endregion

        #region Key history

        [Fact]
        public async Task KeyHistory_MissingEnvelopesAffected_IsNull()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"keyHistory\":[{\"keyFingerprint\":\"a\",\"rotatedAt\":\"t\",\"rotatedBy\":\"p\"}]}");

            var history = await new AccountService(client).GetKeyHistoryAsync();

            history.Should().ContainSingle().Which.EnvelopesAffected.Should().BeNull();
        }

        [Fact]
        public async Task KeyHistory_ZeroAndPositiveEnvelopesAffected_AreKept()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"keyHistory\":[{\"keyFingerprint\":\"a\",\"rotatedAt\":\"t\",\"rotatedBy\":\"p\",\"envelopesAffected\":0},{\"keyFingerprint\":\"b\",\"rotatedAt\":\"t\",\"rotatedBy\":\"p\",\"envelopesAffected\":7}]}");

            var history = await new AccountService(client).GetKeyHistoryAsync();

            history.Select(h => h.EnvelopesAffected).Should().Equal(0, 7);
        }

        [Fact]
        public async Task KeyHistory_NullEnvelopesAffected_IsNull()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "{\"keyHistory\":[{\"keyFingerprint\":\"a\",\"rotatedAt\":\"t\",\"rotatedBy\":\"p\",\"envelopesAffected\":null}]}");

            (await new AccountService(client).GetKeyHistoryAsync()).Single().EnvelopesAffected.Should().BeNull();
        }

        #endregion

        #region Refresh bodies

        [Fact]
        public async Task Refresh_BodyWithoutTokens_FailsWithInvalidResponseAndKeepsTokens()
        {
            // The server always sends both tokens; a body without them is malformed (the same rule in every SDK)
            var (client, _) = Answering(HttpStatusCode.OK, "{}");
            var auth = new AuthService(client);
            auth.SetTokens("old-access", "refresh-1");

            (await auth.RefreshAsync()).Should().BeFalse();

            auth.GetToken().Should().Be("old-access");
            auth.GetRefreshToken().Should().Be("refresh-1");
            auth.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>().Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task Refresh_NonObjectBody_FailsWithInvalidResponse()
        {
            var (client, _) = Answering(HttpStatusCode.OK, "<html>oops</html>");
            var auth = new AuthService(client);
            auth.SetTokens("old-access", "refresh-1");

            (await auth.RefreshAsync()).Should().BeFalse();

            var error = auth.GetLastRefreshError().Should().BeOfType<CapsaraAuthException>().Which;
            error.Code.Should().Be("INVALID_RESPONSE");
            error.StatusCode.Should().Be(0);
        }

        [Fact]
        public async Task Refresh_StartingAgain_ClearsEarlierError()
        {
            var calls = 0;
            var stub = new StubHttpHandler(_ => ++calls == 1
                ? StubHttpHandler.Json(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"no\"}}")
                : StubHttpHandler.TokenResponse("new-access", "refresh-2"));
            var auth = new AuthService(HttpClientFactory.Create(BaseUrl, null, null, new RetryConfig { MaxRetries = 0 }, transport: stub));
            auth.SetTokens("old-access", "refresh-1");

            (await auth.RefreshAsync()).Should().BeFalse();
            auth.GetLastRefreshError().Should().NotBeNull();
            (await auth.RefreshAsync()).Should().BeTrue();

            auth.GetLastRefreshError().Should().BeNull();
            auth.GetToken().Should().Be("new-access");
        }

        #endregion

        #region Empty filters

        [Fact]
        public async Task ListCapsas_EmptyStringFilters_AreSent()
        {
            var (client, stub) = Answering(HttpStatusCode.OK, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}");

            await new CapsaService(client).ListCapsasAsync(new CapsaListFilters { After = "" });

            var query = stub.Requests.Single().Uri!.Query;
            query.Should().Contain("after=");
            query.Should().NotContain("createdBy");
            query.Should().NotContain("before");
        }

        [Fact]
        public async Task ListCapsas_EmptyStringDateFilter_IsValidationErrorBeforeAnyRequest()
        {
            // A date filter is RFC 3339 or refused, in every SDK; an empty string is not a date
            var (client, stub) = Answering(HttpStatusCode.OK, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => new CapsaService(client).ListCapsasAsync(new CapsaListFilters { StartDate = "" }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            stub.Requests.Should().BeEmpty();
        }

        [Fact]
        public async Task ListCapsas_EntryCarryingATotalSize_IsAcceptedAndKeepsNoSuchMember()
        {
            var (client, _) = Answering(HttpStatusCode.OK,
                "{\"capsas\":[{\"id\":\"a\",\"createdAt\":\"t\",\"creator\":\"p\",\"totalSize\":5}],\"pagination\":{\"limit\":20,\"hasMore\":false}}");

            var result = await new CapsaService(client).ListCapsasAsync(new CapsaListFilters());

            result.Capsas.Select(c => c.Id).Should().Equal("a");
            typeof(CapsaSummary).GetProperty("TotalSize").Should().BeNull();
            result.Pagination.Limit.Should().Be(20);
        }

        [Fact]
        public async Task ListCapsas_NullFilters_AreOmitted()
        {
            var (client, stub) = Answering(HttpStatusCode.OK, "{\"capsas\":[]}");

            await new CapsaService(client).ListCapsasAsync(new CapsaListFilters());

            stub.Requests.Single().Uri!.Query.Should().BeEmpty();
        }

        [Fact]
        public async Task GetAuditEntries_EmptyStringFilters_AreSent()
        {
            var (client, stub) = Answering(HttpStatusCode.OK, "{\"auditEntries\":[]}");

            await new AuditService(client).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA", new GetAuditEntriesFilters { Action = "" });

            stub.Requests.Single().Uri!.Query.Should().Be("?action=");
        }

        #endregion
    }
}
