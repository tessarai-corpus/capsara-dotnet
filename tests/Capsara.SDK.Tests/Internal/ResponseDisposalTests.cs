using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>Every API answer is disposed once it has been read.</summary>
    public class ResponseDisposalTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string CapsaId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
        private const string Refusal = "{\"error\":{\"code\":\"ENVELOPE_NOT_FOUND\",\"message\":\"Not found\"}}";

        [Fact]
        public async Task GetCapsaRaw_DisposesARefusedAnswer()
        {
            var answer = new TrackedResponse(HttpStatusCode.NotFound, Refusal);

            using (var client = await LoggedInAsync(answer))
            {
                Func<Task> open = () => client.GetCapsaRawAsync(CapsaId);

                (await open.Should().ThrowAsync<CapsaraCapsaException>()).Which.Code.Should().Be("ENVELOPE_NOT_FOUND");
                answer.Disposed.Should().BeTrue();
            }
        }

        [Fact]
        public async Task GetCapsaRaw_DisposesAnAnswerItCannotRead()
        {
            var answer = new TrackedResponse(HttpStatusCode.OK, "not json");

            using (var client = await LoggedInAsync(answer))
            {
                Func<Task> open = () => client.GetCapsaRawAsync(CapsaId);

                (await open.Should().ThrowAsync<CapsaraException>()).Which.Code.Should().Be("INVALID_RESPONSE");
                answer.Disposed.Should().BeTrue();
            }
        }

        [Fact]
        public Task ListCapsas_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new CapsaService(http).ListCapsasAsync(null));

        [Fact]
        public Task DeleteCapsa_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new CapsaService(http).DeleteCapsaAsync(CapsaId));

        [Fact]
        public Task GetAuditEntries_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new AuditService(http).GetAuditEntriesAsync(CapsaId));

        [Fact]
        public Task CreateAuditEntry_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new AuditService(http).CreateAuditEntryAsync(
                CapsaId,
                new CreateAuditEntryRequest { Action = AuditActions.Log, Details = new Dictionary<string, object> { ["note"] = "n" } }));

        [Fact]
        public Task GetFileDownloadUrl_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new DownloadService(http, new HttpClient()).GetFileDownloadUrlAsync(CapsaId, "file_AAAAAAAAAAAAAAAA.enc"));

        [Fact]
        public Task FetchPartyKeys_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new KeyService(http).FetchPartyKeysAsync(new[] { "party_a" }));

        [Fact]
        public Task GetLimits_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new LimitsService(http).GetLimitsAsync());

        [Fact]
        public Task Login_DisposesTheAnswer() =>
            AssertDisposedAsync(http => new AuthService(http).LoginAsync(new AuthCredentials("party_me", "password")));

        [Fact]
        public async Task Refresh_DisposesTheAnswer()
        {
            var answer = new TrackedResponse(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"INVALID_TOKEN\",\"message\":\"No\"}}");
            var handler = new StubHttpHandler(r => r.Path == "/api/auth/login" ? LoginAnswer() : answer);
            using (var http = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl + "/") })
            {
                var auth = new AuthService(http);
                await auth.LoginAsync(new AuthCredentials("party_me", "password"));

                await auth.RefreshAsync();

                answer.Disposed.Should().BeTrue();
            }
        }

        /// <summary>Calls a service against a refused answer, then checks the answer was disposed.</summary>
        private static async Task AssertDisposedAsync(Func<HttpClient, Task> call)
        {
            var answer = new TrackedResponse(HttpStatusCode.NotFound, Refusal);
            using (var http = new HttpClient(new StubHttpHandler(_ => answer)) { BaseAddress = new Uri(BaseUrl + "/") })
            {
                try
                {
                    await call(http);
                }
                catch (CapsaraException)
                {
                    // The refusal itself is not what is checked here
                }

                answer.Disposed.Should().BeTrue();
            }
        }

        private static HttpResponseMessage LoginAnswer() =>
            StubHttpHandler.Json(HttpStatusCode.OK, TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse("party_me")));

        private static async Task<CapsaraClient> LoggedInAsync(HttpResponseMessage answer)
        {
            var handler = new StubHttpHandler(r => r.Path == "/api/auth/login" ? LoginAnswer() : answer);
            var options = new CapsaraClientOptions { Transport = handler, Retry = new RetryConfig { MaxRetries = 0 } };
            var client = new CapsaraClient(BaseUrl, options);
            await client.LoginAsync(new AuthCredentials("party_me", "password"));
            return client;
        }

        /// <summary>An answer that records whether it was disposed.</summary>
        private sealed class TrackedResponse : HttpResponseMessage
        {
            public TrackedResponse(HttpStatusCode status, string text)
                : base(status)
            {
                Content = new StringContent(text, Encoding.UTF8, "application/json");
            }

            public bool Disposed { get; private set; }

            protected override void Dispose(bool disposing)
            {
                Disposed = true;
                base.Dispose(disposing);
            }
        }
    }
}
