using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>Failures inside the runtime or a library reach the customer as the SDK's own errors, never raw.</summary>
    public class RawExceptionTests
    {
        private const string CapsaId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
        private const string FileId = "file_a.enc";

        private static CapsaraClient ClientAnswering(Func<HttpResponseMessage> answer) =>
            new CapsaraClient("https://api.example.test", new CapsaraClientOptions
            {
                AccessToken = "token",
                Retry = new RetryConfig { MaxRetries = 0 },
                Transport = new StubHttpHandler(_ => answer()),
            });

        private static HttpResponseMessage Body(HttpStatusCode status, string json, string charset)
        {
            var content = new ByteArrayContent(Encoding.UTF8.GetBytes(json));
            content.Headers.ContentType = MediaTypeHeaderValue.Parse("application/json; charset=" + charset);
            return new HttpResponseMessage(status) { Content = content };
        }

        [Fact]
        public async Task AnAnswerInACharsetTheRuntimeDoesNotKnow_IsReadAsUtf8()
        {
            using var client = ClientAnswering(() => Body(HttpStatusCode.NotFound,
                "{\"error\":{\"code\":\"ENVELOPE_NOT_FOUND\",\"message\":\"Capsa not found\"}}", "x-no-such-charset"));

            var refusal = await Assert.ThrowsAnyAsync<CapsaraException>(() => client.GetAuditEntriesAsync(CapsaId));

            refusal.Code.Should().Be("ENVELOPE_NOT_FOUND");
        }

        [Fact]
        public async Task AnErrorCodeWithAnUnpairedSurrogate_IsNoCode()
        {
            using var client = ClientAnswering(() => StubHttpHandler.Json(HttpStatusCode.BadRequest,
                "{\"error\":{\"code\":\"\\ud800\",\"message\":\"m\"}}"));

            var refusal = await Assert.ThrowsAnyAsync<CapsaraException>(() => client.GetAuditEntriesAsync(CapsaId));

            refusal.Code.Should().Be("HTTP_400");
        }

        [Fact]
        public async Task ARetryAfterPastTheLargestNumber_FailsAtOnce()
        {
            var answer = StubHttpHandler.Json((HttpStatusCode)429,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"slow down\"}}");
            answer.Headers.TryAddWithoutValidation("Retry-After", new string('9', 400));
            using var client = new CapsaraClient("https://api.example.test", new CapsaraClientOptions
            {
                AccessToken = "token",
                Retry = new RetryConfig { MaxRetries = 2 },
                Transport = new StubHttpHandler(_ => answer),
            });

            var refusal = await Assert.ThrowsAnyAsync<CapsaraException>(() => client.GetAuditEntriesAsync(CapsaId));

            refusal.Code.Should().Be("RATE_LIMIT_EXCEEDED");
        }

        [Fact]
        public async Task ADownloadUrlWithAnUnpairedSurrogate_IsInvalidResponse()
        {
            using var api = new HttpClient(new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.OK,
                "{\"downloadUrl\":\"https://blob.example.test/a\\ud800\",\"expiresAt\":\"2026-12-12T00:00:00.000Z\"}")))
            {
                BaseAddress = new Uri("https://api.example.test/"),
            };
            var service = new DownloadService(api, new HttpClient());

            var refusal = await Assert.ThrowsAnyAsync<CapsaraException>(() => service.GetFileDownloadUrlAsync(CapsaId, FileId));

            refusal.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public void AStructuredJsonElementWithAnUnpairedSurrogate_IsRefusedAsSuch()
        {
            using var document = JsonDocument.Parse("{\"a\":\"\\ud800\"}");
            using var builder = new CapsaBuilder("party_creator", TestKeys.Generate().PrivateKeyBundle, null);

            Action field = () => builder.WithStructured("k", document.RootElement.Clone());

            field.Should().Throw<CapsaraException>()
                .Which.Message.Should().Be("The structured data is not well-formed Unicode: it holds an unpaired surrogate.");
        }

        [Fact]
        public void APathTheRuntimeCannotRead_GivesItsFileNameAndIsNotRefusedAtTheCall()
        {
            var input = FileInput.FromPath("dir/a\"b<c>.txt");

            input.Filename.Should().Be("a\"b<c>.txt");
        }

        [Fact]
        public void AnEndlessRetryDelay_IsAWaitTheRuntimeTakes()
        {
            var config = new RetryConfig { MaxRetries = 3, BaseDelay = TimeSpan.FromDays(10000), MaxDelay = TimeSpan.MaxValue };

            RetryHandler.Backoff(40, config).Should().Be(TimeSpan.MaxValue);
            RetryHandler.DelayFor(1e300, 0, config).Should().Be(TimeSpan.MaxValue);
        }

        [Fact]
        public void AnIdleLimitBeyondWhatATimerTakes_IsWatched()
        {
            using var attempt = new System.Threading.CancellationTokenSource();
            using var watch = new IdleWatch(attempt, TimeSpan.MaxValue);

            watch.Touch();
        }
    }
}
