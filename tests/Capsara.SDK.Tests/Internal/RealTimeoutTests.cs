using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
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
    /// <summary>
    /// Tests of the transport timeouts themselves: attempt, idle, download and API timeouts. The SDK
    /// has no clock seam for a timeout, so these use short real timeouts. They assert outcomes only,
    /// never elapsed time, and a generous guard turns a hang into a failure. Retry backoff waits are
    /// never real here: every retry configuration uses a sleeper that does not wait.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public class RealTimeoutTests
    {
        private const string BaseUrl = "https://api.test.com";

        // A short timeout under test, and the longest any one test may take before it is called hung.
        private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(150);
        private static readonly TimeSpan HangGuard = TimeSpan.FromSeconds(60);

        private static RetryConfig Retries(RecordedSleeps? sleeps = null) => new RetryConfig
        {
            MaxRetries = 3,
            BaseDelay = TimeSpan.FromMilliseconds(1),
            MaxDelay = TimeSpan.FromMilliseconds(20),
            Sleeper = (sleeps ?? new RecordedSleeps()).Sleeper
        };

        private static async Task<T> Guarded<T>(Task<T> task)
        {
            var finished = await Task.WhenAny(task, Task.Delay(HangGuard)).ConfigureAwait(false);
            if (finished != task) throw new TimeoutException("The operation under test hung.");
            return await task.ConfigureAwait(false);
        }

        private static async Task Guarded(Task task)
        {
            var finished = await Task.WhenAny(task, Task.Delay(HangGuard)).ConfigureAwait(false);
            if (finished != task) throw new TimeoutException("The operation under test hung.");
            await task.ConfigureAwait(false);
        }

        private static async Task<TException> ThrowsGuarded<TException>(Func<Task> act)
            where TException : Exception
        {
            try
            {
                await Guarded(act()).ConfigureAwait(false);
            }
            catch (TException ex)
            {
                return ex;
            }

            throw new Xunit.Sdk.XunitException($"Expected {typeof(TException).Name} but nothing was thrown.");
        }

        #region Attempt timeout (retry handler)

        private static RetryHandler FastRetry(HttpMessageHandler inner, TimeSpan? attemptTimeout = null, RecordedSleeps? sleeps = null, Action<string>? logger = null) =>
            new RetryHandler(inner, new RetryConfig
            {
                MaxRetries = 3,
                BaseDelay = TimeSpan.FromMilliseconds(1),
                MaxDelay = TimeSpan.FromMilliseconds(20),
                Sleeper = (sleeps ?? new RecordedSleeps()).Sleeper,
                EnableLogging = logger != null,
                Logger = logger
            }, attemptTimeout);

        [Fact]
        public async Task SendAsync_GetAttemptTimesOutEveryTime_ThrowsAfterThreeRetries()
        {
            var hanging = new HangingHttpHandler(int.MaxValue);
            var sleeps = new RecordedSleeps();
            var client = new HttpClient(FastRetry(hanging, Short, sleeps));

            var ex = await ThrowsGuarded<TaskCanceledException>(() => client.GetAsync("https://api.test.com/test"));

#if NET6_0_OR_GREATER
            ex.InnerException.Should().BeOfType<TimeoutException>();
#else
            ex.Should().NotBeNull();
#endif
            hanging.Attempts.Should().Be(4);
            sleeps.Delays.Should().HaveCount(3);
        }

        [Fact]
        public async Task SendAsync_AttemptTimeout_LogsTimeout()
        {
            var messages = new List<string>();
            var hanging = new HangingHttpHandler(1);

            await Guarded(new HttpClient(FastRetry(hanging, Short, logger: messages.Add)).GetAsync("https://api.test.com/test"));

            messages.Should().ContainSingle().Which.Should().MatchRegex(@"^\[Capsara SDK\] Retry 1/3 for timeout - waiting \d+ms$");
        }

        [Fact]
        public async Task SendAsync_PostAttemptTimesOut_IsNotRetried()
        {
            var hanging = new HangingHttpHandler(1);
            var client = new HttpClient(FastRetry(hanging, Short));
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas") { Content = new StringContent("{}") };

            await ThrowsGuarded<TaskCanceledException>(() => client.SendAsync(request));

            hanging.Attempts.Should().Be(1);
        }

        [Fact]
        public async Task SendAsync_TokenRefreshAttemptTimesOut_IsRetried()
        {
            var hanging = new HangingHttpHandler(1);
            var client = new HttpClient(FastRetry(hanging, Short));
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/auth/refresh") { Content = new StringContent("{}") };
            RequestOptions.MarkResendable(request);

            var response = await Guarded(client.SendAsync(request));

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            hanging.Attempts.Should().Be(2);
        }

        [Fact]
        public async Task SendAsync_PerRequestAttemptTimeoutShorterThanTheHandlers_Applies()
        {
            var hanging = new HangingHttpHandler(1);
            var client = new HttpClient(FastRetry(hanging, TimeSpan.FromMinutes(5)));
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas") { Content = new StringContent("{}") };
            RequestOptions.SetAttemptTimeout(request, Short);

            await ThrowsGuarded<TaskCanceledException>(() => client.SendAsync(request));

            hanging.Attempts.Should().Be(1);
        }

        [Fact]
        public async Task SendAsync_PerRequestAttemptTimeoutLongerThanTheHandlers_LetsASlowAnswerThrough()
        {
            // The handler's own timeout is far shorter than the answer takes; the request's longer one wins
            var slow = new StubHttpHandler(async _ =>
            {
                await Task.Delay(TimeSpan.FromMilliseconds(400)).ConfigureAwait(false);
                return new HttpResponseMessage(HttpStatusCode.OK);
            });
            var client = new HttpClient(FastRetry(slow, TimeSpan.FromMilliseconds(50)));
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas") { Content = new StringContent("{}") };
            RequestOptions.SetAttemptTimeout(request, HangGuard);

            using var response = await Guarded(client.SendAsync(request));

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            slow.Requests.Should().HaveCount(1);
        }

        [Fact]
        public async Task Create_GetAttemptTimesOut_IsRetried()
        {
            var stub = new HangingHttpHandler(1);
            var client = HttpClientFactory.Create(
                BaseUrl,
                timeoutConfig: new HttpTimeoutConfig { ApiTimeout = Short },
                retryConfig: Retries(),
                transport: stub);
            using (client)
            {
                using var response = await Guarded(client.GetAsync("/api/limits"));

                response.IsSuccessStatusCode.Should().BeTrue();
                stub.Attempts.Should().Be(2);
            }
        }

        [Fact]
        public async Task Create_PostAttemptTimesOut_IsNotRetried()
        {
            var stub = new HangingHttpHandler(1);
            var client = HttpClientFactory.Create(
                BaseUrl,
                timeoutConfig: new HttpTimeoutConfig { ApiTimeout = Short },
                retryConfig: Retries(),
                transport: stub);
            using (client)
            {
                await ThrowsGuarded<TaskCanceledException>(() => client.PostAsync("/api/capsas", new StringContent("{}")));

                stub.Attempts.Should().Be(1);
            }
        }

        #endregion

        #region Idle timeout (uploads)

        // Each write waits a little, well inside the window; the whole upload takes longer than the window.
        private static readonly TimeSpan IdleWindow = TimeSpan.FromMilliseconds(1500);
        private const int Chunks = 8;

        private static byte[] Body(int chunks) => new byte[ActivityContent.ChunkSize * chunks];

        private static HttpRequestMessage UploadRequest(byte[] body, Action<HttpRequestMessage> timeout)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, "https://api.test.com/api/capsas") { Content = new ActivityContent(new[] { body }) };
            timeout(request);
            return request;
        }

        [Fact]
        public async Task SteadyUploadLongerThanWindow_Succeeds()
        {
            var transport = new SlowReadingHandler(TimeSpan.FromMilliseconds(300), hangAfterRead: false);
            using var client = new HttpClient(new RetryHandler(transport, new RetryConfig { MaxRetries = 0 }));

            using var response = await Guarded(client.SendAsync(UploadRequest(Body(Chunks), r => RequestOptions.SetIdleTimeout(r, IdleWindow))));

            response.StatusCode.Should().Be(HttpStatusCode.OK);
            transport.BytesRead.Should().Be(ActivityContent.ChunkSize * Chunks);
        }

        [Fact]
        public async Task SameUploadWithTotalTimeout_TimesOut()
        {
            var transport = new SlowReadingHandler(TimeSpan.FromMilliseconds(300), hangAfterRead: false);
            using var client = new HttpClient(new RetryHandler(transport, new RetryConfig { MaxRetries = 0 }));

            await ThrowsGuarded<TaskCanceledException>(() => client.SendAsync(UploadRequest(Body(Chunks), r => RequestOptions.SetAttemptTimeout(r, IdleWindow))));
        }

        [Fact]
        public async Task StalledAfterUpload_TimesOutAfterWindow()
        {
            var transport = new SlowReadingHandler(TimeSpan.Zero, hangAfterRead: true);
            using var client = new HttpClient(new RetryHandler(transport, new RetryConfig { MaxRetries = 0 }));

            await ThrowsGuarded<TaskCanceledException>(() => client.SendAsync(UploadRequest(Body(2), r => RequestOptions.SetIdleTimeout(r, IdleWindow))));
        }

        private sealed class SlowReadingHandler : HttpMessageHandler
        {
            private readonly TimeSpan _delayPerWrite;
            private readonly bool _hangAfterRead;

            public SlowReadingHandler(TimeSpan delayPerWrite, bool hangAfterRead)
            {
                _delayPerWrite = delayPerWrite;
                _hangAfterRead = hangAfterRead;
            }

            public long BytesRead { get; private set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var sink = new SlowStream(_delayPerWrite, cancellationToken);
                await request.Content!.CopyToAsync(sink).ConfigureAwait(false);
                BytesRead = sink.Length;
                if (_hangAfterRead)
                {
                    await TimeTestHelpers.UntilCancelledAsync(cancellationToken).ConfigureAwait(false);
                }

                return new HttpResponseMessage(HttpStatusCode.OK);
            }
        }

        private sealed class SlowStream : MemoryStream
        {
            private readonly TimeSpan _delay;
            private readonly CancellationToken _token;

            public SlowStream(TimeSpan delay, CancellationToken token)
            {
                _delay = delay;
                _token = token;
            }

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                if (_delay > TimeSpan.Zero)
                {
                    await Task.Delay(_delay, _token).ConfigureAwait(false);
                }

                await base.WriteAsync(buffer, offset, count, cancellationToken).ConfigureAwait(false);
            }
        }

        #endregion

        #region Download timeout

        [Fact]
        public async Task DownloadEncryptedFileAsync_BlobGetTimesOut_RetriesThenSucceeds()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            var api = new StubHttpHandler(_ => StubHttpHandler.Json(
                HttpStatusCode.OK,
                JsonSerializer.Serialize(new { fileId, downloadUrl = "https://storage.test.com/blob?sig=1", expiresAt = "x" })));
            using var apiClient = new HttpClient(api) { BaseAddress = new Uri(BaseUrl) };
            var hanging = new HangingHttpHandler(1);
            var timeouts = new HttpTimeoutConfig { DownloadTimeout = Short };
            using var blob = HttpClientFactory.CreateForBlob(timeouts, hanging, Retries());

            var data = await Guarded(new DownloadService(apiClient, blob).DownloadEncryptedFileAsync(capsaId, fileId));

            Encoding.UTF8.GetString(data).Should().Be("{}");
            hanging.Attempts.Should().Be(2);
        }

        #endregion

        #region Upload timeout

        private const string UploaderId = "party_creator";
        private const string UploadRecipientId = "party_recipient";

        // Answers the party-key lookup at once and every capsa POST through the given behaviour
        private sealed class UploadTransport : HttpMessageHandler
        {
            private readonly Func<CancellationToken, Task> _onPost;

            public UploadTransport(Func<CancellationToken, Task> onPost)
            {
                _onPost = onPost;
            }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (request.RequestUri!.AbsolutePath == "/api/party/keys")
                {
                    var parties = JsonSerializer.Serialize(new
                    {
                        parties = new[]
                        {
                            new { id = UploaderId, publicKeyBundle = TestKeys.Primary.PublicKeyBundle, fingerprint = TestKeys.Primary.Fingerprint },
                            new { id = UploadRecipientId, publicKeyBundle = TestKeys.Secondary.PublicKeyBundle, fingerprint = TestKeys.Secondary.Fingerprint }
                        }
                    });
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(parties, Encoding.UTF8, "application/json") };
                }

                await _onPost(cancellationToken).ConfigureAwait(false);
                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent(
                        "{\"success\":true,\"successful\":1,\"failed\":0,\"created\":[{\"index\":0,\"packageId\":\"capsa_0\"}],\"errors\":[]}",
                        Encoding.UTF8,
                        "application/json")
                };
            }
        }

        private static CapsaBuilder UploadBuilder()
        {
            var builder = new CapsaBuilder(UploaderId, TestKeys.Primary.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient(UploadRecipientId);
            builder.AddFile(new FileInput { Filename = "f.txt", Data = Encoding.UTF8.GetBytes("content") });
            return builder;
        }

        [Fact]
        public async Task SlowUpload_UsesUploadTimeoutNotApiTimeout()
        {
            // The answer arrives well after the API timeout, which must not apply to an upload
            var transport = new UploadTransport(token => Task.Delay(Short + Short + Short + Short, token));
            using var http = HttpClientFactory.Create(
                BaseUrl,
                timeoutConfig: new HttpTimeoutConfig { ApiTimeout = Short },
                retryConfig: new RetryConfig { MaxRetries = 0 },
                transport: transport);
            var service = new UploadService(http, new KeyService(http), uploadTimeout: HangGuard);

            var result = await Guarded(service.SendCapsasAsync(new[] { UploadBuilder() }, UploaderId));

            result.Created.Should().ContainSingle();
            result.Errors.Should().BeNull();
        }

        [Fact]
        public async Task UploadExceedsUploadTimeout_ReportsUploadTimeout()
        {
            var transport = new UploadTransport(token => TimeTestHelpers.UntilCancelledAsync(token));
            using var http = HttpClientFactory.Create(
                BaseUrl,
                timeoutConfig: new HttpTimeoutConfig { ApiTimeout = HangGuard },
                retryConfig: new RetryConfig { MaxRetries = 0 },
                transport: transport);
            var service = new UploadService(http, new KeyService(http), uploadTimeout: Short);

            var result = await Guarded(service.SendCapsasAsync(new[] { UploadBuilder() }, UploaderId));

            result.Errors.Should().ContainSingle().Which.Code.Should().Be("UPLOAD_TIMEOUT");
        }

        #endregion

        #region API timeout mapped by each service

        private static HttpClient TimingOutClient() =>
            HttpClientFactory.Create(
                BaseUrl,
                null,
                new HttpTimeoutConfig { ApiTimeout = Short },
                new RetryConfig { MaxRetries = 0 },
                transport: new HangingHttpHandler(int.MaxValue));

        private static void AssertNetworkError(CapsaraException ex)
        {
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("originalError").GetString().Should().NotBeNullOrEmpty();
        }

        [Fact]
        public async Task GetCapsa_Timeout_ThrowsCapsaNetworkError()
        {
            var ex = await ThrowsGuarded<CapsaraCapsaException>(() => new CapsaService(TimingOutClient()).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));

            AssertNetworkError(ex);
            ex.InnerException.Should().BeAssignableTo<OperationCanceledException>();
        }

        [Fact]
        public async Task ListCapsas_Timeout_ThrowsCapsaNetworkError()
        {
            AssertNetworkError(await ThrowsGuarded<CapsaraCapsaException>(() => new CapsaService(TimingOutClient()).ListCapsasAsync()));
        }

        [Fact]
        public async Task DeleteCapsa_Timeout_ThrowsCapsaNetworkError()
        {
            AssertNetworkError(await ThrowsGuarded<CapsaraCapsaException>(() => new CapsaService(TimingOutClient()).DeleteCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA")));
        }

        [Fact]
        public async Task GetAuditEntries_Timeout_ThrowsAuditNetworkError()
        {
            AssertNetworkError(await ThrowsGuarded<CapsaraAuditException>(() => new AuditService(TimingOutClient()).GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA")));
        }

        [Fact]
        public async Task CreateAuditEntry_Timeout_ThrowsAuditNetworkError()
        {
            var entry = new CreateAuditEntryRequest(AuditActions.Processed);

            AssertNetworkError(await ThrowsGuarded<CapsaraAuditException>(() => new AuditService(TimingOutClient()).CreateAuditEntryAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA", entry)));
        }

        [Fact]
        public async Task AccountCalls_Timeout_ThrowAccountNetworkError()
        {
            var service = new AccountService(TimingOutClient());

            AssertNetworkError(await ThrowsGuarded<CapsaraAccountException>(() => service.GetCurrentPublicKeyAsync()));
            AssertNetworkError(await ThrowsGuarded<CapsaraAccountException>(() => service.AddPublicKeyAsync(TestKeys.Primary.PublicKeyBundle, "fp")));
            AssertNetworkError(await ThrowsGuarded<CapsaraAccountException>(() => service.GetKeyHistoryAsync()));
        }

        [Fact]
        public async Task PartyKeys_Timeout_ThrowsNetworkError()
        {
            AssertNetworkError(await ThrowsGuarded<CapsaraException>(() => new KeyService(TimingOutClient()).FetchPartyKeysAsync(new[] { "p1" })));
        }

        [Fact]
        public async Task DownloadUrl_Timeout_ThrowsCapsaNetworkError()
        {
            var service = new DownloadService(TimingOutClient(), new HttpClient());

            AssertNetworkError(await ThrowsGuarded<CapsaraCapsaException>(() => service.GetFileDownloadUrlAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA", "file_1.enc")));
        }

        #endregion
    }
}
