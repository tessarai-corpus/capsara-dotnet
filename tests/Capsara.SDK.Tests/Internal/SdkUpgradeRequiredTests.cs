using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// A server that no longer accepts this SDK version says so with HTTP 426, or with the error code
    /// SDK_UPGRADE_REQUIRED under any status. The SDK reports it as one error with the server's message,
    /// never retries it and never tries to refresh the token because of it.
    /// </summary>
    public class SdkUpgradeRequiredTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string DefaultMessage = "This Capsara SDK version is no longer supported. Upgrade to version 3.0.0 or later.";

        private sealed class RecordingRefresher : ITokenRefresher
        {
            private int _calls;

            public int Calls => Volatile.Read(ref _calls);

            public bool CanRefresh => true;

            public Task<bool> RefreshSharedAsync()
            {
                Interlocked.Increment(ref _calls);
                return Task.FromResult(false);
            }

            public Exception? GetLastRefreshError() => null;
        }

        private sealed class Setup
        {
            public Setup(HttpStatusCode status, string? body)
            {
                // A real transport always gives a response a content object, empty when there is no body
                Stub = new StubHttpHandler(_ => body == null
                    ? new HttpResponseMessage(status) { Content = new ByteArrayContent(Array.Empty<byte>()) }
                    : StubHttpHandler.Json(status, body));
                Client = HttpClientFactory.Create(
                    BaseUrl,
                    () => "token",
                    null,
                    new RetryConfig
                    {
                        MaxRetries = 3,
                        Sleeper = (delay, _) =>
                        {
                            Sleeps.Add(delay);
                            return Task.CompletedTask;
                        },
                    },
                    refresher: Refresher,
                    transport: Stub);
            }

            public StubHttpHandler Stub { get; }

            public HttpClient Client { get; }

            public RecordingRefresher Refresher { get; } = new RecordingRefresher();

            public List<TimeSpan> Sleeps { get; } = new List<TimeSpan>();

            public Task<CapsaraCapsaException> Fetch() =>
                Assert.ThrowsAsync<CapsaraCapsaException>(() => new CapsaService(Client).GetCapsaAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA"));
        }

        private static string UpgradeBody(string? message = "Upgrade to the SDK 3.0.0 please.") =>
            message == null
                ? "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\"}}"
                : "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\",\"message\":\"" + message + "\"}}";

        [Theory]
        [InlineData(HttpStatusCode.UpgradeRequired)]
        [InlineData(HttpStatusCode.Unauthorized)]
        [InlineData((HttpStatusCode)429)]
        [InlineData(HttpStatusCode.ServiceUnavailable)]
        [InlineData(HttpStatusCode.BadRequest)]
        [InlineData(HttpStatusCode.InternalServerError)]
        [InlineData(HttpStatusCode.Forbidden)]
        public async Task ABodyWithTheUpgradeCode_IsSdkUpgradeRequiredWithTheServersMessage(HttpStatusCode status)
        {
            var setup = new Setup(status, UpgradeBody());

            var ex = await setup.Fetch();

            ex.Code.Should().Be("SDK_UPGRADE_REQUIRED");
            ex.Message.Should().Be("Upgrade to the SDK 3.0.0 please.");
            ex.StatusCode.Should().Be((int)status);
        }

        [Theory]
        [InlineData(HttpStatusCode.UpgradeRequired)]
        [InlineData(HttpStatusCode.Unauthorized)]
        [InlineData((HttpStatusCode)429)]
        [InlineData(HttpStatusCode.ServiceUnavailable)]
        [InlineData(HttpStatusCode.BadRequest)]
        public async Task ABodyWithTheUpgradeCodeAndNoMessage_HasTheDefaultMessage(HttpStatusCode status)
        {
            var setup = new Setup(status, UpgradeBody(null));

            var ex = await setup.Fetch();

            ex.Code.Should().Be("SDK_UPGRADE_REQUIRED");
            ex.Message.Should().Be(DefaultMessage);
        }

        [Fact]
        public async Task Http426WithoutAnyBody_IsSdkUpgradeRequiredWithTheDefaultMessage()
        {
            var setup = new Setup(HttpStatusCode.UpgradeRequired, null);

            var ex = await setup.Fetch();

            ex.Code.Should().Be("SDK_UPGRADE_REQUIRED");
            ex.Message.Should().Be(DefaultMessage);
            ex.StatusCode.Should().Be(426);
        }

        [Fact]
        public async Task Http426WithAnotherErrorCode_IsStillSdkUpgradeRequired()
        {
            var setup = new Setup(HttpStatusCode.UpgradeRequired, "{\"error\":{\"code\":\"OTHER\",\"message\":\"nope\"}}");

            var ex = await setup.Fetch();

            ex.Code.Should().Be("SDK_UPGRADE_REQUIRED");
        }

        [Theory]
        [InlineData(HttpStatusCode.UpgradeRequired)]
        [InlineData(HttpStatusCode.Unauthorized)]
        [InlineData((HttpStatusCode)429)]
        [InlineData(HttpStatusCode.ServiceUnavailable)]
        [InlineData(HttpStatusCode.BadRequest)]
        public async Task SdkUpgradeRequired_IsNeverRetried(HttpStatusCode status)
        {
            var setup = new Setup(status, UpgradeBody());

            await setup.Fetch();

            setup.Stub.Requests.Should().HaveCount(1);
            setup.Sleeps.Should().BeEmpty();
        }

        [Fact]
        public async Task Http426WithoutABody_IsNeverRetried()
        {
            var setup = new Setup(HttpStatusCode.UpgradeRequired, null);

            await setup.Fetch();

            setup.Stub.Requests.Should().HaveCount(1);
            setup.Sleeps.Should().BeEmpty();
        }

        [Theory]
        [InlineData(HttpStatusCode.UpgradeRequired)]
        [InlineData(HttpStatusCode.Unauthorized)]
        public async Task SdkUpgradeRequired_NeverTriggersATokenRefresh(HttpStatusCode status)
        {
            var setup = new Setup(status, UpgradeBody());

            await setup.Fetch();

            setup.Refresher.Calls.Should().Be(0);
            setup.Stub.Requests.Should().HaveCount(1);
        }

        [Fact]
        public async Task AnOrdinaryUnauthorized_DoesTriggerARefresh()
        {
            // The contrast that makes the tests above mean something
            var setup = new Setup(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"Token expired\"}}");

            var ex = await setup.Fetch();

            ex.Code.Should().Be("UNAUTHORIZED");
            setup.Refresher.Calls.Should().Be(1);
        }

        [Fact]
        public async Task AnOrdinaryServiceUnavailable_IsRetriedWithRecordedDelays()
        {
            var setup = new Setup(HttpStatusCode.ServiceUnavailable, "{\"error\":{\"code\":\"UNAVAILABLE\",\"message\":\"busy\"}}");

            var ex = await setup.Fetch();

            ex.Code.Should().Be("UNAVAILABLE");
            setup.Stub.Requests.Should().HaveCount(4);
            setup.Sleeps.Should().HaveCount(3);
        }

        [Fact]
        public async Task ABodyThatIsNotJson_IsNotTakenForTheUpgradeCode()
        {
            var setup = new Setup(HttpStatusCode.BadRequest, "SDK_UPGRADE_REQUIRED");

            var ex = await setup.Fetch();

            ex.Code.Should().NotBe("SDK_UPGRADE_REQUIRED");
        }

        [Fact]
        public void IsSdkUpgradeRequired_JudgesStatusAndBody()
        {
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.UpgradeRequired, null).Should().BeTrue();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.UpgradeRequired, "garbage").Should().BeTrue();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, UpgradeBody()).Should().BeTrue();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, null).Should().BeFalse();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, "garbage").Should().BeFalse();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, "{\"error\":{\"code\":\"OTHER\"}}").Should().BeFalse();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, "{\"error\":\"SDK_UPGRADE_REQUIRED\"}").Should().BeFalse();
            CapsaraException.IsSdkUpgradeRequired(HttpStatusCode.BadRequest, "[]").Should().BeFalse();
        }

        [Fact]
        public async Task TheErrorOfEveryService_CarriesTheSameCode()
        {
            var setup = new Setup(HttpStatusCode.UpgradeRequired, UpgradeBody());

            var account = await Assert.ThrowsAsync<CapsaraAccountException>(() => new AccountService(setup.Client).GetCurrentPublicKeyAsync());

            account.Code.Should().Be("SDK_UPGRADE_REQUIRED");
            account.Message.Should().Be("Upgrade to the SDK 3.0.0 please.");
            setup.Stub.Requests.Should().HaveCount(1);
        }
    }
}
