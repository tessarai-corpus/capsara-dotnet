using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// Timeouts, retry values and party IDs no request could use are refused before any request, and the
    /// connect timeout option reaches the connection pool.
    /// </summary>
    public class ClientInputChecksTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string CapsaId = "capsa_xxxxxxxxxxxxxxxxxxxxxx";

        private static void AssertRefused(CapsaraClientOptions options, string reason, string message)
        {
            var ex = Assert.Throws<CapsaraException>(() => new CapsaraClient(BaseUrl, options));

            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(message);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
        }

        public static IEnumerable<object[]> BadTimeouts()
        {
            yield return new object[] { new HttpTimeoutConfig { ConnectTimeout = TimeSpan.Zero }, "The connect timeout must be above zero." };
            yield return new object[] { new HttpTimeoutConfig { ConnectTimeout = Timeout.InfiniteTimeSpan }, "The connect timeout must be above zero." };
            yield return new object[] { new HttpTimeoutConfig { ApiTimeout = TimeSpan.Zero }, "The API timeout must be above zero." };
            yield return new object[] { new HttpTimeoutConfig { ApiTimeout = TimeSpan.FromSeconds(-1) }, "The API timeout must be above zero." };
            yield return new object[] { new HttpTimeoutConfig { DownloadTimeout = TimeSpan.FromTicks(-1) }, "The download timeout must be above zero." };
            yield return new object[] { new HttpTimeoutConfig { UploadTimeout = TimeSpan.Zero }, "The upload timeout must be above zero." };
            yield return new object[]
            {
                new HttpTimeoutConfig
                {
                    ConnectTimeout = TimeSpan.Zero,
                    ApiTimeout = TimeSpan.Zero,
                    DownloadTimeout = TimeSpan.Zero,
                    UploadTimeout = TimeSpan.Zero
                },
                "The connect timeout must be above zero."
            };
        }

        [Theory]
        [MemberData(nameof(BadTimeouts))]
        public void Constructor_RefusesATimeoutThatIsNotAboveZero(HttpTimeoutConfig timeout, string message)
        {
            AssertRefused(new CapsaraClientOptions { Timeout = timeout }, "INVALID_TIMEOUT", message);
        }

        public static IEnumerable<object[]> BadRetries()
        {
            yield return new object[] { new RetryConfig { MaxRetries = -1 }, "INVALID_RETRY_COUNT", "The retry count must not be negative." };
            yield return new object[] { new RetryConfig { BaseDelay = TimeSpan.Zero }, "INVALID_RETRY_DELAY", "The base retry delay must be above zero." };
            yield return new object[] { new RetryConfig { BaseDelay = TimeSpan.FromMilliseconds(-1) }, "INVALID_RETRY_DELAY", "The base retry delay must be above zero." };
            yield return new object[] { new RetryConfig { MaxDelay = TimeSpan.Zero }, "INVALID_RETRY_DELAY", "The maximum retry delay must be above zero." };
            yield return new object[]
            {
                new RetryConfig { BaseDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(1) },
                "RETRY_DELAY_RANGE",
                "The maximum retry delay must not be below the base retry delay."
            };
            yield return new object[]
            {
                new RetryConfig { BaseDelay = TimeSpan.FromSeconds(31) },
                "RETRY_DELAY_RANGE",
                "The maximum retry delay must not be below the base retry delay."
            };
        }

        [Theory]
        [MemberData(nameof(BadRetries))]
        public void Constructor_RefusesRetryValuesOutOfRange(RetryConfig retry, string reason, string message)
        {
            AssertRefused(new CapsaraClientOptions { Retry = retry }, reason, message);
        }

        [Fact]
        public void Constructor_AcceptsNoRetriesAndAMaximumDelayEqualToTheBaseDelay()
        {
            var options = new CapsaraClientOptions
            {
                Retry = new RetryConfig { MaxRetries = 0, BaseDelay = TimeSpan.FromMilliseconds(500), MaxDelay = TimeSpan.FromMilliseconds(500) },
                Timeout = new HttpTimeoutConfig
                {
                    ConnectTimeout = TimeSpan.FromTicks(1),
                    ApiTimeout = TimeSpan.FromTicks(1),
                    DownloadTimeout = TimeSpan.FromTicks(1),
                    UploadTimeout = TimeSpan.FromTicks(1)
                }
            };

            using var client = new CapsaraClient(BaseUrl, options);

            client.BaseUrl.Should().Be(BaseUrl);
        }

        [Fact]
        public void SharedHandler_IsOnePoolForEachConnectTimeout()
        {
            var seven = HttpClientFactory.SharedHandlerFor(TimeSpan.FromSeconds(7));
            var eleven = HttpClientFactory.SharedHandlerFor(TimeSpan.FromSeconds(11));

            HttpClientFactory.SharedHandlerFor(TimeSpan.FromSeconds(7)).Should().BeSameAs(seven);
            eleven.Should().NotBeSameAs(seven);
            HttpClientFactory.SharedHandlerFor(HttpTimeoutConfig.Default.ConnectTimeout)
                .Should().BeSameAs(HttpClientFactory.SharedHandlerFor(TimeSpan.FromSeconds(30)));
#if NET6_0_OR_GREATER
            ((SocketsHttpHandler)seven).ConnectTimeout.Should().Be(TimeSpan.FromSeconds(7));
            ((SocketsHttpHandler)eleven).ConnectTimeout.Should().Be(TimeSpan.FromSeconds(11));
#endif
        }

        /// <summary>Counts the requests that reach the transport, and fails each one.</summary>
        private sealed class CountingTransport : HttpMessageHandler
        {
            public int Requests;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref Requests);
                throw new HttpRequestException("no request is expected");
            }
        }

        private const string EmptyMessage = "Party ID cannot be empty.";
        private const string CharactersMessage = "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";

        public static IEnumerable<object[]> BadPartyIds()
        {
            yield return new object[] { string.Empty, EmptyMessage };
            yield return new object[] { " ", EmptyMessage };
            yield return new object[] { " " + (char)9, EmptyMessage };
            yield return new object[] { new string(new[] { (char)13, (char)10 }), EmptyMessage };
            yield return new object[] { new string((char)0xA0, 1), EmptyMessage };
            yield return new object[] { new string((char)0x3000, 2), EmptyMessage };
            yield return new object[] { new string('x', 101), "Party ID (101 chars) exceeds server limit of 100 chars." };
            yield return new object[] { new string('x', 250), "Party ID (250 chars) exceeds server limit of 100 chars." };
            yield return new object[] { " party_1 ", CharactersMessage };
            yield return new object[] { "party 1", CharactersMessage };
            yield return new object[] { "party.1", CharactersMessage };
            yield return new object[] { "party@1", CharactersMessage };
            yield return new object[] { "part" + (char)0xE9 + "_1", CharactersMessage };
        }

        private static async Task AssertPartyIdRefusedAsync(Func<Task> call, string message)
        {
            var ex = (await call.Should().ThrowAsync<CapsaraException>()).Which;
            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(message);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("INVALID_PARTY_ID");
        }

        [Theory]
        [MemberData(nameof(BadPartyIds))]
        public async Task BadPartyId_IsRefusedBeforeAnyRequest(string partyId, string message)
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            await AssertPartyIdRefusedAsync(() => client.LoginAsync(new AuthCredentials { PartyId = partyId, Password = "password" }), message);
            await AssertPartyIdRefusedAsync(() => client.ListCapsasAsync(new CapsaListFilters { CreatedBy = partyId }), message);
            await AssertPartyIdRefusedAsync(() => client.GetAuditEntriesAsync(CapsaId, new GetAuditEntriesFilters { Party = partyId }), message);

            transport.Requests.Should().Be(0);
        }

        [Fact]
        public async Task LoginWithoutAPartyId_IsRefusedAsEmpty()
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            await AssertPartyIdRefusedAsync(() => client.LoginAsync(new AuthCredentials { PartyId = null!, Password = "password" }), EmptyMessage);

            transport.Requests.Should().Be(0);
        }

        [Fact]
        public async Task PartyIdOf100Characters_IsNotRefusedAtTheFilters()
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            var list = await Record.ExceptionAsync(() => client.ListCapsasAsync(new CapsaListFilters { CreatedBy = new string('x', 100) }));
            var audit = await Record.ExceptionAsync(() => client.GetAuditEntriesAsync(CapsaId, new GetAuditEntriesFilters { Party = "Party_1-a" }));

            list.Should().NotBeNull();
            list!.Message.Should().NotBe(EmptyMessage);
            audit.Should().NotBeNull();
            transport.Requests.Should().BeGreaterThan(0);
        }

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        public async Task LoginWithAnEmptyPassword_IsRefusedBeforeAnyRequest(string? password)
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            var ex = (await ((Func<Task>)(() => client.LoginAsync(new AuthCredentials { PartyId = "party_1", Password = password! })))
                .Should().ThrowAsync<CapsaraException>()).Which;

            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be("Password cannot be empty.");
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("EMPTY_PASSWORD");
            transport.Requests.Should().Be(0);
        }

        [Fact]
        public async Task LoginWithAPasswordOfOnlySpaces_IsSent()
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            var ex = await Record.ExceptionAsync(() => client.LoginAsync(new AuthCredentials { PartyId = "party_1", Password = "   " }));

            ex.Should().NotBeNull();
            ex!.Message.Should().NotBe("Password cannot be empty.");
            transport.Requests.Should().Be(1);
        }

        [Fact]
        public async Task PartyIdIsCheckedBeforeThePassword()
        {
            var transport = new CountingTransport();
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });

            await AssertPartyIdRefusedAsync(() => client.LoginAsync(new AuthCredentials { PartyId = "party 1", Password = string.Empty }), CharactersMessage);

            transport.Requests.Should().Be(0);
        }
    }
}
