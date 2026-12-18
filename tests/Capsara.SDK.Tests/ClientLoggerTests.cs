using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Capsara.SDK.Internal;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>The client-level logger option: the SDK's only message channel, silent when unset.</summary>
    public class ClientLoggerTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string RetryPattern = @"^\[Capsara SDK\] Retry 1/3 for 503 - waiting \d+ms$";

        private readonly string _creatorId = TestHelpers.GeneratePartyId();

        private static RetryConfig FastRetry() => new RetryConfig
        {
            Sleeper = RecordedSleeps.NoWait,
            BaseDelay = TimeSpan.FromMilliseconds(1),
            MaxDelay = TimeSpan.FromMilliseconds(1)
        };

        private static RetryConfig LoggingRetry()
        {
            var retry = FastRetry();
            retry.EnableLogging = true;
            return retry;
        }

        private StubHttpHandler FakeApi()
        {
            var login = TestHelpers.CreateMockAuthResponse(_creatorId);
            login.AccessToken = "access-1";
            login.RefreshToken = "refresh-1";
            var loginJson = TestHelpers.ToJson(login);
            var listCalls = 0;

            return new StubHttpHandler(r =>
            {
                var path = r.Path;
                if (path == "/api/auth/login")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, loginJson);
                }

                if (path == "/api/auth/refresh")
                {
                    return StubHttpHandler.Json(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}");
                }

                if (path == "/api/limits")
                {
                    return StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{}");
                }

                if (path == "/api/capsas")
                {
                    return System.Threading.Interlocked.Increment(ref listCalls) == 1
                        ? StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}")
                        : StubHttpHandler.Json(HttpStatusCode.OK, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}");
                }

                return StubHttpHandler.Unauthorized();
            });
        }

        /// <summary>Drive the three message sources: a 503 retry, a failed refresh, the limits fallback.</summary>
        private async Task ExerciseAllPathsAsync(CapsaraClientOptions options)
        {
            options.Transport = FakeApi();
            using var client = new CapsaraClient(BaseUrl, options);
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "pw" });
            await client.ListCapsasAsync();
            await client.GetLimitsAsync();
            try
            {
                await client.GetAuditEntriesAsync("capsa_AAAAAAAAAAAAAAAAAAAAAA");
            }
            catch (Capsara.SDK.Exceptions.CapsaraException)
            {
                // the refresh fails, so the call fails; only the message matters here
            }
        }

        [Fact]
        public async Task WritesNothingToStdoutOrStderr_WhenNoLoggerIsSet()
        {
            var originalOut = Console.Out;
            var originalError = Console.Error;
            var captured = new StringWriter();
            try
            {
                Console.SetOut(captured);
                Console.SetError(captured);
                var retry = FastRetry();
                retry.EnableLogging = true;
                await ExerciseAllPathsAsync(new CapsaraClientOptions { Retry = retry });
            }
            finally
            {
                Console.SetOut(originalOut);
                Console.SetError(originalError);
            }

            captured.ToString().Should().BeEmpty();
        }

        [Fact]
        public async Task RoutesEverySdkMessageThroughTheLoggerOption()
        {
            var messages = new ConcurrentQueue<string>();

            await ExerciseAllPathsAsync(new CapsaraClientOptions
            {
                Retry = LoggingRetry(),
                Logger = messages.Enqueue
            });

            messages.Should().Contain(m => Regex.IsMatch(m, RetryPattern));
            messages.Should().Contain(m => m.StartsWith("Token refresh failed: ", StringComparison.Ordinal));
            messages.Should().Contain("Could not fetch system limits, using fallback values");
        }

        [Fact]
        public async Task DoesNotEmitRetryMessages_WhenEnableLoggingIsFalse()
        {
            var messages = new ConcurrentQueue<string>();

            await ExerciseAllPathsAsync(new CapsaraClientOptions { Retry = FastRetry(), Logger = messages.Enqueue });

            messages.Should().NotContain(m => m.StartsWith("[Capsara SDK] Retry", StringComparison.Ordinal));
            messages.Should().Contain("Could not fetch system limits, using fallback values");
            messages.Should().Contain(m => m.StartsWith("Token refresh failed: ", StringComparison.Ordinal));
        }

        [Fact]
        public async Task SurvivesALoggerThatThrows()
        {
            var options = new CapsaraClientOptions
            {
                Retry = LoggingRetry(),
                Logger = _ => throw new InvalidOperationException("boom"),
                Transport = new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{}"))
            };
            using var client = new CapsaraClient(BaseUrl, options);

            var limits = await client.GetLimitsAsync();

            limits.Should().NotBeNull();
        }

        [Fact]
        public async Task RetryConfigLogger_TakesPrecedence_AndClientLoggerIsTheDefault()
        {
            var retryMessages = new ConcurrentQueue<string>();
            var clientMessages = new ConcurrentQueue<string>();
            var calls = 0;
            var transport = new StubHttpHandler(_ => System.Threading.Interlocked.Increment(ref calls) % 2 == 1
                ? StubHttpHandler.Json(HttpStatusCode.ServiceUnavailable, "{}")
                : StubHttpHandler.Json(HttpStatusCode.OK, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}"));
            var retry = FastRetry();
            retry.EnableLogging = true;
            retry.Logger = retryMessages.Enqueue;

            using (var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions { Retry = retry, Logger = clientMessages.Enqueue, Transport = transport }))
            {
                await client.ListCapsasAsync();
            }

            retryMessages.Should().ContainSingle(m => Regex.IsMatch(m, RetryPattern));
            clientMessages.Should().BeEmpty();
        }

        [Fact]
        public void SdkLogger_SwallowsSinkExceptions_AndCreateNullIsSilent()
        {
            var thrown = SdkLogger.Create(_ => throw new InvalidOperationException("boom"));
            Action act = () => thrown.Log("x");
            act.Should().NotThrow();

            Action silent = () => SdkLogger.Create(null).Log("x");
            silent.Should().NotThrow();
        }
    }
}
