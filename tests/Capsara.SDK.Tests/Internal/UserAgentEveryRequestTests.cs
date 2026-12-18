using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>One User-Agent format and X-SDK-Version on every API request, pinned to the shared parity vectors.</summary>
    [Collection("SharedKeys")]
    public class UserAgentEveryRequestTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string BlobHost = "blob.test.com";

        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;
        private readonly string _creatorId;
        private readonly string _recipientId;

        public UserAgentEveryRequestTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
            _creatorId = TestHelpers.GeneratePartyId();
            _recipientId = TestHelpers.GeneratePartyId();
        }

        private static JsonElement UserAgentVectors()
        {
            using var vectors = ParityVectors.Load();
            return vectors.RootElement.GetProperty("userAgent").Clone();
        }

        private static Regex Pattern() => new(UserAgentVectors().GetProperty("pattern").GetString()!);

        private static string CustomSuffix() => UserAgentVectors().GetProperty("customSuffix").GetString()!;

        /// <summary>Every rejected suffix from the fixture.</summary>
        public static IEnumerable<object[]> RejectedSuffixes()
        {
            foreach (var suffix in UserAgentVectors().GetProperty("rejectedSuffixes").EnumerateArray())
            {
                yield return new object[] { suffix.GetString()! };
            }
        }

        /// <summary>Every accepted suffix from the fixture.</summary>
        public static IEnumerable<object[]> AcceptedSuffixes()
        {
            foreach (var suffix in UserAgentVectors().GetProperty("acceptedSuffixes").EnumerateArray())
            {
                yield return new object[] { suffix.GetString()! };
            }
        }

        [Fact]
        public void DefaultUserAgent_MatchesTheSharedPattern()
        {
            var userAgent = SdkVersion.BuildUserAgent();

            userAgent.Should().MatchRegex(Pattern().ToString());
            userAgent.Should().StartWith($"Capsara-SDK-dotnet/{SdkVersion.Version} (");
            userAgent.Should().MatchRegex("; (Windows|Linux|macOS|unknown)\\)$");
        }

        [Fact]
        public void CustomSuffix_IsAppendedAfterOneSpace()
        {
            var suffix = CustomSuffix();

            var userAgent = SdkVersion.BuildUserAgent(suffix);

            userAgent.Should().Be($"{SdkVersion.BuildUserAgent()} {suffix}");
            userAgent.Should().MatchRegex(Pattern().ToString());
        }

        [Theory]
        [MemberData(nameof(RejectedSuffixes))]
        public void UnsendableSuffix_IsRefusedAtConstruction(string suffix)
        {
            var message = UserAgentVectors().GetProperty("rejectedMessage").GetString();
            message.Should().Be(SdkVersion.InvalidUserAgentMessage);
            Action act = () => new CapsaraClient(BaseUrl, new CapsaraClientOptions { UserAgent = suffix }).Dispose();

            var thrown = act.Should().Throw<CapsaraException>().Which;
            thrown.Code.Should().Be("VALIDATION_ERROR");
            thrown.StatusCode.Should().Be(0);
            thrown.Message.Should().Be(message);
        }

        [Theory]
        [MemberData(nameof(AcceptedSuffixes))]
        public void PrintableAsciiSuffix_IsAcceptedAtConstruction(string suffix)
        {
            Action act = () => new CapsaraClient(BaseUrl, new CapsaraClientOptions { UserAgent = suffix }).Dispose();

            act.Should().NotThrow();
            SdkVersion.BuildUserAgent(suffix).Should().MatchRegex(Pattern().ToString());
        }

        [Fact]
        public async Task EveryApiRequest_CarriesTheVersionHeaderAndTheDefaultUserAgent()
        {
            var server = await Server.CreateAsync(this);

            var expected = await server.DriveEveryRequestAsync(userAgent: null);

            AssertEveryApiRequest(server, expected, SdkVersion.BuildUserAgent());
        }

        [Fact]
        public async Task EveryApiRequest_CarriesTheCustomSuffix()
        {
            var suffix = CustomSuffix();
            var server = await Server.CreateAsync(this);

            var expected = await server.DriveEveryRequestAsync(suffix);

            AssertEveryApiRequest(server, expected, $"{SdkVersion.BuildUserAgent()} {suffix}");
        }

        private static void AssertEveryApiRequest(Server server, IReadOnlyList<string> expected, string userAgent)
        {
            var pattern = Pattern();
            var apiRequests = server.Transport.Requests.Where(r => r.Uri!.Host != BlobHost).ToList();

            apiRequests.Select(r => $"{r.Method} {r.Path}").Should().Contain(expected);
            foreach (var request in apiRequests)
            {
                var where = $"{request.Method} {request.Path}";
                request.SdkVersion.Should().Be(SdkVersion.Version, where);
                request.UserAgent.Should().Be(userAgent, where);
                pattern.IsMatch(request.UserAgent!).Should().BeTrue(where);
            }
        }

        /// <summary>A stubbed API serving one real capsa, so the download URL call runs through the client.</summary>
        private sealed class Server
        {
            private readonly UserAgentEveryRequestTests _owner;
            private string _capsaId = string.Empty;
            private string _fileId = string.Empty;

            private Server(UserAgentEveryRequestTests owner)
            {
                _owner = owner;
            }

            public StubHttpHandler Transport { get; private set; } = null!;

            public static async Task<Server> CreateAsync(UserAgentEveryRequestTests owner)
            {
                var server = new Server(owner);

                var builder = new CapsaBuilder(owner._creatorId, owner._creatorKey.PrivateKeyBundle);
                builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
                builder.AddRecipient(owner._recipientId);
                builder.AddTextFile("report.txt", "Quarterly claims report");
                var creatorKey = TestHelpers.CreateMockPartyKey(owner._creatorId, owner._creatorKey);
                var recipientKey = TestHelpers.CreateMockPartyKey(owner._recipientId, owner._recipientKey);
                var built = await builder.BuildAsync(new[] { creatorKey, recipientKey });

                var capsa = TestHelpers.ToServerCapsa(built, owner._creatorId, owner._creatorKey, owner._creatorId);
                server._capsaId = capsa.Id;
                server._fileId = built.Files[0].Metadata.FileId;
                var capsaJson = TestHelpers.ToJson(capsa);
                var keysJson = TestHelpers.ToJson(new { parties = new[] { creatorKey, recipientKey } });
                var downloadJson = TestHelpers.ToJson(new
                {
                    fileId = server._fileId,
                    downloadUrl = $"https://{BlobHost}/container/file.bin?sig=abc",
                    expiresAt = DateTimeOffset.UtcNow.AddHours(1).ToString("o")
                });
                var loginJson = TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse(owner._creatorId));
                var encryptedFile = built.Files[0].Data;

                server.Transport = new StubHttpHandler(r =>
                {
                    if (r.Uri!.Host == BlobHost)
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(encryptedFile) };
                    }

                    switch (r.Path)
                    {
                        case "/api/auth/login":
                            return StubHttpHandler.Json(HttpStatusCode.OK, loginJson);
                        case "/api/auth/logout":
                            return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
                        case "/api/capsas" when r.Method == HttpMethod.Get:
                            return StubHttpHandler.Json(HttpStatusCode.OK, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}");
                        case "/api/capsas" when r.Method == HttpMethod.Post:
                            return StubHttpHandler.Json(HttpStatusCode.Created,
                                "{\"batchId\":\"batch_1\",\"successful\":1,\"failed\":0,\"created\":[{\"packageId\":\"capsa_x\",\"index\":0,\"createdAt\":\"2026-01-01T00:00:00Z\"}]}");
                        case "/api/limits":
                            return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
                        case "/api/account/key":
                            return StubHttpHandler.Json(HttpStatusCode.OK, "{\"publicKey\":null}");
                        case "/api/party/keys":
                            return StubHttpHandler.Json(HttpStatusCode.OK, keysJson);
                    }

                    if (r.Path == $"/api/capsas/{server._capsaId}")
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, capsaJson);
                    }

                    if (r.Path == $"/api/capsas/{server._capsaId}/audit")
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, "{\"auditEntries\":[],\"pagination\":{\"page\":1}}");
                    }

                    if (r.Path.EndsWith("/download", StringComparison.Ordinal))
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, downloadJson);
                    }

                    return StubHttpHandler.Json(HttpStatusCode.NotFound, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"" + r.Path + "\"}}");
                });

                return server;
            }

            /// <summary>
            /// Every request kind the SDK makes to the Capsara API; blob storage is not an API request.
            /// Dispose adds the logout, which is listed too.
            /// </summary>
            public async Task<IReadOnlyList<string>> DriveEveryRequestAsync(string? userAgent)
            {
                using (var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions
                {
                    Transport = Transport,
                    UserAgent = userAgent,
                    Retry = new RetryConfig { MaxRetries = 0 }
                }))
                {
                    await client.LoginAsync(new AuthCredentials { PartyId = _owner._creatorId, Password = "secret" });
                    await client.GetCapsaRawAsync(_capsaId);
                    await client.ListCapsasAsync();
                    await client.GetAuditEntriesAsync(_capsaId);
                    await client.GetLimitsAsync();
                    await client.GetCurrentPublicKeyAsync();

                    client.SetPrivateKey(_owner._creatorKey.PrivateKeyBundle);
                    var builder = await client.CreateCapsaBuilderAsync();
                    builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
                    builder.AddRecipient(_owner._recipientId);
                    builder.AddTextFile("a.txt", "hello");
                    builder.WithSubject("s");
                    await client.SendCapsasAsync(new[] { builder });

                    var file = await client.DownloadFileAsync(_capsaId, _fileId);
                    Encoding.UTF8.GetString(file.Data).Should().Be("Quarterly claims report");
                }

                return new[]
                {
                    "POST /api/auth/login",
                    $"GET /api/capsas/{_capsaId}",
                    "GET /api/capsas",
                    $"GET /api/capsas/{_capsaId}/audit",
                    "GET /api/limits",
                    "GET /api/account/key",
                    "POST /api/party/keys",
                    "POST /api/capsas",
                    $"GET /api/capsas/{_capsaId}/files/{_fileId}/download",
                    "POST /api/auth/logout",
                };
            }
        }
    }
}
