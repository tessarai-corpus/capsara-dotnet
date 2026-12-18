using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Send results: builder-position mapping, per-capsa codes, 201/207/422 handling,
    /// and failure isolation between request groups.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public class UploadServiceSendTests : IDisposable
    {
        private const string CreatorId = "party_creator";
        private const string RecipientId = "party_recipient";

        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;
        private readonly MockHttpMessageHandler _mockHttp = new();
        private readonly HttpClient _httpClient;
        private int _postCount;

        public UploadServiceSendTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);

            var parties = JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = CreatorId, publicKeyBundle = _creatorKey.PublicKeyBundle, fingerprint = _creatorKey.Fingerprint },
                    new { id = RecipientId, publicKeyBundle = _recipientKey.PublicKeyBundle, fingerprint = _recipientKey.Fingerprint }
                }
            });
            _mockHttp.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", parties);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

#if NET
        [Fact]
        public async Task Send_AllocatesNoCopyOfTheEncryptedFilesForTheBody()
        {
            const int files = 4;
            const int size = 8 * 1024 * 1024;
            var random = new Random(7);
            var builders = Enumerable.Range(0, files).Select(i =>
            {
                var data = new byte[size];
                random.NextBytes(data);
                var builder = NewBuilder();
                builder.AddFile(new FileInput { Filename = $"big{i}.bin", Data = data });
                return builder;
            }).ToArray();
            RespondToPosts(Json(201, "{\"success\":true,\"successful\":0,\"failed\":0,\"created\":[],\"errors\":[]}"));
            var service = CreateService();

            var before = GC.GetTotalAllocatedBytes(true);
            await service.SendCapsasAsync(builders, CreatorId);
            var allocated = GC.GetTotalAllocatedBytes(true) - before;

            _postCount.Should().Be(1);
            // A send allocates about 1.9 times the file total, the ciphertext once included; a body that
            // copied the files, or base64 text of each ciphertext, adds several times more
            allocated.Should().BeLessThan(3L * files * size);
        }
#endif

        [Fact]
        public async Task ConflictCodes_ArePerCapsaAndNotRetried()
        {
            RespondToPosts(Json(207, "{\"success\":true,\"successful\":0,\"failed\":2,\"created\":[]," +
                "\"errors\":[{\"index\":0,\"packageId\":\"capsa_a\",\"code\":\"ENVELOPE_ALREADY_EXISTS\",\"message\":\"Exists\"}," +
                "{\"index\":1,\"packageId\":\"capsa_b\",\"code\":\"ENVELOPE_CREATION_IN_PROGRESS\",\"message\":\"In progress\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "ENVELOPE_ALREADY_EXISTS"), (1, "ENVELOPE_CREATION_IN_PROGRESS"));
            _postCount.Should().Be(1);
        }

        [Fact]
        public async Task AllCreated201_MapsIndexesToBuilders()
        {
            RespondToPosts(Json(201, "{\"success\":true,\"batchId\":\"b1\",\"successful\":2,\"failed\":0,\"created\":[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":\"2026-11-08T10:00:00.000Z\"},{\"index\":1,\"packageId\":\"capsa_b\",\"createdAt\":\"2026-11-08T10:00:01.000Z\"}],\"errors\":[]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Successful.Should().Be(2);
            result.Failed.Should().Be(0);
            result.Created.Select(c => (c.Index, c.PackageId)).Should().Equal((0, "capsa_a"), (1, "capsa_b"));
            result.Created[0].CreatedAt.Should().Be("2026-11-08T10:00:00.000Z");
            result.Errors.Should().BeNull();
        }

        [Fact]
        public async Task Partial207_FailedFirstCapsa_KeepsBothIndexesAndCode()
        {
            RespondToPosts(Json(207, "{\"success\":true,\"successful\":1,\"failed\":1," +
                "\"created\":[{\"index\":1,\"packageId\":\"capsa_b\"}]," +
                "\"errors\":[{\"index\":0,\"packageId\":\"capsa_a\",\"code\":\"KEYCHAIN_PRINCIPAL_REQUIRED\",\"message\":\"Exactly one principal\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Created.Should().ContainSingle().Which.Index.Should().Be(1);
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(0);
            error.PackageId.Should().Be("capsa_a");
            error.Code.Should().Be("KEYCHAIN_PRINCIPAL_REQUIRED");
            error.Error.Should().Be("Exactly one principal");
        }

        [Fact]
        public async Task AllFailed422_ReturnsPerCapsaErrorsWithoutThrowing()
        {
            RespondToPosts(Json(422, "{\"success\":false,\"successful\":0,\"failed\":2,\"created\":[]," +
                "\"errors\":[{\"index\":0,\"code\":\"SIGNATURE_INVALID\",\"message\":\"Bad signature\"},{\"index\":1,\"code\":\"FILE_HASH_MISMATCH\",\"message\":\"Hash mismatch\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Successful.Should().Be(0);
            result.Failed.Should().Be(2);
            result.Created.Should().BeEmpty();
            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "SIGNATURE_INVALID"), (1, "FILE_HASH_MISMATCH"));
        }

        [Fact]
        public async Task StandardErrorBody422_ReportsEveryCapsaWithServerCode()
        {
            RespondToPosts(Json(422, "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid\"}}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Failed.Should().Be(2);
            result.Errors!.Should().OnlyContain(e => e.Code == "VALIDATION_ERROR");
            result.Errors!.Select(e => e.Index).Should().Equal(0, 1);
        }

        [Fact]
        public async Task BatchLevel400_ReportsEveryCapsaWithServerCode()
        {
            RespondToPosts(Json(400, "{\"error\":{\"code\":\"INVALID_KEYCHAIN\",\"message\":\"Keychain invalid\",\"details\":{\"problems\":[]}}}"));

            var result = await CreateService().SendCapsasAsync(Builders(3), CreatorId);

            result.Failed.Should().Be(3);
            result.Errors!.Should().OnlyContain(e => e.Code == "INVALID_KEYCHAIN" && e.Error == "Keychain invalid");
        }

        [Fact]
        public async Task SeveralChunks_IndexesAreOffsetByChunk()
        {
            RespondToPosts(
                Json(201, Created(("capsa_0", 0))),
                Json(201, Created(("capsa_1", 0))),
                Json(201, Created(("capsa_2", 0))));

            var result = await CreateService(maxBatchSize: 1).SendCapsasAsync(Builders(3), CreatorId);

            result.Created.Select(c => (c.Index, c.PackageId)).Should().Equal((0, "capsa_0"), (1, "capsa_1"), (2, "capsa_2"));
            _postCount.Should().Be(3);
        }

        [Fact]
        public async Task SplitGroups_FailedMiddleGroupDoesNotMarkOthers()
        {
            // A 1-byte request limit sends every capsa in its own request
            RespondToPosts(
                Json(201, Created(("capsa_0", 0))),
                Json(500, "{\"error\":{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"An unexpected error occurred\"}}"),
                Json(201, Created(("capsa_2", 0))));

            var result = await CreateService(maxRequestSize: 1).SendCapsasAsync(Builders(3), CreatorId);

            result.Created.Select(c => c.Index).Should().Equal(0, 2);
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(1);
            error.Code.Should().Be("INTERNAL_SERVER_ERROR");
            (result.Successful + result.Failed).Should().Be(3);
        }

        [Fact]
        public async Task KeyFetchFails_EveryCapsaReportedWithCode()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/party/keys")
                .Respond(HttpStatusCode.ServiceUnavailable, "application/json", "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"Down\"}}");
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);
            var service = new UploadService(http, new KeyService(http));

            var result = await service.SendCapsasAsync(Builders(2), CreatorId);

            result.Failed.Should().Be(2);
            result.Errors!.Should().OnlyContain(e => e.Code == "SERVICE_UNAVAILABLE");
        }

        [Fact]
        public async Task StalePartyGraph409_RebuildsOnceAndSucceeds()
        {
            var bodies = new List<byte[]>();
            RespondToPosts(
                Json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Outdated\"}}"),
                Json(201, Created(("capsa_0", 0))));
            _captureBodies = bodies;

            var builder = NewBuilder();
            var content = Encoding.UTF8.GetBytes(new string('s', 4000));
            builder.AddFile(new MemoryStream(content), "stream.txt");

            var result = await CreateService().SendCapsasAsync(new[] { builder }, CreatorId);

            result.Created.Should().ContainSingle().Which.Index.Should().Be(0);
            _postCount.Should().Be(2);

            // The rebuild re-read the stream from its start: same encrypted size both times
            bodies.Should().HaveCount(2);
            bodies[1].Length.Should().Be(bodies[0].Length);
        }

        [Fact]
        public async Task Cancelled_ThrowsInsteadOfReportingFailure()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            using var cts = new CancellationTokenSource();
            cts.Cancel();

            Func<Task> act = () => CreateService().SendCapsasAsync(Builders(1), CreatorId, cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }

        [Fact]
        public async Task BuilderStream_BuildTwice_DecryptsToSamePlaintext()
        {
            var content = Encoding.UTF8.GetBytes("stream content that must survive a rebuild");
            var stream = new MemoryStream(content);
            var builder = NewBuilder();
            builder.AddFile(stream, "s.txt");
            var keys = new[]
            {
                TestHelpers.CreateMockPartyKey(CreatorId, _creatorKey),
                TestHelpers.CreateMockPartyKey(RecipientId, _recipientKey)
            };

            var first = await builder.BuildAsync(keys);
            var second = await builder.BuildAsync(keys);

            DecryptFirstFile(first).Should().Equal(content);
            DecryptFirstFile(second).Should().Equal(content);
        }

        [Fact]
        public void BuilderStream_PartiallyRead_UsesBytesFromAddFilePosition()
        {
            var stream = new MemoryStream(new byte[100]);
            stream.Position = 40;
            var limits = SystemLimits.Default;
            limits.MaxFileSize = 60;

            // 60 bytes remain, which fits the limit
            var builder = new CapsaBuilder(CreatorId, _creatorKey.PrivateKeyBundle, limits);
            builder.AddFile(stream, "p.bin");

            builder.GetFileCount().Should().Be(1);
        }

        [Fact]
        public async Task ErrorWithoutCodeOrMessage_IsAMalformedMember()
        {
            RespondToPosts(Json(422, "{\"success\":false,\"successful\":0,\"failed\":1,\"created\":[],\"errors\":[{\"index\":0}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("INVALID_RESPONSE");
            error.Error.Should().Be("Send response has a malformed member: errors.0.code");
        }

        [Theory]
        [InlineData("[5]", "[]", "created.0")]
        [InlineData("[{\"packageId\":\"capsa_a\"}]", "[]", "created.0.index")]
        [InlineData("[{\"index\":null,\"packageId\":\"capsa_a\"}]", "[]", "created.0.index")]
        [InlineData("[{\"index\":\"0\",\"packageId\":\"capsa_a\"}]", "[]", "created.0.index")]
        [InlineData("[{\"index\":-1,\"packageId\":\"capsa_a\"}]", "[]", "created.0.index")]
        [InlineData("[{\"index\":0.5,\"packageId\":\"capsa_a\"}]", "[]", "created.0.index")]
        [InlineData("[{\"index\":0}]", "[]", "created.0.packageId")]
        [InlineData("[{\"index\":0,\"packageId\":\"\"}]", "[]", "created.0.packageId")]
        [InlineData("[{\"index\":0,\"packageId\":7}]", "[]", "created.0.packageId")]
        [InlineData("[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":7}]", "[]", "created.0.createdAt")]
        [InlineData("[{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":1}]", "[{\"index\":0,\"code\":5,\"message\":\"m\"}]", "created.1.packageId")]
        [InlineData("[{\"packageId\":\"\"}]", "[]", "created.0.index")]
        [InlineData("\"none\"", "[]", "created")]
        [InlineData("[]", "{}", "errors")]
        [InlineData("[]", "[[]]", "errors.0")]
        [InlineData("[]", "[{\"code\":\"C\",\"message\":\"m\"}]", "errors.0.index")]
        [InlineData("[]", "[{\"index\":0,\"packageId\":7,\"code\":\"C\",\"message\":\"m\"}]", "errors.0.packageId")]
        [InlineData("[]", "[{\"index\":0,\"code\":\"\",\"message\":\"m\"}]", "errors.0.code")]
        [InlineData("[]", "[{\"index\":0,\"code\":5,\"message\":\"m\"}]", "errors.0.code")]
        [InlineData("[]", "[{\"index\":0,\"code\":\"C\"}]", "errors.0.message")]
        [InlineData("[]", "[{\"index\":0,\"code\":\"C\",\"message\":null}]", "errors.0.message")]
        [InlineData("[{\"index\":0,\"packageId\":null}]", "null", "created.0.packageId")]
        public async Task ItemBreakingTheShapeTable_FailsEveryCapsaOfTheRequestWithItsPath(string created, string errors, string path)
        {
            RespondToPosts(Json(207, "{\"success\":true,\"created\":" + created + ",\"errors\":" + errors + "}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Created.Should().BeEmpty();
            result.Errors!.Select(e => e.Index).Should().Equal(0, 1);
            result.Errors.Should().OnlyContain(e =>
                e.Code == "INVALID_RESPONSE" && e.Error == "Send response has a malformed member: " + path && e.PackageId.StartsWith("capsa_"));
        }

        [Fact]
        public async Task ItemsInTheShapeTable_AreReadAndOtherMembersIgnored()
        {
            RespondToPosts(Json(207, "{\"success\":\"yes\",\"successful\":\"one\",\"batchId\":7," +
                "\"created\":[{\"index\":1.0,\"packageId\":\"capsa_b\",\"extra\":{\"x\":[1]}}]," +
                "\"errors\":[{\"index\":0,\"packageId\":null,\"code\":\"FILE_HASH_MISMATCH\",\"message\":\"\",\"more\":null}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            var created = result.Created.Should().ContainSingle().Subject;
            created.Index.Should().Be(1);
            created.PackageId.Should().Be("capsa_b");
            created.CreatedAt.Should().BeEmpty();
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(0);
            error.PackageId.Should().BeEmpty();
            error.Code.Should().Be("FILE_HASH_MISMATCH");
            error.Error.Should().BeEmpty();
        }

        [Fact]
        public async Task NullBuilder_IsMissingArgument_BeforeAnyRequest()
        {
            var limitReads = 0;
            var service = new UploadService(_httpClient, new KeyService(_httpClient), 150, _ =>
            {
                limitReads++;
                return Task.FromResult(SystemLimits.Default);
            });
            RespondToPosts(Json(201, Created(("capsa_0", 0))));

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => service.SendCapsasAsync(new[] { NewBuilder(), null! }, CreatorId));

            AssertMissingBuilders(ex);
            limitReads.Should().Be(0);
            _postCount.Should().Be(0);
        }

        [Fact]
        public async Task NullBuilder_IsMissingArgument_FromTheClientBeforeLogin()
        {
            using var client = new CapsaraClient("https://api.test.com");

            var ex = await Assert.ThrowsAsync<Capsara.SDK.Exceptions.CapsaraException>(
                () => client.SendCapsasAsync(new CapsaBuilder[] { null! }));

            AssertMissingBuilders(ex);
        }

        private static void AssertMissingBuilders(Capsara.SDK.Exceptions.CapsaraException ex)
        {
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be("Missing required argument: builders");
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("MISSING_ARGUMENT");
            ex.Details!.Value.GetProperty("argument").GetString().Should().Be("builders");
        }

        [Fact]
        public async Task UnexpectedException_IsUploadFailedWithoutUrlsOrTokens()
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Throw(new InvalidOperationException(
                "Failed for https://api.test.com/api/capsas?sig=SECRET with BEARER eyJ.abc.def and bearer\tother"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Should().HaveCount(2).And.OnlyContain(e =>
                e.Code == "UPLOAD_FAILED" && e.Error == "Failed for [url] with Bearer [redacted] and Bearer [redacted]");
        }

        /// <summary>The IDs of the cases of the unexpectedFailure group.</summary>
        public static IEnumerable<object[]> UnexpectedFailures()
        {
            using var vectors = ParityVectors.Load();
            return vectors.RootElement.GetProperty("unexpectedFailure").GetProperty("cases").EnumerateArray()
                .Select(vector => new object[] { vector.GetProperty("id").GetString()! }).ToList();
        }

        [Theory]
        [MemberData(nameof(UnexpectedFailures))]
        public async Task UnexpectedException_IsReportedAsTheSharedVectorsSay(string id)
        {
            using var vectors = ParityVectors.Load();
            var group = vectors.RootElement.GetProperty("unexpectedFailure");
            var vector = group.GetProperty("cases").EnumerateArray().Single(v => v.GetProperty("id").GetString() == id);
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Throw(
                new InvalidOperationException(vector.GetProperty("text").GetString()));

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            var failure = result.Errors!.Should().ContainSingle().Subject;
            failure.Code.Should().Be(group.GetProperty("code").GetString());
            failure.Error.Should().Be(vector.GetProperty("message").GetString());
            failure.Details.Should().BeNull();
        }

        [Theory]
        [InlineData("plain text", "plain text")]
        [InlineData("see ftp://host/a?b=c, then", "see [url] then")]
        [InlineData("a http://x b HTTPS://y/z", "a [url] b [url]")]
        [InlineData("token Bearer abc.def", "token Bearer [redacted]")]
        [InlineData("x-y+z.1://anything", "[url]")]
        public void WithoutSecrets_ReplacesUrlsThenBearerTokens(string message, string expected)
        {
            UploadService.WithoutSecrets(message).Should().Be(expected);
        }

        [Fact]
        public async Task RebuiltRequestFails_RebuildFailuresKeepTheirCodes_AndTheRebuiltCapsasCarryTheirNewIds()
        {
            // A file added by path is read again at a rebuild: deleting it during the first POST fails that rebuild
            var path = Path.GetTempFileName();
            File.WriteAllText(path, "file content");
            var builders = Builders(3);
            builders[1].AddFile(path, "s.txt");
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(
                () =>
                {
                    File.Delete(path);
                    return Json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Outdated\"}}")();
                },
                Json(500, "{\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"Boom\"}}"));

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            _postCount.Should().Be(2);
            result.Created.Should().BeEmpty();
            result.Failed.Should().Be(3);
            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "INTERNAL_ERROR"), (1, "BUILD_FAILED"), (2, "INTERNAL_ERROR"));
            result.Errors![1].PackageId.Should().BeEmpty();
            var first = PackageIds(bodies[0]);
            var second = PackageIds(bodies[1]);
            second.Should().HaveCount(2);
            new[] { result.Errors[0].PackageId, result.Errors[2].PackageId }.Should().Equal(second);
            second.Should().NotIntersectWith(first);
        }

        [Fact]
        public async Task RebuiltRequestBreaksOff_OnlyTheRebuiltCapsasGetTheNetworkError()
        {
            var path = Path.GetTempFileName();
            File.WriteAllText(path, "file content");
            var builders = Builders(2);
            builders[0].AddFile(path, "s.txt");
            RespondToPosts(
                () =>
                {
                    File.Delete(path);
                    return Json(409, "{\"error\":{\"code\":\"KEYCHAIN_DELEGATES_MISMATCH\",\"message\":\"Changed\"}}")();
                },
                () => throw new HttpRequestException("Connection reset"));

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "BUILD_FAILED"), (1, "NETWORK_ERROR"));
        }

        [Fact]
        public async Task RebuiltGroupThatGrewPastTheLimit_IsSplitBeforeItIsSent()
        {
            // A file added by path is read again at a rebuild: growing the files during the first POST makes the
            // rebuilt capsas too large to share one request
            var paths = new[] { Path.GetTempFileName(), Path.GetTempFileName() };
            var builders = paths.Select(path =>
            {
                File.WriteAllText(path, "small");
                var builder = NewBuilder();
                builder.AddFile(path, "grows.bin");
                return builder;
            }).ToArray();
            var perCapsaJson = await JsonBytesOfOneAsync("x");
            RespondToPosts(
                () =>
                {
                    var noise = new byte[5000];
                    new Random(7).NextBytes(noise);
                    foreach (var path in paths)
                    {
                        File.WriteAllBytes(path, noise);
                    }

                    return Json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Outdated\"}}")();
                },
                Json(201, Created(("capsa_x", 0))));

            var result = await CreateService(maxRequestSize: 2 * perCapsaJson + 6000).SendCapsasAsync(builders, CreatorId);

            _postCount.Should().Be(3);
            result.Successful.Should().Be(2);
            result.Errors.Should().BeNull();
        }

        [Theory]
        [InlineData(426, "SDK_UPGRADE_REQUIRED", "Upgrade the SDK")]
        [InlineData(403, "ACCOUNT_INACTIVE", "Account is inactive")]
        [InlineData(401, "UNAUTHORIZED", "Token expired")]
        public async Task RefusalThatWouldRepeat_StopsTheSend(int status, string code, string message)
        {
            RespondToPosts(Json(status, "{\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}}"));

            var result = await CreateService(maxBatchSize: 1).SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(1);
            result.Failed.Should().Be(3);
            result.Errors!.Should().OnlyContain(e => e.Code == code && e.Error == message);
            result.Errors![1].PackageId.Should().BeEmpty("a capsa of a later batch is never built");
        }

        [Fact]
        public async Task RefusalThatWillNotRepeat_LetsTheOtherBatchesGo()
        {
            RespondToPosts(Json(500, "{\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"Boom\"}}"));

            var result = await CreateService(maxBatchSize: 1).SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(3);
            result.Errors!.Should().HaveCount(3).And.OnlyContain(e => e.Code == "INTERNAL_ERROR");
        }

        [Fact]
        public async Task WholeRequestFailure_CarriesTheServersDetailsWaitAndRequestId()
        {
            RespondToPosts(Json(413, "{\"error\":{\"code\":\"FIELD_TOO_LARGE\",\"message\":\"Too large\"," +
                "\"details\":{\"reason\":\"CAPSA_JSON_TOO_LARGE\"},\"retryAfter\":7,\"requestId\":\"req_1\"}}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Should().HaveCount(2).And.OnlyContain(e =>
                e.Code == "FIELD_TOO_LARGE"
                && e.Details!.Value.GetRawText() == "{\"reason\":\"CAPSA_JSON_TOO_LARGE\"}"
                && e.RetryAfter == 7
                && e.RequestId == "req_1");
        }

        [Fact]
        public async Task WholeRequestFailure_WaitIsTheHeaderFirst()
        {
            RespondToPosts(() =>
            {
                var response = Json(413, "{\"error\":{\"code\":\"REQUEST_TOO_LARGE\",\"message\":\"Too large\",\"retryAfter\":60}}")();
                response.Headers.TryAddWithoutValidation("Retry-After", "2");
                return response;
            });

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            result.Errors.Should().ContainSingle().Which.RetryAfter.Should().Be(2);
        }

        [Fact]
        public async Task SdkFailure_CarriesTheSdksOwnDetails()
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Throw(new HttpRequestException("Connection reset"));

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("NETWORK_ERROR");
            error.Details!.Value.GetProperty("originalError").GetString().Should().Be("Connection reset");
            error.RetryAfter.Should().BeNull();
            error.RequestId.Should().BeNull();
        }

        [Fact]
        public async Task PerCapsaFailure_CarriesWhatTheItemCarriesAndNothingElse()
        {
            RespondToPosts(Json(422, "{\"success\":false,\"created\":[],\"errors\":[" +
                "{\"index\":0,\"code\":\"A\",\"message\":\"a\",\"details\":{\"k\":1},\"retryAfter\":3,\"requestId\":\"req_2\"}," +
                "{\"index\":1,\"code\":\"B\",\"message\":\"b\",\"details\":\"not an object\",\"retryAfter\":\"3\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors![0].Details!.Value.GetRawText().Should().Be("{\"k\":1}");
            result.Errors[0].RetryAfter.Should().Be(3);
            result.Errors[0].RequestId.Should().Be("req_2");
            result.Errors[1].Details.Should().BeNull();
            result.Errors[1].RetryAfter.Should().BeNull();
            result.Errors[1].RequestId.Should().BeNull();
        }

        private static string[] PackageIds(byte[] body) =>
            System.Text.RegularExpressions.Regex.Matches(Encoding.UTF8.GetString(body), "\"packageId\":\"(capsa_[^\"]+)\"")
                .Cast<System.Text.RegularExpressions.Match>()
                .Select(m => m.Groups[1].Value)
                .Distinct()
                .ToArray();

        [Fact]
        public async Task BuilderFailsToBuild_OnlyThatCapsaFailsWithItsOwnCode()
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(Json(201, Created(("capsa_0", 0), ("capsa_2", 1))));
            var builders = Builders(3);
            builders[1] = BuilderWithoutExpiration(1);

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Select(c => (c.Index, c.PackageId)).Should().Equal((0, "capsa_0"), (2, "capsa_2"));
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(1);
            error.Code.Should().Be("VALIDATION_ERROR");
            error.Error.Should().Contain("Expiration is required");
            result.Successful.Should().Be(2);
            result.Failed.Should().Be(1);
            CountParts(bodies.Single(), "capsa_").Should().Be(2);
        }

        [Fact]
        public async Task EveryBuilderFailsToBuild_SendsNothing()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builders = Builders(2);
            builders[0] = BuilderWithoutExpiration(0);
            builders[1] = BuilderWithoutExpiration(1);

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "VALIDATION_ERROR"), (1, "VALIDATION_ERROR"));
            result.Created.Should().BeEmpty();
            _postCount.Should().Be(0);
        }

        [Fact]
        public async Task TransportFailure_ReportsNetworkError()
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Throw(new HttpRequestException("Connection reset"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Should().HaveCount(2).And.OnlyContain(e => e.Code == "NETWORK_ERROR");
        }

        [Fact]
        public async Task RequestTimesOut_ReportsUploadTimeout()
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Throw(new TaskCanceledException("The request timed out"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Should().HaveCount(2).And.OnlyContain(e => e.Code == "UPLOAD_TIMEOUT");
        }

        [Fact]
        public async Task UnparseableSuccessBody_ReportsInvalidResponseWithBuiltPackageId()
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(Json(201, "not json"));

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            var error = result.Errors.Should().ContainSingle().Subject;
            error.Code.Should().Be("INVALID_RESPONSE");
            error.PackageId.Should().StartWith("capsa_");
            Encoding.UTF8.GetString(bodies.Single()).Should().Contain(error.PackageId);
            result.Created.Should().BeEmpty();
        }

        [Theory]
        [InlineData("{\"index\":2,\"packageId\":\"capsa_x\"}")]
        [InlineData("{\"index\":4294967296,\"packageId\":\"capsa_x\"}")]
        [InlineData("{\"index\":0,\"packageId\":\"capsa_x\"}")]
        public async Task InvalidIndex_FailsEveryCapsaOfTheRequest(string secondCreated)
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(Json(201, "{\"success\":true,\"successful\":2,\"failed\":0,\"created\":[" +
                "{\"index\":0,\"packageId\":\"capsa_a\"}," + secondCreated + "],\"errors\":[]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Created.Should().BeEmpty();
            result.Successful.Should().Be(0);
            result.Failed.Should().Be(2);
            result.Errors!.Select(e => e.Index).Should().Equal(0, 1);
            result.Errors.Should().OnlyContain(e =>
                e.Code == "INVALID_RESPONSE" &&
                e.Error == "Send response has a missing, duplicate or out-of-range capsa index");
            var sent = Encoding.UTF8.GetString(bodies.Single());
            result.Errors.Should().OnlyContain(e => e.PackageId.StartsWith("capsa_") && sent.Contains(e.PackageId));
        }

        [Fact]
        public async Task IndexDuplicatedAcrossCreatedAndErrors_IsInvalidResponse()
        {
            RespondToPosts(Json(207, "{\"success\":true,\"successful\":1,\"failed\":1," +
                "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]," +
                "\"errors\":[{\"index\":0,\"code\":\"FILE_HASH_MISMATCH\",\"message\":\"Hash mismatch\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Created.Should().BeEmpty();
            result.Errors!.Should().HaveCount(2).And.OnlyContain(e => e.Code == "INVALID_RESPONSE");
        }

        [Fact]
        public async Task MissingIndex_IsNotMatchedByPackageId()
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(request =>
            {
                var packageId = System.Text.RegularExpressions.Regex.Match(
                    Encoding.UTF8.GetString(bodies.Last()), "capsa_[^\"]+").Value;
                return Json(201, $"{{\"success\":true,\"successful\":1,\"failed\":0,\"created\":[{{\"packageId\":\"{packageId}\"}}],\"errors\":[]}}")();
            });

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            result.Created.Should().BeEmpty();
            result.Errors.Should().ContainSingle().Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task CapsaLeftOutOfResponse_FailsAloneAndKeepsTheRest()
        {
            RespondToPosts(Json(207, "{\"success\":true,\"successful\":1,\"failed\":1," +
                "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]," +
                "\"errors\":[{\"index\":2,\"code\":\"FILE_HASH_MISMATCH\",\"message\":\"Hash mismatch\"}]}"));

            var result = await CreateService().SendCapsasAsync(Builders(3), CreatorId);

            result.Created.Should().ContainSingle().Which.Index.Should().Be(0);
            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((1, "INVALID_RESPONSE"), (2, "FILE_HASH_MISMATCH"));
            result.Errors![0].Error.Should().Be("Send response did not report this capsa");
            result.Errors[0].PackageId.Should().StartWith("capsa_");
        }

        [Fact]
        public async Task AllFailed422WithEmptyLists_ReportsEveryCapsaAsInvalidResponse()
        {
            RespondToPosts(Json(422, "{\"success\":false,\"successful\":0,\"failed\":0,\"created\":[],\"errors\":[]}"));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Errors!.Should().HaveCount(2).And.OnlyContain(e =>
                e.Code == "INVALID_RESPONSE" && e.Error == "Send response did not report this capsa");
        }

        [Fact]
        public async Task BuilderFailsDuringRebuild_IsDroppedAndTheRestSent()
        {
            // A file added by path is read again at a rebuild: deleting it during the first POST fails that rebuild
            var path = Path.GetTempFileName();
            File.WriteAllText(path, "file content");
            var builders = Builders(2);
            builders[0].AddFile(path, "s.txt");
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(
                () =>
                {
                    File.Delete(path);
                    return Json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Outdated\"}}")();
                },
                Json(201, Created(("capsa_1", 0))));

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Select(c => (c.Index, c.PackageId)).Should().Equal((1, "capsa_1"));
            result.Errors.Should().ContainSingle().Which.Should().Match<SendFailure>(e => e.Index == 0 && e.Code == "BUILD_FAILED");
            CountParts(bodies[1], "capsa_").Should().Be(1);
        }

        [Fact]
        public async Task NoBuilderSurvivesRebuild_ReturnsOnlyRebuildFailures()
        {
            var path = Path.GetTempFileName();
            File.WriteAllText(path, "file content");
            var builders = Builders(1);
            builders[0].AddFile(path, "s.txt");
            RespondToPosts(() =>
            {
                File.Delete(path);
                return Json(409, "{\"error\":{\"code\":\"KEYCHAIN_DELEGATES_MISMATCH\",\"message\":\"Changed\"}}")();
            });

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Errors.Should().ContainSingle().Which.Code.Should().Be("BUILD_FAILED");
            _postCount.Should().Be(1);
        }

        [Fact]
        public async Task RecipientWithoutKey_FailsThatCapsaWithRecipientKeyNotFound()
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builders = Builders(1).Concat(new[] { BuilderTo("party_unregistered") }).ToArray();

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Select(c => c.Index).Should().Equal(0);
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(1);
            error.Code.Should().Be("RECIPIENT_KEY_NOT_FOUND");
            error.Error.Should().Contain("party_unregistered");
            CountParts(bodies.Single(), "capsa_").Should().Be(1);
        }

        [Theory]
        [InlineData("missing bundle")]
        [InlineData("null bundle")]
        [InlineData("empty fingerprint")]
        [InlineData("missing fingerprint")]
        public async Task RecipientRecordWithoutABundleOrAFingerprint_IsInvalidResponseFromTheKeyLookup(string fault)
        {
            // A record the key service could not have written is not usable: the lookup fails with
            // INVALID_RESPONSE before any capsa is built or sent
            var creator = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = CreatorId,
                ["publicKeyBundle"] = System.Text.Json.Nodes.JsonNode.Parse(_creatorKey.PublicKeyBundle.ToJson()),
                ["fingerprint"] = _creatorKey.Fingerprint,
            };
            var recipient = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = RecipientId,
                ["publicKeyBundle"] = System.Text.Json.Nodes.JsonNode.Parse(_recipientKey.PublicKeyBundle.ToJson()),
                ["fingerprint"] = _recipientKey.Fingerprint,
            };
            switch (fault)
            {
                case "missing bundle": recipient.Remove("publicKeyBundle"); break;
                case "null bundle": recipient["publicKeyBundle"] = null; break;
                case "empty fingerprint": recipient["fingerprint"] = string.Empty; break;
                default: recipient.Remove("fingerprint"); break;
            }
            var body = new System.Text.Json.Nodes.JsonObject { ["parties"] = new System.Text.Json.Nodes.JsonArray(creator, recipient) };

            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", body.ToJsonString());
            var posts = 0;
            mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(_ =>
            {
                posts++;
                return Json(201, Created(("capsa_0", 0)))();
            });
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);

            var result = await new UploadService(http, new KeyService(http)).SendCapsasAsync(Builders(1), CreatorId);

            result.Errors.Should().ContainSingle().Which.Code.Should().Be("INVALID_RESPONSE");
            posts.Should().Be(0);
        }

        [Theory]
        [InlineData("truncated key", "INVALID_PUBLIC_KEY")]
        [InlineData("a pem block instead of a bundle", "INVALID_PUBLIC_KEY")]
        [InlineData("wrong fingerprint", "FINGERPRINT_MISMATCH")]
        public async Task RecipientWithAnUnusableBundle_FailsThatCapsaWithTheKeyCode(string fault, string code)
        {
            var creator = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = CreatorId,
                ["publicKeyBundle"] = System.Text.Json.Nodes.JsonNode.Parse(_creatorKey.PublicKeyBundle.ToJson()),
                ["fingerprint"] = _creatorKey.Fingerprint,
            };
            var recipient = new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = RecipientId,
                ["publicKeyBundle"] = System.Text.Json.Nodes.JsonNode.Parse(_recipientKey.PublicKeyBundle.ToJson()),
                ["fingerprint"] = _recipientKey.Fingerprint,
            };
            switch (fault)
            {
                case "truncated key":
                    recipient["publicKeyBundle"] = System.Text.Json.JsonSerializer.SerializeToNode(
                        BuilderTestHelpers.TruncatedBundle(_recipientKey.PublicKeyBundle, "mlKem1024PublicKey"));
                    break;
                case "a pem block instead of a bundle":
                    recipient["publicKeyBundle"] = TestHelpers.PemShapedPrivateKey;
                    break;
                default:
                    recipient["fingerprint"] = BuilderTestHelpers.OtherFingerprint;
                    break;
            }
            var body = new System.Text.Json.Nodes.JsonObject { ["parties"] = new System.Text.Json.Nodes.JsonArray(creator, recipient) };

            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", body.ToJsonString());
            var posts = 0;
            mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(_ =>
            {
                posts++;
                return Json(201, Created(("capsa_0", 0)))();
            });
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);

            var result = await new UploadService(http, new KeyService(http)).SendCapsasAsync(Builders(1), CreatorId);

            // The builder's own code, as in every SDK; nothing is sent
            result.Errors.Should().ContainSingle().Which.Code.Should().Be(code);
            result.Errors![0].Error.Should().Be(SuiteCodes.MessageFor(code));
            posts.Should().Be(0);
        }

        [Fact]
        public async Task Created_CarriesTheFingerprintsOfTheBundlesTheCapsaWasBuiltFor_InKeychainOrder()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1))));

            var result = await CreateService().SendCapsasAsync(Builders(2), CreatorId);

            result.Created.Should().HaveCount(2);
            foreach (var created in result.Created)
            {
                created.RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint)).Should().Equal(
                    (CreatorId, _creatorKey.Fingerprint),
                    (RecipientId, _recipientKey.Fingerprint));
            }
        }

        [Fact]
        public async Task Created_FingerprintsComeFromTheBuildNeverFromTheResponse()
        {
            RespondToPosts(Json(201, "{\"success\":true,\"successful\":1,\"failed\":0,\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"," +
                "\"recipientKeyFingerprints\":[{\"party\":\"party_creator\",\"fingerprint\":\"" + BuilderTestHelpers.OtherFingerprint + "\"}]}],\"errors\":[]}"));

            var result = await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            result.Created.Single().RecipientKeyFingerprints.Select(f => f.Fingerprint)
                .Should().Equal(_creatorKey.Fingerprint, _recipientKey.Fingerprint);
        }

        [Fact]
        public async Task Created_IncludesTheDelegatesOfTheRecipient()
        {
            var delegateKey = TestKeys.Tertiary;
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", JsonSerializer.Serialize(new
            {
                parties = new object[]
                {
                    new { id = CreatorId, publicKeyBundle = _creatorKey.PublicKeyBundle, fingerprint = _creatorKey.Fingerprint },
                    new { id = RecipientId, publicKeyBundle = _recipientKey.PublicKeyBundle, fingerprint = _recipientKey.Fingerprint },
                    new { id = "party_ams", publicKeyBundle = delegateKey.PublicKeyBundle, fingerprint = delegateKey.Fingerprint, isDelegate = new[] { RecipientId } }
                }
            }));
            mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(_ => Json(201, Created(("capsa_a", 0)))());
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);

            var result = await new UploadService(http, new KeyService(http)).SendCapsasAsync(Builders(1), CreatorId);

            result.Created.Single().RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint)).Should().Equal(
                (CreatorId, _creatorKey.Fingerprint),
                (RecipientId, _recipientKey.Fingerprint),
                ("party_ams", delegateKey.Fingerprint));
        }

        [Fact]
        public async Task NoKeyRecordForTheCreator_StillSendsWithTheCreatorEntryFirst()
        {
            using var mockHttp = new MockHttpMessageHandler();
            mockHttp.When(HttpMethod.Post, "*/api/party/keys").Respond("application/json", JsonSerializer.Serialize(new
            {
                parties = new[]
                {
                    new { id = RecipientId, publicKeyBundle = _recipientKey.PublicKeyBundle, fingerprint = _recipientKey.Fingerprint }
                }
            }));
            mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(_ => Json(201, Created(("capsa_a", 0)))());
            using var http = TestHelpers.CreateMockHttpClient(mockHttp);

            var result = await new UploadService(http, new KeyService(http)).SendCapsasAsync(Builders(1), CreatorId);

            result.Errors.Should().BeNull();
            result.Created.Single().RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint)).Should().Equal(
                (CreatorId, _creatorKey.Fingerprint),
                (RecipientId, _recipientKey.Fingerprint));
        }

        [Fact]
        public async Task BuiltCapsaIsUploadedAsTheSuiteCapsa()
        {
            var bodies = new List<byte[]>();
            _captureBodies = bodies;
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            await CreateService().SendCapsasAsync(Builders(1), CreatorId);

            var text = Encoding.UTF8.GetString(bodies.Single());
            text.Should().Contain("\"version\":\"3.0.0\"").And.Contain("\"suite\":\"CAPSARA-PQ1\"");
            text.Should().Contain("\"algorithm\":\"ML-DSA-87\"").And.Contain("\"algorithm\":\"ECDSA-P384-SHA384\"");
            text.Should().Contain("\"kemCiphertext\"").And.Contain("\"keyCommitment\"");
            text.Should().NotContain("\"protected\"").And.NotContain("\"deliveryPriority\"");
        }

        [Fact]
        public async Task SelfSend_CreatorKeyPresent_IsNotRecipientKeyNotFound()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));

            var result = await CreateService().SendCapsasAsync(new[] { BuilderTo(CreatorId) }, CreatorId);

            result.Created.Should().ContainSingle();
            result.Errors.Should().BeNull();
        }

        [Fact]
        public async Task EmptyFile_FailsThatCapsaWithValidationError()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builders = Builders(2);
            builders[1].AddFile(new FileInput { Filename = "empty.txt", Data = Array.Empty<byte>() });

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Select(c => c.Index).Should().Equal(0);
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(1);
            error.Code.Should().Be("VALIDATION_ERROR");
            error.Error.Should().Contain("empty.txt").And.Contain("empty");
        }

        [Fact]
        public async Task EmptyStream_FailsWithValidationError()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builder = NewBuilder();
            builder.AddFile(new MemoryStream(), "empty.bin");

            var result = await CreateService().SendCapsasAsync(new[] { builder }, CreatorId);

            result.Errors.Should().ContainSingle().Which.Code.Should().Be("VALIDATION_ERROR");
            _postCount.Should().Be(0);
        }

        [Fact]
        public async Task CapsaJsonOverOneMebibyte_FailsWithFieldTooLarge()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builders = Builders(2);
            builders[1].WithBody(new string('b', 786_400));

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Select(c => c.Index).Should().Equal(0);
            var error = result.Errors.Should().ContainSingle().Subject;
            error.Index.Should().Be(1);
            error.Code.Should().Be("FIELD_TOO_LARGE");
            error.Error.Should().Contain("1048576 bytes");
        }

        [Fact]
        public async Task CapsaJsonUnderOneMebibyte_IsSent()
        {
            RespondToPosts(Json(201, Created(("capsa_0", 0))));
            var builders = Builders(1);
            builders[0].WithBody(new string('b', 700_000));

            var result = await CreateService().SendCapsasAsync(builders, CreatorId);

            result.Created.Should().ContainSingle();
            result.Errors.Should().BeNull();
        }

        private async Task<long> JsonBytesOfOneAsync(string label)
        {
            var builder = Builders(1)[0];
            builder.EditMetadata(m => m.Label = label);
            var built = await builder.BuildAsync(TestHelpers.CreatorAndRecipientKeys(builder, CreatorId, _creatorKey));
            return Encoding.UTF8.GetByteCount(Capsara.SDK.Internal.Upload.MultipartBuilder.SerializeCapsa(built.Capsa));
        }

        private CapsaBuilder[] LabelledBuilders(int count, string label)
        {
            var builders = Builders(count);
            foreach (var b in builders)
            {
                b.EditMetadata(m => m.Label = label);
            }

            return builders;
        }

        [Fact]
        public async Task JsonFieldLimit_ExactlyTwoCapsasFit_SendsTwoPerRequest()
        {
            var label = new string('é', 200);
            var perCapsa = await JsonBytesOfOneAsync(label);
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1))));

            await CreateService(maxRequestFieldBytes: 2 * perCapsa + Metadata(2)).SendCapsasAsync(LabelledBuilders(3, label), CreatorId);

            _postCount.Should().Be(2);
        }

        [Fact]
        public async Task JsonFieldLimit_TheMetadataPartCounts_OneByteShortSendsEachAlone()
        {
            var label = new string('é', 200);
            var perCapsa = await JsonBytesOfOneAsync(label);
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            await CreateService(maxRequestFieldBytes: 2 * perCapsa + Metadata(2) - 1).SendCapsasAsync(LabelledBuilders(3, label), CreatorId);

            _postCount.Should().Be(3);
        }

        [Fact]
        public void MetadataBytes_AreTheBytesOfTheMetadataPartAsSent()
        {
            UploadService.MetadataBytes(2, CreatorId).Should().Be(Encoding.UTF8.GetByteCount("{\"capsaCount\":2,\"creator\":\"party_creator\"}"));
            UploadService.MetadataBytes(10, CreatorId).Should().Be(UploadService.MetadataBytes(9, CreatorId) + 1);
        }

        [Fact]
        public void Planner_CountsTheMetadataAgainstTheRequestSizeToo()
        {
            var costs = new List<(long JsonBytes, long FileBytes)> { (10, 40), (10, 40) };

            UploadService.PlanRequests(costs, 100, 1000, _ => 0).Should().HaveCount(1);
            UploadService.PlanRequests(costs, 100, 1000, _ => 1).Should().HaveCount(2);
            UploadService.PlanRequests(costs, 1000, 20, _ => 1).Should().HaveCount(2);
        }

        [Fact]
        public void RequestLimits_FallBackToTwoGibibytes_AndNeverPlanPastTwoBillionBytes()
        {
            UploadService.FallbackMaxRequestSize.Should().Be(2147483648);
            UploadService.MaxPlannedRequestSize.Should().Be(2000000000);
            var costs = new List<(long JsonBytes, long FileBytes)> { (0, 1100000000), (0, 1100000000) };

            UploadService.PlanRequests(costs, UploadService.MaxPlannedRequestSize, long.MaxValue).Should().HaveCount(2);
        }

        [Theory]
        [InlineData(null, 2000000000L)]
        [InlineData(0L, 2000000000L)]
        [InlineData(5000L, 5000L)]
        [InlineData(2000000000L, 2000000000L)]
        [InlineData(3000000000L, 2000000000L)]
        public void EffectiveRequestSize_FallsBackAndIsHeldToTwoBillion(long? advertised, long expected)
        {
            UploadService.EffectiveMaxRequestSize(advertised).Should().Be(expected);
        }

        private static long Metadata(int count) => UploadService.MetadataBytes(count, CreatorId);

        [Fact]
        public async Task JsonFieldLimit_OneByteShortOfTwo_SendsEachAlone()
        {
            var label = new string('é', 200);
            var perCapsa = await JsonBytesOfOneAsync(label);
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            await CreateService(maxRequestFieldBytes: 2 * perCapsa + Metadata(2) - 1).SendCapsasAsync(LabelledBuilders(3, label), CreatorId);

            _postCount.Should().Be(3);
        }

        [Fact]
        public async Task RequestSizeLimit_CountsJsonBytesAsWellAsFileBytes()
        {
            var label = "plain";
            var perCapsaJson = await JsonBytesOfOneAsync(label);
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            await CreateService(maxRequestSize: 2 * perCapsaJson).SendCapsasAsync(LabelledBuilders(2, label), CreatorId);

            _postCount.Should().Be(2, "file bytes push two capsas past a limit their JSON alone would fit");
        }

        [Theory]
        [InlineData("maxRequestSize")]
        [InlineData("maxRequestFieldBytes")]
        public async Task FractionalRequestLimitBelowOne_SendsEachCapsaAlone(string field)
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0))), Json(201, Created(("capsa_b", 0))), Json(201, Created(("capsa_c", 0))));
            var limits = LimitsService.Parse("{\"" + field + "\":0.5}")!;

            var result = await new UploadService(_httpClient, new KeyService(_httpClient), 150, _ => Task.FromResult(limits))
                .SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(3);
            result.Successful.Should().Be(3);
        }

        [Theory]
        [InlineData(0L)]
        [InlineData(-1L)]
        public async Task NonPositiveLimits_FallBack(long limit)
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1), ("capsa_c", 2))));

            await CreateService(maxRequestSize: limit, maxRequestFieldBytes: limit).SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(1);
        }

        private const string TooLarge =
            "{\"error\":{\"code\":\"REQUEST_TOO_LARGE\",\"message\":\"Request exceeds maximum total size of 1 bytes\"}}";

        /// <summary>A service whose limits read again are <paramref name="refreshed"/>, counting how often they are read.</summary>
        private UploadService ServiceWithRefreshedLimits(int maxBatchSize, SystemLimits refreshed, Action onRead)
        {
            return new UploadService(
                _httpClient,
                new KeyService(_httpClient),
                maxBatchSize,
                _ => Task.FromResult(SystemLimits.Default),
                refreshLimits: _ =>
                {
                    onRead();
                    return Task.FromResult(refreshed);
                });
        }

        private static SystemLimits OneFilePerRequest()
        {
            var limits = SystemLimits.Default;
            limits.MaxFilesPerRequest = 1;
            return limits;
        }

        [Fact]
        public async Task LimitsAreReadAgainAfterA413_AndTheCapsasSentAgainUnderTheLowerOnes()
        {
            RespondToPosts(Json(413, TooLarge), Json(201, Created(("capsa_a", 0))));
            var reads = 0;

            var result = await ServiceWithRefreshedLimits(150, OneFilePerRequest(), () => reads++).SendCapsasAsync(Builders(2), CreatorId);

            reads.Should().Be(1);
            _postCount.Should().Be(3);
            result.Successful.Should().Be(2);
            result.Errors.Should().BeNull();
        }

        [Fact]
        public async Task ARequestRefusedForItsFileCount_ReadsTheLimitsAgainToo()
        {
            RespondToPosts(
                Json(400, "{\"error\":{\"code\":\"TOO_MANY_FILES\",\"message\":\"Request declares more than the maximum of 1 files\"}}"),
                Json(201, Created(("capsa_a", 0))));
            var reads = 0;

            var result = await ServiceWithRefreshedLimits(150, OneFilePerRequest(), () => reads++).SendCapsasAsync(Builders(2), CreatorId);

            reads.Should().Be(1);
            result.Successful.Should().Be(2);
        }

        [Fact]
        public async Task A413FailsAtOnceWhenTheLimitsReadAgainAreNoLower()
        {
            RespondToPosts(Json(413, TooLarge));
            var reads = 0;

            var result = await ServiceWithRefreshedLimits(150, SystemLimits.Default, () => reads++).SendCapsasAsync(Builders(2), CreatorId);

            reads.Should().Be(1);
            _postCount.Should().Be(1);
            result.Errors!.Select(e => (e.Index, e.Code)).Should().Equal((0, "REQUEST_TOO_LARGE"), (1, "REQUEST_TOO_LARGE"));
        }

        [Fact]
        public async Task LimitsAreReadAgainOnlyOnceInASend_SoASecondRefusalFailsItsCapsas()
        {
            RespondToPosts(Json(413, TooLarge));
            var reads = 0;

            var result = await ServiceWithRefreshedLimits(2, OneFilePerRequest(), () => reads++).SendCapsasAsync(Builders(3), CreatorId);

            reads.Should().Be(1);
            // The first batch's request, its two requests after the limits were read again, and the second
            // batch's request, planned to the new limits
            _postCount.Should().Be(4);
            result.Failed.Should().Be(3);
        }

        [Fact]
        public async Task TheRequestsStillToSendInTheSameBatchArePlannedToTheLimitsReadAgain()
        {
            RespondToPosts(Json(413, TooLarge), Json(201, Created(("capsa_a", 0))));
            // Two capsas fit one request under the limits first read, three do not
            var first = SystemLimits.Default;
            first.MaxRequestSize = 250_000;
            var lower = SystemLimits.Default;
            lower.MaxRequestSize = 250_000;
            lower.MaxFilesPerRequest = 1;
            var service = new UploadService(
                _httpClient,
                new KeyService(_httpClient),
                150,
                _ => Task.FromResult(first),
                refreshLimits: _ => Task.FromResult(lower));
            var random = new Random(7);
            var builders = Enumerable.Range(0, 4).Select(i =>
            {
                var data = new byte[100_000];
                random.NextBytes(data);
                var builder = NewBuilder();
                builder.AddFile(new FileInput { Filename = $"big{i}.bin", Data = data });
                return builder;
            }).ToArray();

            var result = await service.SendCapsasAsync(builders, CreatorId);

            // 1 refused request of two capsas, then one request per capsa
            _postCount.Should().Be(5);
            result.Failed.Should().Be(0);
        }

        [Fact]
        public async Task LaterBatchesOfTheSendArePlannedToTheLimitsReadAgain()
        {
            RespondToPosts(Json(413, TooLarge), Json(201, Created(("capsa_a", 0))));
            var reads = 0;

            var result = await ServiceWithRefreshedLimits(2, OneFilePerRequest(), () => reads++).SendCapsasAsync(Builders(4), CreatorId);

            // 1 refused request, then one request per capsa
            _postCount.Should().Be(5);
            reads.Should().Be(1);
            result.Failed.Should().Be(0);
        }

        [Fact]
        public async Task PublishedFilesPerRequest_SplitsTheBatchOnFileCount()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            var result = await ServiceWithFileLimit(10).SendCapsasAsync(new[] { BuilderWithFiles(5), BuilderWithFiles(6) }, CreatorId);

            _postCount.Should().Be(2);
            result.Successful.Should().Be(2);
        }

        [Fact]
        public async Task PublishedFilesPerRequest_KeepsCapsasTogetherUpToTheLimit()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1))));

            var result = await ServiceWithFileLimit(10).SendCapsasAsync(new[] { BuilderWithFiles(5), BuilderWithFiles(5) }, CreatorId);

            _postCount.Should().Be(1);
            result.Successful.Should().Be(2);
        }

        [Fact]
        public async Task CapsaOverThePublishedFilesPerRequest_IsSentInARequestByItself()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            var result = await ServiceWithFileLimit(2).SendCapsasAsync(new[] { BuilderWithFiles(1), BuilderWithFiles(3), BuilderWithFiles(1) }, CreatorId);

            _postCount.Should().Be(3);
            result.Successful.Should().Be(3);
        }

        private UploadService ServiceWithCapsaLimit(int maxBatchSize, int maxCapsasPerRequest)
        {
            var limits = SystemLimits.Default;
            limits.MaxCapsasPerRequest = maxCapsasPerRequest;
            return new UploadService(_httpClient, new KeyService(_httpClient), maxBatchSize, _ => Task.FromResult(limits));
        }

        [Fact]
        public async Task PublishedCapsasPerRequest_SplitsTheBatchOnCapsaCount()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1))));

            await ServiceWithCapsaLimit(100, 2).SendCapsasAsync(Builders(5), CreatorId);

            _postCount.Should().Be(3);
        }

        [Fact]
        public async Task PublishedCapsasPerRequest_KeepsTheClientBatchSizeWhenItIsSmaller()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1))));

            await ServiceWithCapsaLimit(2, 100).SendCapsasAsync(Builders(5), CreatorId);

            _postCount.Should().Be(3);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        public async Task NonPositiveCapsasPerRequest_FallsBackTo500(int value)
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0), ("capsa_b", 1), ("capsa_c", 2))));

            await ServiceWithCapsaLimit(500, value).SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(1);
        }

        [Fact]
        public async Task ARequestRefusedForItsCapsaCount_ReadsTheLimitsAgainToo()
        {
            RespondToPosts(
                Json(400, "{\"error\":{\"code\":\"TOO_MANY_CAPSAS\",\"message\":\"Request declares more than the maximum of 1 capsas\"}}"),
                Json(201, Created(("capsa_a", 0))));
            var reads = 0;
            var lower = SystemLimits.Default;
            lower.MaxCapsasPerRequest = 1;

            var result = await ServiceWithRefreshedLimits(150, lower, () => reads++).SendCapsasAsync(Builders(2), CreatorId);

            reads.Should().Be(1);
            _postCount.Should().Be(3);
            result.Successful.Should().Be(2);
        }

        [Theory]
        [InlineData(null)]
        [InlineData(0)]
        [InlineData(-1)]
        public async Task MissingOrNonPositiveFilesPerRequest_FallsBackTo500(int? value)
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0))));

            await ServiceWithFileLimit(value).SendCapsasAsync(new[] { BuilderWithFiles(300), BuilderWithFiles(300) }, CreatorId);

            _postCount.Should().Be(2);
            UploadService.EffectiveFileLimit(value).Should().Be(500);
        }

        [Fact]
        public async Task FilesPerRequest_LimitsAreReadOncePerSend()
        {
            RespondToPosts(Json(201, Created(("capsa_a", 0))));
            var reads = 0;
            var limits = SystemLimits.Default;
            limits.MaxFilesPerRequest = 1;
            var service = new UploadService(_httpClient, new KeyService(_httpClient), 150, _ =>
            {
                reads++;
                return Task.FromResult(limits);
            });

            await service.SendCapsasAsync(Builders(3), CreatorId);

            _postCount.Should().Be(3);
            reads.Should().Be(1);
        }

        #region Helpers

        private UploadService ServiceWithFileLimit(int? maxFilesPerRequest)
        {
            var limits = SystemLimits.Default;
            if (maxFilesPerRequest is int perRequest)
            {
                limits.MaxFilesPerRequest = perRequest;
            }

            return new UploadService(_httpClient, new KeyService(_httpClient), 150, _ => Task.FromResult(limits));
        }

        private CapsaBuilder BuilderWithFiles(int files)
        {
            var builder = NewBuilder();
            for (var i = 0; i < files; i++)
            {
                builder.AddFile(new FileInput { Filename = $"f{i}.txt", Data = Encoding.UTF8.GetBytes($"content {i}") });
            }

            return builder;
        }

        private List<byte[]>? _captureBodies;

        private CapsaBuilder BuilderTo(string recipientId)
        {
            var builder = new CapsaBuilder(CreatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient(recipientId);
            builder.AddFile(new FileInput { Filename = "x.txt", Data = Encoding.UTF8.GetBytes("content") });
            return builder;
        }

        private static int CountParts(byte[] body, string packageIdPrefix)
        {
            return System.Text.RegularExpressions.Regex.Matches(
                Encoding.UTF8.GetString(body), "\"packageId\":\"" + packageIdPrefix).Count;
        }

        private void RespondToPosts(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(request =>
            {
                _captureBodies?.Add(request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());
                _postCount++;
                return respond(request);
            });
        }

        private byte[] DecryptFirstFile(BuiltCapsa built)
        {
            using var decrypted = TestHelpers.DecryptFor(built, CreatorId, _creatorKey, RecipientId, _recipientKey);
            return BuilderTestHelpers.DecryptFile(built, decrypted, 0);
        }

        private UploadService CreateService(int maxBatchSize = 150, long? maxRequestSize = null, long? maxRequestFieldBytes = null)
        {
            Func<CancellationToken, Task<SystemLimits>>? getLimits = null;
            if (maxRequestSize.HasValue || maxRequestFieldBytes.HasValue)
            {
                var limits = SystemLimits.Default;
                if (maxRequestSize.HasValue)
                {
                    limits.MaxRequestSize = maxRequestSize.Value;
                }

                if (maxRequestFieldBytes.HasValue)
                {
                    limits.MaxRequestFieldBytes = maxRequestFieldBytes.Value;
                }

                getLimits = _ => Task.FromResult(limits);
            }

            return new UploadService(_httpClient, new KeyService(_httpClient), maxBatchSize, getLimits);
        }

        private void RespondToPosts(params Func<HttpResponseMessage>[] responses)
        {
            _mockHttp.When(HttpMethod.Post, "*/api/capsas").Respond(request =>
            {
                if (_captureBodies != null)
                {
                    _captureBodies.Add(request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());
                }

                var index = Math.Min(_postCount, responses.Length - 1);
                _postCount++;
                return responses[index]();
            });
        }

        private static Func<HttpResponseMessage> Json(int status, string body)
        {
            return () => new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }

        private static string Created(params (string PackageId, int Index)[] created)
        {
            var items = string.Join(",", created.Select(c => $"{{\"index\":{c.Index},\"packageId\":\"{c.PackageId}\"}}"));
            return $"{{\"success\":true,\"successful\":{created.Length},\"failed\":0,\"created\":[{items}],\"errors\":[]}}";
        }

        private CapsaBuilder NewBuilder()
        {
            var builder = new CapsaBuilder(CreatorId, _creatorKey.PrivateKeyBundle);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(7));
            builder.AddRecipient(RecipientId);
            return builder;
        }

        /// <summary>A builder that is otherwise complete but has no expiration, which a build refuses.</summary>
        private CapsaBuilder BuilderWithoutExpiration(int index)
        {
            var builder = new CapsaBuilder(CreatorId, _creatorKey.PrivateKeyBundle);
            builder.AddRecipient(RecipientId);
            builder.AddFile(new FileInput { Filename = $"f{index}.txt", Data = Encoding.UTF8.GetBytes($"content {index}") });
            return builder;
        }

        private CapsaBuilder[] Builders(int count)
        {
            return Enumerable.Range(0, count).Select(i =>
            {
                var builder = NewBuilder();
                builder.AddFile(new FileInput { Filename = $"f{i}.txt", Data = Encoding.UTF8.GetBytes($"content {i}") });
                return builder;
            }).ToArray();
        }

        #endregion
    }
}
