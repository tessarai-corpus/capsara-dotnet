using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Whom a delegate acts for in one call: the local checks, and how the value goes onto each request.
    /// </summary>
    public class OnBehalfOfTests : IDisposable
    {
        private const string Message = "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

        private readonly MockHttpMessageHandler _mockHttp = new();
        private readonly HttpClient _httpClient;

        public OnBehalfOfTests()
        {
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        // ---- checks ----

        [Fact]
        public void Require_AcceptsNothingAllAndDistinctPartyIds()
        {
            OnBehalfOfRules.Require(null);
            OnBehalfOfRules.Require(OnBehalfOf.All);
            OnBehalfOfRules.Require(OnBehalfOf.Parties("party_a", "party_b"));
            OnBehalfOfRules.Require(OnBehalfOf.Parties(Enumerable.Range(0, 100).Select(i => "party_" + i)));
        }

        private static void AssertRefused(Action act, string reason)
        {
            var ex = Assert.Throws<CapsaraException>(act);
            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("INVALID_ON_BEHALF_OF");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(Message);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
        }

        [Fact]
        public void Require_RefusesEmptyBadAndTooManyIdsAsMalformed()
        {
            var tooMany = Enumerable.Range(0, 101).Select(i => "party_" + i).ToArray();
            var bad = new[]
            {
                OnBehalfOf.Parties(),
                OnBehalfOf.Parties("party a"),
                OnBehalfOf.Parties("all/x"),
                OnBehalfOf.Parties(string.Empty),
                OnBehalfOf.Parties(new string('a', 101)),
                OnBehalfOf.Parties("party_a\n"),
                OnBehalfOf.Parties(tooMany),
            };
            foreach (var value in bad)
            {
                AssertRefused(() => OnBehalfOfRules.Require(value), "malformed");
            }
        }

        [Fact]
        public void Require_RefusesAPartyNamedTwiceAsDuplicate()
        {
            AssertRefused(() => OnBehalfOfRules.Require(OnBehalfOf.Parties("party_a", "party_a")), "duplicate");
            AssertRefused(() => OnBehalfOfRules.Require(OnBehalfOf.Parties("party_a", "party_b", "party_a")), "duplicate");
        }

        [Fact]
        public void Require_GivesMalformedWhenTheListIsBothMalformedAndHasADuplicate()
        {
            AssertRefused(() => OnBehalfOfRules.Require(OnBehalfOf.Parties("party_a", "party_a", "party a")), "malformed");
        }

        [Fact]
        public void All_IsNeverAPartyId()
        {
            OnBehalfOf.All.IsAll.Should().BeTrue();
            OnBehalfOf.All.PartyIds.Should().BeEmpty();
            OnBehalfOf.Parties("all").IsAll.Should().BeFalse();
        }

        // ---- the request ----

        [Fact]
        public void Query_RepeatsOnBehalfOfOrSendsAll()
        {
            OnBehalfOfRules.Query(null, true).Should().BeEmpty();
            OnBehalfOfRules.Query(OnBehalfOf.All, true).Should().Be("?onBehalfOfAll=true");
            OnBehalfOfRules.Query(OnBehalfOf.Parties("party_a", "party_b"), true).Should().Be("?onBehalfOf=party_a&onBehalfOf=party_b");
            OnBehalfOfRules.Query(OnBehalfOf.All, false).Should().Be("&onBehalfOfAll=true");
        }

        [Fact]
        public void Key_TellsValuesApart()
        {
            OnBehalfOfRules.Key(null).Should().BeEmpty();
            OnBehalfOfRules.Key(OnBehalfOf.All).Should().Be("*all");
            OnBehalfOfRules.Key(OnBehalfOf.Parties("party_a", "party_b")).Should().Be("party_a,party_b");
        }

        [Fact]
        public async Task GetCapsa_SendsTheQueryAndReadsTheMemberOffTheCapsa()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            string? seen = null;
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}*").Respond(request =>
            {
                seen = request.RequestUri!.Query;
                return Json($"{{\"id\":\"{capsaId}\",\"version\":\"3.0.0\",\"onBehalfOf\":[\"party_a\",\"party_b\"]}}");
            });
            var service = new CapsaService(_httpClient);

            var (capsa, recorded) = await service.GetCapsaWithRecordedAsync(capsaId, OnBehalfOf.Parties("party_a", "party_b"));

            seen.Should().Be("?onBehalfOf=party_a&onBehalfOf=party_b");
            recorded.Should().Equal("party_a", "party_b");
            capsa.TryGetProperty("onBehalfOf", out _).Should().BeFalse();
            capsa.GetProperty("id").GetString().Should().Be(capsaId);
            capsa.GetProperty("version").GetString().Should().Be("3.0.0");
        }

        [Fact]
        public async Task GetCapsa_MemberAbsentIsNullAndMemberEmptyIsAnEmptyList()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var withMember = false;
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}*").Respond(_ =>
                Json(withMember ? $"{{\"id\":\"{capsaId}\",\"onBehalfOf\":[]}}" : $"{{\"id\":\"{capsaId}\"}}"));
            var service = new CapsaService(_httpClient);

            var (_, absent) = await service.GetCapsaWithRecordedAsync(capsaId, null);
            withMember = true;
            var (capsa, empty) = await service.GetCapsaWithRecordedAsync(capsaId, null);

            absent.Should().BeNull();
            empty.Should().NotBeNull().And.BeEmpty();
            capsa.TryGetProperty("onBehalfOf", out _).Should().BeFalse();
        }

        [Theory]
        [InlineData("\"party_a\"")]
        [InlineData("[1]")]
        [InlineData("[\"party a\"]")]
        [InlineData("[\"party_a\\n\"]")]
        [InlineData("null")]
        [InlineData("{}")]
        [InlineData("[[\"party_a\"]]")]
        public async Task GetCapsa_MemberThatIsNotAListOfPartyIds_IsInvalidResponse(string member)
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}*").Respond(_ =>
                Json($"{{\"id\":\"{capsaId}\",\"onBehalfOf\":{member}}}"));
            var service = new CapsaService(_httpClient);

            var ex = await Assert.ThrowsAsync<CapsaraCapsaException>(() => service.GetCapsaWithRecordedAsync(capsaId, null));
            ex.Code.Should().Be("INVALID_RESPONSE");

            var raw = await Assert.ThrowsAsync<CapsaraCapsaException>(() => service.GetCapsaAsync(capsaId));
            raw.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task GetCapsaAsync_RawCapsaDoesNotCarryTheMember()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}*").Respond(_ =>
                Json(CompleteCapsaJson(capsaId, "[\"party_a\"]")));
            var service = new CapsaService(_httpClient);

            var capsa = await service.GetCapsaAsync(capsaId);

            capsa.Id.Should().Be(capsaId);
            JsonSerializer.Serialize(capsa).Should().NotContain("onBehalfOf");
        }

        /// <summary>A complete capsa response (the first response of the shared capsa vector) under this ID, stating onBehalfOf.</summary>
        private static string CompleteCapsaJson(string capsaId, string onBehalfOfJson)
        {
            var capsa = Capsara.SDK.Tests.Vectors.Pq1VectorTests.CompleteCapsaResponse();
            capsa["id"] = capsaId;
            capsa["onBehalfOf"] = System.Text.Json.Nodes.JsonNode.Parse(onBehalfOfJson);
            return capsa.ToJsonString();
        }

        private static HttpResponseMessage Json(string body) =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

        [Fact]
        public async Task GetCapsa_WithoutOnBehalfOf_SendsNoQuery()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            string? seen = null;
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}*").Respond(request =>
            {
                seen = request.RequestUri!.Query;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{{\"id\":\"{capsaId}\"}}", Encoding.UTF8, "application/json")
                };
            });

            await new CapsaService(_httpClient).GetCapsaJsonAsync(capsaId);

            seen.Should().BeEmpty();
        }

        [Fact]
        public async Task GetCapsa_InvalidValue_IsRefusedBeforeAnyRequest()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var service = new CapsaService(_httpClient);
            var requests = 0;
            _mockHttp.When("*").Respond(_ =>
            {
                requests++;
                return new HttpResponseMessage(HttpStatusCode.OK);
            });

            var ex = await Assert.ThrowsAsync<CapsaraException>(() =>
                service.GetCapsaWithRecordedAsync(capsaId, OnBehalfOf.Parties()));

            ex.GetType().Should().Be(typeof(CapsaraException));
            ex.Code.Should().Be("INVALID_ON_BEHALF_OF");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(Message);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("malformed");
            requests.Should().Be(0);
        }

        [Fact]
        public async Task DownloadUrl_SendsOnBehalfOfAfterExpires()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            var fileId = TestHelpers.GenerateFileId();
            string? seen = null;
            _mockHttp.When(HttpMethod.Get, $"*/api/capsas/{capsaId}/files/{fileId}/download*").Respond(request =>
            {
                seen = request.RequestUri!.Query;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"downloadUrl\":\"https://storage.test.com/b\",\"expiresAt\":\"x\"}", Encoding.UTF8, "application/json")
                };
            });
            using var blobHttp = new HttpClient(new MockHttpMessageHandler()) { BaseAddress = new Uri("https://storage.test.com/") };
            var service = new DownloadService(_httpClient, blobHttp);

            await service.GetFileDownloadUrlAsync(capsaId, fileId, 60, default, OnBehalfOf.All);

            seen.Should().Be("?expires=60&onBehalfOfAll=true");
        }

        [Fact]
        public async Task AuditEntry_SendsOnBehalfOfAsAListOrAsAll()
        {
            var capsaId = TestHelpers.GenerateCapsaId();
            string? body = null;
            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{capsaId}/audit").Respond(request =>
            {
                body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            });
            var service = new AuditService(_httpClient);
            var entry = new CreateAuditEntryRequest(AuditActions.Processed);

            await service.CreateAuditEntryAsync(capsaId, entry, default, OnBehalfOf.Parties("party_a", "party_b"));
            using (var list = JsonDocument.Parse(body!))
            {
                list.RootElement.GetProperty("action").GetString().Should().Be("processed");
                list.RootElement.GetProperty("onBehalfOf").EnumerateArray().Select(e => e.GetString()).Should().Equal("party_a", "party_b");
                list.RootElement.TryGetProperty("onBehalfOfAll", out _).Should().BeFalse();
            }

            await service.CreateAuditEntryAsync(capsaId, entry, default, OnBehalfOf.All);
            using (var all = JsonDocument.Parse(body!))
            {
                all.RootElement.GetProperty("onBehalfOfAll").GetBoolean().Should().BeTrue();
                all.RootElement.TryGetProperty("onBehalfOf", out _).Should().BeFalse();
            }

            await service.CreateAuditEntryAsync(capsaId, entry);
            using (var none = JsonDocument.Parse(body!))
            {
                none.RootElement.TryGetProperty("onBehalfOf", out _).Should().BeFalse();
                none.RootElement.TryGetProperty("onBehalfOfAll", out _).Should().BeFalse();
            }
        }

        [Fact]
        public async Task AuditEntry_InvalidValue_IsRefused()
        {
            var service = new AuditService(_httpClient);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() =>
                service.CreateAuditEntryAsync(TestHelpers.GenerateCapsaId(), new CreateAuditEntryRequest(AuditActions.Processed), default, OnBehalfOf.Parties("a", "a")));

            ex.Code.Should().Be("INVALID_ON_BEHALF_OF");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(Message);
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("duplicate");
        }
    }
}
