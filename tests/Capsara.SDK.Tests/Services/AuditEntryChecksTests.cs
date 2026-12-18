using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// What createAuditEntry refuses before any request: details over 2048 bytes, an onBehalfOf that
    /// cannot be sent, and one on an entry that is not attributed, in the order the checks run.
    /// </summary>
    public class AuditEntryChecksTests : IDisposable
    {
        private const string TooLargeMessage = "details must not exceed 2KB (2048 bytes) when serialized as UTF-8 JSON";
        private const string OnBehalfOfMessage = "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";
        private const string NotAttributableMessage = "onBehalfOf applies only to processed entries.";

        private readonly MockHttpMessageHandler _mockHttp = new();
        private readonly HttpClient _httpClient;
        private readonly string _capsaId = TestHelpers.GenerateCapsaId();
        private int _requests;
        private string? _body;

        public AuditEntryChecksTests()
        {
            _httpClient = TestHelpers.CreateMockHttpClient(_mockHttp);
            _mockHttp.When(HttpMethod.Post, $"*/api/capsas/{_capsaId}/audit").Respond(request =>
            {
                _requests++;
                _body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"success\":true}", Encoding.UTF8, "application/json")
                };
            });
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _mockHttp.Dispose();
        }

        private Task<bool> CreateAsync(string action, Dictionary<string, object>? details, OnBehalfOf? onBehalfOf = null)
        {
            return new AuditService(_httpClient).CreateAuditEntryAsync(
                _capsaId, new CreateAuditEntryRequest(action, details), default, onBehalfOf);
        }

        private static Dictionary<string, object> Details(string value) => new() { { "k", value } };

        // A value that makes the whole details object exactly this many bytes as compact UTF-8 JSON
        private static string ValueForTotal(int totalBytes, string start)
        {
            var overhead = Encoding.UTF8.GetByteCount("{\"k\":\"\"}");
            var fill = totalBytes - overhead - Encoding.UTF8.GetByteCount(start);
            return start + new string('a', fill);
        }

        // The bytes of the compact JSON text written by hand: only quotation marks are escaped in these values
        private static int CompactBytes(Dictionary<string, object> details)
        {
            var value = (string)details["k"];
            return Encoding.UTF8.GetByteCount("{\"k\":\"" + value.Replace("\"", "\\\"") + "\"}");
        }

        private static void AssertRefusal(Exception? thrown, string code, string message, string? reason)
        {
            var ex = thrown.Should().BeOfType<CapsaraException>().Which;
            ex.Code.Should().Be(code);
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(message);
            if (reason == null)
            {
                ex.Details.Should().BeNull();
            }
            else
            {
                ex.Details!.Value.GetProperty("reason").GetString().Should().Be(reason);
            }
        }

        // ---- details with no JSON form ----

        private sealed class Linked
        {
            public Linked? Next { get; set; }
        }

        private sealed class Throwing
        {
            public string Value => throw new FormatException("secret value");
        }

        public static TheoryData<string> Unserializable => new() { "cycle", "listCycle", "objectCycle", "throwing", "notANumber", "type" };

        private static Dictionary<string, object> UnserializableDetails(string kind)
        {
            var details = new Dictionary<string, object>();
            switch (kind)
            {
                case "cycle":
                    details["self"] = details;
                    break;
                case "listCycle":
                    var list = new List<object>();
                    list.Add(new Dictionary<string, object> { ["list"] = list });
                    details["list"] = list;
                    break;
                case "objectCycle":
                    var first = new Linked();
                    first.Next = new Linked { Next = first };
                    details["object"] = first;
                    break;
                case "throwing":
                    details["object"] = new Throwing();
                    break;
                case "notANumber":
                    details["number"] = double.NaN;
                    break;
                default:
                    details["type"] = typeof(string);
                    break;
            }

            return details;
        }

        [Theory]
        [MemberData(nameof(Unserializable))]
        public async Task Details_ThatCannotBeSerialized_AreRefusedBeforeAnyRequest(string kind)
        {
            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Processed, UnserializableDetails(kind)));

            AssertRefusal(thrown, "VALIDATION_ERROR", "Cannot serialize audit details.", null);
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task Details_TooDeepToSerialize_AreRefusedForTheirDepth()
        {
            var details = new Dictionary<string, object>();
            for (var level = 0; level < 5000; level++)
            {
                details = new Dictionary<string, object> { ["n"] = details };
            }

            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Processed, details));

            AssertRefusal(thrown, "VALIDATION_ERROR", "details must not nest deeper than 8 levels", null);
            _requests.Should().Be(0);
        }

        // ---- details size ----

        [Fact]
        public async Task Details_OfExactly2048BytesWithCharactersTheJsonWriterEscapes_AreSent()
        {
            // "+" and "<" are written as six-character escapes by default; an accented letter and an emoji too
            var value = ValueForTotal(2048, "+<" + (char)0xE9 + char.ConvertFromUtf32(0x1F600));
            var details = Details(value);
            CompactBytes(details).Should().Be(2048);

            var success = await CreateAsync(AuditActions.Log, details);

            success.Should().BeTrue();
            _requests.Should().Be(1);
            using var sent = JsonDocument.Parse(_body!);
            sent.RootElement.GetProperty("details").GetProperty("k").GetString().Should().Be(value);
        }

        [Fact]
        public async Task Details_Of2049BytesWithCharactersTheJsonWriterEscapes_AreRefused()
        {
            var details = Details(ValueForTotal(2049, "+<" + (char)0xE9 + char.ConvertFromUtf32(0x1F600)));
            CompactBytes(details).Should().Be(2049);

            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Log, details));

            AssertRefusal(thrown, "VALIDATION_ERROR", TooLargeMessage, null);
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task Details_AreCountedInBytesAndNotInCharacters()
        {
            // 680 characters of three bytes each are 2040 bytes, so the object is exactly 2048
            var fits = Details(new string((char)0x20AC, 680));
            CompactBytes(fits).Should().Be(2048);
            (await CreateAsync(AuditActions.Log, fits)).Should().BeTrue();
            _requests.Should().Be(1);

            var over = Details(new string((char)0x20AC, 681));
            CompactBytes(over).Should().Be(2051);
            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Log, over));

            AssertRefusal(thrown, "VALIDATION_ERROR", TooLargeMessage, null);
            _requests.Should().Be(1);
        }

        [Fact]
        public async Task Details_CountAQuotationMarkAsTwoBytes()
        {
            var fits = Details(new string('"', 1020));
            CompactBytes(fits).Should().Be(2048);
            (await CreateAsync(AuditActions.Log, fits)).Should().BeTrue();

            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Log, Details(new string('"', 1021))));

            AssertRefusal(thrown, "VALIDATION_ERROR", TooLargeMessage, null);
            _requests.Should().Be(1);
        }

        [Fact]
        public async Task Details_CountAnEmojiAsFourBytes()
        {
            var emoji = char.ConvertFromUtf32(0x1F600);
            var fits = Details(ValueForTotal(2048, emoji + emoji));
            CompactBytes(fits).Should().Be(2048);
            (await CreateAsync(AuditActions.Log, fits)).Should().BeTrue();

            var thrown = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Log, Details(ValueForTotal(2049, emoji + emoji))));

            AssertRefusal(thrown, "VALIDATION_ERROR", TooLargeMessage, null);
            _requests.Should().Be(1);
        }

        // ---- onBehalfOf ----

        [Fact]
        public async Task OnBehalfOf_MalformedAndDuplicate_AreRefusedWithTheirReasons()
        {
            var malformed = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Processed, null, OnBehalfOf.Parties("party a")));
            var empty = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Processed, null, OnBehalfOf.Parties()));
            var duplicate = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Processed, null, OnBehalfOf.Parties("party_a", "party_a")));
            var both = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Processed, null, OnBehalfOf.Parties("party_a", "party_a", "party a")));

            AssertRefusal(malformed, "INVALID_ON_BEHALF_OF", OnBehalfOfMessage, "malformed");
            AssertRefusal(empty, "INVALID_ON_BEHALF_OF", OnBehalfOfMessage, "malformed");
            AssertRefusal(duplicate, "INVALID_ON_BEHALF_OF", OnBehalfOfMessage, "duplicate");
            AssertRefusal(both, "INVALID_ON_BEHALF_OF", OnBehalfOfMessage, "malformed");
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task OnBehalfOf_OnALogEntry_IsNotAttributable_ForAListAndForAll()
        {
            var details = Details("note");

            var list = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Log, details, OnBehalfOf.Parties("party_a", "party_b")));
            var all = await Record.ExceptionAsync(() => CreateAsync(AuditActions.Log, details, OnBehalfOf.All));

            AssertRefusal(list, "INVALID_ON_BEHALF_OF", NotAttributableMessage, "not_attributable");
            AssertRefusal(all, "INVALID_ON_BEHALF_OF", NotAttributableMessage, "not_attributable");
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task OnBehalfOf_OnAProcessedEntry_IsAccepted()
        {
            (await CreateAsync(AuditActions.Processed, null, OnBehalfOf.Parties("party_a"))).Should().BeTrue();
            (await CreateAsync(AuditActions.Processed, Details("note"), OnBehalfOf.All)).Should().BeTrue();

            _requests.Should().Be(2);
        }

        // ---- order ----

        [Fact]
        public async Task Order_ALogWithoutDetailsAndWithAnOnBehalfOf_IsMissingDetails()
        {
            var thrown = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Log, null, OnBehalfOf.Parties("party_a")));

            var ex = thrown.Should().BeOfType<CapsaraAuditException>().Which;
            ex.Code.Should().Be("MISSING_DETAILS");
            ex.StatusCode.Should().Be(0);
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task Order_OversizedDetailsAndABadOnBehalfOf_IsTheDetailsSize()
        {
            var oversized = Details(new string('a', 2100));

            var malformed = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Log, oversized, OnBehalfOf.Parties("party a")));
            var notAttributable = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Log, oversized, OnBehalfOf.All));

            AssertRefusal(malformed, "VALIDATION_ERROR", TooLargeMessage, null);
            AssertRefusal(notAttributable, "VALIDATION_ERROR", TooLargeMessage, null);
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task Order_AMalformedOnBehalfOfComesBeforeNotAttributable()
        {
            var thrown = await Record.ExceptionAsync(() =>
                CreateAsync(AuditActions.Log, Details("note"), OnBehalfOf.Parties("party a")));

            AssertRefusal(thrown, "INVALID_ON_BEHALF_OF", OnBehalfOfMessage, "malformed");
            _requests.Should().Be(0);
        }

        [Fact]
        public async Task Order_TheCapsaIdComesFirst()
        {
            var thrown = await Record.ExceptionAsync(() => new AuditService(_httpClient).CreateAuditEntryAsync(
                "not-a-capsa-id", new CreateAuditEntryRequest(AuditActions.Log), default, OnBehalfOf.Parties("party a")));

            thrown.Should().BeOfType<CapsaraException>().Which.Code.Should().Be("VALIDATION_ERROR");
            thrown!.Message.Should().NotBe(OnBehalfOfMessage);
            _requests.Should().Be(0);
        }
    }
}
