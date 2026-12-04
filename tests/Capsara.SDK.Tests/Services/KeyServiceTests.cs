using System;
using System.Net;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Tests for KeyService public key retrieval operations.
    /// Note: KeyService creates its own HttpClient internally, so these tests focus on
    /// model validation, options configuration, and serialization correctness.
    /// </summary>
    public class KeyServiceTests
    {
        private const string BaseUrl = "https://api.test.com";
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        #region Constructor Tests

        [Fact]
        public void Constructor_WithValidParameters_CreatesInstance()
        {
            // Arrange & Act
            var service = new KeyService(BaseUrl, () => "test-token");

            // Assert
            service.Should().NotBeNull();
        }

        [Fact]
        public void Constructor_WithOptions_CreatesInstance()
        {
            // Arrange
            var options = new KeyServiceOptions
            {
                Timeout = new HttpTimeoutConfig { ApiTimeout = TimeSpan.FromSeconds(30) },
                Retry = new RetryConfig { MaxRetries = 5, BaseDelay = TimeSpan.FromSeconds(2) },
                UserAgent = "TestAgent/1.0"
            };

            // Act
            var service = new KeyService(BaseUrl, () => null, options);

            // Assert
            service.Should().NotBeNull();
        }

        [Fact]
        public void Constructor_WithNullToken_CreatesInstance()
        {
            // Arrange & Act
            var service = new KeyService(BaseUrl, () => null);

            // Assert
            service.Should().NotBeNull();
        }

        #endregion

        #region Response Shape Tests

        private static readonly string BundleJson = JsonSerializer.Serialize(TestKeys.Primary.PublicKeyBundle);
        private static readonly string BundleMember = "\"publicKeyBundle\":" + BundleJson;
        private static readonly string Fingerprint = TestKeys.Primary.Fingerprint;
        private static readonly string GoodRecord = "{\"id\":\"party_1\"," + BundleMember + ",\"fingerprint\":\"" + Fingerprint + "\"}";

        private static KeyService ServiceAnswering(byte[] body)
        {
            var stub = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body)
            });
            return new KeyService(new HttpClient(stub) { BaseAddress = new Uri(BaseUrl) });
        }

        private static KeyService ServiceAnswering(string body) => ServiceAnswering(System.Text.Encoding.UTF8.GetBytes(body));

        public static System.Collections.Generic.IEnumerable<object[]> MalformedRecords()
        {
            var fp = "\"fingerprint\":\"" + Fingerprint + "\"";
            var bundle = BundleMember;
            yield return new object[] { "\"party_2\"" };
            yield return new object[] { "{" + bundle + "," + fp + "}" };
            yield return new object[] { "{\"id\":\"\"," + bundle + "," + fp + "}" };
            yield return new object[] { "{\"id\":5," + bundle + "," + fp + "}" };
            yield return new object[] { "{\"id\":\"party_2\"," + fp + "}" };
            yield return new object[] { "{\"id\":\"party_2\",\"publicKeyBundle\":null," + fp + "}" };
            yield return new object[] { "{\"id\":\"party_2\",\"publicKey\":" + bundle.Substring("\"publicKeyBundle\":".Length) + "," + fp + "}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + "}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":\"\"}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":5}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + "," + fp + ",\"isDelegate\":\"party_1\"}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + "," + fp + ",\"isDelegate\":[\"party_1\",7]}" };
            yield return new object[] { "{\"id\":\"party_2\"," + bundle + "," + fp + ",\"isDelegate\":null}" };
        }

        [Theory]
        [MemberData(nameof(MalformedRecords))]
        public async Task FetchPartyKeysAsync_MalformedPartyRecord_FailsTheWholeLookupWithInvalidResponse(string record)
        {
            // A record that is not the server's shape is never dropped silently: the same rule in every SDK
            var service = ServiceAnswering("{\"parties\":[" + GoodRecord + "," + record + "]}");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.FetchPartyKeysAsync(new[] { "party_1", "party_2" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(KeyService.InvalidPartyKeysResponseMessage);
            ex.Details.Should().BeNull();
        }

        [Fact]
        public async Task FetchPartyKeysAsync_FirstBadRecordInAnswerOrderIsTheOneThatFailsTheLookup()
        {
            // The first bad record in answer order refuses the answer; records after it are never read
            var service = ServiceAnswering("{\"parties\":[" + GoodRecord + ",\"x\",{\"id\":\"\"}]}");

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.FetchPartyKeysAsync(new[] { "party_1" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task FetchPartyKeysAsync_BundleThatIsNotValid_IsKeptForTheBuilderToRefuse()
        {
            var service = ServiceAnswering("{\"parties\":[{\"id\":\"party_1\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"},\"fingerprint\":\"f\"},"
                + "{\"id\":\"party_2\",\"publicKeyBundle\":\"not an object\",\"fingerprint\":\"g\"}]}");

            var keys = await service.FetchPartyKeysAsync(new[] { "party_1", "party_2" });

            keys.Should().HaveCount(2);
            keys[0].PublicKeyBundle.Should().NotBeNull();
            keys[0].PublicKeyBundle!.Suite.Should().Be("CAPSARA-PQ1");
            keys[0].PublicKeyBundle!.MlKem1024PublicKey.Should().BeNull();
            keys[1].PublicKeyBundle.Should().NotBeNull();
            keys[1].Fingerprint.Should().Be("g");
        }

        [Fact]
        public async Task FetchPartyKeysAsync_ValidBody_ReturnsRecordsWithBundleAndFingerprint()
        {
            var service = ServiceAnswering("{\"parties\":[" + GoodRecord + "]}");

            var keys = await service.FetchPartyKeysAsync(new[] { "party_1" });

            keys.Should().ContainSingle();
            keys[0].Id.Should().Be("party_1");
            keys[0].Fingerprint.Should().Be(Fingerprint);
            keys[0].IsDelegate.Should().BeNull();
            keys[0].PublicKeyBundle!.Fingerprint().Should().Be(Fingerprint);
        }

        [Fact]
        public async Task FetchPartyKeysAsync_PartiesMissingOrNotAnArray_IsInvalidResponse()
        {
            foreach (var body in new[] { "{}", "{\"parties\":null}", "{\"parties\":\"party_1\"}", "{\"parties\":{}}", "[]", "\"ok\"", "5", "null" })
            {
                var ex = await Assert.ThrowsAsync<CapsaraException>(() => ServiceAnswering(body).FetchPartyKeysAsync(new[] { "party_1" }));

                ex.Code.Should().Be("INVALID_RESPONSE", body);
                ex.StatusCode.Should().Be(0, body);
                ex.Message.Should().Be(KeyService.InvalidPartyKeysResponseMessage, body);
            }
        }

        [Fact]
        public async Task FetchPartyKeysAsync_BodyThatIsNotJsonOrIsTruncated_IsInvalidResponse()
        {
            var valid = "{\"parties\":[" + GoodRecord + "]}";
            foreach (var body in new[] { "not json", "", "   ", valid.Substring(0, valid.Length / 2), valid.Substring(0, valid.Length - 1), valid + " trailing" })
            {
                var ex = await Assert.ThrowsAsync<CapsaraException>(() => ServiceAnswering(body).FetchPartyKeysAsync(new[] { "party_1" }));

                ex.Code.Should().Be("INVALID_RESPONSE", body);
                ex.Message.Should().Be(KeyService.InvalidPartyKeysResponseMessage, body);
            }
        }

        [Fact]
        public async Task FetchPartyKeysAsync_NestedDeeperThan64Levels_IsInvalidResponse()
        {
            var deep = new string('[', 70) + new string(']', 70);
            var body = "{\"parties\":[" + GoodRecord + "],\"extra\":" + deep + "}";

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => ServiceAnswering(body).FetchPartyKeysAsync(new[] { "party_1" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        #endregion

        #region JSON Text Faults

        private static readonly string Valid = "{\"parties\":[" + GoodRecord + ",{\"id\":\"party_2\"," + BundleMember + ",\"fingerprint\":\"" + Fingerprint + "\"}]}";

        // One member name of party_2's public key bundle (the last "suite" in the text) written twice
        private static string DuplicateInsideBundle()
        {
            var at = Valid.LastIndexOf("\"suite\":\"CAPSARA-PQ1\"", StringComparison.Ordinal);
            var member = "\"suite\":\"CAPSARA-PQ1\"";
            return Valid.Substring(0, at) + member + "," + Valid.Substring(at);
        }

        private static string DuplicateInsideRecord() => Valid.Replace("\"id\":\"party_2\"", "\"id\":\"party_2\",\"id\":\"party_2\"");

        private static string DuplicateAtTopLevel() => "{\"parties\":[]," + Valid.Substring(1);

        [Fact]
        public async Task FetchPartyKeysAsync_SameTextWithoutTheDuplicate_IsAccepted()
        {
            var keys = await ServiceAnswering(Valid).FetchPartyKeysAsync(new[] { "party_1", "party_2" });

            keys.Select(k => k.Id).Should().Equal("party_1", "party_2");
        }

        [Fact]
        public async Task FetchPartyKeysAsync_DuplicateMemberInsideAPublicKeyBundle_IsInvalidPublicKey()
        {
            var text = DuplicateInsideBundle();
            text.Should().NotBe(Valid);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => ServiceAnswering(text).FetchPartyKeysAsync(new[] { "party_1", "party_2" }));

            ex.Code.Should().Be("INVALID_PUBLIC_KEY");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(Capsara.SDK.Internal.Crypto.SuiteCodes.MessageFor(Capsara.SDK.Internal.Crypto.SuiteCodes.InvalidPublicKey));
        }

        [Theory]
        [InlineData("record")]
        [InlineData("topLevel")]
        public async Task FetchPartyKeysAsync_DuplicateMemberElsewhere_IsValidationError(string where)
        {
            var text = where == "record" ? DuplicateInsideRecord() : DuplicateAtTopLevel();
            text.Should().NotBe(Valid);

            var ex = await Assert.ThrowsAsync<CapsaraException>(() => ServiceAnswering(text).FetchPartyKeysAsync(new[] { "party_1", "party_2" }));

            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be("Invalid JSON: duplicate member name.");
        }

        [Fact]
        public async Task FetchPartyKeysAsync_BytesThatAreNotValidUtf8_IsInvalidResponse()
        {
            var ex = await Assert.ThrowsAsync<CapsaraException>(
                () => ServiceAnswering(new byte[] { 0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d }).FetchPartyKeysAsync(new[] { "party_1" }));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Message.Should().Be(Capsara.SDK.Internal.Services.KeyService.InvalidPartyKeysResponseMessage);
        }

        #endregion

        #region Parity Vectors

        [Fact]
        public async Task FetchPartyKeysAsync_ServerShapeIsAcceptedAndEveryMalformedBodyInTheSharedVectorsIsInvalidResponse()
        {
            // The server always writes id, publicKeyBundle and fingerprint; isDelegate only as a list of
            // party ids; parties is always an array
            using var vectors = Capsara.SDK.Tests.Helpers.ParityVectors.Load();
            var partyKeys = vectors.RootElement.GetProperty("partyKeys");
            var message = partyKeys.GetProperty("message").GetString();

            var parties = await ServiceAnswering(partyKeys.GetProperty("valid").GetRawText())
                .FetchPartyKeysAsync(new[] { "party_1", "party_2" });
            parties.Should().HaveCount(2);
            parties[1].IsDelegate.Should().Equal("party_1");

            foreach (var malformed in partyKeys.GetProperty("malformed").EnumerateArray())
            {
                var name = malformed.GetProperty("name").GetString();
                var service = ServiceAnswering(malformed.GetProperty("body").GetRawText());

                var ex = await Assert.ThrowsAsync<CapsaraException>(() => service.FetchPartyKeysAsync(new[] { "party_1", "party_2" }));

                ex.Code.Should().Be("INVALID_RESPONSE", name);
                ex.StatusCode.Should().Be(0, name);
                ex.Message.Should().Be(message, name);
            }
        }

        #endregion

        #region PartyKey Model Tests

        [Fact]
        public void PartyKey_DefaultValues_AreCorrect()
        {
            var partyKey = new PartyKey();

            partyKey.Id.Should().BeNullOrEmpty();
            partyKey.PublicKeyBundle.Should().BeNull();
            partyKey.Fingerprint.Should().BeNullOrEmpty();
            partyKey.IsDelegate.Should().BeNull();
        }

        [Fact]
        public void PartyKey_ForParty_CarriesBundleAndFingerprintOfTheKey()
        {
            var partyKey = TestKeys.Primary.ForParty("party_test", new[] { "party_other" });

            partyKey.Id.Should().Be("party_test");
            partyKey.PublicKeyBundle.Should().BeSameAs(TestKeys.Primary.PublicKeyBundle);
            partyKey.Fingerprint.Should().Be(TestKeys.Primary.Fingerprint);
            partyKey.IsDelegate.Should().Equal("party_other");
        }

        [Fact]
        public void PartyKey_DeserializesFromJson_WithTheBundleAsAnObject()
        {
            var json = "{\"id\":\"party_json\"," + BundleMember + ",\"fingerprint\":\"" + Fingerprint + "\"}";

            var partyKey = JsonSerializer.Deserialize<PartyKey>(json, JsonOptions);

            partyKey.Should().NotBeNull();
            partyKey!.Id.Should().Be("party_json");
            partyKey.PublicKeyBundle!.Suite.Should().Be("CAPSARA-PQ1");
            partyKey.PublicKeyBundle.MlKem1024PublicKey.Should().Be(TestKeys.Primary.PublicKeyBundle.MlKem1024PublicKey);
            partyKey.Fingerprint.Should().Be(Fingerprint);
        }

        [Fact]
        public void PartyKey_SerializesBundleAsAnObjectNeverAString()
        {
            var partyKey = TestKeys.Primary.ForParty("party_serialize");

            var json = JsonSerializer.Serialize(partyKey, JsonOptions);
            using var document = JsonDocument.Parse(json);

            document.RootElement.GetProperty("publicKeyBundle").ValueKind.Should().Be(JsonValueKind.Object);
            document.RootElement.TryGetProperty("publicKey", out _).Should().BeFalse();
            var deserialized = JsonSerializer.Deserialize<PartyKey>(json, JsonOptions);
            deserialized!.Fingerprint.Should().Be(Fingerprint);
        }

        [Fact]
        public void PartyKey_IgnoresAnEmailField()
        {
            var json = "{\"id\":\"party_email\",\"email\":\"test@example.com\"," + BundleMember + ",\"fingerprint\":\"" + Fingerprint + "\"}";

            var partyKey = JsonSerializer.Deserialize<PartyKey>(json, JsonOptions);

            partyKey.Should().NotBeNull();
            partyKey!.Id.Should().Be("party_email");
            partyKey.Fingerprint.Should().Be(Fingerprint);
            typeof(PartyKey).GetProperty("Email").Should().BeNull();
        }

        #endregion

        #region KeyServiceOptions Tests

        [Fact]
        public void KeyServiceOptions_DefaultValues_AreNull()
        {
            // Act
            var options = new KeyServiceOptions();

            // Assert
            options.Timeout.Should().BeNull();
            options.Retry.Should().BeNull();
            options.UserAgent.Should().BeNull();
        }

        [Fact]
        public void KeyServiceOptions_WithValues_StoresCorrectly()
        {
            // Arrange & Act
            var options = new KeyServiceOptions
            {
                Timeout = new HttpTimeoutConfig { ApiTimeout = TimeSpan.FromSeconds(30) },
                Retry = new RetryConfig { MaxRetries = 5 },
                UserAgent = "CustomAgent/2.0"
            };

            // Assert
            options.Timeout.Should().NotBeNull();
            options.Timeout!.ApiTimeout.Should().Be(TimeSpan.FromSeconds(30));
            options.Retry.Should().NotBeNull();
            options.Retry!.MaxRetries.Should().Be(5);
            options.UserAgent.Should().Be("CustomAgent/2.0");
        }

        #endregion

        #region Party Keys Response Model Tests

        [Fact]
        public void PartyKeysResponse_DeserializesCorrectly()
        {
            // Arrange
            var json = @"{
                ""parties"": [
                    {
                        ""id"": ""party_1"",
                        ""publicKey"": ""-----BEGIN PUBLIC KEY-----\nKey1\n-----END PUBLIC KEY-----"",
                        ""fingerprint"": ""SHA256:fp1""
                    },
                    {
                        ""id"": ""party_2"",
                        ""publicKey"": ""-----BEGIN PUBLIC KEY-----\nKey2\n-----END PUBLIC KEY-----"",
                        ""fingerprint"": ""SHA256:fp2""
                    }
                ]
            }";

            // Act
            var response = JsonSerializer.Deserialize<PartyKeysResponse>(json, JsonOptions);

            // Assert
            response.Should().NotBeNull();
            response!.Parties.Should().HaveCount(2);
            response.Parties[0].Id.Should().Be("party_1");
            response.Parties[1].Id.Should().Be("party_2");
        }

        [Fact]
        public void PartyKeysResponse_EmptyParties_DeserializesCorrectly()
        {
            // Arrange
            var json = @"{ ""parties"": [] }";

            // Act
            var response = JsonSerializer.Deserialize<PartyKeysResponse>(json, JsonOptions);

            // Assert
            response.Should().NotBeNull();
            response!.Parties.Should().BeEmpty();
        }

        #endregion

        #region Request Body Model Tests

        [Fact]
        public void PartyKeysRequest_SerializesCorrectly()
        {
            // Arrange
            var request = new PartyKeysRequest
            {
                PartyIds = new[] { "party_1", "party_2", "party_3" },
                IncludeDelegates = true
            };

            // Act
            var json = JsonSerializer.Serialize(request, JsonOptions);
            var deserialized = JsonSerializer.Deserialize<PartyKeysRequest>(json, JsonOptions);

            // Assert
            deserialized.Should().NotBeNull();
            deserialized!.PartyIds.Should().HaveCount(3);
            deserialized.IncludeDelegates.Should().BeTrue();
        }

        [Fact]
        public void PartyKeysRequest_ExplicitKey_ExcludesDelegates()
        {
            // Arrange
            var request = new PartyKeysRequest
            {
                PartyIds = new[] { "party_1" },
                IncludeDelegates = false
            };

            // Act
            var json = JsonSerializer.Serialize(request, JsonOptions);

            // Assert
            json.Should().Contain("\"includeDelegates\":false");
        }

        #endregion

        #region Validation Tests

        [Theory]
        [InlineData("party_valid123")]
        [InlineData("party_a")]
        [InlineData("party_0")]
        public void PartyId_ValidFormats_Accepted(string partyId)
        {
            // Arrange
            var partyKey = new PartyKey { Id = partyId };

            // Assert
            partyKey.Id.Should().Be(partyId);
        }

        [Fact]
        public void PartyKey_Fingerprint_IsSixtyFourLowercaseHexCharacters()
        {
            TestKeys.Primary.Fingerprint.Should().MatchRegex("^[0-9a-f]{64}$");
            TestKeys.Primary.ForParty("party_a").Fingerprint.Should().Be(TestKeys.Primary.PublicKeyBundle.Fingerprint());
        }

        #endregion

        #region Retry and Timeout Configuration Tests

        [Fact]
        public void KeyService_WithCustomRetryConfig_AppliesConfig()
        {
            // Arrange
            var retryConfig = new RetryConfig
            {
                MaxRetries = 5,
                BaseDelay = TimeSpan.FromMilliseconds(500),
                MaxDelay = TimeSpan.FromSeconds(30)
            };

            // Act
            var options = new KeyServiceOptions { Retry = retryConfig };
            var service = new KeyService(BaseUrl, () => "token", options);

            // Assert
            service.Should().NotBeNull();
        }

        [Fact]
        public void KeyService_WithCustomTimeout_AppliesConfig()
        {
            // Arrange
            var timeoutConfig = new HttpTimeoutConfig
            {
                ApiTimeout = TimeSpan.FromMinutes(5),
                ConnectTimeout = TimeSpan.FromSeconds(10)
            };

            // Act
            var options = new KeyServiceOptions { Timeout = timeoutConfig };
            var service = new KeyService(BaseUrl, () => "token", options);

            // Assert
            service.Should().NotBeNull();
        }

        #endregion

        #region Error Response Model Tests

        [Fact]
        public void ErrorResponse_Deserializes_ForKeyNotFound()
        {
            // Arrange
            var json = @"{
                ""error"": {
                    ""code"": ""PARTY_NOT_FOUND"",
                    ""message"": ""Party not found"",
                    ""details"": { ""partyId"": ""party_missing"" }
                }
            }";

            // Act
            using var doc = JsonDocument.Parse(json);
            var errorElement = doc.RootElement.GetProperty("error");

            // Assert
            errorElement.GetProperty("code").GetString().Should().Be("PARTY_NOT_FOUND");
            errorElement.GetProperty("message").GetString().Should().Be("Party not found");
            errorElement.GetProperty("details").GetProperty("partyId").GetString().Should().Be("party_missing");
        }

        [Fact]
        public void CapsaraException_FromPartyNotFound_CreatesCorrectException()
        {
            // Arrange
            var responseBody = @"{
                ""error"": {
                    ""code"": ""PARTY_NOT_FOUND"",
                    ""message"": ""Party not found""
                }
            }";

            // Act
            var exception = CapsaraException.FromHttpResponse(HttpStatusCode.NotFound, responseBody);

            // Assert
            exception.Code.Should().Be("PARTY_NOT_FOUND");
            exception.StatusCode.Should().Be(404);
        }

        #endregion

        #region Large Batch Handling Tests

        [Fact]
        public void LargeBatch_PartyIds_SerializesCorrectly()
        {
            // Arrange
            var largePartyIds = new string[100];
            for (int i = 0; i < 100; i++)
            {
                largePartyIds[i] = $"party_{i}";
            }

            var request = new PartyKeysRequest
            {
                PartyIds = largePartyIds,
                IncludeDelegates = true
            };

            // Act
            var json = JsonSerializer.Serialize(request, JsonOptions);
            var deserialized = JsonSerializer.Deserialize<PartyKeysRequest>(json, JsonOptions);

            // Assert
            deserialized.Should().NotBeNull();
            deserialized!.PartyIds.Should().HaveCount(100);
            deserialized.PartyIds[0].Should().Be("party_0");
            deserialized.PartyIds[99].Should().Be("party_99");
        }

        #endregion

        #region Request Splitting Tests

        private static (KeyService Service, Capsara.SDK.Tests.Helpers.StubHttpHandler Stub) CreateSplittingService(
            Func<string[], string> respond)
        {
            var stub = new Capsara.SDK.Tests.Helpers.StubHttpHandler(r =>
            {
                using var doc = JsonDocument.Parse(r.Body!);
                var ids = System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Select(doc.RootElement.GetProperty("ids").EnumerateArray(), e => e.GetString()!));
                return Capsara.SDK.Tests.Helpers.StubHttpHandler.Json(HttpStatusCode.OK, respond(ids));
            });
            return (new KeyService(new HttpClient(stub) { BaseAddress = new Uri(BaseUrl) }), stub);
        }

        private static readonly JsonElement SplitBundle = JsonDocument.Parse(BundleJson).RootElement.Clone();

        private static string Parties(System.Collections.Generic.IEnumerable<string> ids) =>
            JsonSerializer.Serialize(new { parties = System.Linq.Enumerable.Select(ids, id => new { id, publicKeyBundle = SplitBundle, fingerprint = "fp-" + id }) });

        private static string[] Ids(int count) =>
            System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Select(System.Linq.Enumerable.Range(0, count), i => $"party_{i}"));

        private static int IdCount(Capsara.SDK.Tests.Helpers.RecordedRequest r)
        {
            using var doc = JsonDocument.Parse(r.Body!);
            return doc.RootElement.GetProperty("ids").GetArrayLength();
        }

        [Fact]
        public async Task FetchPartyKeys_AtCap_SendsOneRequest()
        {
            var (service, stub) = CreateSplittingService(Parties);

            var keys = await service.FetchPartyKeysAsync(Ids(500));

            stub.Requests.Should().ContainSingle();
            keys.Should().HaveCount(500);
        }

        [Fact]
        public async Task FetchPartyKeys_OverCap_SplitsAt500AndMergesInOrder()
        {
            var (service, stub) = CreateSplittingService(Parties);

            var keys = await service.FetchPartyKeysAsync(Ids(1001));

            System.Linq.Enumerable.Select(stub.Requests, IdCount).Should().Equal(500, 500, 1);
            keys.Should().HaveCount(1001);
            keys[0].Id.Should().Be("party_0");
            keys[1000].Id.Should().Be("party_1000");
        }

        [Fact]
        public async Task FetchPartyKeys_DuplicateIds_AreSentOnce()
        {
            var (service, stub) = CreateSplittingService(Parties);
            var ids = System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Concat(Ids(500), Ids(10)));

            await service.FetchPartyKeysAsync(ids);

            stub.Requests.Should().ContainSingle();
            IdCount(stub.Requests[0]).Should().Be(500);
        }

        [Fact]
        public async Task FetchPartyKeys_DelegateInSeveralPages_IsMergedWithAllPrincipals()
        {
            var (service, _) = CreateSplittingService(ids => JsonSerializer.Serialize(new
            {
                parties = new object[]
                {
                    new { id = ids[0], publicKeyBundle = SplitBundle, fingerprint = "fp" },
                    new { id = "party_delegate", publicKeyBundle = SplitBundle, fingerprint = "fp-d", isDelegate = new[] { ids[0] } }
                }
            }));

            var keys = await service.FetchPartyKeysAsync(Ids(501));

            var delegateKey = System.Linq.Enumerable.Single(keys, k => k.Id == "party_delegate");
            delegateKey.IsDelegate.Should().BeEquivalentTo(new[] { "party_0", "party_500" });
        }

        [Fact]
        public async Task FetchPartyKeys_LaterPageFails_Throws()
        {
            var calls = 0;
            var stub = new Capsara.SDK.Tests.Helpers.StubHttpHandler(_ => ++calls == 1
                ? Capsara.SDK.Tests.Helpers.StubHttpHandler.Json(HttpStatusCode.OK, "{\"parties\":[]}")
                : Capsara.SDK.Tests.Helpers.StubHttpHandler.Json(HttpStatusCode.BadRequest, "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Too many ids\"}}"));
            var service = new KeyService(new HttpClient(stub) { BaseAddress = new Uri(BaseUrl) });

            Func<Task> act = () => service.FetchPartyKeysAsync(Ids(600));

            (await act.Should().ThrowAsync<CapsaraException>()).Which.Code.Should().Be("VALIDATION_ERROR");
        }

        #endregion
    }

    /// <summary>
    /// Model for party keys request body.
    /// </summary>
    internal class PartyKeysRequest
    {
        [System.Text.Json.Serialization.JsonPropertyName("partyIds")]
        public string[] PartyIds { get; set; } = Array.Empty<string>();

        [System.Text.Json.Serialization.JsonPropertyName("includeDelegates")]
        public bool IncludeDelegates { get; set; }
    }

    /// <summary>
    /// Model for party keys response.
    /// </summary>
    internal class PartyKeysResponse
    {
        [System.Text.Json.Serialization.JsonPropertyName("parties")]
        public PartyKey[] Parties { get; set; } = Array.Empty<PartyKey>();
    }
}
