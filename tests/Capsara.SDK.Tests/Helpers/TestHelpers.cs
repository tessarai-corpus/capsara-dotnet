using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Models;
using RichardSzalay.MockHttp;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// Test helper utilities for SDK tests.
    /// </summary>
    public static class TestHelpers
    {
        // Serialized the way the server sends its bodies: camelCase, and a field it has no value for is
        // omitted (the server never writes null for isDelegate, nextCursor, prevCursor or expiresAt)
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };

        /// <summary>
        /// Create a mock HTTP client with the given handler.
        /// </summary>
        public static HttpClient CreateMockHttpClient(MockHttpMessageHandler mockHandler, string baseUrl = "https://api.test.com")
        {
            var client = mockHandler.ToHttpClient();
            client.BaseAddress = new Uri(baseUrl);
            return client;
        }

        /// <summary>
        /// Create a mock HTTP response with JSON content.
        /// </summary>
        public static StringContent JsonContent<T>(T data)
        {
            return new StringContent(
                JsonSerializer.Serialize(data, JsonOptions),
                Encoding.UTF8,
                "application/json");
        }

        /// <summary>
        /// Create a JSON response string.
        /// </summary>
        public static string ToJson<T>(T data)
        {
            return JsonSerializer.Serialize(data, JsonOptions);
        }

        /// <summary>
        /// Text that is not a private key bundle.
        /// </summary>
        public const string NotAPrivateKeyBundle = "not a key";

        /// <summary>
        /// A PEM block of the kind the old RSA keys used: not a private key bundle either.
        /// </summary>
        public const string PemShapedPrivateKey = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";

        /// <summary>
        /// Generate a fresh test key bundle.
        /// </summary>
        public static TestKey GenerateTestKey() => TestKeys.Generate();

        /// <summary>
        /// Generate a test AES-256 master key.
        /// </summary>
        public static byte[] GenerateTestMasterKey()
        {
            var key = new byte[32];
            using var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
            rng.GetBytes(key);
            return key;
        }

        /// <summary>
        /// Create a test party ID.
        /// </summary>
        public static string GeneratePartyId()
        {
            return $"party_{Guid.NewGuid():N}".Substring(0, 20);
        }

        /// <summary>
        /// Create a test capsa ID.
        /// </summary>
        public static string GenerateCapsaId()
        {
            return $"capsa_{Guid.NewGuid():N}".Substring(0, 28);
        }

        /// <summary>
        /// Create a test file ID.
        /// </summary>
        public static string GenerateFileId()
        {
            return $"file_{Guid.NewGuid():N}".Substring(0, 20) + ".enc";
        }

        /// <summary>
        /// Create a test IV (12 bytes for AES-GCM).
        /// </summary>
        public static byte[] GenerateTestIV()
        {
            var iv = new byte[12];
            using var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
            rng.GetBytes(iv);
            return iv;
        }

        /// <summary>
        /// Create a mock AuthResponse.
        /// </summary>
        public static AuthResponse CreateMockAuthResponse(string? partyId = null)
        {
            return new AuthResponse
            {
                Party = new PartyInfo
                {
                    Id = partyId ?? GeneratePartyId(),
                    Email = "test@example.com",
                    Name = "Test User",
                    Kind = "user"
                },
                AccessToken = "mock-access-token",
                RefreshToken = "mock-refresh-token",
                ExpiresIn = 3600
            };
        }

        /// <summary>
        /// Create a mock PartyKey for a test key (a fresh key when none is given).
        /// </summary>
        public static PartyKey CreateMockPartyKey(string? partyId = null, TestKey? key = null)
        {
            key ??= GenerateTestKey();
            return key.ForParty(partyId ?? GeneratePartyId());
        }

        /// <summary>
        /// Party keys for the creator and the builder's recipient, both on the creator's key.
        /// </summary>
        public static PartyKey[] CreatorAndRecipientKeys(Capsara.SDK.Builder.CapsaBuilder builder, string creatorId, TestKey creatorKey)
        {
            var keys = new List<PartyKey> { CreateMockPartyKey(creatorId, creatorKey) };
            foreach (var recipientId in builder.GetRecipientIds())
            {
                if (recipientId != creatorId)
                {
                    keys.Add(CreateMockPartyKey(recipientId, creatorKey));
                }
            }

            return keys.ToArray();
        }

        /// <summary>
        /// Create a mock Capsa response with nothing in it that is signed or encrypted.
        /// </summary>
        public static Capsa CreateMockCapsa(
            string? capsaId = null,
            string? creatorId = null,
            EncryptedFile[]? files = null)
        {
            return new Capsa
            {
                Id = capsaId ?? GenerateCapsaId(),
                Creator = creatorId ?? GeneratePartyId(),
                CreatedAt = DateTimeOffset.UtcNow.ToString("o"),
                UpdatedAt = DateTimeOffset.UtcNow.ToString("o"),
                Status = CapsaStatus.Active,
                Version = "3.0.0",
                Suite = "CAPSARA-PQ1",
                Files = files ?? Array.Empty<EncryptedFile>(),
                Keychain = new CapsaKeychain
                {
                    Keys = Array.Empty<KeychainEntry>(),
                    Digests = Array.Empty<string>()
                },
                AccessControl = new CapsaAccessControl(),
                TotalSize = 0
            };
        }

        /// <summary>Fixed creation time of every capsa response these helpers write.</summary>
        public const string ResponseTimestamp = "2026-01-01T00:00:00.000Z";

        /// <summary>
        /// Build a small capsa with the real builder: the creator sends it to the recipient (the same
        /// party for a self-send). The expiration is 30 days from now.
        /// </summary>
        /// <param name="creatorId">Creator party ID.</param>
        /// <param name="creator">Creator's key.</param>
        /// <param name="recipientId">Recipient party ID.</param>
        /// <param name="recipient">Recipient's key.</param>
        /// <param name="subject">Subject, or null for none.</param>
        /// <param name="body">Body, or null for none.</param>
        /// <param name="structured">Structured data, or null for none.</param>
        /// <param name="files">Files to add, or null for none.</param>
        /// <param name="extraPartyKeys">Further party records for the build (for example delegates of the recipient).</param>
        /// <param name="configure">Last changes to the builder before it builds.</param>
        /// <returns>The built capsa.</returns>
        public static async Task<Capsara.SDK.Builder.BuiltCapsa> BuildCapsaAsync(
            string creatorId,
            TestKey creator,
            string recipientId,
            TestKey recipient,
            string? subject = "Test subject",
            string? body = "Test body",
            IDictionary<string, object>? structured = null,
            IEnumerable<FileInput>? files = null,
            PartyKey[]? extraPartyKeys = null,
            Action<Capsara.SDK.Builder.CapsaBuilder>? configure = null)
        {
            using var builder = new Capsara.SDK.Builder.CapsaBuilder(creatorId, creator.PrivateKeyBundle);
            builder.AddRecipient(recipientId);
            if (subject != null) builder.WithSubject(subject);
            if (body != null) builder.WithBody(body);
            if (structured != null) builder.WithStructured(structured);
            if (files != null) builder.AddFiles(files);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
            configure?.Invoke(builder);

            var keys = new List<PartyKey> { creator.ForParty(creatorId) };
            if (recipientId != creatorId)
            {
                keys.Add(recipient.ForParty(recipientId));
            }
            if (extraPartyKeys != null) keys.AddRange(extraPartyKeys);
            return await builder.BuildAsync(keys.ToArray()).ConfigureAwait(false);
        }

        /// <summary>
        /// The server's answer to GET /api/capsas/:id for a built capsa, as a mutable JSON object so a
        /// test can change one member before it serializes. It is what the caller sees: the capsa as
        /// uploaded with its id, creator, times, status and the creator's signing keys added, a keychain
        /// of only the caller's own entry (or the entry that acts for the caller) and the entry digest
        /// of every entry of the built keychain, in order.
        /// </summary>
        /// <param name="built">The built capsa.</param>
        /// <param name="creatorPartyId">The creator's party ID.</param>
        /// <param name="creator">The creator's generated key bundle.</param>
        /// <param name="callerPartyId">The party that fetches the capsa.</param>
        /// <returns>The response body.</returns>
        public static JsonObject ResponseObjectFor(
            Capsara.SDK.Builder.BuiltCapsa built,
            string creatorPartyId,
            GeneratedKeyBundle creator,
            string callerPartyId)
        {
            var capsa = built.Capsa;
            var body = JsonNode.Parse(Capsara.SDK.Internal.Upload.MultipartBuilder.SerializeCapsa(capsa))!.AsObject();
            body.Remove("packageId");
            body.Remove("keychain");

            long totalSize = 0;
            foreach (var file in capsa.Files)
            {
                totalSize += file.Size;
            }

            CreatorSigningKeys signingKeys;
            using (var loaded = KeyBundles.LoadPrivateBundle(creator.PrivateKeyBundle))
            {
                signingKeys = KeyBundles.CreatorSigningKeysOf(loaded.PublicKeys);
            }

            var own = new JsonArray();
            var digests = new JsonArray();
            foreach (var entry in capsa.Keychain.Keys)
            {
                var text = JsonSerializer.Serialize(entry, JsonOptions);
                using (var document = JsonDocument.Parse(text))
                {
                    digests.Add(CapsaDigests.EntryDigest(capsa.PackageId, creatorPartyId, document.RootElement));
                }
                var isOwn = entry.Party == callerPartyId;
                var actsForCaller = entry.ActingFor != null && Array.IndexOf(entry.ActingFor, callerPartyId) >= 0;
                if (isOwn || actsForCaller)
                {
                    own.Add(JsonNode.Parse(text));
                }
            }

            var response = new JsonObject
            {
                ["id"] = capsa.PackageId,
                ["createdAt"] = ResponseTimestamp,
                ["updatedAt"] = ResponseTimestamp,
                ["status"] = "active",
                ["creator"] = creatorPartyId,
                ["creatorSigningKeys"] = JsonSerializer.SerializeToNode(signingKeys, JsonOptions),
                ["keychain"] = new JsonObject { ["keys"] = own, ["digests"] = digests },
                ["totalSize"] = totalSize,
            };
            foreach (var member in body.ToList())
            {
                body.Remove(member.Key);
                response[member.Key] = member.Value;
            }
            return response;
        }

        /// <summary>
        /// The JSON text of the server's answer to GET /api/capsas/:id for a built capsa, as the caller
        /// sees it. See <see cref="ResponseObjectFor"/>.
        /// </summary>
        public static string ResponseJsonFor(
            Capsara.SDK.Builder.BuiltCapsa built,
            string creatorPartyId,
            GeneratedKeyBundle creator,
            string callerPartyId)
        {
            return ResponseObjectFor(built, creatorPartyId, creator, callerPartyId).ToJsonString();
        }

        /// <summary>
        /// Shape a built capsa the way GET /api/capsas/:id returns it, as the Capsa model.
        /// </summary>
        public static Capsa ToServerCapsa(
            Capsara.SDK.Builder.BuiltCapsa built,
            string creatorId,
            GeneratedKeyBundle creator,
            string viewerPartyId)
        {
            return JsonSerializer.Deserialize<Capsa>(ResponseJsonFor(built, creatorId, creator, viewerPartyId))!;
        }

        /// <summary>
        /// Open response text as the caller does: parse it with the client's own parser and decrypt it
        /// with a key ring holding the caller's private key bundle.
        /// </summary>
        /// <param name="responseJson">The capsa response body.</param>
        /// <param name="capsaId">The ID that was asked for.</param>
        /// <param name="caller">The caller's key.</param>
        /// <param name="callerPartyId">The caller's party ID.</param>
        /// <returns>The decrypted capsa. The caller disposes it.</returns>
        public static DecryptedCapsa DecryptResponse(string responseJson, string capsaId, GeneratedKeyBundle caller, string callerPartyId)
        {
            var parsed = CapsaDecryptor.ParseCapsaText(responseJson, capsaId);
            var ring = PrivateKeyRing.FromCurrent(caller.PrivateKeyBundle);
            return CapsaDecryptor.Decrypt(parsed, capsaId, ring, callerPartyId);
        }

        /// <summary>
        /// Decrypt a built capsa as the caller: write the server's response for the caller and open it.
        /// </summary>
        public static DecryptedCapsa DecryptFor(
            Capsara.SDK.Builder.BuiltCapsa built,
            string creatorPartyId,
            GeneratedKeyBundle creator,
            string callerPartyId,
            GeneratedKeyBundle caller)
        {
            var text = ResponseJsonFor(built, creatorPartyId, creator, callerPartyId);
            return DecryptResponse(text, built.Capsa.PackageId, caller, callerPartyId);
        }

        /// <summary>Task form of <see cref="DecryptFor"/>.</summary>
        public static Task<DecryptedCapsa> DecryptForAsync(
            Capsara.SDK.Builder.BuiltCapsa built,
            string creatorPartyId,
            GeneratedKeyBundle creator,
            string callerPartyId,
            GeneratedKeyBundle caller)
        {
            return Task.FromResult(DecryptFor(built, creatorPartyId, creator, callerPartyId, caller));
        }

        /// <summary>
        /// Create a mock EncryptedFile.
        /// </summary>
        public static EncryptedFile CreateMockEncryptedFile(string? fileId = null)
        {
            return new EncryptedFile
            {
                FileId = fileId ?? GenerateFileId(),
                Hash = HashProvider.ComputeHash(Encoding.UTF8.GetBytes("test")),
                Size = 100,
                OriginalSize = 100,
                IV = Base64Url.Encode(GenerateTestIV()),
                AuthTag = Base64Url.Encode(new byte[16]),
                EncryptedFilename = Base64Url.Encode(Encoding.UTF8.GetBytes("test.txt")),
                FilenameIV = Base64Url.Encode(GenerateTestIV()),
                FilenameAuthTag = Base64Url.Encode(new byte[16]),
                Mimetype = "text/plain",
                Compressed = false
            };
        }

        /// <summary>
        /// Create a mock AuditEntry.
        /// </summary>
        public static AuditEntry CreateMockAuditEntry(string action = "created", string? partyId = null)
        {
            return new AuditEntry
            {
                Timestamp = DateTimeOffset.UtcNow.ToString("o"),
                Party = partyId ?? GeneratePartyId(),
                Action = action,
                IpAddress = "127.0.0.1"
            };
        }

        /// <summary>
        /// Create a mock error response JSON.
        /// </summary>
        public static string CreateErrorResponse(string code, string message, Dictionary<string, object>? details = null)
        {
            var error = new
            {
                error = new
                {
                    code,
                    message,
                    details
                }
            };
            return JsonSerializer.Serialize(error, JsonOptions);
        }
    }

    /// <summary>
    /// Mock HTTP message handler for testing retry logic.
    /// </summary>
    public class MockRetryHandler : HttpMessageHandler
    {
        private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses = new();
        private readonly List<HttpRequestMessage> _requests = new();

        public IReadOnlyList<HttpRequestMessage> Requests => _requests;
        public int RequestCount => _requests.Count;

        public void AddResponse(HttpStatusCode statusCode, string? content = null)
        {
            _responses.Enqueue(_ => new HttpResponseMessage(statusCode)
            {
                // Always set Content to avoid null reference in RetryHandler.GetServerSuggestedDelayAsync
                Content = new StringContent(content ?? "", Encoding.UTF8, "application/json")
            });
        }

        public void AddResponse(Func<HttpRequestMessage, HttpResponseMessage> responseFactory)
        {
            _responses.Enqueue(responseFactory);
        }

        public void AddException(Exception exception)
        {
            _responses.Enqueue(_ => throw exception);
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            _requests.Add(request);

            if (_responses.Count == 0)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            }

            var factory = _responses.Dequeue();
            return Task.FromResult(factory(request));
        }
    }
}
