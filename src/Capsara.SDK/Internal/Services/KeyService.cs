using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Key service options.</summary>
    internal sealed class KeyServiceOptions
    {
        /// <summary>HTTP timeout configuration for key service requests.</summary>
        public HttpTimeoutConfig? Timeout { get; set; }

        /// <summary>Retry configuration for failed key service requests.</summary>
        public RetryConfig? Retry { get; set; }

        /// <summary>Custom User-Agent header value for HTTP requests.</summary>
        public string? UserAgent { get; set; }

        /// <summary>Renews the access token when a request is rejected with 401.</summary>
        internal ITokenRefresher? TokenRefresher { get; set; }

        /// <summary>Innermost HTTP handler; defaults to the shared connection pool.</summary>
        internal HttpMessageHandler? Transport { get; set; }
    }

    /// <summary>Party key management for fetching public keys.</summary>
    internal sealed class KeyService
    {
        private readonly HttpClient _http;
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        /// <summary>Initializes a new instance of the <see cref="KeyService"/> class.</summary>
        /// <param name="baseUrl">Base URL of the API.</param>
        /// <param name="getToken">Function that returns the current access token.</param>
        /// <param name="options">Optional key service configuration.</param>
        public KeyService(string baseUrl, Func<string?> getToken, KeyServiceOptions? options = null)
        {
            _http = HttpClientFactory.Create(
                baseUrl,
                getToken,
                options?.Timeout,
                options?.Retry,
                options?.UserAgent,
                options?.TokenRefresher,
                options?.Transport);
        }

        /// <summary>Initializes a new instance over an existing HTTP client.</summary>
        /// <param name="httpClient">HTTP client for API requests.</param>
        internal KeyService(HttpClient httpClient)
        {
            _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        }

        /// <summary>
        /// Fetch party keys from API (includes delegates).
        /// Uses POST to avoid URL length limits with large batches.
        /// </summary>
        /// <param name="partyIds">Array of party IDs.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Array of party keys (includes delegates).</returns>
        public async Task<PartyKey[]> FetchPartyKeysAsync(string[] partyIds, CancellationToken cancellationToken = default)
        {
            var ids = partyIds.Distinct().ToArray();
            if (ids.Length <= MaxIdsPerRequest)
            {
                return await FetchPageAsync(ids, cancellationToken).ConfigureAwait(false);
            }

            var merged = new Dictionary<string, PartyKey>();
            var order = new List<string>();
            for (int start = 0; start < ids.Length; start += MaxIdsPerRequest)
            {
                var page = new string[Math.Min(MaxIdsPerRequest, ids.Length - start)];
                Array.Copy(ids, start, page, 0, page.Length);

                foreach (var key in await FetchPageAsync(page, cancellationToken).ConfigureAwait(false))
                {
                    if (!merged.TryGetValue(key.Id, out var existing))
                    {
                        merged[key.Id] = key;
                        order.Add(key.Id);
                    }
                    else if (key.IsDelegate != null)
                    {
                        existing.IsDelegate = (existing.IsDelegate ?? Array.Empty<string>()).Union(key.IsDelegate).ToArray();
                    }
                }
            }

            return order.Select(id => merged[id]).ToArray();
        }

        /// <summary>Most party ids the API accepts in one keys request.</summary>
        internal const int MaxIdsPerRequest = 500;

        /// <summary>Message of the INVALID_RESPONSE for a party keys body that is not what the server sends; the same text in every SDK.</summary>
        public const string InvalidPartyKeysResponseMessage = "The server returned an unexpected party keys response body.";

        private static CapsaraException InvalidPartyKeysResponse(string? responseBody) =>
            new(InvalidPartyKeysResponseMessage, CapsaraException.InvalidResponseCode, 0, null, responseBody);

        /// <summary>
        /// Reads the party keys body. It holds public key bundles, so the SDK checks the text
        /// itself: bytes that are not valid UTF-8, a member name given twice or an unpaired
        /// surrogate are refused, never silently resolved. A fault inside a party's public key
        /// bundle is that bundle's error; anywhere else it is a validation error. Text that is not
        /// JSON, or not the server's shape, fails the whole call with INVALID_RESPONSE.
        /// </summary>
        internal static PartyKey[] ReadPartyKeysBody(byte[] responseBytes)
        {
            var read = StrictJson.Read(responseBytes);
            switch (read.Outcome)
            {
                case StrictJsonOutcome.Value:
                    break;
                case StrictJsonOutcome.NotUnicode:
                    // Only a capsa's own encoding is a validation error; any other body that is badly encoded is not the server's answer
                    throw InvalidPartyKeysResponse(null);
                case StrictJsonOutcome.Fault:
                    var holder = read.FaultHolder!;
                    var inBundle = holder.Count >= 3 && holder[0] is string first && first == "parties"
                        && holder[1] is int && holder[2] is string third && third == "publicKeyBundle";
                    throw inBundle
                        ? new CapsaraException(SuiteCodes.MessageFor(SuiteCodes.InvalidPublicKey), SuiteCodes.InvalidPublicKey, 0)
                        : new CapsaraException(read.FaultIsSurrogate ? ValidationMessages.NotUnicode : ValidationMessages.DuplicateMember, CapsaraException.ValidationErrorCode, 0);
                default:
                    throw InvalidPartyKeysResponse(null);
            }

            var root = read.Root;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("parties", out var parties)
                || parties.ValueKind != JsonValueKind.Array)
            {
                throw InvalidPartyKeysResponse(null);
            }
            return ReadPartyKeyRecords(parties);
        }

        /// <summary>
        /// Reads the party key records of a key service answer: in each, <c>id</c> and
        /// <c>fingerprint</c> are non-empty strings, <c>publicKeyBundle</c> is present, and
        /// <c>isDelegate</c> is sent only for a delegate and is then a list of party ids. The first
        /// record in answer order that is anything else refuses the whole answer with
        /// INVALID_RESPONSE: nothing is dropped silently, and the fingerprint a sender could
        /// compute is never used in place of a missing one. Whether the bundle is valid, and
        /// whether the fingerprint is its fingerprint, is checked by the builder before it wraps to it.
        /// </summary>
        internal static PartyKey[] ReadPartyKeyRecords(JsonElement parties)
        {
            var records = new List<PartyKey>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var party in parties.EnumerateArray())
            {
                var ok = party.ValueKind == JsonValueKind.Object
                    && IsNonEmptyString(party, "id")
                    && party.TryGetProperty("publicKeyBundle", out var bundle) && bundle.ValueKind != JsonValueKind.Null
                    && IsNonEmptyString(party, "fingerprint")
                    && IsDelegateShape(party);
                if (!ok) throw InvalidPartyKeysResponse(null);
                // Two records for one party refuse the whole answer
                if (!seen.Add(party.GetProperty("id").GetString()!)) throw InvalidPartyKeysResponse(null);

                party.TryGetProperty("publicKeyBundle", out var publicKeyBundle);
                records.Add(new PartyKey
                {
                    Id = party.GetProperty("id").GetString()!,
                    PublicKeyBundle = new PublicKeyBundle(publicKeyBundle),
                    Fingerprint = party.GetProperty("fingerprint").GetString()!,
                    IsDelegate = party.TryGetProperty("isDelegate", out var isDelegate) ? CapsaShape.Strings(isDelegate) : null
                });
            }
            return records.ToArray();
        }

        private static bool IsNonEmptyString(JsonElement party, string name) =>
            party.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString()!.Length > 0;

        private static bool IsDelegateShape(JsonElement party)
        {
            if (!party.TryGetProperty("isDelegate", out var delegateValue)) return true;
            return delegateValue.ValueKind == JsonValueKind.Array
                && delegateValue.EnumerateArray().All(p => p.ValueKind == JsonValueKind.String);
        }

        private async Task<PartyKey[]> FetchPageAsync(string[] partyIds, CancellationToken cancellationToken)
        {
            try
            {
                var content = new StringContent(
                    JsonSerializer.Serialize(new { ids = partyIds }, _jsonOptions),
                    Encoding.UTF8,
                    "application/json");

                using var response = await _http.PostAsync("api/party/keys", content, cancellationToken).ConfigureAwait(false);
                var responseBytes = response.Content == null
                    ? Array.Empty<byte>()
                    : await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraException.FromHttpResponse(response, Encoding.UTF8.GetString(responseBytes));
                }

                return ReadPartyKeysBody(responseBytes);
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraException.NetworkError(ex);
            }
        }
    }
}
