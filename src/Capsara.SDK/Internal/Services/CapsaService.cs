using System;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Capsa CRUD operations service.</summary>
    internal sealed class CapsaService
    {
        private readonly HttpClient _http;
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        public CapsaService(HttpClient httpClient)
        {
            _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        }

        /// <summary>Message of the INVALID_RESPONSE for a list body that is not what the server sends; the same text in every SDK.</summary>
        public const string InvalidListResponseMessage = "The server returned an unexpected capsa list response body.";

        private static CapsaraCapsaException InvalidListResponse() =>
            new(InvalidListResponseMessage, CapsaraException.InvalidResponseCode, 0);

        private static bool IsOptional(JsonElement parent, string name, JsonValueKind kind, bool allowNull = false)
        {
            if (!parent.TryGetProperty(name, out var value)) return true;
            return value.ValueKind == kind || (allowNull && value.ValueKind == JsonValueKind.Null);
        }

        /// <summary>
        /// The list body as the server sends it: <c>capsas</c> is an array of items
        /// with string <c>id</c> (non-empty), <c>createdAt</c> and <c>creator</c>, status and expiresAt optional;
        /// <c>pagination</c>, when present, is an object whose fields have their types. Anything else is a malformed
        /// server response and fails the whole call with INVALID_RESPONSE, in every SDK alike: nothing is dropped or
        /// defaulted silently.
        /// </summary>
        private static void RequireListShape(string? responseBody)
        {
            if (!JsonBody.IsObject(responseBody)) throw InvalidListResponse();
            using var doc = JsonDocument.Parse(responseBody!);
            var root = doc.RootElement;
            if (!root.TryGetProperty("capsas", out var capsas) || capsas.ValueKind != JsonValueKind.Array) throw InvalidListResponse();
            foreach (var item in capsas.EnumerateArray())
            {
                var ok = item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String && id.GetString()!.Length > 0
                    && item.TryGetProperty("createdAt", out var createdAt) && createdAt.ValueKind == JsonValueKind.String
                    && item.TryGetProperty("creator", out var creator) && creator.ValueKind == JsonValueKind.String
                    && IsOptional(item, "status", JsonValueKind.String, allowNull: true)
                    && IsOptional(item, "expiresAt", JsonValueKind.String);
                if (!ok) throw InvalidListResponse();
            }
            // One rule in every SDK: a missing or null pagination, or a null field inside it, counts as
            // absent; a limit that is not a non-negative integer, or a field of the wrong type, is not
            // the server's shape
            if (root.TryGetProperty("pagination", out var page) && page.ValueKind != JsonValueKind.Null)
            {
                var ok = page.ValueKind == JsonValueKind.Object
                    && IsNonNegativeIntegerOrAbsent(page, "limit")
                    && (!page.TryGetProperty("hasMore", out var hasMore) || hasMore.ValueKind == JsonValueKind.True || hasMore.ValueKind == JsonValueKind.False || hasMore.ValueKind == JsonValueKind.Null)
                    && IsOptional(page, "nextCursor", JsonValueKind.String, allowNull: true)
                    && IsOptional(page, "prevCursor", JsonValueKind.String, allowNull: true);
                if (!ok) throw InvalidListResponse();
            }
        }

        /// <summary>
        /// A pagination limit is absent, null, or a JSON number with an integral value in [0, 2147483647]: 20.0 counts
        /// as 20, while 20.5, a negative value and anything above the maximum are not the server's shape. The same
        /// rule in every SDK.
        /// </summary>
        private static bool IsNonNegativeIntegerOrAbsent(JsonElement page, string name)
        {
            if (!page.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return true;
            return value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var number)
                && number == Math.Floor(number) && number >= 0 && number <= int.MaxValue;
        }

        /// <summary>
        /// The pagination fields the server actually sent, when `pagination` is present and not null (shape already
        /// checked); a null field reads as absent. Read from the JSON itself because the model's value types cannot
        /// hold null and cannot tell "absent" from "sent".
        /// </summary>
        private static (int? Limit, bool? HasMore, string? NextCursor, string? PrevCursor) SentPagination(string? responseBody)
        {
            using var doc = JsonDocument.Parse(responseBody!);
            if (!doc.RootElement.TryGetProperty("pagination", out var page) || page.ValueKind != JsonValueKind.Object)
            {
                return (null, null, null, null);
            }
            // Already checked integral and within int range; an integral 20.0 reads as 20
            int? limit = page.TryGetProperty("limit", out var limitElement) && limitElement.ValueKind == JsonValueKind.Number
                ? (int)limitElement.GetDouble()
                : null;
            bool? hasMore = page.TryGetProperty("hasMore", out var hasMoreElement) && hasMoreElement.ValueKind != JsonValueKind.Null
                ? hasMoreElement.ValueKind == JsonValueKind.True
                : null;
            return (limit, hasMore, OptionalString(page, "nextCursor"), OptionalString(page, "prevCursor"));
        }

        private static string? OptionalString(JsonElement parent, string name) =>
            parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        /// <summary>The list body's items; pagination is read separately so a null field cannot fail the typed read.</summary>
        private sealed class ListCapsasBody
        {
            public CapsaSummary[]? Capsas { get; set; }
        }

        /// <summary>
        /// The server reads the three date filters as RFC 3339 only; every SDK refuses anything else before the
        /// request, with VALIDATION_ERROR and the shared rule.
        /// </summary>
        private static void RequireRfc3339Filters(CapsaListFilters? filters)
        {
            if (filters == null) return;
            foreach (var (name, value) in new[] { ("startDate", filters.StartDate), ("endDate", filters.EndDate), ("expiringBefore", filters.ExpiringBefore) })
            {
                if (value != null && !Rfc3339.IsValid(value))
                {
                    throw CapsaraException.ValidationError($"Invalid {name}: {value}. {Rfc3339.Rule}");
                }
            }
        }

        private static readonly JsonSerializerOptions _capsaJsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            MaxDepth = StrictJson.MaxDepth * 2
        };

        /// <summary>Get capsa by ID (encrypted), without verifying or decrypting it.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Encrypted capsa.</returns>
        public async Task<Capsa> GetCapsaAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            var json = await GetCapsaJsonAsync(capsaId, cancellationToken).ConfigureAwait(false);
            try
            {
                return json.Deserialize<Capsa>(_capsaJsonOptions) ?? throw CapsaraCapsaException.InvalidCapsaResponse(capsaId);
            }
            catch (JsonException ex)
            {
                throw CapsaraCapsaException.InvalidCapsaResponse(capsaId, ex);
            }
        }

        /// <summary>
        /// Get capsa by ID as parsed JSON. The response is read as bytes and checked by the SDK
        /// itself before any parser sees it, so that a member name given twice is refused instead
        /// of silently resolved to one of the two values.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The capsa object exactly as the server sent it.</returns>
        internal async Task<JsonElement> GetCapsaJsonAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            try
            {
                var response = await _http.GetAsync($"api/capsas/{capsaId}", cancellationToken).ConfigureAwait(false);
                var responseBytes = response.Content == null
                    ? Array.Empty<byte>()
                    : await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraCapsaException.FromHttpResponse(response, Encoding.UTF8.GetString(responseBytes));
                }

                return CapsaDecryptor.ParseCapsaBody(responseBytes, capsaId);
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraCapsaException.NetworkError(ex);
            }
        }

        /// <summary>List capsas with cursor-based pagination.</summary>
        /// <param name="filters">Query filters.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Paginated capsa list.</returns>
        public async Task<CapsaListResponse> ListCapsasAsync(CapsaListFilters? filters = null, CancellationToken cancellationToken = default)
        {
            RequireRfc3339Filters(filters);
            try
            {
                var queryString = BuildQueryString(filters);
                var url = string.IsNullOrEmpty(queryString) ? "api/capsas" : $"api/capsas?{queryString}";

                var response = await _http.GetAsync(url, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraCapsaException.FromHttpResponse(response, responseBody);
                }

                RequireListShape(responseBody);
                var data = JsonBody.ReadObject<ListCapsasBody>(responseBody, _jsonOptions)
                    ?? throw InvalidListResponse();

                // A missing or null pagination, or a null field inside it, counts as absent: the caller's
                // limit (20 when none), hasMore false and no cursors, as in every SDK
                var (sentLimit, sentHasMore, nextCursor, prevCursor) = SentPagination(responseBody);
                return new CapsaListResponse
                {
                    Capsas = data.Capsas ?? Array.Empty<CapsaSummary>(),
                    Pagination = new CursorPagination
                    {
                        Limit = sentLimit ?? filters?.Limit ?? 20,
                        HasMore = sentHasMore ?? false,
                        NextCursor = nextCursor,
                        PrevCursor = prevCursor
                    }
                };
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraCapsaException.NetworkError(ex);
            }
        }

        /// <summary>Soft delete a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task DeleteCapsaAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            try
            {
                var response = await _http.DeleteAsync($"api/capsas/{capsaId}", cancellationToken).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    var responseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                    throw CapsaraCapsaException.FromHttpResponse(response, responseBody);
                }
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraCapsaException.NetworkError(ex);
            }
        }

        private static string BuildQueryString(CapsaListFilters? filters)
        {
            if (filters == null) return string.Empty;

            var sb = new StringBuilder();
            void Append(string key, string? value)
            {
                if (value == null) return;
                if (sb.Length > 0) sb.Append('&');
                sb.Append(Uri.EscapeDataString(key));
                sb.Append('=');
                sb.Append(Uri.EscapeDataString(value));
            }

            if (filters.Status.HasValue)
                Append("status", filters.Status.Value.ToApiString());
            Append("createdBy", filters.CreatedBy);
            Append("startDate", filters.StartDate);
            Append("endDate", filters.EndDate);
            Append("expiringBefore", filters.ExpiringBefore);
            if (filters.Limit.HasValue)
                Append("limit", filters.Limit.Value.ToString());
            Append("after", filters.After);
            Append("before", filters.Before);

            return sb.ToString();
        }
    }
}
