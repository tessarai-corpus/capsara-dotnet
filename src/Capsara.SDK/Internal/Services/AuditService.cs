using System;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Audit trail service for capsa audit entry operations.</summary>
    internal sealed class AuditService
    {
        private readonly HttpClient _http;
        /// <summary>The most bytes the details of an audit entry may take as compact UTF-8 JSON; the server's limit.</summary>
        private const int MaxAuditDetailsBytes = 2048;

        /// <summary>Message of the VALIDATION_ERROR for audit details over the limit; the server's text, the same in every SDK.</summary>
        internal const string DetailsTooLargeMessage = "details must not exceed 2KB (2048 bytes) when serialized as UTF-8 JSON";

        /// <summary>The deepest nesting of objects and arrays the server stores in audit details; the top level is 1.</summary>
        private const int MaxAuditDetailsDepth = 8;

        /// <summary>Message of the VALIDATION_ERROR for audit details nested too deep; the server's text.</summary>
        internal const string DetailsTooDeepMessage = "details must not nest deeper than 8 levels";

        /// <summary>Message of the VALIDATION_ERROR for an audit details key the database cannot store; the server's text.</summary>
        internal const string DetailsKeyMessage = "details keys must not start with \"$\" or contain \".\" or a NUL character";

        /// <summary>Message of the VALIDATION_ERROR for audit details with no JSON form; the same text in every SDK.</summary>
        internal const string DetailsNotSerializableMessage = "Cannot serialize audit details.";

        /// <summary>The highest audit page the server serves.</summary>
        private const int MaxAuditPage = 10000;

        /// <summary>Message of the VALIDATION_ERROR for an audit page outside 1 to 10000.</summary>
        internal const string PageMessage = "page must be a whole number from 1 to 10000";

        /// <summary>The most audit entries the server answers on one page.</summary>
        private const int MaxAuditLimit = 500;

        /// <summary>Message of the VALIDATION_ERROR for an audit limit outside 1 to 500.</summary>
        internal const string LimitMessage = "limit must be a whole number from 1 to 500";

        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        /// <summary>
        /// The options details are read with before they are checked: deep enough that details nested past the
        /// server's limit are refused with its message, not a serializer error.
        /// </summary>
        private static readonly JsonSerializerOptions _detailsOptions = new(_jsonOptions)
        {
            MaxDepth = 1024
        };

        public AuditService(HttpClient httpClient)
        {
            _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        }

        /// <summary>Get audit trail for a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="filters">Optional filters.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Paginated audit entries.</returns>
        public async Task<GetAuditEntriesResponse> GetAuditEntriesAsync(
            string capsaId,
            GetAuditEntriesFilters? filters = null,
            CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            // A party filter that is set names a party
            if (filters?.Party != null) PartyIds.Require(filters.Party);
            // The server serves pages 1 to 10000
            if (filters?.Page is int page && (page < 1 || page > MaxAuditPage))
            {
                throw CapsaraException.ValidationError(PageMessage);
            }

            // and at most 500 entries a page
            if (filters?.Limit is int limit && (limit < 1 || limit > MaxAuditLimit))
            {
                throw CapsaraException.ValidationError(LimitMessage);
            }
            try
            {
                var queryString = BuildQueryString(filters);
                var url = string.IsNullOrEmpty(queryString)
                    ? $"api/capsas/{capsaId}/audit"
                    : $"api/capsas/{capsaId}/audit?{queryString}";

                using var response = await _http.GetAsync(url, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraAuditException.FromHttpResponse(response, responseBody);
                }

                return ReadAuditEntries(responseBody);
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraAuditException.NetworkError(ex);
            }
        }

        /// <summary>
        /// An audit answer, read against the shared table: a fault anywhere fails the whole page with
        /// INVALID_RESPONSE, never an empty page.
        /// </summary>
        private static GetAuditEntriesResponse ReadAuditEntries(string responseBody)
        {
            JsonElement root;
            try
            {
                using var document = JsonDocument.Parse(responseBody);
                root = document.RootElement.Clone();
            }
            catch (JsonException)
            {
                root = default;
            }
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new CapsaraAuditException(ResponseShapes.InvalidAuditResponseMessage, CapsaraException.InvalidResponseCode, 0, null, responseBody);
            }
            var member = RawCapsaShape.ShapeFault(root, ResponseShapes.AuditEntries);
            if (member != null)
            {
                throw new CapsaraAuditException(ResponseShapes.InvalidAuditResponseMessage, CapsaraException.InvalidResponseCode, 0, ResponseShapes.Malformed(member), responseBody);
            }
            return JsonBody.ReadObject<GetAuditEntriesResponse>(responseBody, _jsonOptions)
                ?? throw new CapsaraAuditException(ResponseShapes.InvalidAuditResponseMessage, CapsaraException.InvalidResponseCode, 0, null, responseBody);
        }

        /// <summary>Create audit entry for a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="entry">Audit entry request.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <param name="onBehalfOf">For a delegate: whom this entry is for.</param>
        /// <returns>The success member of the server's answer; false when the answer has none.</returns>
        public async Task<bool> CreateAuditEntryAsync(
            string capsaId,
            CreateAuditEntryRequest entry,
            CancellationToken cancellationToken = default,
            OnBehalfOf? onBehalfOf = null)
        {
            CapsaIds.RequireCapsaId(capsaId);
            if (entry.Action == AuditActions.Log && (entry.Details == null || entry.Details.Count == 0))
            {
                throw CapsaraAuditException.MissingDetails();
            }
            var detailsProblem = entry.Details != null ? DetailsProblem(entry.Details) : null;
            if (detailsProblem != null)
            {
                throw CapsaraException.ValidationError(detailsProblem);
            }
            OnBehalfOfRules.Require(onBehalfOf);
            OnBehalfOfRules.RequireAttributable(onBehalfOf, entry.Action);

            // onBehalfOf is sent as a list, or as onBehalfOfAll for all
            var body = new AuditBody
            {
                Action = entry.Action,
                Details = entry.Details,
                OnBehalfOf = onBehalfOf != null && !onBehalfOf.IsAll ? onBehalfOf.PartyIds.ToArray() : null,
                OnBehalfOfAll = onBehalfOf != null && onBehalfOf.IsAll ? true : null
            };

            try
            {
                // One key for this entry, on the request message itself, so every resend of it carries the same key
                // and a resend after a lost answer gets the entry already written rather than a second one
                using var request = new HttpRequestMessage(HttpMethod.Post, $"api/capsas/{capsaId}/audit")
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(body, _jsonOptions),
                        Encoding.UTF8,
                        "application/json")
                };
                request.Headers.TryAddWithoutValidation(IdempotencyKey.Header, IdempotencyKey.New());
                RequestOptions.MarkResendable(request);

                using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraAuditException.FromHttpResponse(response, responseBody);
                }

                return StatedSuccess(responseBody);
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraAuditException.NetworkError(ex);
            }
        }

        /// <summary>
        /// Why these details are refused, or null: they have no JSON form (an object no serializer writes, or one
        /// that holds itself), they are over 2048 bytes as the server counts them (compact JSON in UTF-8), or the
        /// server could not store them, for their nesting or one of their keys.
        /// </summary>
        private static string? DetailsProblem(System.Collections.Generic.Dictionary<string, object> details)
        {
            var nesting = new Nesting();
            if (nesting.HoldsItself(details))
            {
                return DetailsNotSerializableMessage;
            }

            try
            {
                return DetailsBytes(details) > MaxAuditDetailsBytes
                    ? DetailsTooLargeMessage
                    : DetailsShapeProblem(JsonSerializer.SerializeToElement(details, _detailsOptions));
            }
            catch (Exception)
            {
                // Writing the caller's values can fail in any way, a property that throws included. Details too
                // deep to write are refused for their depth
                return nesting.Deep ? DetailsTooDeepMessage : DetailsNotSerializableMessage;
            }
        }

        /// <summary>A walk of details before anything serializes them, never deeper than the depth the server stores.</summary>
        private sealed class Nesting
        {
            private readonly System.Collections.Generic.List<object> _open = new();

            /// <summary>Whether the walk met an object or array below that depth.</summary>
            public bool Deep { get; private set; }

            /// <summary>Whether an object or array within that depth holds itself.</summary>
            public bool HoldsItself(object? value)
            {
                System.Collections.IEnumerable? children =
                    value is System.Collections.IDictionary dictionary ? dictionary.Values
                    : value as System.Collections.ICollection;
                if (value == null || children == null)
                {
                    return false;
                }
                if (_open.Any(open => ReferenceEquals(open, value)))
                {
                    return true;
                }
                if (_open.Count >= MaxAuditDetailsDepth)
                {
                    Deep = true;
                    return false;
                }

                _open.Add(value);
                foreach (var child in children)
                {
                    if (HoldsItself(child)) return true;
                }
                _open.RemoveAt(_open.Count - 1);
                return false;
            }
        }

        /// <summary>
        /// The bytes the details take as the server counts them: compact JSON in UTF-8, in which only
        /// quotation marks, backslashes and control characters are escaped.
        /// </summary>
        private static int DetailsBytes(object details)
        {
            var json = JsonSerializer.Serialize(details, _detailsOptions);
            var bytes = 0;
            for (var i = 0; i < json.Length; i++)
            {
                var c = json[i];
                var isEscape = c == '\\' && i + 5 < json.Length && json[i + 1] == 'u';
                if (c == '\\' && !isEscape)
                {
                    // A two-character escape, the same in both writers
                    bytes += 2;
                    i++;
                    continue;
                }
                if (isEscape)
                {
                    var unit = Convert.ToInt32(json.Substring(i + 2, 4), 16);
                    i += 5;
                    if (unit < 0x20)
                    {
                        // Control characters stay escaped; five of them have a two-character form
                        bytes += unit == 8 || unit == 9 || unit == 10 || unit == 12 || unit == 13 ? 2 : 6;
                        continue;
                    }
                    if (unit == '"' || unit == '\\')
                    {
                        bytes += 2;
                        continue;
                    }
                    c = (char)unit;
                }
                // Each half of a surrogate pair counts two of the pair's four bytes
                bytes += c < 0x80 ? 1 : c < 0x800 || char.IsSurrogate(c) ? 2 : 3;
            }
            return bytes;
        }

        /// <summary>
        /// Why the server would not store these details, or null: the first problem found walking them in
        /// order, as the server walks them. An object or array deeper than 8 levels, or an object key that
        /// starts with "$" or holds "." or a NUL character.
        /// </summary>
        /// <param name="details">The details as JSON, as they are sent.</param>
        /// <returns>The server's message for the first problem, or null when there is none.</returns>
        internal static string? DetailsShapeProblem(JsonElement details)
        {
            return WalkDetails(details, 1);
        }

        private static string? WalkDetails(JsonElement value, int depth)
        {
            if (value.ValueKind != JsonValueKind.Object && value.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            if (depth > MaxAuditDetailsDepth)
            {
                return DetailsTooDeepMessage;
            }
            if (value.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in value.EnumerateArray())
                {
                    var problem = WalkDetails(item, depth + 1);
                    if (problem != null) return problem;
                }
                return null;
            }
            foreach (var property in value.EnumerateObject())
            {
                var key = property.Name;
                if (key.StartsWith("$", StringComparison.Ordinal) || key.IndexOf('.') >= 0 || key.IndexOf('\0') >= 0)
                {
                    return DetailsKeyMessage;
                }
                var problem = WalkDetails(property.Value, depth + 1);
                if (problem != null) return problem;
            }
            return null;
        }

        /// <summary>The success member of an audit write's answer; false when it is missing or not a boolean.</summary>
        private static bool StatedSuccess(string? responseBody)
        {
            if (!JsonBody.IsObject(responseBody))
            {
                return false;
            }

            using var document = JsonDocument.Parse(responseBody!);
            return document.RootElement.TryGetProperty("success", out var success)
                && success.ValueKind == JsonValueKind.True;
        }

        /// <summary>The request body of a new audit entry.</summary>
        private sealed class AuditBody
        {
            public string Action { get; set; } = string.Empty;

            public System.Collections.Generic.Dictionary<string, object>? Details { get; set; }

            public string[]? OnBehalfOf { get; set; }

            public bool? OnBehalfOfAll { get; set; }
        }

        private static string BuildQueryString(GetAuditEntriesFilters? filters)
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

            Append("action", filters.Action);
            Append("party", filters.Party);
            if (filters.Page.HasValue)
                Append("page", filters.Page.Value.ToString());
            if (filters.Limit.HasValue)
                Append("limit", filters.Limit.Value.ToString());

            return sb.ToString();
        }
    }
}
