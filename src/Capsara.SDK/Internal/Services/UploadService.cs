using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Upload;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Service for uploading capsas to the API.</summary>
    internal sealed class UploadService
    {
        /// <summary>Server codes meaning our view of the party graph is stale — rebuild and retry.</summary>
        private static readonly string[] StalePartyGraphCodes =
        {
            "KEYCHAIN_DELEGATES_MISMATCH",
            "KEYCHAIN_KEY_OUTDATED"
        };

        /// <summary>Keychain rebuilds attempted per batch before giving up.</summary>
        private const int MaxKeychainRebuilds = 1;

        /// <summary>Used when the API does not advertise a request limit.</summary>
        private const long FallbackMaxRequestSize = 2L * 1024 * 1024 * 1024;

        /// <summary>Used when the API does not advertise a JSON field byte limit.</summary>
        private const long FallbackMaxRequestFieldBytes = 64L * 1024 * 1024;

        /// <summary>Used when the API does not advertise a files-per-request limit.</summary>
        private const int FallbackMaxFilesPerRequest = 500;

        private readonly HttpClient _httpClient;
        private readonly KeyService _keyService;
        private readonly int _maxBatchSize;
        private readonly Func<CancellationToken, Task<SystemLimits>>? _getLimits;
        private readonly TimeSpan _uploadTimeout;

        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        /// <summary>Initializes a new instance of the <see cref="UploadService"/> class.</summary>
        /// <param name="httpClient">HTTP client for API requests.</param>
        /// <param name="keyService">Key service for fetching party public keys.</param>
        /// <param name="maxBatchSize">Maximum capsas per batch (default: 100).</param>
        /// <param name="getLimits">Reads the API-advertised limits, so the client splits on the server's number.</param>
        /// <param name="uploadTimeout">Idle timeout for the upload request (default: HttpTimeoutConfig.UploadTimeout).</param>
        public UploadService(
            HttpClient httpClient,
            KeyService keyService,
            int maxBatchSize = 100,
            Func<CancellationToken, Task<SystemLimits>>? getLimits = null,
            TimeSpan? uploadTimeout = null)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _keyService = keyService ?? throw new ArgumentNullException(nameof(keyService));
            _maxBatchSize = maxBatchSize;
            _getLimits = getLimits;
            _uploadTimeout = uploadTimeout ?? HttpTimeoutConfig.Default.UploadTimeout;
        }

        /// <summary>Send capsas with automatic batch splitting.</summary>
        /// <param name="builders">Array of CapsaBuilder instances.</param>
        /// <param name="creatorId">Creator party ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Send result.</returns>
        public async Task<SendResult> SendCapsasAsync(
            CapsaBuilder[] builders,
            string creatorId,
            CancellationToken cancellationToken = default)
        {
            if (builders == null || builders.Length == 0)
            {
                throw CapsaraException.ValidationError("No capsas provided to send");
            }

            if (builders.Length > 500)
            {
                throw CapsaraException.ValidationError("Send limited to 500 capsas per request");
            }

            SystemLimits? limits = null;
            Exception? limitsFailure = null;
            try
            {
                limits = _getLimits == null ? null : await _getLimits(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
            {
                limitsFailure = ex;
            }

            var maxFilesPerRequest = EffectiveFileLimit(limits?.MaxFilesPerRequest);
            for (int i = 0; i < builders.Length; i++)
            {
                if (builders[i].GetRecipientIds().Length == 0)
                {
                    throw CapsaraException.ValidationError(
                        $"Capsa at index {i} has no recipient. Call AddRecipient() with the party this capsa is sent to.", i);
                }
                var fileCount = builders[i].GetFileCount();
                if (fileCount > maxFilesPerRequest)
                {
                    throw CapsaraException.ValidationError(
                        $"Capsa at index {i} has {fileCount} files, exceeding the batch limit of {maxFilesPerRequest} files.", i);
                }
            }

            return await SendInBalancedBatchesAsync(builders, creatorId, limits, limitsFailure, maxFilesPerRequest, cancellationToken)
                .ConfigureAwait(false);
        }

        private async Task<SendResult> SendInBalancedBatchesAsync(
            CapsaBuilder[] builders,
            string creatorId,
            SystemLimits? limits,
            Exception? limitsFailure,
            int maxFilesPerRequest,
            CancellationToken cancellationToken)
        {
            var chunks = new List<CapsaBuilder[]>();
            var currentChunk = new List<CapsaBuilder>();
            int currentChunkFileCount = 0;

            foreach (var builder in builders)
            {
                var builderFileCount = builder.GetFileCount();
                var wouldExceedCapsaLimit = currentChunk.Count >= _maxBatchSize;
                var wouldExceedFileLimit = currentChunkFileCount + builderFileCount > maxFilesPerRequest;

                if (currentChunk.Count > 0 && (wouldExceedCapsaLimit || wouldExceedFileLimit))
                {
                    chunks.Add(currentChunk.ToArray());
                    currentChunk = new List<CapsaBuilder> { builder };
                    currentChunkFileCount = builderFileCount;
                }
                else
                {
                    currentChunk.Add(builder);
                    currentChunkFileCount += builderFileCount;
                }
            }

            if (currentChunk.Count > 0)
            {
                chunks.Add(currentChunk.ToArray());
            }

            var created = new List<CreatedCapsa>();
            var errors = new List<SendError>();
            var batchIds = new List<string>();
            int currentOffset = 0;

            foreach (var chunk in chunks)
            {
                var offset = currentOffset;
                currentOffset += chunk.Length;

                var allPartyIds = new HashSet<string> { creatorId };
                foreach (var builder in chunk)
                {
                    foreach (var id in builder.GetRecipientIds())
                    {
                        allPartyIds.Add(id);
                    }
                }

                var partyIds = allPartyIds.ToArray();

                PartyKey[] partyKeys;
                try
                {
                    partyKeys = await _keyService.FetchPartyKeysAsync(
                        partyIds,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                {
                    errors.AddRange(chunk.Select((_, i) => Failure(offset + i, ex, "UPLOAD_FAILED", null)));
                    continue;
                }

                var pairs = await BuildAllAsync(
                    chunk.Select((builder, i) => (builder, offset + i)),
                    partyKeys,
                    errors,
                    cancellationToken).ConfigureAwait(false);

                if (pairs.Length == 0)
                {
                    continue;
                }

                if (limitsFailure != null)
                {
                    errors.AddRange(pairs.Select(p => Failure(p.Position, limitsFailure, "UPLOAD_FAILED", p.Built.Capsa.PackageId)));
                    continue;
                }

                BuiltPair[][] groups;
                try
                {
                    groups = SplitByRequestLimits(
                        pairs,
                        PositiveOr(limits?.MaxRequestSize, FallbackMaxRequestSize),
                        PositiveOr(limits?.MaxRequestFieldBytes, FallbackMaxRequestFieldBytes));
                }
                catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                {
                    errors.AddRange(pairs.Select(p => Failure(p.Position, ex, "UPLOAD_FAILED", p.Built.Capsa.PackageId)));
                    continue;
                }

                foreach (var group in groups)
                {
                    try
                    {
                        var outcome = await SendGroupAsync(
                            group,
                            creatorId,
                            partyIds,
                            cancellationToken).ConfigureAwait(false);

                        created.AddRange(outcome.Created);
                        errors.AddRange(outcome.Errors);
                        if (!string.IsNullOrEmpty(outcome.BatchId))
                        {
                            batchIds.Add(outcome.BatchId!);
                        }
                    }
                    catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                    {
                        errors.AddRange(group.Select(p => Failure(p.Position, ex, "UPLOAD_FAILED", p.Built.Capsa.PackageId)));
                    }
                }
            }

            var allErrors = errors.OrderBy(e => e.Index).ToArray();
            return new SendResult
            {
                BatchId = batchIds.FirstOrDefault() ?? $"batch_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
                Successful = created.Count,
                Failed = allErrors.Length,
                Created = created.OrderBy(c => c.Index).ToArray(),
                Errors = allErrors.Length > 0 ? allErrors : null
            };
        }

        private static bool IsCancellation(Exception ex, CancellationToken cancellationToken)
        {
            return ex is OperationCanceledException && cancellationToken.IsCancellationRequested;
        }

        /// <summary>Build each capsa; a builder that fails is reported and left out.</summary>
        private static async Task<BuiltPair[]> BuildAllAsync(
            IEnumerable<(CapsaBuilder Builder, int Position)> pending,
            PartyKey[] partyKeys,
            List<SendError> errors,
            CancellationToken cancellationToken)
        {
            var pairs = new List<BuiltPair>();
            foreach (var (builder, position) in pending)
            {
                try
                {
                    var built = await builder.BuildAsync(partyKeys).ConfigureAwait(false);
                    pairs.Add(new BuiltPair(builder, built, position));
                }
                catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                {
                    errors.Add(Failure(position, ex, "BUILD_FAILED", null));
                }
            }

            return pairs.ToArray();
        }

        /// <summary>Failure for one builder; an SDK exception keeps its own code.</summary>
        private static SendError Failure(int position, Exception ex, string fallbackCode, string? packageId)
        {
            return new SendError
            {
                Index = position,
                PackageId = packageId ?? string.Empty,
                Code = ex is CapsaraException capsaraException ? capsaraException.Code : fallbackCode,
                Error = ex.Message
            };
        }

        private static SendError InvalidResponse(BuiltPair pair, string message)
        {
            return new SendError
            {
                Index = pair.Position,
                PackageId = pair.Built.Capsa.PackageId,
                Code = "INVALID_RESPONSE",
                Error = message
            };
        }

        /// <summary>Map a response to builder positions using only the server index.</summary>
        private static GroupOutcome MapResponse(SendResponse response, BuiltPair[] sent)
        {
            var createdItems = response.Created ?? Array.Empty<SendResponseCreated?>();
            var errorItems = response.Errors ?? Array.Empty<SendResponseError?>();
            var answered = new HashSet<int>();

            var indexesValid = createdItems.Select(c => c?.Index)
                .Concat(errorItems.Select(e => e?.Index))
                .All(index => TryRequestIndex(index, sent.Length, out var i) && answered.Add(i));

            if (!indexesValid)
            {
                return new GroupOutcome(
                    response.BatchId,
                    new List<CreatedCapsa>(),
                    sent.Select(p => InvalidResponse(p, "Send response has a missing, duplicate or out-of-range capsa index")).ToList());
            }

            var created = createdItems.Select(c => new CreatedCapsa
            {
                Index = sent[c!.Index!.Value.GetInt32()].Position,
                PackageId = c.PackageId ?? string.Empty,
                CreatedAt = c.CreatedAt ?? string.Empty,
                // The bundles the capsa was actually wrapped to, from the build, never from the response
                RecipientKeyFingerprints = sent[c.Index!.Value.GetInt32()].Built.RecipientKeyFingerprints
            }).ToList();

            var errors = errorItems.Select(e => new SendError
            {
                Index = sent[e!.Index!.Value.GetInt32()].Position,
                PackageId = e.PackageId ?? string.Empty,
                Code = string.IsNullOrEmpty(e.Code) ? "UNKNOWN_ERROR" : e.Code!,
                Error = e.Message ?? "Capsa was not created"
            }).ToList();

            errors.AddRange(sent
                .Where((_, index) => !answered.Contains(index))
                .Select(p => InvalidResponse(p, "Send response did not report this capsa")));

            return new GroupOutcome(response.BatchId, created, errors);
        }

        private static bool TryRequestIndex(JsonElement? element, int count, out int index)
        {
            index = -1;
            return element.HasValue
                && element.Value.ValueKind == JsonValueKind.Number
                && element.Value.TryGetInt32(out index)
                && index >= 0
                && index < count;
        }

        /// <summary>Encrypted file bytes a built capsa contributes to a request.</summary>
        private static long EncryptedSize(BuiltCapsa built)
        {
            long total = 0;
            foreach (var file in built.Files)
            {
                total += file.Data.LongLength;
            }
            return total;
        }

        /// <summary>UTF-8 bytes of the capsa JSON form field, exactly as it is sent.</summary>
        private static long JsonFieldBytes(BuiltCapsa built) =>
            Encoding.UTF8.GetByteCount(MultipartBuilder.SerializeCapsa(built.Capsa));

        /// <summary>The advertised files-per-request limit, or 500 when it is missing or not positive.</summary>
        internal static int EffectiveFileLimit(int? advertised) =>
            advertised.HasValue && advertised.Value > 0 ? advertised.Value : FallbackMaxFilesPerRequest;

        private static long PositiveOr(long? value, long fallback) =>
            value.HasValue && value.Value > 0 ? value.Value : fallback;

        private static BuiltPair[][] SplitByRequestLimits(BuiltPair[] pairs, long maxRequestSize, long maxRequestFieldBytes)
        {
            var costs = pairs.Select(p => (JsonBytes: JsonFieldBytes(p.Built), FileBytes: EncryptedSize(p.Built))).ToArray();
            return PlanRequests(costs, maxRequestSize, maxRequestFieldBytes)
                .Select(indexes => indexes.Select(i => pairs[i]).ToArray())
                .ToArray();
        }

        /// <summary>
        /// Greedy request plan in send order: a capsa starts a new request when adding it would push the
        /// request past either limit; a capsa over a limit on its own goes alone.
        /// </summary>
        internal static List<List<int>> PlanRequests(
            IReadOnlyList<(long JsonBytes, long FileBytes)> costs,
            long maxRequestSize,
            long maxRequestFieldBytes)
        {
            var groups = new List<List<int>>();
            var group = new List<int>();
            long requestCost = 0;
            long requestJsonBytes = 0;

            for (int i = 0; i < costs.Count; i++)
            {
                var jsonBytes = costs[i].JsonBytes;
                var cost = jsonBytes + costs[i].FileBytes;

                if (group.Count > 0 &&
                    (requestCost + cost > maxRequestSize || requestJsonBytes + jsonBytes > maxRequestFieldBytes))
                {
                    groups.Add(group);
                    group = new List<int>();
                    requestCost = 0;
                    requestJsonBytes = 0;
                }

                group.Add(i);
                requestCost += cost;
                requestJsonBytes += jsonBytes;
            }

            if (group.Count > 0)
            {
                groups.Add(group);
            }

            return groups;
        }

        /// <summary>Assemble and send one group, rebuilding once if the party graph moved.</summary>
        private async Task<GroupOutcome> SendGroupAsync(
            BuiltPair[] group,
            string creatorId,
            string[] partyIds,
            CancellationToken cancellationToken)
        {
            var current = group;
            var rebuildErrors = new List<SendError>();

            for (int attempt = 0; ; attempt++)
            {
                var multipartBuilder = new MultipartBuilder();
                multipartBuilder.AddMetadata(current.Length, creatorId);

                for (int capsaIndex = 0; capsaIndex < current.Length; capsaIndex++)
                {
                    multipartBuilder.AddCapsaMetadata(current[capsaIndex].Built.Capsa, capsaIndex);

                    foreach (var file in current[capsaIndex].Built.Files)
                    {
                        multipartBuilder.AddFileBinary(file.Data, file.Metadata.FileId);
                    }
                }

                try
                {
                    var response = await PostAsync(
                        multipartBuilder.Build(),
                        multipartBuilder.GetContentType(),
                        cancellationToken).ConfigureAwait(false);

                    var outcome = MapResponse(response, current);
                    outcome.Errors.InsertRange(0, rebuildErrors);
                    return outcome;
                }
                catch (CapsaraException ex) when (Array.IndexOf(StalePartyGraphCodes, ex.Code) >= 0 && attempt < MaxKeychainRebuilds)
                {
                    var partyKeys = await _keyService.FetchPartyKeysAsync(
                        partyIds,
                        cancellationToken).ConfigureAwait(false);

                    current = await BuildAllAsync(
                        current.Select(p => (p.Builder, p.Position)),
                        partyKeys,
                        rebuildErrors,
                        cancellationToken).ConfigureAwait(false);

                    if (current.Length == 0)
                    {
                        return new GroupOutcome(null, new List<CreatedCapsa>(), rebuildErrors);
                    }
                }
            }
        }

        /// <summary>POST one multipart request; 201, 207 and 422 carry per-capsa results.</summary>
        private async Task<SendResponse> PostAsync(
            byte[] body,
            string contentType,
            CancellationToken cancellationToken)
        {
            using var content = new ActivityContent(body);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("multipart/form-data");
            var boundaryValue = contentType.Substring(contentType.IndexOf("boundary=") + "boundary=".Length);
            content.Headers.ContentType.Parameters.Add(
                new System.Net.Http.Headers.NameValueHeaderValue("boundary", boundaryValue));

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "api/capsas") { Content = content };
                RequestOptions.SetIdleTimeout(request, _uploadTimeout);
                var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                var status = (int)response.StatusCode;

                if (status == 201 || status == 207)
                {
                    return ParseSendResponse(responseBody)
                        ?? throw new CapsaraCapsaException("Invalid send response", "INVALID_RESPONSE", status);
                }

                if (status == 422)
                {
                    var allFailed = ParseSendResponse(responseBody);
                    if (allFailed != null && (allFailed.Created != null || allFailed.Errors != null))
                    {
                        return allFailed;
                    }
                }

                throw CapsaraCapsaException.FromHttpResponse(response, responseBody);
            }
            catch (HttpRequestException ex)
            {
                throw CapsaraException.NetworkError(ex);
            }
            catch (IOException ex)
            {
                throw CapsaraException.NetworkError(ex);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new CapsaraException("Upload timed out", "UPLOAD_TIMEOUT", 0, null, null, ex);
            }
        }

        private static SendResponse? ParseSendResponse(string responseBody)
        {
            try
            {
                return JsonSerializer.Deserialize<SendResponse>(responseBody, _jsonOptions);
            }
            catch (JsonException)
            {
                return null;
            }
        }

        /// <summary>A built capsa and its builder's position in the caller's array.</summary>
        private sealed class BuiltPair
        {
            public BuiltPair(CapsaBuilder builder, BuiltCapsa built, int position)
            {
                Builder = builder;
                Built = built;
                Position = position;
            }

            public CapsaBuilder Builder { get; }

            public BuiltCapsa Built { get; }

            public int Position { get; }
        }

        /// <summary>Results of one request, keyed by builder position.</summary>
        private sealed class GroupOutcome
        {
            public GroupOutcome(string? batchId, List<CreatedCapsa> created, List<SendError> errors)
            {
                BatchId = batchId;
                Created = created;
                Errors = errors;
            }

            public string? BatchId { get; }

            public List<CreatedCapsa> Created { get; }

            public List<SendError> Errors { get; }
        }

        /// <summary>POST /api/capsas response body.</summary>
        private sealed class SendResponse
        {
            [JsonPropertyName("success")]
            public bool Success { get; set; }

            [JsonPropertyName("batchId")]
            public string? BatchId { get; set; }

            [JsonPropertyName("successful")]
            public int Successful { get; set; }

            [JsonPropertyName("failed")]
            public int Failed { get; set; }

            [JsonPropertyName("created")]
            public SendResponseCreated?[]? Created { get; set; }

            [JsonPropertyName("errors")]
            public SendResponseError?[]? Errors { get; set; }
        }

        /// <summary>Created entry; index is the capsa's position in the request.</summary>
        private sealed class SendResponseCreated
        {
            [JsonPropertyName("index")]
            public JsonElement? Index { get; set; }

            [JsonPropertyName("packageId")]
            public string? PackageId { get; set; }

            [JsonPropertyName("createdAt")]
            public string? CreatedAt { get; set; }
        }

        /// <summary>Error entry; index is the capsa's position in the request.</summary>
        private sealed class SendResponseError
        {
            [JsonPropertyName("index")]
            public JsonElement? Index { get; set; }

            [JsonPropertyName("packageId")]
            public string? PackageId { get; set; }

            [JsonPropertyName("code")]
            public string? Code { get; set; }

            [JsonPropertyName("message")]
            public string? Message { get; set; }
        }
    }
}
