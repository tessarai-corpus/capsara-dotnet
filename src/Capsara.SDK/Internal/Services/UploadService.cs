using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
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
        /// <summary>Server codes meaning our view of the party graph is stale; rebuild and retry.</summary>
        private static readonly string[] StalePartyGraphCodes =
        {
            "KEYCHAIN_DELEGATES_MISMATCH",
            "KEYCHAIN_KEY_OUTDATED"
        };

        /// <summary>Used when the API does not advertise a request limit: the server's own default, 2 GiB.</summary>
        internal const long FallbackMaxRequestSize = 2L * 1024 * 1024 * 1024;

        /// <summary>No request is planned larger than this, whatever the server allows: each body is held in one buffer.</summary>
        internal const long MaxPlannedRequestSize = 2000000000;

        /// <summary>Used when the API does not advertise a JSON field byte limit.</summary>
        private const long FallbackMaxRequestFieldBytes = 64L * 1024 * 1024;

        /// <summary>Used when the API does not advertise a files-per-request limit.</summary>
        private const int FallbackMaxFilesPerRequest = 500;
        private const int FallbackMaxCapsasPerRequest = 500;

        private readonly HttpClient _httpClient;
        private readonly KeyService _keyService;
        private readonly int _maxBatchSize;
        private readonly Func<CancellationToken, Task<SystemLimits>>? _getLimits;
        private readonly Func<CancellationToken, Task<SystemLimits>>? _refreshLimits;
        private readonly TimeSpan _uploadTimeout;
        private readonly SdkLogger _logger;
        private readonly bool _logProgress;

        /// <summary>Initializes a new instance of the <see cref="UploadService"/> class.</summary>
        /// <param name="httpClient">HTTP client for API requests.</param>
        /// <param name="keyService">Key service for fetching party public keys.</param>
        /// <param name="maxBatchSize">Maximum capsas per batch (default: 100).</param>
        /// <param name="getLimits">Reads the API-advertised limits, so the client splits on the server's number.</param>
        /// <param name="uploadTimeout">Idle timeout for the upload request (default: HttpTimeoutConfig.UploadTimeout).</param>
        /// <param name="retry">The retry settings; its logger receives the batch progress messages when its logging is on.</param>
        /// <param name="refreshLimits">
        /// Reads the limits from the server again, past any cache. A request refused for its size or file count
        /// makes a send read them once more, and plan its capsas again when they have been lowered.
        /// </param>
        public UploadService(
            HttpClient httpClient,
            KeyService keyService,
            int maxBatchSize = 100,
            Func<CancellationToken, Task<SystemLimits>>? getLimits = null,
            TimeSpan? uploadTimeout = null,
            RetryConfig? retry = null,
            Func<CancellationToken, Task<SystemLimits>>? refreshLimits = null)
        {
            _refreshLimits = refreshLimits;
            _logger = SdkLogger.Create(retry?.Logger);
            _logProgress = retry != null && retry.EnableLogging;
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

            // A missing builder is refused before anything is sent, the limits request included
            if (builders.Any(builder => builder == null))
            {
                throw CapsaraException.MissingArgument("builders");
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
            var maxCapsasPerRequest = EffectiveCapsaLimit(limits?.MaxCapsasPerRequest);
            for (int i = 0; i < builders.Length; i++)
            {
                // A released builder has dropped what it held, so it is refused as released, not as empty
                builders[i].ThrowIfReleased();
                if (builders[i].GetRecipientIds().Length == 0)
                {
                    throw CapsaraException.ValidationError(
                        $"Capsa at index {i} has no recipient. Call addRecipient() with the party this capsa is sent to.", i);
                }
            }

            return await SendInBalancedBatchesAsync(builders, creatorId, limits, limitsFailure, maxFilesPerRequest, maxCapsasPerRequest, cancellationToken)
                .ConfigureAwait(false);
        }

        private async Task<SendResult> SendInBalancedBatchesAsync(
            CapsaBuilder[] builders,
            string creatorId,
            SystemLimits? limits,
            Exception? limitsFailure,
            int maxFilesPerRequest,
            int maxCapsasPerRequest,
            CancellationToken cancellationToken)
        {
            var maxCapsas = Math.Min(_maxBatchSize, maxCapsasPerRequest);
            var chunks = new List<CapsaBuilder[]>();
            var currentChunk = new List<CapsaBuilder>();
            int currentChunkFileCount = 0;

            foreach (var builder in builders)
            {
                var builderFileCount = builder.GetFileCount();
                var wouldExceedCapsaLimit = currentChunk.Count >= maxCapsas;

                // A capsa over the file limit on its own goes in a batch by itself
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

            if (_logProgress)
            {
                var totalFiles = builders.Sum(b => b.GetFileCount());
                var summary = string.Join(", ", chunks.Select(c => $"{c.Length}capsa/{c.Sum(b => b.GetFileCount())}files"));
                Progress($"[Capsara SDK] Smart auto-split: {builders.Length} capsas ({totalFiles} files) -> {chunks.Count} batches ({summary})");
            }

            var created = new List<CreatedCapsa>();
            var errors = new List<SendFailure>();
            var batchIds = new List<string>();
            int currentOffset = 0;
            var batchNumber = 0;

            // A refusal every later request would get too ends the send: nothing more is built or posted
            Exception? stop = null;
            var sendLimits = new SendLimits(new RequestLimits(
                EffectiveMaxRequestSize(limits?.MaxRequestSize),
                PositiveOr(limits?.MaxRequestFieldBytes, FallbackMaxRequestFieldBytes),
                maxFilesPerRequest,
                maxCapsasPerRequest));

            foreach (var chunk in chunks)
            {
                var offset = currentOffset;
                currentOffset += chunk.Length;
                batchNumber++;
                if (stop != null)
                {
                    errors.AddRange(chunk.Select((_, i) => Failure(offset + i, stop, UploadFailedCode, null)));
                    continue;
                }

                Progress($"[Capsara SDK] Sending batch {batchNumber}/{chunks.Count} ({chunk.Length} capsas, offset: {offset})");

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
                    BatchFailure(batchNumber, chunks.Count, ex);
                    stop = Repeats(ex) ? ex : null;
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
                    BatchFailure(batchNumber, chunks.Count, limitsFailure);
                    continue;
                }

                BuiltPair[][] groups;
                try
                {
                    groups = SplitByRequestLimits(pairs, sendLimits.Current, creatorId);
                }
                catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                {
                    errors.AddRange(pairs.Select(p => Failure(p.Position, ex, "UPLOAD_FAILED", p.Built.Capsa.PackageId)));
                    BatchFailure(batchNumber, chunks.Count, ex);
                    continue;
                }

                if (groups.Length > 1)
                {
                    Progress($"[Capsara SDK] Batch {batchNumber} split into {groups.Length} requests to stay within the request size limit");
                }

                var queue = new List<BuiltPair[]>(groups);
                var planned = sendLimits.Current;
                for (var next = 0; next < queue.Count; next++)
                {
                    if (!ReferenceEquals(sendLimits.Current, planned))
                    {
                        // The requests still to send were planned before the limits were read again: they are planned again
                        planned = sendLimits.Current;
                        var replanned = queue.Skip(next).SelectMany(g => SplitByRequestLimits(g, planned, creatorId)).ToList();
                        queue.RemoveRange(next, queue.Count - next);
                        queue.AddRange(replanned);
                    }

                    var group = queue[next];
                    if (stop != null)
                    {
                        errors.AddRange(group.Select(p => Failure(p.Position, stop, UploadFailedCode, p.Built.Capsa.PackageId)));
                        continue;
                    }

                    try
                    {
                        var outcome = await SendGroupAsync(
                            group,
                            creatorId,
                            partyIds,
                            partyKeys,
                            batchNumber,
                            sendLimits,
                            cancellationToken).ConfigureAwait(false);

                        created.AddRange(outcome.Created);
                        errors.AddRange(outcome.Errors);
                        if (!string.IsNullOrEmpty(outcome.BatchId))
                        {
                            batchIds.Add(outcome.BatchId!);
                        }

                        if (outcome.RequestFailure != null)
                        {
                            BatchFailure(batchNumber, chunks.Count, outcome.RequestFailure);
                            stop = Repeats(outcome.RequestFailure) ? outcome.RequestFailure : null;
                        }
                    }
                    catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                    {
                        errors.AddRange(group.Select(p => Failure(p.Position, ex, "UPLOAD_FAILED", p.Built.Capsa.PackageId)));
                        BatchFailure(batchNumber, chunks.Count, ex);
                        stop = Repeats(ex) ? ex : null;
                    }
                }

                Progress($"[Capsara SDK] Batch {batchNumber}/{chunks.Count} completed");
            }

            var allErrors = errors.OrderBy(e => e.Index).ToArray();
            Progress($"[Capsara SDK] All batches completed: {created.Count}/{builders.Length} succeeded, {allErrors.Length}/{builders.Length} failed");
            return new SendResult
            {
                BatchId = batchIds.FirstOrDefault() ?? $"batch_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
                Successful = created.Count,
                Failed = allErrors.Length,
                Created = created.OrderBy(c => c.Index).ToArray(),
                Errors = allErrors.Length > 0 ? allErrors : null
            };
        }

        /// <summary>Reports batch progress through the retry logger, when retry logging is on.</summary>
        private void Progress(string message)
        {
            if (_logProgress)
            {
                _logger.Log(message);
            }
        }

        private void BatchFailure(int batchNumber, int batchCount, Exception failure)
        {
            var message = failure is CapsaraException ? failure.Message : WithoutSecrets(failure.Message);
            Progress($"[Capsara SDK] Batch {batchNumber}/{batchCount} failed: {(string.IsNullOrEmpty(message) ? "Unknown error" : message)}");
        }

        private static readonly Regex UrlText = new Regex(@"[A-Za-z][A-Za-z0-9+.-]*://\S+", RegexOptions.CultureInvariant);

        private static readonly Regex BearerText = new Regex(@"bearer\s+\S+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// The message of an unexpected exception as a send reports it: every URL becomes "[url]" and every
        /// bearer token "Bearer [redacted]", the same in every SDK.
        /// </summary>
        internal static string WithoutSecrets(string message) =>
            BearerText.Replace(UrlText.Replace(message, "[url]"), "Bearer [redacted]");

        /// <summary>
        /// True for a whole-request refusal every later request of the send would get too: a server that no
        /// longer accepts this SDK version, an inactive account, or a 401 the token refresh did not cure.
        /// </summary>
        internal static bool Repeats(Exception ex)
        {
            if (!(ex is CapsaraException refused))
            {
                return false;
            }

            return refused.Code == CapsaraException.SdkUpgradeRequiredCode
                || refused.StatusCode == 426
                || (refused.StatusCode == 403 && refused.Code == "ACCOUNT_INACTIVE")
                || refused.StatusCode == 401
                || refused is CapsaraAuthException;
        }

        private static bool IsCancellation(Exception ex, CancellationToken cancellationToken)
        {
            return ex is OperationCanceledException && cancellationToken.IsCancellationRequested;
        }

        /// <summary>Build each capsa; a builder that fails is reported and left out.</summary>
        private static async Task<BuiltPair[]> BuildAllAsync(
            IEnumerable<(CapsaBuilder Builder, int Position)> pending,
            PartyKey[] partyKeys,
            List<SendFailure> errors,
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

        /// <summary>
        /// Failure for one builder; an SDK exception keeps its own code and message. Any other exception
        /// reported as UPLOAD_FAILED carries its message without URLs or tokens.
        /// </summary>
        private static SendFailure Failure(int position, Exception ex, string fallbackCode, string? packageId)
        {
            var known = ex as CapsaraException;
            return new SendFailure
            {
                Index = position,
                PackageId = packageId ?? string.Empty,
                Code = known != null ? known.Code : fallbackCode,
                Error = known == null && fallbackCode == UploadFailedCode ? WithoutSecrets(ex.Message) : ex.Message,
                Details = known?.Details,
                RetryAfter = known?.RetryAfter is double wait ? CapsaraException.WholeSeconds(wait) : (int?)null,
                RequestId = known?.RequestId
            };
        }

        private const string UploadFailedCode = "UPLOAD_FAILED";

        private static SendFailure InvalidResponse(BuiltPair pair, string message)
        {
            return new SendFailure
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
            if (response.Malformed != null)
            {
                return new GroupOutcome(
                    response.BatchId,
                    new List<CreatedCapsa>(),
                    sent.Select(p => InvalidResponse(p, MalformedMemberMessage + response.Malformed)).ToList());
            }

            var answered = new HashSet<int>();
            var indexesValid = response.Created.Select(c => c.Index)
                .Concat(response.Errors.Select(e => e.Index))
                .All(index => index < sent.Length && answered.Add((int)index));

            if (!indexesValid)
            {
                return new GroupOutcome(
                    response.BatchId,
                    new List<CreatedCapsa>(),
                    sent.Select(p => InvalidResponse(p, "Send response has a missing, duplicate or out-of-range capsa index")).ToList());
            }

            var created = response.Created.Select(c => new CreatedCapsa
            {
                Index = sent[(int)c.Index].Position,
                PackageId = c.PackageId,
                CreatedAt = c.CreatedAt ?? string.Empty,
                // The bundles the capsa was actually wrapped to, from the build, never from the response
                RecipientKeyFingerprints = sent[(int)c.Index].Built.RecipientKeyFingerprints
            }).ToList();

            var errors = response.Errors.Select(e => new SendFailure
            {
                Index = sent[(int)e.Index].Position,
                PackageId = e.PackageId ?? string.Empty,
                Code = e.Code,
                Error = e.Message,
                Details = e.Details,
                RetryAfter = e.RetryAfter is double wait ? CapsaraException.WholeSeconds(wait) : (int?)null,
                RequestId = e.RequestId
            }).ToList();

            errors.AddRange(sent
                .Where((_, index) => !answered.Contains(index))
                .Select(p => InvalidResponse(p, "Send response did not report this capsa")));

            return new GroupOutcome(response.BatchId, created, errors);
        }

        /// <summary>The message of the INVALID_RESPONSE for a send result item that breaks the shape table, before the member's path.</summary>
        internal const string MalformedMemberMessage = "Send response has a malformed member: ";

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

        /// <summary>The advertised capsas-per-request limit, or 500 when it is missing or not positive.</summary>
        internal static int EffectiveCapsaLimit(int? advertised) =>
            advertised.HasValue && advertised.Value > 0 ? advertised.Value : FallbackMaxCapsasPerRequest;

        /// <summary>The request size the planner works to: the advertised limit, or 2 GiB without one, and never over two billion bytes.</summary>
        internal static long EffectiveMaxRequestSize(long? advertised) =>
            Math.Min(PositiveOr(advertised, FallbackMaxRequestSize), MaxPlannedRequestSize);

        private static long PositiveOr(long? value, long fallback) =>
            value.HasValue && value.Value > 0 ? value.Value : fallback;

        private static BuiltPair[][] SplitByRequestLimits(BuiltPair[] pairs, RequestLimits limits, string creatorId)
        {
            var costs = pairs.Select(p => (JsonBytes: JsonFieldBytes(p.Built), FileBytes: EncryptedSize(p.Built))).ToArray();
            return PlanRequests(
                    costs,
                    limits.MaxRequestSize,
                    limits.MaxRequestFieldBytes,
                    count => MetadataBytes(count, creatorId),
                    pairs.Select(p => p.Built.Files.Length).ToArray(),
                    limits.MaxFilesPerRequest,
                    limits.MaxCapsasPerRequest)
                .Select(indexes => indexes.Select(i => pairs[i]).ToArray())
                .ToArray();
        }

        /// <summary>UTF-8 bytes of the metadata part of a request of the given number of capsas, exactly as it is sent.</summary>
        internal static long MetadataBytes(int capsaCount, string creatorId) =>
            Encoding.UTF8.GetByteCount(MultipartBuilder.MetadataJson(capsaCount, creatorId));

        /// <summary>
        /// Greedy request plan in send order: a capsa starts a new request when adding it would push the
        /// request past either byte limit, the file count limit or the capsa count limit; a capsa over a limit on
        /// its own goes alone.
        /// The metadata part of the request counts against both byte limits, as the server counts it.
        /// </summary>
        internal static List<List<int>> PlanRequests(
            IReadOnlyList<(long JsonBytes, long FileBytes)> costs,
            long maxRequestSize,
            long maxRequestFieldBytes,
            Func<int, long>? metadataBytes = null,
            IReadOnlyList<int>? fileCounts = null,
            int maxFilesPerRequest = int.MaxValue,
            int maxCapsasPerRequest = int.MaxValue)
        {
            var metadata = metadataBytes ?? (_ => 0);
            var groups = new List<List<int>>();
            var group = new List<int>();
            long requestCost = 0;
            long requestJsonBytes = 0;
            long requestFiles = 0;

            for (int i = 0; i < costs.Count; i++)
            {
                var jsonBytes = costs[i].JsonBytes;
                var cost = jsonBytes + costs[i].FileBytes;
                var grown = metadata(group.Count + 1);
                var files = fileCounts?[i] ?? 0;

                if (group.Count > 0 &&
                    (requestCost + cost + grown > maxRequestSize
                        || requestJsonBytes + jsonBytes + grown > maxRequestFieldBytes
                        || requestFiles + files > maxFilesPerRequest
                        || group.Count >= maxCapsasPerRequest))
                {
                    groups.Add(group);
                    group = new List<int>();
                    requestCost = 0;
                    requestJsonBytes = 0;
                    requestFiles = 0;
                }

                group.Add(i);
                requestCost += cost;
                requestJsonBytes += jsonBytes;
                requestFiles += files;
            }

            if (group.Count > 0)
            {
                groups.Add(group);
            }

            return groups;
        }

        /// <summary>
        /// Send one group, rebuilding once if the party graph moved, or if the request was refused as too large
        /// and the server's limits, read again once per send, turn out lower. The rebuilt capsas are planned
        /// again, so a group that grew past a limit is split, and each request after the rebuild fails or
        /// succeeds alone.
        /// </summary>
        private async Task<GroupOutcome> SendGroupAsync(
            BuiltPair[] group,
            string creatorId,
            string[] partyIds,
            PartyKey[] batchKeys,
            int batchNumber,
            SendLimits limits,
            CancellationToken cancellationToken)
        {
            CapsaraException? limitRefusal = null;
            try
            {
                return await PostGroupAsync(group, creatorId, cancellationToken).ConfigureAwait(false);
            }
            catch (CapsaraException ex) when (Array.IndexOf(StalePartyGraphCodes, ex.Code) >= 0)
            {
                Progress($"[Capsara SDK] Recipient keys or delegates changed during upload - re-fetching party keys and rebuilding batch {batchNumber}");
            }
            catch (CapsaraException ex) when (IsLimitRefusal(ex) && !limits.Refreshed && _refreshLimits != null)
            {
                limitRefusal = ex;
            }

            PartyKey[] partyKeys;
            if (limitRefusal != null)
            {
                // The server may have lowered its limits since they were read: they are read again, once per
                // send, and the capsas are planned again to them
                limits.Refreshed = true;
                var refreshed = RequestLimits.Of(await _refreshLimits!(cancellationToken).ConfigureAwait(false));
                if (!refreshed.LowerThan(limits.Current))
                {
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(limitRefusal).Throw();
                }

                limits.Current = refreshed;
                Progress($"[Capsara SDK] Request refused as too large - the server's limits were lowered; rebuilding batch {batchNumber} to the new limits");
                partyKeys = batchKeys;
            }
            else
            {
                partyKeys = await _keyService.FetchPartyKeysAsync(
                    partyIds,
                    cancellationToken).ConfigureAwait(false);
            }

            var errors = new List<SendFailure>();
            var rebuilt = await BuildAllAsync(
                group.Select(p => (p.Builder, p.Position)),
                partyKeys,
                errors,
                cancellationToken).ConfigureAwait(false);

            var created = new List<CreatedCapsa>();
            string? batchId = null;
            Exception? failure = null;
            if (rebuilt.Length == 0)
            {
                return new GroupOutcome(batchId, created, errors);
            }

            foreach (var request in SplitByRequestLimits(rebuilt, limits.Current, creatorId))
            {
                // A refusal every later request would get too is not posted again
                if (failure != null && Repeats(failure))
                {
                    errors.AddRange(request.Select(p => Failure(p.Position, failure, UploadFailedCode, p.Built.Capsa.PackageId)));
                    continue;
                }

                try
                {
                    var outcome = await PostGroupAsync(request, creatorId, cancellationToken).ConfigureAwait(false);
                    created.AddRange(outcome.Created);
                    errors.AddRange(outcome.Errors);
                    batchId ??= outcome.BatchId;
                }
                catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
                {
                    // A request after the rebuild carried only rebuilt capsas, under their new package IDs: its
                    // failure is theirs, and each capsa that failed to rebuild keeps its own
                    errors.AddRange(request.Select(p => Failure(p.Position, ex, UploadFailedCode, p.Built.Capsa.PackageId)));
                    failure = Repeats(ex) || failure == null ? ex : failure;
                }
            }

            return new GroupOutcome(batchId, created, errors, failure);
        }

        /// <summary>Assemble and post one request, and map its answer to the capsas it carried.</summary>
        private async Task<GroupOutcome> PostGroupAsync(BuiltPair[] group, string creatorId, CancellationToken cancellationToken)
        {
            var multipartBuilder = new MultipartBuilder();
            multipartBuilder.AddMetadata(group.Length, creatorId);

            for (int capsaIndex = 0; capsaIndex < group.Length; capsaIndex++)
            {
                multipartBuilder.AddCapsaMetadata(group[capsaIndex].Built.Capsa, capsaIndex);

                foreach (var file in group[capsaIndex].Built.Files)
                {
                    multipartBuilder.AddFileBinary(file.Data, file.Metadata.FileId);
                }
            }

            var response = await PostAsync(
                multipartBuilder.Build(),
                multipartBuilder.GetContentType(),
                cancellationToken).ConfigureAwait(false);

            return MapResponse(response, group);
        }

        /// <summary>POST one multipart request; 201, 207 and 422 carry per-capsa results.</summary>
        private async Task<SendResponse> PostAsync(
            IReadOnlyList<byte[]> body,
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
                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
                var status = (int)response.StatusCode;

                if (status >= 200 && status < 300)
                {
                    return ParseSendResponse(responseBody)
                        ?? throw new CapsaraCapsaException(InvalidSendResponseMessage, "INVALID_RESPONSE", status);
                }

                if (status == 422)
                {
                    var allFailed = ParseSendResponse(responseBody);
                    if (allFailed != null && allFailed.HasResults)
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
            catch (AttemptTimeoutException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new CapsaraException(UploadTimeoutMessage(_uploadTimeout), "UPLOAD_TIMEOUT", 0, null, null, ex);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && ex.InnerException is TimeoutException)
            {
                // The connection was not made within the connect timeout: nothing was sent
                throw CapsaraException.NetworkError(ex);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new CapsaraException(UploadTimeoutMessage(_uploadTimeout), "UPLOAD_TIMEOUT", 0, null, null, ex);
            }
        }

        /// <summary>Message of the INVALID_RESPONSE for a send response body that is not what the server sends; the same text in every SDK.</summary>
        internal const string InvalidSendResponseMessage = "The server returned an unexpected send response body.";

        /// <summary>Message of UPLOAD_TIMEOUT in every SDK: the upload timeout in whole seconds, rounded down.</summary>
        internal static string UploadTimeoutMessage(TimeSpan uploadTimeout) =>
            string.Format(System.Globalization.CultureInfo.InvariantCulture, "Upload timeout after {0} seconds", (long)Math.Floor(uploadTimeout.TotalSeconds));

        /// <summary>
        /// Reads a send result: a JSON object, or null for anything else. Its items are checked member by member,
        /// created items in order and then error items in order; the first member that is not what the server
        /// sends is kept as <see cref="SendResponse.Malformed"/> and nothing after it is read.
        /// </summary>
        private static SendResponse? ParseSendResponse(string responseBody)
        {
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(responseBody);
            }
            catch (JsonException)
            {
                return null;
            }

            using (document)
            {
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                var response = new SendResponse
                {
                    BatchId = root.TryGetProperty("batchId", out var batchId) && batchId.ValueKind == JsonValueKind.String ? batchId.GetString() : null,
                    HasResults = root.TryGetProperty("created", out _) || root.TryGetProperty("errors", out _),
                };
                response.Malformed = ReadItems(root, "created", (item, path) => ReadCreated(item, path, response.Created))
                    ?? ReadItems(root, "errors", (item, path) => ReadError(item, path, response.Errors));
                return response;
            }
        }

        /// <summary>Reads each item of the named list, which is empty when absent; the path of the first bad member, or null.</summary>
        private static string? ReadItems(JsonElement root, string name, Func<JsonElement, string, string?> read)
        {
            // A null list is absent, as an absent one is
            if (!root.TryGetProperty(name, out var list) || list.ValueKind == JsonValueKind.Null)
            {
                return null;
            }

            if (list.ValueKind != JsonValueKind.Array)
            {
                return name;
            }

            var position = 0;
            foreach (var item in list.EnumerateArray())
            {
                var path = name + "." + position.ToString(System.Globalization.CultureInfo.InvariantCulture);
                var bad = item.ValueKind == JsonValueKind.Object ? read(item, path) : path;
                if (bad != null)
                {
                    return bad;
                }

                position++;
            }

            return null;
        }

        private static string? ReadCreated(JsonElement item, string path, List<CreatedItem> into)
        {
            if (!TryIndex(item, out var index)) return path + ".index";
            if (!TryString(item, "packageId", required: true, nonEmpty: true, out var packageId)) return path + ".packageId";
            if (!TryString(item, "createdAt", required: false, nonEmpty: false, out var createdAt)) return path + ".createdAt";
            into.Add(new CreatedItem(index, packageId!, createdAt));
            return null;
        }

        private static string? ReadError(JsonElement item, string path, List<ErrorItem> into)
        {
            if (!TryIndex(item, out var index)) return path + ".index";
            if (!TryString(item, "packageId", required: false, nonEmpty: false, out var packageId)) return path + ".packageId";
            if (!TryString(item, "code", required: true, nonEmpty: true, out var code)) return path + ".code";
            if (!TryString(item, "message", required: true, nonEmpty: false, out var message)) return path + ".message";
            // What else the item carries is passed on when it has the expected type, and otherwise ignored
            var details = item.TryGetProperty("details", out var named) && named.ValueKind == JsonValueKind.Object ? named.Clone() : (JsonElement?)null;
            var retryAfter = item.TryGetProperty("retryAfter", out var wait) && wait.ValueKind == JsonValueKind.Number && wait.TryGetDouble(out var seconds) ? seconds : (double?)null;
            var requestId = item.TryGetProperty("requestId", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : null;
            into.Add(new ErrorItem(index, packageId, code!, message!) { Details = details, RetryAfter = retryAfter, RequestId = requestId });
            return null;
        }

        /// <summary>A required index: a whole number, zero or more. One past every request is out of range later, not malformed.</summary>
        private static bool TryIndex(JsonElement item, out double index)
        {
            index = -1;
            return item.TryGetProperty("index", out var value)
                && value.ValueKind == JsonValueKind.Number
                && value.TryGetDouble(out index)
                && index >= 0
                && Math.Floor(index) == index;
        }

        /// <summary>A string member. An optional member that is absent or null reads as null; a required one must be a string.</summary>
        private static bool TryString(JsonElement item, string name, bool required, bool nonEmpty, out string? value)
        {
            value = null;
            if (!item.TryGetProperty(name, out var member) || (!required && member.ValueKind == JsonValueKind.Null))
            {
                return !required;
            }

            if (member.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            value = member.GetString();
            return !nonEmpty || !string.IsNullOrEmpty(value);
        }

        /// <summary>A built capsa and its builder's position in the caller's array.</summary>
        /// <summary>A whole request refused for its size or its file count: the server's limits may have dropped.</summary>
        private static bool IsLimitRefusal(CapsaraException error) =>
            error.StatusCode == 413
            || error.Code == "REQUEST_TOO_LARGE"
            || error.Code == "TOO_MANY_FILES"
            || error.Code == "TOO_MANY_CAPSAS";

        /// <summary>The request budgets requests are planned to.</summary>
        private sealed class RequestLimits
        {
            public RequestLimits(long maxRequestSize, long maxRequestFieldBytes, int maxFilesPerRequest, int maxCapsasPerRequest)
            {
                MaxCapsasPerRequest = maxCapsasPerRequest;
                MaxRequestSize = maxRequestSize;
                MaxRequestFieldBytes = maxRequestFieldBytes;
                MaxFilesPerRequest = maxFilesPerRequest;
            }

            public long MaxRequestSize { get; }

            public long MaxRequestFieldBytes { get; }

            public int MaxFilesPerRequest { get; }

            public int MaxCapsasPerRequest { get; }

            public static RequestLimits Of(SystemLimits limits) => new RequestLimits(
                EffectiveMaxRequestSize(limits.MaxRequestSize),
                PositiveOr(limits.MaxRequestFieldBytes, FallbackMaxRequestFieldBytes),
                EffectiveFileLimit(limits.MaxFilesPerRequest),
                EffectiveCapsaLimit(limits.MaxCapsasPerRequest));

            /// <summary>Whether these allow less than <paramref name="current"/> in any of their budgets.</summary>
            public bool LowerThan(RequestLimits current) =>
                MaxRequestSize < current.MaxRequestSize
                || MaxRequestFieldBytes < current.MaxRequestFieldBytes
                || MaxFilesPerRequest < current.MaxFilesPerRequest
                || MaxCapsasPerRequest < current.MaxCapsasPerRequest;
        }

        /// <summary>The limits a send plans its requests to, and whether it has read them from the server again.</summary>
        private sealed class SendLimits
        {
            public SendLimits(RequestLimits current)
            {
                Current = current;
            }

            public RequestLimits Current { get; set; }

            public bool Refreshed { get; set; }
        }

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
            public GroupOutcome(string? batchId, List<CreatedCapsa> created, List<SendFailure> errors, Exception? requestFailure = null)
            {
                BatchId = batchId;
                Created = created;
                Errors = errors;
                RequestFailure = requestFailure;
            }

            public string? BatchId { get; }

            public List<CreatedCapsa> Created { get; }

            public List<SendFailure> Errors { get; }

            /// <summary>Why the request failed as a whole, when it did and its capsas are already in <see cref="Errors"/>.</summary>
            public Exception? RequestFailure { get; }
        }

        /// <summary>POST /api/capsas response body, as far as it was read.</summary>
        private sealed class SendResponse
        {
            public string? BatchId { get; set; }

            /// <summary>True when the body has a created or errors member, whatever its value.</summary>
            public bool HasResults { get; set; }

            /// <summary>The path of the first member that is not what the server sends, or null.</summary>
            public string? Malformed { get; set; }

            public List<CreatedItem> Created { get; } = new List<CreatedItem>();

            public List<ErrorItem> Errors { get; } = new List<ErrorItem>();
        }

        /// <summary>Created entry; index is the capsa's position in the request.</summary>
        private sealed class CreatedItem
        {
            public CreatedItem(double index, string packageId, string? createdAt)
            {
                Index = index;
                PackageId = packageId;
                CreatedAt = createdAt;
            }

            public double Index { get; }

            public string PackageId { get; }

            public string? CreatedAt { get; }
        }

        /// <summary>Error entry; index is the capsa's position in the request.</summary>
        private sealed class ErrorItem
        {
            public ErrorItem(double index, string? packageId, string code, string message)
            {
                Index = index;
                PackageId = packageId;
                Code = code;
                Message = message;
            }

            public double Index { get; }

            public string? PackageId { get; }

            public string Code { get; }

            public string Message { get; }

            public JsonElement? Details { get; set; }

            public double? RetryAfter { get; set; }

            public string? RequestId { get; set; }
        }
    }
}
