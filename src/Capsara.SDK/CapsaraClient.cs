using System;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK
{
    /// <summary>Primary interface for zero-knowledge encrypted file sharing.</summary>
    public sealed class CapsaraClient : IDisposable
    {
        private readonly string _baseUrl;
        private readonly CapsaraClientOptions _options;
        private readonly AuthService _authService;
        private readonly KeyService _keyService;
        private readonly CapsaService _capsaService;
        private readonly DownloadService _downloadService;
        private readonly UploadService _uploadService;
        private readonly AuditService _auditService;
        private readonly AccountService _accountService;
        private readonly LimitsService _limitsService;
        private readonly HttpClient _httpClient;
        private readonly HttpClient _blobHttpClient;
        private readonly CapsaCache _capsaCache;
        private readonly SdkLogger _logger;

        private string? _creatorId;
        private readonly PrivateKeyRing _privateKeys = new();
        private bool _disposed;
        private readonly object _inFlightLock = new();
        private readonly System.Collections.Generic.Dictionary<string, SharedCapsaFetch> _inFlightGets = new();

        /// <summary>Message of the VALIDATION_ERROR for a base URL that cannot be used; the same text in every SDK.</summary>
        private const string InvalidBaseUrlMessage = "baseUrl must be an absolute http or https URL.";

        /// <summary>Create a new CapsaraClient.</summary>
        /// <param name="baseUrl">API base URL: an absolute http or https URL. A trailing slash is taken off.</param>
        /// <param name="options">Client configuration options.</param>
        /// <exception cref="Exceptions.CapsaraException">
        /// VALIDATION_ERROR for an empty or invalid base URL; a user agent or an access token with a character
        /// outside printable ASCII; a proxy variable of the environment that is not an http URL with a host name (reason
        /// INVALID_PROXY); a connect, API, download or upload timeout that is not above zero; a negative retry count;
        /// a base or maximum retry delay that is not above zero; or a maximum retry delay below the base delay.
        /// </exception>
        public CapsaraClient(string baseUrl, CapsaraClientOptions? options = null)
        {
            Arguments.Require("baseUrl", baseUrl);
            _baseUrl = CheckedBaseUrl(baseUrl);
            baseUrl = _baseUrl;
            _options = options ?? new CapsaraClientOptions();
            SdkVersion.RequireValidSuffix(_options.UserAgent);
            SdkVersion.RequireValidAccessToken(_options.AccessToken);
            // A proxy variable the SDK cannot use is refused now, not at the first request
            ProxySettings.FromEnvironment();
            RequireTimeoutsAndRetry(_options.Timeout ?? HttpTimeoutConfig.Default, _options.Retry ?? RetryConfig.Default);
            RequireSizes(_options);

            if (_options.PreviousPrivateKeys != null)
            {
                foreach (var previousKey in _options.PreviousPrivateKeys)
                {
                    _privateKeys.AddPrevious(previousKey);
                }
            }

            _logger = SdkLogger.Create(_options.Logger);
            var retry = EffectiveRetryConfig(_options);

            _authService = new AuthService(baseUrl, new AuthServiceOptions
            {
                ExpectedIssuer = _options.ExpectedIssuer,
                ExpectedAudience = _options.ExpectedAudience,
                Timeout = _options.Timeout,
                Retry = retry,
                UserAgent = _options.UserAgent,
                Transport = _options.Transport,
                Logger = _logger
            });

            _httpClient = HttpClientFactory.Create(
                baseUrl,
                () => _authService.GetToken(),
                _options.Timeout,
                retry,
                _options.UserAgent,
                _authService,
                _options.Transport);

            // No auth headers: the SAS URL carries the credentials
            _blobHttpClient = HttpClientFactory.CreateForBlob(_options.Timeout, _options.Transport, retry, _options.UserAgent);

            _keyService = new KeyService(baseUrl, () => _authService.GetToken(), new KeyServiceOptions
            {
                Timeout = _options.Timeout,
                Retry = retry,
                UserAgent = _options.UserAgent,
                TokenRefresher = _authService,
                Transport = _options.Transport
            });

            _capsaService = new CapsaService(_httpClient);

            _downloadService = new DownloadService(_httpClient, _blobHttpClient);

            // Before the upload service, which reads the advertised limits to split
            // requests on the same byte count the server measures
            _limitsService = new LimitsService(_httpClient, _logger);

            _uploadService = new UploadService(
                _httpClient,
                _keyService,
                _options.MaxBatchSize,
                ct => _limitsService.GetLimitsAsync(ct),
                (_options.Timeout ?? HttpTimeoutConfig.Default).UploadTimeout,
                retry,
                ct =>
                {
                    _limitsService.ClearCache();
                    return _limitsService.GetLimitsAsync(ct);
                });

            _auditService = new AuditService(_httpClient);
            _accountService = new AccountService(_httpClient);

            _capsaCache = new CapsaCache(_options.CacheTTL);

            if (!string.IsNullOrEmpty(_options.AccessToken))
            {
                _authService.SetToken(_options.AccessToken!);
            }
        }


        /// <summary>
        /// The base URL every request is made against: an absolute http or https URL, with any
        /// trailing slash taken off. Anything else is refused.
        /// </summary>
        private static string CheckedBaseUrl(string? baseUrl)
        {
            var trimmed = (baseUrl ?? string.Empty).TrimEnd('/');
            if (trimmed.Length == 0
                || !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
                || string.IsNullOrEmpty(uri.Host))
            {
                throw Exceptions.CapsaraException.ValidationError(InvalidBaseUrlMessage);
            }

            return trimmed;
        }

        /// <summary>
        /// Refuses timeouts and retry values no request could run under, at construction: a connect, API,
        /// download or upload timeout that is not above zero, a negative retry count, a base or maximum
        /// retry delay that is not above zero, or a maximum delay below the base delay.
        /// </summary>
        private static void RequireTimeoutsAndRetry(HttpTimeoutConfig timeout, RetryConfig retry)
        {
            RequireTimeout("connect", timeout.ConnectTimeout);
            RequireTimeout("API", timeout.ApiTimeout);
            RequireTimeout("download", timeout.DownloadTimeout);
            RequireTimeout("upload", timeout.UploadTimeout);
            if (retry.MaxRetries < 0)
            {
                throw InvalidOption("INVALID_RETRY_COUNT", "The retry count must not be negative.");
            }
            if (retry.BaseDelay <= TimeSpan.Zero)
            {
                throw InvalidOption("INVALID_RETRY_DELAY", "The base retry delay must be above zero.");
            }
            if (retry.MaxDelay <= TimeSpan.Zero)
            {
                throw InvalidOption("INVALID_RETRY_DELAY", "The maximum retry delay must be above zero.");
            }
            if (retry.MaxDelay < retry.BaseDelay)
            {
                throw InvalidOption("RETRY_DELAY_RANGE", "The maximum retry delay must not be below the base retry delay.");
            }
        }

        private static void RequireSizes(CapsaraClientOptions options)
        {
            if (options.MaxBatchSize <= 0)
            {
                throw InvalidOption("INVALID_BATCH_SIZE", "The maximum batch size must be above zero.");
            }
            if (options.CacheTTL.HasValue && options.CacheTTL.Value <= TimeSpan.Zero)
            {
                throw InvalidOption("INVALID_CACHE_TTL", "The cache lifetime must be above zero.");
            }
            if (options.MaxDecompressedSize <= 0)
            {
                throw InvalidOption("INVALID_DECOMPRESSED_SIZE", "The maximum decompressed size must be above zero.");
            }
        }

        private static void RequireTimeout(string name, TimeSpan value)
        {
            if (value <= TimeSpan.Zero)
            {
                throw InvalidOption("INVALID_TIMEOUT", $"The {name} timeout must be above zero.");
            }
        }

        /// <summary>VALIDATION_ERROR, status 0, with the specific cause in <c>details.reason</c>; the same in every SDK.</summary>
        private static Exceptions.CapsaraException InvalidOption(string reason, string message)
        {
            return Exceptions.CapsaraException.Refusal(message, Exceptions.CapsaraException.ValidationErrorCode, reason);
        }

        /// <summary>
        /// The retry policy every API and blob request runs under: the client's Logger fills in the
        /// RetryConfig's own when it is unset. Retry messages are written only when the RetryConfig
        /// enables them.
        /// </summary>
        private static RetryConfig EffectiveRetryConfig(CapsaraClientOptions options)
        {
            var retry = options.Retry ?? RetryConfig.Default;
            return new RetryConfig
            {
                MaxRetries = retry.MaxRetries,
                BaseDelay = retry.BaseDelay,
                MaxDelay = retry.MaxDelay,
                Sleeper = retry.Sleeper,
                EnableLogging = retry.EnableLogging,
                Logger = retry.Logger ?? options.Logger
            };
        }

        /// <summary>The API base URL this client sends its requests to, without a trailing slash.</summary>
        public string BaseUrl => _baseUrl;

        /// <summary>Authenticate with the Capsara API.</summary>
        /// <param name="credentials">Authentication credentials.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<AuthResponse> LoginAsync(AuthCredentials credentials, CancellationToken cancellationToken = default)
        {
            Arguments.Require("credentials", credentials);
            var response = await _authService.LoginAsync(credentials, cancellationToken).ConfigureAwait(false);
            _creatorId = response.Party.Id;
            return response;
        }

        /// <summary>Clear local tokens and cached state, then revoke the session on the server.</summary>
        /// <returns>True when the server confirmed the logout or there was no session.</returns>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<bool> LogoutAsync(CancellationToken cancellationToken = default)
        {
            ClearCache();
            return await _authService.LogoutAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Whether the client has a valid authentication token.</summary>
        public bool IsAuthenticated => _authService.IsAuthenticated;

        /// <summary>Set the current private key bundle, used for signing and decryption. It is validated now.</summary>
        /// <param name="privateKey">Private key bundle (its text, as generated).</param>
        /// <exception cref="Exceptions.CapsaraException">INVALID_PRIVATE_KEY when it is not a valid private key bundle.</exception>
        public void SetPrivateKey(string privateKey)
        {
            Arguments.Require("privateKey", privateKey);
            _privateKeys.SetCurrent(privateKey);
        }

        /// <summary>
        /// Add an earlier private key bundle, kept to open capsas wrapped to a key bundle this party
        /// has since rotated. A capsa is never re-wrapped, so keep every earlier bundle still needed.
        /// </summary>
        /// <param name="privateKey">Previous private key bundle (its text).</param>
        /// <exception cref="Exceptions.CapsaraException">INVALID_PRIVATE_KEY when it is not a valid private key bundle.</exception>
        public void AddPreviousPrivateKey(string privateKey)
        {
            Arguments.Require("privateKey", privateKey);
            _privateKeys.AddPrevious(privateKey);
        }

        /// <summary>
        /// Add several earlier private key bundles at once, as <see cref="AddPreviousPrivateKey"/>
        /// does for one. Every bundle is checked before any is kept.
        /// </summary>
        /// <param name="privateKeys">Previous private key bundles (their text).</param>
        /// <exception cref="Exceptions.CapsaraException">INVALID_PRIVATE_KEY when any of them is not a valid private key bundle.</exception>
        public void AddPreviousPrivateKeys(params string[] privateKeys)
        {
            Arguments.Require("privateKeys", privateKeys);
            _privateKeys.AddPreviousAll(privateKeys);
        }


        /// <summary>Create a new CapsaBuilder for building encrypted capsas.</summary>
        /// <returns>CapsaBuilder configured with current identity and server limits.</returns>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<CapsaBuilder> CreateCapsaBuilderAsync(CancellationToken cancellationToken = default)
        {
            var privateKey = _privateKeys.Current;
            if (string.IsNullOrEmpty(_creatorId))
            {
                throw Exceptions.CapsaraException.NotLoggedIn();
            }

            if (privateKey == null)
            {
                throw Exceptions.CapsaraException.MissingPrivateKey();
            }

            // A copy taken now, so that replacing the client's key while the limits arrive does not reach the
            // builder; the builder keeps a copy of its own, and this one is overwritten when this call ends
            using var held = privateKey.Copy();
            var limits = await GetLimitsAsync(cancellationToken).ConfigureAwait(false);
            return new CapsaBuilder(_creatorId!, held, limits);
        }

        /// <summary>Encrypt and upload one or more capsas.</summary>
        /// <param name="builders">CapsaBuilder instances to send.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<SendResult> SendCapsasAsync(
            CapsaBuilder[] builders,
            CancellationToken cancellationToken = default)
        {
            Arguments.Require("builders", builders);
            if (Array.IndexOf(builders, null) >= 0)
            {
                throw Exceptions.CapsaraException.MissingArgument("builders");
            }

            if (string.IsNullOrEmpty(_creatorId))
            {
                throw Exceptions.CapsaraException.NotLoggedIn();
            }

            return await _uploadService.SendCapsasAsync(builders, _creatorId!, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Get, verify and decrypt a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public Task<DecryptedCapsa> GetCapsaAsync(
            string capsaId,
            CancellationToken cancellationToken = default) =>
            GetDecryptedCapsaCoreAsync(capsaId, null, cancellationToken);

        /// <summary>
        /// Get, verify and decrypt a capsa. A delegate says whom it opens the capsa for: one or more
        /// of the recipients it acts for on this capsa, or all of them. The server records the open
        /// for them, and each sees it in its audit trail. Left out, the open is recorded for the
        /// delegate's only recipient; a delegate of several recipients that leaves it out is seen by
        /// none of them.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR when onBehalfOf is not valid, before any request.</exception>
        public Task<DecryptedCapsa> GetCapsaAsync(
            string capsaId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken = default) =>
            GetDecryptedCapsaCoreAsync(capsaId, onBehalfOf, cancellationToken);

        /// <summary>
        /// Get a capsa as the server stores it, encrypted, without verifying it. Use
        /// <see cref="GetCapsaAsync(string, CancellationToken)"/> to read a capsa.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<Capsa> GetCapsaRawAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            Arguments.Require("capsaId", capsaId);
            CapsaIds.RequireCapsaId(capsaId);
            return await _capsaService.GetCapsaAsync(capsaId, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Get a capsa as the server stores it, for a delegate that says whom it fetches the capsa for.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR when onBehalfOf is not valid, before any request.</exception>
        public async Task<Capsa> GetCapsaRawAsync(string capsaId, OnBehalfOf? onBehalfOf, CancellationToken cancellationToken = default)
        {
            Arguments.Require("capsaId", capsaId);
            CapsaIds.RequireCapsaId(capsaId);
            OnBehalfOfRules.Require(onBehalfOf);
            return await _capsaService.GetCapsaAsync(capsaId, cancellationToken, onBehalfOf).ConfigureAwait(false);
        }

        /// <summary>Get, verify and decrypt a capsa. Kept for 3.1 code; use <see cref="GetCapsaAsync(string, CancellationToken)"/>.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        [Obsolete("Use GetCapsaAsync, which returns the decrypted capsa in every SDK.")]
        public Task<DecryptedCapsa> GetDecryptedCapsaAsync(
            string capsaId,
            CancellationToken cancellationToken = default) =>
            GetDecryptedCapsaCoreAsync(capsaId, null, cancellationToken);

        /// <summary>Get, verify and decrypt a capsa for a delegate. Kept for 3.1 code; use <see cref="GetCapsaAsync(string, OnBehalfOf?, CancellationToken)"/>.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        [Obsolete("Use GetCapsaAsync, which returns the decrypted capsa in every SDK.")]
        public Task<DecryptedCapsa> GetDecryptedCapsaAsync(
            string capsaId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken = default) =>
            GetDecryptedCapsaCoreAsync(capsaId, onBehalfOf, cancellationToken);

        private async Task<DecryptedCapsa> GetDecryptedCapsaCoreAsync(
            string capsaId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken)
        {
            // A malformed ID or onBehalfOf is refused before the key check and any request
            Arguments.Require("capsaId", capsaId);
            CapsaIds.RequireCapsaId(capsaId);
            OnBehalfOfRules.Require(onBehalfOf);
            if (!_privateKeys.HasCurrent)
            {
                throw Exceptions.CapsaraException.MissingPrivateKey();
            }

            // Concurrent requests for the same capsa and onBehalfOf share one fetch
            var flightKey = capsaId + "|" + OnBehalfOfRules.Key(onBehalfOf);
            SharedCapsaFetch shared;
            lock (_inFlightLock)
            {
                if (!_inFlightGets.TryGetValue(flightKey, out var existing))
                {
                    existing = new SharedCapsaFetch();
                    _inFlightGets[flightKey] = existing;
                    existing.Task = RunSharedFetchAsync(flightKey, capsaId, onBehalfOf, existing);
                }

                existing.Waiters++;
                shared = existing;
            }

            if (cancellationToken.CanBeCanceled && !shared.Task.IsCompleted)
            {
                // The registration on the caller's token ends with the wait, so a long-lived token collects none
                var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                Task completed;
                using (cancellationToken.Register(() => cancelled.TrySetResult(true)))
                {
                    completed = await Task.WhenAny(shared.Task, cancelled.Task).ConfigureAwait(false);
                }

                if (completed != shared.Task)
                {
                    _ = shared.Task.ContinueWith(t => Release(shared, t)?.Dispose(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
            else
            {
                try
                {
                    await shared.Task.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    Release(shared, shared.Task);
                    throw;
                }
            }

            return Release(shared, shared.Task) ?? await shared.Task.ConfigureAwait(false);
        }

        private async Task<DecryptedCapsa> RunSharedFetchAsync(string flightKey, string capsaId, OnBehalfOf? onBehalfOf, SharedCapsaFetch shared)
        {
            try
            {
                return await FetchAndDecryptAsync(capsaId, CancellationToken.None, onBehalfOf).ConfigureAwait(false);
            }
            finally
            {
                lock (_inFlightLock)
                {
                    if (_inFlightGets.TryGetValue(flightKey, out var current) && current == shared)
                    {
                        _inFlightGets.Remove(flightKey);
                    }
                }
            }
        }

        private DecryptedCapsa? Release(SharedCapsaFetch shared, Task<DecryptedCapsa> task)
        {
            lock (_inFlightLock)
            {
                shared.Waiters--;
                if (task.Status != TaskStatus.RanToCompletion)
                {
                    return null;
                }

                if (shared.Waiters == 0)
                {
                    return task.Result;
                }

                return task.Result.CopyWithOwnKey();
            }
        }

        private sealed class SharedCapsaFetch
        {
            public Task<DecryptedCapsa> Task = null!;

            public int Waiters;
        }

        private async Task<DecryptedCapsa> FetchAndDecryptAsync(string capsaId, CancellationToken cancellationToken, OnBehalfOf? onBehalfOf = null)
        {
            // The call works on copies of the keys taken now, overwritten when it ends
            var keys = _privateKeys.Snapshot();
            try
            {
                return await FetchAndDecryptWithAsync(capsaId, cancellationToken, onBehalfOf, keys).ConfigureAwait(false);
            }
            finally
            {
                keys.Clear();
            }
        }

        private async Task<DecryptedCapsa> FetchAndDecryptWithAsync(string capsaId, CancellationToken cancellationToken, OnBehalfOf? onBehalfOf, PrivateKeyRing keys)
        {
            // A clear, logout, key rotation or dispose while the fetch is in flight keeps its key out of the cache
            var generation = _capsaCache.Generation;
            var (capsa, recordedFor) = await _capsaService.GetCapsaWithRecordedAsync(capsaId, onBehalfOf, cancellationToken).ConfigureAwait(false);

            // A fetched capsa must be the one that was asked for, and is never treated as a local one
            var decrypted = CapsaDecryptor.Decrypt(capsa, capsaId, keys, _creatorId);
            decrypted.OnBehalfOf = recordedFor;

            CacheDecrypted(capsaId, decrypted, generation);
            return decrypted;
        }

        /// <summary>Keeps a decrypted capsa's key and file metadata for later downloads; disposes the capsa if that fails.</summary>
        private void CacheDecrypted(string capsaId, DecryptedCapsa decrypted, long generation)
        {
            try
            {
                _capsaCache.SetIfCurrent(capsaId, decrypted.GetMasterKey(), CachedFilesOf(decrypted), generation);
            }
            catch
            {
                decrypted.Dispose();
                throw;
            }
        }

        private static CachedFileMetadata[] CachedFilesOf(DecryptedCapsa decrypted) =>
            decrypted.Files.Select(f => new CachedFileMetadata
            {
                FileId = f.FileId,
                IV = f.IV,
                AuthTag = f.AuthTag,
                Compressed = f.Compressed ?? false,
                Size = f.Size,
                Hash = f.Hash,
                OriginalSize = f.OriginalSize,
                EncryptedFilename = f.EncryptedFilename,
                FilenameIV = f.FilenameIV,
                FilenameAuthTag = f.FilenameAuthTag
            }).ToArray();

        private static VerifiedFile VerifiedOf(CachedFileMetadata file) => new VerifiedFile
        {
            Size = file.Size,
            Hash = file.Hash,
            IV = file.IV,
            AuthTag = file.AuthTag,
            Compressed = file.Compressed,
            OriginalSize = file.OriginalSize,
            EncryptedFilename = file.EncryptedFilename,
            FilenameIV = file.FilenameIV,
            FilenameAuthTag = file.FilenameAuthTag
        };

        /// <summary>
        /// Get, verify and decrypt a capsa, then download and decrypt every file, with one request for the
        /// capsa and its download links. Every file of this one capsa is held in memory when the task completes.
        /// </summary>
        /// <remarks>
        /// The server records the open and a download of every file it gives a link for, in the same write,
        /// whether or not the download then succeeds. A file that cannot be had is listed in
        /// <see cref="CapsaWithFiles.FailedFiles"/> with its code instead of failing the call: FILE_EXPIRED for
        /// a file past its own expiry, FILE_HASH_MISMATCH or DOWNLOAD_FAILED for bytes that are not the signed
        /// ones or cannot be fetched or decrypted. Fetch one again with
        /// <see cref="DownloadFileAsync(string, string, CancellationToken)"/>; the capsa's keys are kept, so that
        /// needs no second open.
        /// </remarks>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="Exceptions.CapsaraException">As <see cref="GetCapsaAsync(string, CancellationToken)"/> when the capsa itself cannot be opened.</exception>
        public Task<CapsaWithFiles> GetCapsaWithFilesAsync(
            string capsaId,
            CancellationToken cancellationToken = default) =>
            GetCapsaWithFilesCoreAsync(capsaId, null, cancellationToken);

        /// <summary>
        /// Get a capsa with its files, for a delegate that says whom it opens the capsa for, as for
        /// <see cref="GetCapsaAsync(string, OnBehalfOf?, CancellationToken)"/>. See
        /// <see cref="GetCapsaWithFilesAsync(string, CancellationToken)"/> for what the server records and how
        /// failed files are reported.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR when onBehalfOf is not valid, before any request.</exception>
        public Task<CapsaWithFiles> GetCapsaWithFilesAsync(
            string capsaId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken = default) =>
            GetCapsaWithFilesCoreAsync(capsaId, onBehalfOf, cancellationToken);

        private async Task<CapsaWithFiles> GetCapsaWithFilesCoreAsync(
            string capsaId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken)
        {
            // A malformed ID or onBehalfOf is refused before the key check and any request
            Arguments.Require("capsaId", capsaId);
            CapsaIds.RequireCapsaId(capsaId);
            OnBehalfOfRules.Require(onBehalfOf);
            if (!_privateKeys.HasCurrent)
            {
                throw Exceptions.CapsaraException.MissingPrivateKey();
            }

            DecryptedCapsa decrypted;
            System.Collections.Generic.List<DownloadItem> items;
            var keys = _privateKeys.Snapshot();
            try
            {
                var generation = _capsaCache.Generation;
                var (capsa, recordedFor, fetchedItems) = await _capsaService.GetCapsaWithDownloadsAsync(capsaId, onBehalfOf, cancellationToken).ConfigureAwait(false);
                decrypted = CapsaDecryptor.Decrypt(capsa, capsaId, keys, _creatorId);
                decrypted.OnBehalfOf = recordedFor;
                items = fetchedItems;
                CacheDecrypted(capsaId, decrypted, generation);
            }
            finally
            {
                keys.Clear();
            }

            var files = new System.Collections.Generic.List<DecryptedFileResult>();
            var failedFiles = new System.Collections.Generic.List<FailedFile>();
            var metadata = new System.Collections.Generic.Dictionary<string, CachedFileMetadata>();
            foreach (var file in CachedFilesOf(decrypted))
            {
                metadata[file.FileId] = file;
            }

            // The downloads work on their own copy of the master key
            var masterKey = (byte[])decrypted.GetMasterKey().Clone();
            try
            {
                foreach (var item in items)
                {
                    if (item.ErrorCode != null)
                    {
                        failedFiles.Add(new FailedFile(item.FileId, item.ErrorCode, item.ErrorMessage!));
                        continue;
                    }

                    try
                    {
                        var file = await _downloadService.DownloadFromLinkAsync(
                            capsaId,
                            item.FileId,
                            item.DownloadUrl!,
                            masterKey,
                            VerifiedOf(metadata[item.FileId]),
                            _options.MaxDecompressedSize,
                            cancellationToken).ConfigureAwait(false);
                        file.OnBehalfOf = decrypted.OnBehalfOf;
                        files.Add(file);
                    }
                    catch (Exceptions.CapsaraException ex)
                    {
                        failedFiles.Add(new FailedFile(item.FileId, ex.Code, ex.Message));
                    }
                }
            }
            finally
            {
                SecureMemory.Clear(masterKey);
            }

            return new CapsaWithFiles(decrypted, files, failedFiles);
        }

        /// <summary>List capsas with optional filters.</summary>
        /// <param name="filters">Query filters.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<CapsaListResponse> ListCapsasAsync(
            CapsaListFilters? filters = null,
            CancellationToken cancellationToken = default)
        {
            return await _capsaService.ListCapsasAsync(filters, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Soft delete a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task DeleteCapsaAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            Arguments.Require("capsaId", capsaId);
            CapsaIds.RequireCapsaId(capsaId);
            _capsaCache.Clear(capsaId);
            await _capsaService.DeleteCapsaAsync(capsaId, cancellationToken).ConfigureAwait(false);
        }


        /// <summary>
        /// Download and decrypt a file from a capsa. The file's metadata is taken from the capsa as
        /// this client verified it, and the download is checked against its signed hash before it
        /// is decrypted.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public Task<DecryptedFileResult> DownloadFileAsync(
            string capsaId,
            string fileId,
            CancellationToken cancellationToken = default) =>
            DownloadFileCoreAsync(capsaId, fileId, null, cancellationToken);

        /// <summary>
        /// Download and decrypt a file from a capsa, for a delegate that says whom it downloads the
        /// file for, as for <see cref="GetCapsaAsync(string, OnBehalfOf?, CancellationToken)"/>.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR when onBehalfOf is not valid, before any request.</exception>
        public Task<DecryptedFileResult> DownloadFileAsync(
            string capsaId,
            string fileId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken = default) =>
            DownloadFileCoreAsync(capsaId, fileId, onBehalfOf, cancellationToken);

        private async Task<DecryptedFileResult> DownloadFileCoreAsync(
            string capsaId,
            string fileId,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken)
        {
            // Both IDs and onBehalfOf are checked before the cache lookup and before the capsa is fetched
            Arguments.Require("capsaId", capsaId, "fileId", fileId);
            CapsaIds.RequireCapsaId(capsaId);
            CapsaIds.RequireFileId(fileId);
            OnBehalfOfRules.Require(onBehalfOf);
            var cachedFile = _capsaCache.GetFileMetadata(capsaId, fileId);
            var masterKey = cachedFile == null ? null : _capsaCache.GetMasterKey(capsaId);

            if (masterKey == null || cachedFile == null)
            {
                SecureMemory.Clear(masterKey);
                using (await GetDecryptedCapsaCoreAsync(capsaId, onBehalfOf, cancellationToken).ConfigureAwait(false))
                {
                }

                cachedFile = _capsaCache.GetFileMetadata(capsaId, fileId);
                masterKey = cachedFile == null ? null : _capsaCache.GetMasterKey(capsaId);
            }

            if (masterKey == null || cachedFile == null)
            {
                SecureMemory.Clear(masterKey);
                throw Exceptions.CapsaraCapsaException.FileNotFound(capsaId, fileId);
            }

            try
            {
                var key = masterKey;
                var file = cachedFile;
                var verified = new VerifiedFile
                {
                    Size = file.Size,
                    Hash = file.Hash,
                    IV = file.IV,
                    AuthTag = file.AuthTag,
                    Compressed = file.Compressed,
                    OriginalSize = file.OriginalSize,
                    EncryptedFilename = file.EncryptedFilename,
                    FilenameIV = file.FilenameIV,
                    FilenameAuthTag = file.FilenameAuthTag
                };
                return await _downloadService.DownloadAndDecryptAsync(
                    capsaId,
                    fileId,
                    key,
                    verified,
                    _options.MaxDecompressedSize,
                    cancellationToken,
                    onBehalfOf).ConfigureAwait(false);
            }
            finally
            {
                SecureMemory.Clear(masterKey);
            }
        }


        /// <summary>
        /// Download and decrypt a file and write it to a stream (left open). The whole file is
        /// checked against its signed hash and decrypted before a byte is written. Returns everything
        /// <see cref="DownloadFileAsync(string, string, CancellationToken)"/> does but the bytes.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="destination">The stream the file is written to.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public Task<DecryptedFileInfo> DownloadFileToAsync(
            string capsaId,
            string fileId,
            System.IO.Stream destination,
            CancellationToken cancellationToken = default) =>
            DownloadFileToCoreAsync(capsaId, fileId, destination, null, cancellationToken);

        /// <summary>
        /// Download a file to a stream, for a delegate that says whom it downloads the file for, as
        /// for <see cref="GetCapsaAsync(string, OnBehalfOf?, CancellationToken)"/>.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="destination">The stream the file is written to.</param>
        /// <param name="onBehalfOf">The recipients the delegate acts for on this capsa, or all of them.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public Task<DecryptedFileInfo> DownloadFileToAsync(
            string capsaId,
            string fileId,
            System.IO.Stream destination,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken = default) =>
            DownloadFileToCoreAsync(capsaId, fileId, destination, onBehalfOf, cancellationToken);

        private async Task<DecryptedFileInfo> DownloadFileToCoreAsync(
            string capsaId,
            string fileId,
            System.IO.Stream destination,
            OnBehalfOf? onBehalfOf,
            CancellationToken cancellationToken)
        {
            Arguments.Require("capsaId", capsaId, "fileId", fileId, "destination", destination);
            CapsaIds.RequireCapsaId(capsaId);
            CapsaIds.RequireFileId(fileId);
            OnBehalfOfRules.Require(onBehalfOf);
            if (!destination.CanWrite)
            {
                throw Exceptions.CapsaraException.ValidationError("destination must be a writable stream.");
            }

            var file = await DownloadFileCoreAsync(capsaId, fileId, onBehalfOf, cancellationToken).ConfigureAwait(false);
            try
            {
                await destination.WriteAsync(file.Data, 0, file.Data.Length, cancellationToken).ConfigureAwait(false);
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
                return new DecryptedFileInfo(file.Filename, file.SafeFilename, file.Data.LongLength, file.OnBehalfOf);
            }
            finally
            {
                SecureMemory.Clear(file.Data);
            }
        }

        /// <summary>Get audit entries for a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="filters">Query filters.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<GetAuditEntriesResponse> GetAuditEntriesAsync(
            string capsaId,
            GetAuditEntriesFilters? filters = null,
            CancellationToken cancellationToken = default)
        {
            Arguments.Require("capsaId", capsaId);
            return await _auditService.GetAuditEntriesAsync(capsaId, filters, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Create an audit entry for a capsa. A delegate says whom the entry is for with
        /// <see cref="CreateAuditEntryRequest.OnBehalfOf"/>.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="entry">Audit entry to create.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The server's answer: whether the entry was written.</returns>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR, before any request: when the capsa ID or the entry is null (reason MISSING_ARGUMENT), or when the entry's onBehalfOf is not valid.</exception>
        public async Task<CreateAuditEntryResponse> CreateAuditEntryAsync(
            string capsaId,
            CreateAuditEntryRequest entry,
            CancellationToken cancellationToken = default)
        {
            Arguments.Require("capsaId", capsaId, "entry", entry);
            CapsaIds.RequireCapsaId(capsaId);
            var success = await _auditService.CreateAuditEntryAsync(capsaId, entry, cancellationToken, entry.OnBehalfOf).ConfigureAwait(false);
            return new CreateAuditEntryResponse { Success = success };
        }


        /// <summary>Get the current public key for the authenticated party.</summary>
        /// <returns>Current public key info, or null when the server reports no key; throws on any request failure.</returns>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<PublicKeyInfo?> GetCurrentPublicKeyAsync(CancellationToken cancellationToken = default)
        {
            return await _accountService.GetCurrentPublicKeyAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Register a public key bundle as this party's key, replacing the current one (which moves to history).</summary>
        /// <param name="publicKeyBundle">The public key bundle from <see cref="GenerateKeyBundle"/>.</param>
        /// <param name="fingerprint">Its fingerprint; the server recomputes it and refuses a mismatch.</param>
        /// <param name="reason">Optional rotation reason.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<PublicKeyInfo> AddPublicKeyAsync(
            PublicKeyBundle publicKeyBundle,
            string fingerprint,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            Arguments.Require("publicKeyBundle", publicKeyBundle, "fingerprint", fingerprint);
            return await _accountService.AddPublicKeyAsync(publicKeyBundle, fingerprint, reason, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Get key rotation history, newest first. The current key is not included.</summary>
        /// <returns>Keys rotated out of use.</returns>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<KeyHistoryEntry[]> GetKeyHistoryAsync(CancellationToken cancellationToken = default)
        {
            return await _accountService.GetKeyHistoryAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Generate a key bundle, pass it to OnKeyBundleGenerated, register it, then use it as the
        /// current private key bundle. The whole bundle is replaced. Capsas already received stay
        /// wrapped to the earlier bundle, which this client keeps as a previous key: persist the new
        /// private key bundle and keep the earlier one, because no capsa is re-wrapped.
        /// </summary>
        /// <param name="options">Callback to persist the key bundle before it is registered, and an optional reason.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<KeyRotationResult> RotateKeyAsync(RotateKeyOptions? options = null, CancellationToken cancellationToken = default)
        {
            var result = await _accountService.RotateKeyAsync(options, cancellationToken).ConfigureAwait(false);
            _privateKeys.Rotate(result.KeyBundle.PrivateKeyBundle);
            _capsaCache.ClearAll();
            return result;
        }


        /// <summary>Get server-enforced limits (file size, batch size, etc.).</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<SystemLimits> GetLimitsAsync(CancellationToken cancellationToken = default)
        {
            return await _limitsService.GetLimitsAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Generate a key bundle for a party: the public key bundle to register with
        /// <see cref="AddPublicKeyAsync"/> and the private key bundle text to store securely and pass to
        /// <see cref="SetPrivateKey"/>. Every key in it is generated for this bundle; never assemble a
        /// bundle from existing keys.
        /// </summary>
        public static GeneratedKeyBundle GenerateKeyBundle()
        {
            return KeyGenerator.GenerateKeyBundle();
        }

        /// <summary>Generate a key bundle on a thread pool thread. See <see cref="GenerateKeyBundle"/>.</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        public static Task<GeneratedKeyBundle> GenerateKeyBundleAsync(CancellationToken cancellationToken = default)
        {
            return KeyGenerator.GenerateKeyBundleAsync(cancellationToken);
        }

        /// <summary>
        /// Verify a capsa without decrypting it: that it is the capsa with this ID, and that both
        /// creator signatures verify over everything the creator signed. It needs no private key, no
        /// login and no connection, so an archived capsa can be checked long after it was received.
        /// <para>
        /// It takes the capsa as JSON text: keep <see cref="Capsa.Json"/> of the capsa
        /// <see cref="GetCapsaRawAsync(string, CancellationToken)"/> returned, which is the text the
        /// server sent. The text is read as strictly as a capsa from the server: a member name that
        /// appears twice is refused.
        /// </para>
        /// <para>
        /// The signatures are checked against the signing keys the capsa carries. To know that those
        /// keys are the creator's, set <see cref="VerifyCapsaOptions.ExpectedCreatorKey"/>, or compare
        /// the returned creator key fingerprint with the server's attestation:
        /// details.attestation.creatorKeyFingerprint of the capsa's "created" audit entry
        /// (<see cref="GetAuditEntriesAsync(string, GetAuditEntriesFilters?, CancellationToken)"/>).
        /// </para>
        /// </summary>
        /// <param name="capsaJson">The JSON text of the capsa.</param>
        /// <param name="capsaId">The ID the capsa is expected to have.</param>
        /// <param name="options">The creator key the capsa must have been signed with.</param>
        /// <exception cref="Exceptions.CapsaraException">VALIDATION_ERROR for a capsa ID or an expected fingerprint that is not one.</exception>
        /// <exception cref="Exceptions.CapsaraCapsaException">The capsa does not verify; the code names the check that failed. FINGERPRINT_MISMATCH with the reason CREATOR_KEY_NOT_EXPECTED for a capsa signed with another key than the expected one. INVALID_RESPONSE for text that is not JSON.</exception>
        public static CapsaVerification VerifyCapsa(string capsaJson, string capsaId, VerifyCapsaOptions? options = null)
        {
            Arguments.Require("capsaJson", capsaJson, "capsaId", capsaId);
            return CapsaDecryptor.VerifyCapsaJson(capsaJson, capsaId, options?.ExpectedCreatorKey);
        }

        /// <summary>Securely clear the cached decrypted capsas (master keys) and the cached system limits.</summary>
        public void ClearCache()
        {
            _capsaCache.ClearAll();
            _limitsService.ClearCache();
        }

        /// <summary>Log out, then release resources and securely clear tokens and cached keys.</summary>
        /// <remarks>
        /// A client is not used after Dispose; a call on it then is a programming error, and what it throws
        /// (such as ObjectDisposedException) is not a CapsaraException.
        /// </remarks>
        public void Dispose()
        {
            if (!_disposed)
            {
                _capsaCache.ClearAll();
                try
                {
                    Task.Run(() => _authService.LogoutAsync()).GetAwaiter().GetResult();
                }
                catch (Exception)
                {
                }

                _capsaCache.Dispose();
                _httpClient.Dispose();
                _blobHttpClient.Dispose();
                _privateKeys.Clear();
                _creatorId = null;
                _disposed = true;
            }
        }
    }
}
