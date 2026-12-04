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

        /// <summary>Create a new CapsaraClient.</summary>
        /// <param name="baseUrl">API base URL.</param>
        /// <param name="options">Client configuration options.</param>
        public CapsaraClient(string baseUrl, CapsaraClientOptions? options = null)
        {
            _baseUrl = baseUrl?.TrimEnd('/') ?? throw new ArgumentNullException(nameof(baseUrl));
            _options = options ?? new CapsaraClientOptions();
            SdkVersion.RequireValidSuffix(_options.UserAgent);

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

            // No auth headers — SAS URL contains credentials
            _blobHttpClient = HttpClientFactory.CreateForBlob(_options.Timeout, _options.Transport, retry);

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
                (_options.Timeout ?? HttpTimeoutConfig.Default).UploadTimeout);

            _auditService = new AuditService(_httpClient);
            _accountService = new AccountService(_httpClient);

            _capsaCache = new CapsaCache(_options.CacheTTL);

            if (!string.IsNullOrEmpty(_options.AccessToken))
            {
                _authService.SetToken(_options.AccessToken!);
            }
        }


        /// <summary>
        /// The retry policy every API and blob request runs under: the client's Logger and EnableLogging
        /// fill in whichever of the RetryConfig's own are unset.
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
                EnableLogging = retry.EnableLogging || options.EnableLogging,
                Logger = retry.Logger ?? options.Logger
            };
        }

        /// <summary>Authenticate with the Capsara API.</summary>
        /// <param name="credentials">Authentication credentials.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<AuthResponse> LoginAsync(AuthCredentials credentials, CancellationToken cancellationToken = default)
        {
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
            _privateKeys.AddPrevious(privateKey);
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

            var limits = await GetLimitsAsync(cancellationToken).ConfigureAwait(false);
            return new CapsaBuilder(_creatorId!, privateKey, limits);
        }

        /// <summary>Encrypt and upload one or more capsas.</summary>
        /// <param name="builders">CapsaBuilder instances to send.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<SendResult> SendCapsasAsync(
            CapsaBuilder[] builders,
            CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrEmpty(_creatorId))
            {
                throw Exceptions.CapsaraException.NotLoggedIn();
            }

            return await _uploadService.SendCapsasAsync(builders, _creatorId!, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Get capsa without decryption.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<Capsa> GetCapsaAsync(string capsaId, CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            return await _capsaService.GetCapsaAsync(capsaId, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Get, verify and decrypt a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task<DecryptedCapsa> GetDecryptedCapsaAsync(
            string capsaId,
            CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            if (!_privateKeys.HasCurrent)
            {
                throw Exceptions.CapsaraException.MissingPrivateKey();
            }

            SharedCapsaFetch shared;
            lock (_inFlightLock)
            {
                if (!_inFlightGets.TryGetValue(capsaId, out var existing))
                {
                    existing = new SharedCapsaFetch();
                    _inFlightGets[capsaId] = existing;
                    existing.Task = RunSharedFetchAsync(capsaId, existing);
                }

                existing.Waiters++;
                shared = existing;
            }

            if (cancellationToken.CanBeCanceled && !shared.Task.IsCompleted)
            {
                var completed = await Task.WhenAny(shared.Task, Task.Delay(Timeout.Infinite, cancellationToken)).ConfigureAwait(false);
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

        private async Task<DecryptedCapsa> RunSharedFetchAsync(string capsaId, SharedCapsaFetch shared)
        {
            try
            {
                return await FetchAndDecryptAsync(capsaId, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                lock (_inFlightLock)
                {
                    if (_inFlightGets.TryGetValue(capsaId, out var current) && current == shared)
                    {
                        _inFlightGets.Remove(capsaId);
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

        private async Task<DecryptedCapsa> FetchAndDecryptAsync(string capsaId, CancellationToken cancellationToken)
        {
            var capsa = await _capsaService.GetCapsaJsonAsync(capsaId, cancellationToken).ConfigureAwait(false);

            // A fetched capsa must be the one that was asked for, and is never treated as a local one
            var decrypted = CapsaDecryptor.Decrypt(capsa, capsaId, _privateKeys, _creatorId);

            try
            {
                var cachedFiles = decrypted.Files.Select(f => new CachedFileMetadata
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

                _capsaCache.Set(capsaId, decrypted.GetMasterKey(), cachedFiles);
            }
            catch
            {
                decrypted.Dispose();
                throw;
            }

            return decrypted;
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
        public async Task<DecryptedFileResult> DownloadFileAsync(
            string capsaId,
            string fileId,
            CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            CapsaIds.RequireFileId(fileId);
            var cachedFile = _capsaCache.GetFileMetadata(capsaId, fileId);
            var masterKey = cachedFile == null ? null : _capsaCache.GetMasterKey(capsaId);

            if (masterKey == null || cachedFile == null)
            {
                SecureMemory.Clear(masterKey);
                using (await GetDecryptedCapsaAsync(capsaId, cancellationToken).ConfigureAwait(false))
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
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                SecureMemory.Clear(masterKey);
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
            return await _auditService.GetAuditEntriesAsync(capsaId, filters, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Create an audit entry for a capsa.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="entry">Audit entry to create.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>True if successful.</returns>
        public async Task<bool> CreateAuditEntryAsync(
            string capsaId,
            CreateAuditEntryRequest entry,
            CancellationToken cancellationToken = default)
        {
            return await _auditService.CreateAuditEntryAsync(capsaId, entry, cancellationToken).ConfigureAwait(false);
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

        /// <summary>Securely clear all cached master keys.</summary>
        public void ClearCache()
        {
            _capsaCache.ClearAll();
            _limitsService.ClearCache();
        }

        /// <summary>Log out, then release resources and securely clear tokens and cached keys.</summary>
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
