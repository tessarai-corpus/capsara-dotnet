using System;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Decryptor;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Download URL response.</summary>
    internal sealed class DownloadUrlResponse
    {
        /// <summary>File identifier.</summary>
        public string FileId { get; set; } = string.Empty;
        /// <summary>Pre-signed URL for downloading the encrypted file.</summary>
        public string DownloadUrl { get; set; } = string.Empty;
        /// <summary>ISO 8601 timestamp when the download URL expires.</summary>
        public string ExpiresAt { get; set; } = string.Empty;
    }

    /// <summary>File download and decryption service.</summary>
    internal sealed class DownloadService
    {
        /// <summary>Maximum download URL lifetime in minutes (server-enforced).</summary>
        private const int MaxDownloadUrlExpiresMinutes = 60;

        private readonly HttpClient _http;
        private readonly HttpClient _blobDownloadClient;
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        /// <summary>Initializes a new instance of the <see cref="DownloadService"/> class.</summary>
        /// <param name="httpClient">HTTP client for API requests.</param>
        /// <param name="blobHttpClient">HTTP client for blob storage downloads; retries and timeouts come from its handler pipeline.</param>
        public DownloadService(HttpClient httpClient, HttpClient blobHttpClient)
        {
            _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _blobDownloadClient = blobHttpClient ?? throw new ArgumentNullException(nameof(blobHttpClient));
        }

        /// <summary>Get download URL for encrypted file.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="expiresInMinutes">URL lifetime in minutes (default: 60). Clamped to the range 1-60; the maximum of 60 minutes is enforced by the server.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Download URL and expiration.</returns>
        public async Task<(string DownloadUrl, string ExpiresAt)> GetFileDownloadUrlAsync(
            string capsaId,
            string fileId,
            int expiresInMinutes = 60,
            CancellationToken cancellationToken = default)
        {
            CapsaIds.RequireCapsaId(capsaId);
            CapsaIds.RequireFileId(fileId);
            var expires = Math.Min(Math.Max(expiresInMinutes, 1), MaxDownloadUrlExpiresMinutes);
            try
            {
                var url = $"api/capsas/{capsaId}/files/{fileId}/download?expires={expires}";
                var response = await _http.GetAsync(url, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraCapsaException.FromHttpResponse(response, responseBody);
                }

                var result = JsonBody.ReadObject<DownloadUrlResponse>(responseBody, _jsonOptions)
                    ?? throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);

                return (result.DownloadUrl, result.ExpiresAt);
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraCapsaException.NetworkError(ex);
            }
        }

        /// <summary>Download encrypted file from blob storage.</summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Encrypted file data.</returns>
        /// <exception cref="CapsaraCapsaException">The download URL request failed (server code or NETWORK_ERROR), or DOWNLOAD_FAILED for a blob failure.</exception>
        public async Task<byte[]> DownloadEncryptedFileAsync(
            string capsaId,
            string fileId,
            CancellationToken cancellationToken = default)
        {
            var (downloadUrl, _) = await GetFileDownloadUrlAsync(capsaId, fileId, 60, cancellationToken).ConfigureAwait(false);

            try
            {
                return await FetchBlobAsync(downloadUrl, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                throw CapsaraCapsaException.DownloadFailed(capsaId, fileId, ex);
            }
        }

        /// <summary>
        /// Download and decrypt one file of a verified capsa. The file's metadata is its entry
        /// from the verified capsa. The complete download is hashed and matched against the
        /// signed hash before a byte is decrypted.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="masterKey">The capsa's master key.</param>
        /// <param name="file">The file's entry from the verified capsa.</param>
        /// <param name="maxDecompressedSize">The largest decompressed file accepted, in bytes.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Decrypted file.</returns>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH when the bytes are not the signed ones; DOWNLOAD_FAILED when the file cannot be fetched, decrypted or decompressed.</exception>
        internal async Task<DecryptedFileResult> DownloadAndDecryptAsync(
            string capsaId,
            string fileId,
            byte[] masterKey,
            VerifiedFile file,
            long maxDecompressedSize,
            CancellationToken cancellationToken = default)
        {
            var (downloadUrl, _) = await GetFileDownloadUrlAsync(capsaId, fileId, 60, cancellationToken).ConfigureAwait(false);

            byte[] encryptedData;
            try
            {
                encryptedData = await FetchBlobAsync(downloadUrl, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                throw CapsaraCapsaException.DownloadFailed(capsaId, fileId, ex);
            }

            // The hash check, then decryption: nothing is decrypted until the whole blob matches its signed hash
            var data = CapsaDecryptor.DecryptFileBlob(masterKey, file, encryptedData, capsaId, fileId, maxDecompressedSize);
            string filename;
            try
            {
                filename = CapsaDecryptor.DecryptFilename(file.EncryptedFilename, masterKey, file.FilenameIV, file.FilenameAuthTag);
            }
            catch (InvalidOperationException ex)
            {
                throw CapsaraCapsaException.DownloadFailed(capsaId, fileId, ex);
            }
            return new DecryptedFileResult { Data = data, Filename = filename };
        }

        private async Task<byte[]> FetchBlobAsync(string? downloadUrl, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(downloadUrl))
            {
                throw new InvalidOperationException("Download URL response has no downloadUrl");
            }

            using var response = await _blobDownloadClient.GetAsync(downloadUrl, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException($"Request failed with status code {(int)response.StatusCode}");
            }

            return await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
        }
    }
}
