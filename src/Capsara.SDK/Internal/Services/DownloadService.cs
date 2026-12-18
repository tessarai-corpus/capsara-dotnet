using System;
using System.Collections.Generic;
using System.Net.Http;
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
        /// <param name="onBehalfOf">For a delegate: whom this download is for.</param>
        /// <returns>Download URL and expiration.</returns>
        public async Task<(string DownloadUrl, string ExpiresAt)> GetFileDownloadUrlAsync(
            string capsaId,
            string fileId,
            int expiresInMinutes = 60,
            CancellationToken cancellationToken = default,
            OnBehalfOf? onBehalfOf = null)
        {
            var (downloadUrl, expiresAt, _) = await GetFileDownloadAsync(capsaId, fileId, expiresInMinutes, cancellationToken, onBehalfOf).ConfigureAwait(false);
            return (downloadUrl, expiresAt);
        }

        /// <summary>
        /// As <see cref="GetFileDownloadUrlAsync"/>, with whom the server recorded the download for: the
        /// party IDs of the response's onBehalfOf member (empty when it recorded none), or null when
        /// the member is absent (the caller is not a delegate).
        /// </summary>
        /// <exception cref="CapsaraCapsaException">INVALID_RESPONSE also for an onBehalfOf member that is not a list of party IDs.</exception>
        internal async Task<(string DownloadUrl, string ExpiresAt, string[]? RecordedFor)> GetFileDownloadAsync(
            string capsaId,
            string fileId,
            int expiresInMinutes,
            CancellationToken cancellationToken,
            OnBehalfOf? onBehalfOf)
        {
            CapsaIds.RequireCapsaId(capsaId);
            CapsaIds.RequireFileId(fileId);
            OnBehalfOfRules.Require(onBehalfOf);
            var expires = Math.Min(Math.Max(expiresInMinutes, 1), MaxDownloadUrlExpiresMinutes);
            try
            {
                var url = $"api/capsas/{capsaId}/files/{fileId}/download?expires={expires}{OnBehalfOfRules.Query(onBehalfOf, false)}";
                using var response = await _http.GetAsync(url, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraCapsaException.FromHttpResponse(response, responseBody);
                }

                JsonDocument document;
                try
                {
                    document = JsonDocument.Parse(responseBody ?? string.Empty);
                }
                catch (JsonException)
                {
                    throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);
                }

                // Text with an unpaired surrogate escape makes GetString throw: such an answer is malformed
                try
                {
                using (document)
                {
                    var root = document.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);
                    }

                    // The body must carry the URL: without one there is nothing to fetch
                    var member = RawCapsaShape.ShapeFault(root, ResponseShapes.DownloadUrl);
                    if (member == null && string.IsNullOrEmpty(root.GetProperty("downloadUrl").GetString()))
                    {
                        member = "downloadUrl";
                    }

                    if (member != null)
                    {
                        throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId, member);
                    }

                    var downloadUrl = root.GetProperty("downloadUrl").GetString()!;
                    var expiresAt = root.TryGetProperty("expiresAt", out var stated) && stated.ValueKind == JsonValueKind.String
                        ? stated.GetString()!
                        : string.Empty;
                    return (downloadUrl, expiresAt, RecordedFor(responseBody, capsaId, fileId));
                }
                }
                catch (InvalidOperationException)
                {
                    throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);
                }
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
        /// <param name="onBehalfOf">For a delegate: whom this download is for.</param>
        /// <returns>Encrypted file data.</returns>
        /// <exception cref="CapsaraCapsaException">The download URL request failed (server code or NETWORK_ERROR), or DOWNLOAD_FAILED for a blob failure.</exception>
        public async Task<byte[]> DownloadEncryptedFileAsync(
            string capsaId,
            string fileId,
            CancellationToken cancellationToken = default,
            OnBehalfOf? onBehalfOf = null)
        {
            var (downloadUrl, _) = await GetFileDownloadUrlAsync(capsaId, fileId, 60, cancellationToken, onBehalfOf).ConfigureAwait(false);

            try
            {
                return await FetchBlobAsync(downloadUrl, null, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                throw CapsaraCapsaException.DownloadFailed(capsaId, fileId, UrlText.WithoutUrls(ex, downloadUrl));
            }
        }

        /// <summary>
        /// Fetches the encrypted bytes of a file whose signed size is known, without decrypting them. The
        /// transfer is bounded by the signed size: nothing longer is ever buffered.
        /// </summary>
        /// <param name="capsaId">Capsa ID.</param>
        /// <param name="fileId">File ID.</param>
        /// <param name="signedSize">The file's signed size, in bytes.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <param name="onBehalfOf">For a delegate: whom this download is for.</param>
        /// <returns>The bytes, and whom the server recorded the download for.</returns>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH for a body longer than the signed size; DOWNLOAD_FAILED when the bytes cannot be fetched, with an inner exception that holds no download URL.</exception>
        internal async Task<(byte[] Data, string[]? RecordedFor)> DownloadSignedBlobAsync(
            string capsaId,
            string fileId,
            long signedSize,
            CancellationToken cancellationToken = default,
            OnBehalfOf? onBehalfOf = null)
        {
            var (downloadUrl, _, recordedFor) = await GetFileDownloadAsync(capsaId, fileId, 60, cancellationToken, onBehalfOf).ConfigureAwait(false);
            return (await FetchSignedBlobAsync(capsaId, fileId, downloadUrl, signedSize, cancellationToken).ConfigureAwait(false), recordedFor);
        }

        /// <summary>Fetches a file's blob by its signed link, refusing more bytes than the signed size.</summary>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH for a body longer than the signed size; DOWNLOAD_FAILED when the bytes cannot be fetched, with an inner exception that holds no download URL.</exception>
        private async Task<byte[]> FetchSignedBlobAsync(
            string capsaId,
            string fileId,
            string downloadUrl,
            long signedSize,
            CancellationToken cancellationToken)
        {
            try
            {
                return await FetchBlobAsync(downloadUrl, signedSize, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (BodyTooLongException.IsIn(ex))
            {
                // More bytes than the signed size cannot be the signed blob: refused before hashing
                throw CapsaDecryptor.CapsaError(
                    new SuiteException(SuiteCodes.FileHashMismatch, "the download is longer than the signed size"),
                    capsaId,
                    fileId);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                throw CapsaraCapsaException.DownloadFailed(capsaId, fileId, UrlText.WithoutUrls(ex, downloadUrl));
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
        /// <param name="onBehalfOf">For a delegate: whom this download is for.</param>
        /// <returns>Decrypted file.</returns>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH when the bytes are not the signed ones; DOWNLOAD_FAILED when the file cannot be fetched, decrypted or decompressed.</exception>
        internal async Task<DecryptedFileResult> DownloadAndDecryptAsync(
            string capsaId,
            string fileId,
            byte[] masterKey,
            VerifiedFile file,
            long maxDecompressedSize,
            CancellationToken cancellationToken = default,
            OnBehalfOf? onBehalfOf = null)
        {
            var (encryptedData, recordedFor) = await DownloadSignedBlobAsync(capsaId, fileId, file.Size, cancellationToken, onBehalfOf).ConfigureAwait(false);
            var result = DecryptBlob(capsaId, fileId, masterKey, file, encryptedData, maxDecompressedSize);
            result.OnBehalfOf = recordedFor;
            return result;
        }

        /// <summary>
        /// Download and decrypt one file of a verified capsa from a link the open gave. The complete download is
        /// hashed and matched against the signed hash before a byte is decrypted.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">FILE_HASH_MISMATCH when the bytes are not the signed ones; DOWNLOAD_FAILED when the file cannot be fetched, decrypted or decompressed.</exception>
        internal async Task<DecryptedFileResult> DownloadFromLinkAsync(
            string capsaId,
            string fileId,
            string downloadUrl,
            byte[] masterKey,
            VerifiedFile file,
            long maxDecompressedSize,
            CancellationToken cancellationToken)
        {
            var encryptedData = await FetchSignedBlobAsync(capsaId, fileId, downloadUrl, file.Size, cancellationToken).ConfigureAwait(false);
            return DecryptBlob(capsaId, fileId, masterKey, file, encryptedData, maxDecompressedSize);
        }

        private static DecryptedFileResult DecryptBlob(
            string capsaId,
            string fileId,
            byte[] masterKey,
            VerifiedFile file,
            byte[] encryptedData,
            long maxDecompressedSize)
        {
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
            return new DecryptedFileResult { FileId = fileId, Data = data, Filename = filename };
        }

        /// <summary>
        /// For a delegate, whom the server recorded the download for: the party IDs of the response's
        /// onBehalfOf member, or null when it is absent.
        /// </summary>
        /// <exception cref="CapsaraCapsaException">INVALID_RESPONSE when the member is not a list of party IDs.</exception>
        private static string[]? RecordedFor(string? responseBody, string capsaId, string fileId)
        {
            using var document = JsonDocument.Parse(responseBody ?? "{}");
            if (document.RootElement.ValueKind != JsonValueKind.Object
                || !document.RootElement.TryGetProperty("onBehalfOf", out var stated))
            {
                return null;
            }

            if (stated.ValueKind != JsonValueKind.Array)
            {
                throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);
            }

            var parties = new List<string>();
            foreach (var item in stated.EnumerateArray())
            {
                var id = item.ValueKind == JsonValueKind.String ? item.GetString() : null;
                if (id == null || !Suite.Matches(Suite.PartyIdPattern, id))
                {
                    throw CapsaraCapsaException.InvalidDownloadUrlResponse(capsaId, fileId);
                }
                parties.Add(id);
            }
            return parties.ToArray();
        }

        /// <summary>
        /// Fetches a blob by its signed URL. The body is read from the stream and counted as it arrives.
        /// </summary>
        /// <param name="downloadUrl">The signed URL.</param>
        /// <param name="maxLength">The largest body accepted, in bytes; the transfer is abandoned as soon as more arrives. Null for no limit.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <exception cref="BodyTooLongException">The body is longer than <paramref name="maxLength"/>.</exception>
        private async Task<byte[]> FetchBlobAsync(string downloadUrl, long? maxLength, CancellationToken cancellationToken)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, downloadUrl);
            if (maxLength.HasValue)
            {
                RequestOptions.SetMaxBodyLength(request, maxLength.Value);
            }

            using var response = await _blobDownloadClient
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException($"Request failed with status code {(int)response.StatusCode}");
            }

            // The retry pipeline has read the body already; a client without one is read here, under the same limit
            return await BufferedBody.ReadAsync(response.Content, maxLength, null, cancellationToken).ConfigureAwait(false);
        }
    }
}
