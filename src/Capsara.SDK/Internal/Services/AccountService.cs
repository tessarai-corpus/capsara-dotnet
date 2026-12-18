using System;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Account management service for key rotation and account operations.</summary>
    internal sealed class AccountService
    {
        private readonly HttpClient _httpClient;

        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        /// <summary>Initializes a new instance of the <see cref="AccountService"/> class.</summary>
        /// <param name="httpClient">HTTP client for API requests.</param>
        public AccountService(HttpClient httpClient)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        }

        /// <summary>Get current active public key.</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Current public key info, or null when the server reports no key.</returns>
        /// <exception cref="CapsaraAccountException">The request failed or the response could not be read.</exception>
        public async Task<PublicKeyInfo?> GetCurrentPublicKeyAsync(CancellationToken cancellationToken = default)
        {
            var responseBody = await SendForBytesAsync(HttpMethod.Get, "api/account/key", null, cancellationToken).ConfigureAwait(false);
            var result = ReadKeyResponse(responseBody, ResponseShapes.InvalidAccountResponseMessage);

            // Only an absent or null bundle means the account has no key
            if (!result.TryGetProperty("publicKeyBundle", out var bundle) || bundle.ValueKind == JsonValueKind.Null) return null;

            return KeyInfoOf(result);
        }

        /// <summary>
        /// A key answer as the SDK's result: its members are checked against the table, then its bundle is
        /// validated. The server does not send when the key was registered, so CreatedAt is empty text.
        /// </summary>
        private static PublicKeyInfo KeyInfoOf(JsonElement result)
        {
            RequireShape(result, ResponseShapes.PublicKey);
            var bundle = result.GetProperty("publicKeyBundle");
            try
            {
                KeyBundles.ValidatePublicBundle(bundle);
            }
            catch (SuiteException ex)
            {
                throw new CapsaraAccountException(ex.Message, ex.Code, 0, null, null, ex);
            }

            return new PublicKeyInfo
            {
                PublicKeyBundle = new PublicKeyBundle(bundle),
                KeyFingerprint = result.GetProperty("publicKeyFingerprint").GetString()!,
                CreatedAt = string.Empty,
                IsActive = true
            };
        }

        /// <summary>Refuses an answer that breaks a rule of the table, naming the first member at fault.</summary>
        private static void RequireShape(JsonElement result, string[] table)
        {
            var member = RawCapsaShape.ShapeFault(result, table);
            if (member != null)
            {
                throw new CapsaraAccountException(ResponseShapes.InvalidAccountResponseMessage, CapsaraException.InvalidResponseCode, 0, ResponseShapes.Malformed(member));
            }
        }

        /// <summary>
        /// A key response as parsed JSON. It holds a public key bundle, so the SDK checks the text
        /// itself: a member name given twice or an unpaired surrogate is refused, never silently
        /// resolved. A fault inside the bundle is the bundle's error; anywhere else it is a
        /// validation error.
        /// </summary>
        private static JsonElement ReadKeyResponse(byte[] responseBytes, string invalidMessage)
        {
            var read = StrictJson.Read(responseBytes);
            var responseBody = Encoding.UTF8.GetString(responseBytes);
            switch (read.Outcome)
            {
                case StrictJsonOutcome.Value:
                    if (read.Root.ValueKind != JsonValueKind.Object) throw CapsaraAccountException.InvalidResponse(invalidMessage, responseBody);
                    return read.Root;
                case StrictJsonOutcome.NotUnicode:
                    // Only a capsa's own encoding is a validation error; any other body that is badly encoded is not the server's answer
                    throw CapsaraAccountException.InvalidResponse(invalidMessage, responseBody);
                case StrictJsonOutcome.Fault:
                    var holder = read.FaultHolder!;
                    throw holder.Count >= 1 && holder[0] is string first && first == "publicKeyBundle"
                        ? new CapsaraAccountException(SuiteCodes.MessageFor(SuiteCodes.InvalidPublicKey), SuiteCodes.InvalidPublicKey, 0)
                        : new CapsaraAccountException(read.FaultIsSurrogate ? ValidationMessages.NotUnicode : ValidationMessages.DuplicateMember, CapsaraException.ValidationErrorCode, 0);
                default:
                    throw CapsaraAccountException.InvalidResponse(invalidMessage, responseBody);
            }
        }

        /// <summary>Register a public key bundle as this account's key, replacing the current one (which moves to history).</summary>
        /// <param name="publicKeyBundle">The public key bundle from key bundle generation.</param>
        /// <param name="fingerprint">Its fingerprint; the server recomputes it and refuses a mismatch.</param>
        /// <param name="reason">Optional reason for key rotation.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Updated public key info.</returns>
        public async Task<PublicKeyInfo> AddPublicKeyAsync(
            PublicKeyBundle publicKeyBundle,
            string fingerprint,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            if (publicKeyBundle == null) throw new ArgumentNullException(nameof(publicKeyBundle));
            // SECURITY: what is sent is the bundle as it was given, so anything that is not a valid public
            // key bundle is refused before any request. A private key bundle given here never leaves.
            try
            {
                KeyBundles.ValidatePublicBundle(publicKeyBundle);
            }
            catch (SuiteException ex)
            {
                throw new CapsaraAccountException(ex.Message, ex.Code, 0, null, null, ex);
            }
            var requestBody = new AddKeyRequest
            {
                PublicKeyBundle = publicKeyBundle,
                PublicKeyFingerprint = fingerprint,
                Reason = string.IsNullOrEmpty(reason) ? null : reason
            };

            var responseBody = await SendForBytesAsync(
                HttpMethod.Post,
                "api/account/key",
                JsonSerializer.Serialize(requestBody, _jsonOptions),
                cancellationToken).ConfigureAwait(false);

            // The result is what the server answered, never what was sent
            return KeyInfoOf(ReadKeyResponse(responseBody, ResponseShapes.InvalidAccountResponseMessage));
        }

        private async Task<string> SendAsync(HttpMethod method, string path, string? json, CancellationToken cancellationToken)
        {
            return Encoding.UTF8.GetString(await SendForBytesAsync(method, path, json, cancellationToken).ConfigureAwait(false));
        }

        /// <summary>Sends a request and returns the response body as the bytes the server sent.</summary>
        private async Task<byte[]> SendForBytesAsync(HttpMethod method, string path, string? json, CancellationToken cancellationToken)
        {
            try
            {
                using var request = new HttpRequestMessage(method, path);
                if (json != null)
                {
                    request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                }

                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseBytes = response.Content == null
                    ? Array.Empty<byte>()
                    : await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraAccountException.FromHttpResponse(response, Encoding.UTF8.GetString(responseBytes));
                }

                return responseBytes;
            }
            catch (Exception ex) when (CapsaraException.IsTransportFailure(ex, cancellationToken))
            {
                throw CapsaraAccountException.NetworkError(ex);
            }
        }

        /// <summary>Get key history, newest first; the current key is not included.</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Retired keys.</returns>
        public async Task<KeyHistoryEntry[]> GetKeyHistoryAsync(CancellationToken cancellationToken = default)
        {
            var responseBody = await SendAsync(HttpMethod.Get, "api/account/key/history", null, cancellationToken).ConfigureAwait(false);
            JsonElement root;
            try
            {
                using var document = JsonDocument.Parse(responseBody);
                root = document.RootElement.Clone();
            }
            catch (JsonException ex)
            {
                throw CapsaraAccountException.InvalidResponse(ResponseShapes.InvalidAccountResponseMessage, responseBody, ex);
            }
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw CapsaraAccountException.InvalidResponse(ResponseShapes.InvalidAccountResponseMessage, responseBody);
            }
            // A fault in any entry fails the whole history: nothing is dropped or read as empty
            RequireShape(root, ResponseShapes.KeyHistory);
            var result = JsonBody.ReadObject<KeyHistoryResponse>(responseBody, _jsonOptions)
                ?? throw CapsaraAccountException.InvalidResponse(ResponseShapes.InvalidAccountResponseMessage, responseBody);
            return result.KeyHistory ?? Array.Empty<KeyHistoryEntry>();
        }

        /// <summary>
        /// Generate a new key bundle, hand it to the caller, then register its public bundle,
        /// replacing the whole current bundle. Capsas already received stay wrapped to the earlier
        /// bundle, so its private key bundle must be kept.
        /// </summary>
        /// <param name="options">Optional callback that receives the key bundle before it is registered, and a rotation reason.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>New key bundle and updated server info.</returns>
        public async Task<KeyRotationResult> RotateKeyAsync(RotateKeyOptions? options = null, CancellationToken cancellationToken = default)
        {
            var keyBundle = await KeyGenerator.GenerateKeyBundleAsync(cancellationToken).ConfigureAwait(false);
            if (options?.OnKeyBundleGenerated != null)
            {
                await options.OnKeyBundleGenerated(keyBundle).ConfigureAwait(false);
            }

            var reason = string.IsNullOrEmpty(options?.Reason) ? null : options!.Reason;
            var serverInfo = await AddPublicKeyAsync(keyBundle.PublicKeyBundle, keyBundle.PublicKeyFingerprint, reason, cancellationToken).ConfigureAwait(false);

            return new KeyRotationResult
            {
                KeyBundle = keyBundle,
                ServerInfo = serverInfo
            };
        }

        private sealed class AddKeyRequest
        {
            [JsonPropertyName("publicKeyBundle")]
            public PublicKeyBundle? PublicKeyBundle { get; set; }

            [JsonPropertyName("publicKeyFingerprint")]
            public string? PublicKeyFingerprint { get; set; }

            [JsonPropertyName("reason")]
            public string? Reason { get; set; }
        }

        private sealed class KeyHistoryResponse
        {
            [JsonPropertyName("keyHistory")]
            public KeyHistoryEntry[]? KeyHistory { get; set; }
        }
    }
}
