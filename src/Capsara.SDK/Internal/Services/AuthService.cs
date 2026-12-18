using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>Authentication state change event data.</summary>
    internal sealed class AuthStateChangedEventArgs : EventArgs
    {
        /// <summary>Whether the client is currently authenticated.</summary>
        public bool IsAuthenticated { get; }

        /// <summary>Type of authentication event (login, refresh, logout).</summary>
        public string Event { get; }

        /// <summary>Initializes a new instance of the <see cref="AuthStateChangedEventArgs"/> class.</summary>
        /// <param name="isAuthenticated">Whether the client is authenticated.</param>
        /// <param name="eventType">Type of authentication event.</param>
        public AuthStateChangedEventArgs(bool isAuthenticated, string eventType)
        {
            IsAuthenticated = isAuthenticated;
            Event = eventType;
        }
    }

    /// <summary>Authentication service options.</summary>
    internal sealed class AuthServiceOptions
    {
        /// <summary>Expected JWT issuer claim for token validation.</summary>
        public string? ExpectedIssuer { get; set; }

        /// <summary>Expected JWT audience claim for token validation.</summary>
        public string? ExpectedAudience { get; set; }

        /// <summary>HTTP timeout configuration for authentication requests.</summary>
        public HttpTimeoutConfig? Timeout { get; set; }

        /// <summary>Retry configuration for failed authentication requests.</summary>
        public RetryConfig? Retry { get; set; }

        /// <summary>Custom User-Agent header value for HTTP requests.</summary>
        public string? UserAgent { get; set; }

        /// <summary>Innermost HTTP handler; defaults to the shared connection pool.</summary>
        internal HttpMessageHandler? Transport { get; set; }

        /// <summary>Receives the service's warnings; defaults to discarding them.</summary>
        internal SdkLogger? Logger { get; set; }
    }

    /// <summary>Authentication service for managing access tokens and refresh tokens.</summary>
    internal sealed class AuthService : ITokenRefresher
    {
        /// <summary>Message of the VALIDATION_ERROR for a login with no password; the same text in every SDK.</summary>
        internal const string EmptyPasswordMessage = "Password cannot be empty.";

        private string? _accessToken;
        private string? _refreshToken;
        private long? _tokenExpiresAt;
        private readonly HttpClient _http;
        private readonly string _expectedIssuer;
        private readonly string _expectedAudience;
        private readonly SdkLogger _logger;
        private Exception? _lastRefreshError;
        private readonly object _refreshLock = new();
        private readonly object _stateLock = new();
        private Task<RefreshOutcome>? _inFlightRefresh;
        private int _generation;
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        /// <summary>Raised when the authentication state changes (login, refresh, logout).</summary>
        public event EventHandler<AuthStateChangedEventArgs>? AuthStateChanged;

        /// <summary>Initializes a new instance of the <see cref="AuthService"/> class.</summary>
        /// <param name="baseUrl">Base URL of the authentication API.</param>
        /// <param name="options">Optional authentication service configuration.</param>
        public AuthService(string baseUrl, AuthServiceOptions? options = null)
        {
            _http = HttpClientFactory.Create(
                baseUrl,
                null, // No auth for auth service - we handle it manually
                options?.Timeout,
                options?.Retry,
                options?.UserAgent,
                transport: options?.Transport);

            _expectedIssuer = options?.ExpectedIssuer ?? "capsara.api";
            _expectedAudience = options?.ExpectedAudience ?? "capsara.api:app";
            _logger = options?.Logger ?? SdkLogger.Silent;
        }

        /// <summary>Initializes a new instance of the <see cref="AuthService"/> class with a preconfigured HTTP client.</summary>
        /// <param name="http">HTTP client whose base address is the authentication API.</param>
        /// <param name="options">Optional authentication service configuration.</param>
        internal AuthService(HttpClient http, AuthServiceOptions? options = null)
        {
            _http = http;
            _expectedIssuer = options?.ExpectedIssuer ?? "capsara.api";
            _expectedAudience = options?.ExpectedAudience ?? "capsara.api:app";
            _logger = options?.Logger ?? SdkLogger.Silent;
        }

        private void EmitAuthChange(string eventType)
        {
            AuthStateChanged?.Invoke(this, new AuthStateChangedEventArgs(IsAuthenticated, eventType));
        }

        private static Dictionary<string, object>? DecodeJwtPayload(string token)
        {
            try
            {
                var parts = token.Split('.');
                if (parts.Length != 3) return null;

                var payload = parts[1];
                // Add padding if needed
                switch (payload.Length % 4)
                {
                    case 2: payload += "=="; break;
                    case 3: payload += "="; break;
                }
                // Convert from base64url to base64
                payload = payload.Replace('-', '+').Replace('_', '/');

                var bytes = Convert.FromBase64String(payload);
                var json = Encoding.UTF8.GetString(bytes);
                return JsonSerializer.Deserialize<Dictionary<string, object>>(json);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>2^63: a millisecond expiry at or beyond this does not fit in 64 bits, so it reads as no expiry.</summary>
        private const double MaxExpiryMillis = 9223372036854775808d;

        /// <summary>Rendered claim values longer than this are cut, so a hostile token cannot inflate the log.</summary>
        private const int MaxRenderedClaimLength = 200;

        /// <summary>
        /// Compares the token's issuer and audience with the expected values, then reads its expiry.
        /// A mismatch is reported through the logger only; it never fails the call or changes the token state.
        /// A malformed payload or exp never throws: it reads as "no expiry". exp is used when it is a finite,
        /// nonzero number whose millisecond value is also finite and fits in 64 bits.
        /// </summary>
        private long? ValidateAndExtractExpiry(string token)
        {
            var payload = DecodeJwtPayload(token);
            if (payload == null) return null;
            CheckClaims(payload);

            if (!payload.TryGetValue("exp", out var expValue)
                || expValue is not JsonElement expElement
                || expElement.ValueKind != JsonValueKind.Number
                || !expElement.TryGetDouble(out var exp)
                || double.IsNaN(exp)
                || double.IsInfinity(exp)
                || exp == 0)
            {
                return null;
            }

            var millis = exp * 1000;
            if (double.IsInfinity(millis) || Math.Abs(millis) >= MaxExpiryMillis)
            {
                return null;
            }

            return (long)millis;
        }

        private void CheckClaims(Dictionary<string, object> payload)
        {
            var issuer = payload.TryGetValue("iss", out var issValue) ? StringClaim(issValue) : null;
            if (issuer != null && issuer != _expectedIssuer)
            {
                _logger.Log($"JWT issuer mismatch: expected '{_expectedIssuer}', got '{RenderClaimValue(issuer)}'");
            }

            var audiences = payload.TryGetValue("aud", out var audValue) ? AudienceClaims(audValue) : null;
            if (audiences != null && !audiences.Contains(_expectedAudience))
            {
                var rendered = new List<string>(audiences.Count);
                foreach (var audience in audiences)
                {
                    rendered.Add(RenderClaimValue(audience));
                }

                _logger.Log($"JWT audience mismatch: expected '{_expectedAudience}', got '{string.Join(", ", rendered)}'");
            }
        }

        /// <summary>
        /// A claim usable for comparison: a non-empty, well-formed string.
        /// Anything else, including a string with a lone surrogate, counts as a missing claim.
        /// </summary>
        private static string? StringClaim(object? value)
        {
            if (value is not JsonElement element || element.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            try
            {
                var text = element.GetString();
                return string.IsNullOrEmpty(text) ? null : text;
            }
            catch (InvalidOperationException)
            {
                // The JSON text holds a lone surrogate escape, which is not a usable string.
                return null;
            }
        }

        /// <summary>
        /// The usable audiences: a non-empty string, or the non-empty string members of an array.
        /// None usable counts as a missing claim.
        /// </summary>
        private static List<string>? AudienceClaims(object? value)
        {
            if (value is not JsonElement element)
            {
                return null;
            }

            var audiences = new List<string>();
            if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                {
                    var member = StringClaim(item);
                    if (member != null)
                    {
                        audiences.Add(member);
                    }
                }
            }
            else
            {
                var single = StringClaim(element);
                if (single != null)
                {
                    audiences.Add(single);
                }
            }

            return audiences.Count > 0 ? audiences : null;
        }

        /// <summary>
        /// Makes a claim value safe for a log line: control characters become '?', and values longer than the
        /// limit are cut to that many code points plus "...", so a surrogate pair is never split.
        /// </summary>
        private static string RenderClaimValue(string value)
        {
            var cleaned = new StringBuilder(value.Length);
            var kept = 0;
            var index = 0;
            while (index < value.Length && kept < MaxRenderedClaimLength)
            {
                var c = value[index];
                if (char.IsHighSurrogate(c) && index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    cleaned.Append(c).Append(value[index + 1]);
                    index += 2;
                }
                else
                {
                    cleaned.Append(c < ' ' || c == '\u007f' ? '?' : c);
                    index++;
                }

                kept++;
            }

            return index < value.Length ? cleaned.ToString() + "..." : cleaned.ToString();
        }

        /// <summary>Checks whether the access token is expired or will expire within the buffer period.</summary>
        /// <param name="bufferSeconds">Seconds before actual expiry to consider the token expired (default: 30).</param>
        /// <returns>True if the token is expired or missing.</returns>
        public bool IsTokenExpired(int bufferSeconds = 30)
        {
            long? expiresAt;
            lock (_stateLock)
            {
                expiresAt = _tokenExpiresAt;
            }

            if (expiresAt == null) return true;
            return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() >= expiresAt.Value - bufferSeconds * 1000;
        }

        /// <summary>Every received token has its claims checked; expiresIn still decides the expiry when present.</summary>
        private bool TryComputeExpiry(AuthResponse response, out long? expiresAt)
        {
            long? jwtExpiry = string.IsNullOrEmpty(response.AccessToken) ? null : ValidateAndExtractExpiry(response.AccessToken);
            if (response.ExpiresIn > 0)
            {
                expiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + response.ExpiresIn * 1000;
                return true;
            }

            if (!string.IsNullOrEmpty(response.AccessToken))
            {
                expiresAt = jwtExpiry;
                return true;
            }

            expiresAt = null;
            return false;
        }

        /// <summary>Authenticates with the server using the provided credentials.</summary>
        /// <param name="credentials">Login credentials (party ID and password).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Authentication response containing access and refresh tokens.</returns>
        public async Task<AuthResponse> LoginAsync(AuthCredentials credentials, CancellationToken cancellationToken = default)
        {
            // A party ID the server would refuse, and an empty password, are refused before any request
            PartyIds.Require(credentials?.PartyId);
            if (string.IsNullOrEmpty(credentials!.Password))
            {
                throw CapsaraException.Refusal(EmptyPasswordMessage, CapsaraException.ValidationErrorCode, "EMPTY_PASSWORD");
            }
            try
            {
                var content = new StringContent(
                    JsonSerializer.Serialize(credentials, _jsonOptions),
                    Encoding.UTF8,
                    "application/json");

                using var response = await _http.PostAsync("api/auth/login", content, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);

                if (response.StatusCode == HttpStatusCode.BadRequest)
                {
                    var validationError = CapsaraException.FromHttpResponse(response, responseBody);
                    if (validationError.Code == "VALIDATION_ERROR")
                    {
                        throw validationError;
                    }
                }

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraAuthException.FromHttpResponse(response, responseBody);
                }

                var authResponse = ParseTokenBody(responseBody, requireParty: true);

                var hasExpiry = TryComputeExpiry(authResponse, out var expiresAt);
                lock (_stateLock)
                {
                    _generation++;
                    _accessToken = authResponse.AccessToken;
                    _refreshToken = authResponse.RefreshToken;
                    if (hasExpiry)
                    {
                        _tokenExpiresAt = expiresAt;
                    }
                }

                EmitAuthChange("login");
                return authResponse;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (CapsaraException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw ToAuthException(ex);
            }
        }

        /// <summary>Refreshes the access token using the stored refresh token.</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>True if the token was refreshed successfully.</returns>
        public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
        {
            var outcome = await RefreshOnceAsync(cancellationToken).ConfigureAwait(false);
            return outcome.Refreshed;
        }

        /// <summary>
        /// One refresh, from reading the stored refresh token to storing the new pair. Its outcome carries its own
        /// error, so a caller never reads the error of another refresh.
        /// </summary>
        private async Task<RefreshOutcome> RefreshOnceAsync(CancellationToken cancellationToken)
        {
            string? refreshToken;
            int generation;
            lock (_stateLock)
            {
                refreshToken = _refreshToken;
                generation = _generation;
            }

            _lastRefreshError = null;
            if (string.IsNullOrEmpty(refreshToken)) return RefreshOutcome.NotRefreshed;

            try
            {
                var authResponse = await RequestRefreshAsync(refreshToken!, IdempotencyKey.New(), cancellationToken).ConfigureAwait(false);
                var hasExpiry = TryComputeExpiry(authResponse, out var expiresAt);

                lock (_stateLock)
                {
                    if (_generation != generation)
                    {
                        return RefreshOutcome.NotRefreshed;
                    }

                    _accessToken = string.IsNullOrEmpty(authResponse.AccessToken) ? null : authResponse.AccessToken;
                    if (!string.IsNullOrEmpty(authResponse.RefreshToken))
                    {
                        _refreshToken = authResponse.RefreshToken;
                    }

                    if (hasExpiry)
                    {
                        _tokenExpiresAt = expiresAt;
                    }
                }

                _lastRefreshError = null;
                EmitAuthChange("refresh");
                return RefreshOutcome.Succeeded;
            }
            catch (Exception ex)
            {
                lock (_stateLock)
                {
                    if (_generation != generation)
                    {
                        return RefreshOutcome.NotRefreshed;
                    }
                }

                _lastRefreshError = ex;
                _logger.Log("Token refresh failed: " + ex.Message);
                return RefreshOutcome.Failed(ex);
            }
        }

        /// <summary>Message of the INVALID_RESPONSE for a token body that is not what the server sends; the same text in every SDK.</summary>
        public const string InvalidAuthResponseMessage = "The server returned an unexpected authentication response body.";

        /// <summary>
        /// The login or refresh body as the server sends it: a JSON
        /// object with non-empty <c>accessToken</c> and <c>refreshToken</c> strings, the access token one that can go
        /// in a header. Anything else is a malformed server response and fails the call with
        /// INVALID_RESPONSE (status 0), in every SDK alike.
        /// </summary>
        private AuthResponse ParseTokenBody(string? responseBody, bool requireParty = false)
        {
            var parsed = JsonBody.ReadObject<AuthResponse>(responseBody, _jsonOptions);
            if (parsed == null || string.IsNullOrEmpty(parsed.AccessToken) || string.IsNullOrEmpty(parsed.RefreshToken)
                || !SdkVersion.IsSendableHeaderText(parsed.AccessToken)
                || (requireParty && !PartyIds.IsValid(parsed.Party?.Id)))
            {
                throw new CapsaraAuthException(InvalidAuthResponseMessage, CapsaraException.InvalidResponseCode, 0, null, responseBody);
            }
            return parsed;
        }

        /// <summary>
        /// Sends one refresh. The key is on the request message itself, so every resend of it, by the retry policy
        /// or by the platform's HTTP stack, carries the same key.
        /// </summary>
        private async Task<AuthResponse> RequestRefreshAsync(string refreshToken, string idempotencyKey, CancellationToken cancellationToken)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/refresh")
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new { refreshToken }, _jsonOptions),
                        Encoding.UTF8,
                        "application/json")
                };
                request.Headers.TryAddWithoutValidation(IdempotencyKey.Header, idempotencyKey);
                RequestOptions.MarkResendable(request);
                RequestOptions.MarkRefresh(request);

                using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseBody = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    throw CapsaraAuthException.FromHttpResponse(response, responseBody);
                }

                return ParseTokenBody(responseBody);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (CapsaraAuthException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw ToAuthException(ex);
            }
        }

        /// <summary>
        /// Refreshes the access token for a request answered 401 after it was sent with <paramref name="sentToken"/>,
        /// sharing one in-flight refresh among concurrent callers.
        /// </summary>
        /// <param name="sentToken">The access token the rejected request carried, or null.</param>
        /// <returns>The outcome of the shared refresh, which every caller of it gets.</returns>
        public Task<RefreshOutcome> RefreshSharedAsync(string? sentToken)
        {
            lock (_refreshLock)
            {
                if (_inFlightRefresh != null)
                {
                    return _inFlightRefresh;
                }

                // Another refresh finished after the request was sent: its token is the answer, and the refresh
                // token is not spent a second time
                string? current;
                lock (_stateLock)
                {
                    current = _accessToken;
                }

                if (!string.IsNullOrEmpty(current) && current != sentToken)
                {
                    return Task.FromResult(RefreshOutcome.Succeeded);
                }

                var refresh = RunSharedRefreshAsync();
                _inFlightRefresh = refresh.IsCompleted ? null : refresh;
                return refresh;
            }
        }

        private async Task<RefreshOutcome> RunSharedRefreshAsync()
        {
            try
            {
                return await RefreshOnceAsync(CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                lock (_refreshLock)
                {
                    _inFlightRefresh = null;
                }
            }
        }

        /// <summary>Gets the last error that occurred during token refresh.</summary>
        /// <returns>The exception from the last failed refresh, or null.</returns>
        public Exception? GetLastRefreshError() => _lastRefreshError;

        /// <summary>Gets the current access token.</summary>
        /// <returns>The access token, or null if not authenticated.</returns>
        public string? GetToken() => _accessToken;

        /// <summary>Gets the current refresh token.</summary>
        /// <returns>The refresh token, or null if not available.</returns>
        public string? GetRefreshToken() => _refreshToken;

        /// <summary>Whether the client has a valid access token.</summary>
        public bool IsAuthenticated => _accessToken != null;

        /// <summary>Whether a refresh token is available for token renewal.</summary>
        public bool CanRefresh => _refreshToken != null;

        /// <summary>Clears local tokens, then revokes the session on the server.</summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>True when the server confirmed the logout or there was no session to revoke.</returns>
        /// <exception cref="CapsaraException">The server rejected the logout or could not be reached.</exception>
        public async Task<bool> LogoutAsync(CancellationToken cancellationToken = default)
        {
            string? accessToken;
            string? refreshToken;
            long? expiresAt;
            lock (_stateLock)
            {
                accessToken = _accessToken;
                refreshToken = _refreshToken;
                expiresAt = _tokenExpiresAt;
                _generation++;
                _accessToken = null;
                _refreshToken = null;
                _tokenExpiresAt = null;
            }

            try
            {
                if (string.IsNullOrEmpty(accessToken) && string.IsNullOrEmpty(refreshToken))
                {
                    return true;
                }

                var pairAccess = accessToken;
                var pairRefresh = refreshToken;
                var refreshed = false;
                var accessExpired = expiresAt != null
                    && DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() >= expiresAt.Value - 30 * 1000;

                if (!string.IsNullOrEmpty(refreshToken) && (string.IsNullOrEmpty(accessToken) || accessExpired))
                {
                    (pairAccess, pairRefresh) = await RefreshDetachedAsync(refreshToken!, cancellationToken).ConfigureAwait(false);
                    refreshed = true;
                }

                var (status, response, body) = await SendLogoutAsync(pairAccess, pairRefresh, cancellationToken).ConfigureAwait(false);
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return true;
                    }

                    if (status != HttpStatusCode.Unauthorized || refreshed || string.IsNullOrEmpty(pairRefresh))
                    {
                        throw CapsaraAuthException.FromHttpResponse(response, body);
                    }
                }

                (pairAccess, pairRefresh) = await RefreshDetachedAsync(pairRefresh!, cancellationToken).ConfigureAwait(false);
                var (_, retryResponse, retryBody) = await SendLogoutAsync(pairAccess, pairRefresh, cancellationToken).ConfigureAwait(false);
                using (retryResponse)
                {
                    if (!retryResponse.IsSuccessStatusCode)
                    {
                        throw CapsaraAuthException.FromHttpResponse(retryResponse, retryBody);
                    }
                }

                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (CapsaraAuthException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw ToAuthException(ex);
            }
            finally
            {
                EmitAuthChange("logout");
            }
        }

        private async Task<(string? AccessToken, string? RefreshToken)> RefreshDetachedAsync(string refreshToken, CancellationToken cancellationToken)
        {
            var renewed = await RequestRefreshAsync(refreshToken, IdempotencyKey.New(), cancellationToken).ConfigureAwait(false);
            return (string.IsNullOrEmpty(renewed.AccessToken) ? null : renewed.AccessToken, string.IsNullOrEmpty(renewed.RefreshToken) ? refreshToken : renewed.RefreshToken);
        }

        private async Task<(HttpStatusCode Status, HttpResponseMessage Response, string Body)> SendLogoutAsync(
            string? accessToken,
            string? refreshToken,
            CancellationToken cancellationToken)
        {
            var payload = string.IsNullOrEmpty(refreshToken) ? "{}" : JsonSerializer.Serialize(new { refreshToken }, _jsonOptions);
            using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/logout")
            {
                Content = new StringContent(
                    payload,
                    Encoding.UTF8,
                    "application/json")
            };
            if (!string.IsNullOrEmpty(accessToken))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            }

            var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsUtf8Async().ConfigureAwait(false);
            return (response.StatusCode, response, body);
        }

        private static CapsaraAuthException ToAuthException(Exception ex)
        {
            if (ex is CapsaraException capsara)
            {
                return new CapsaraAuthException(
                    capsara.Message,
                    capsara.Code,
                    capsara.StatusCode,
                    capsara.Details,
                    capsara.ResponseBody,
                    capsara.InnerException ?? capsara,
                    capsara.RetryAfter,
                    capsara.RequestId);
            }

            if (ex is HttpRequestException || ex is System.IO.IOException || ex is OperationCanceledException)
            {
                return new CapsaraAuthException(
                    CapsaraException.NetworkErrorMessage,
                    CapsaraException.NetworkErrorCode,
                    0,
                    CapsaraException.OriginalErrorDetails(ex),
                    null,
                    ex);
            }

            return new CapsaraAuthException(ex.Message, "AUTH_ERROR", 0, null, null, ex);
        }

        /// <summary>Sets the access token and extracts its expiry.</summary>
        /// <param name="token">JWT access token.</param>
        public void SetToken(string token)
        {
            var expiresAt = ValidateAndExtractExpiry(token);
            lock (_stateLock)
            {
                _generation++;
                _accessToken = token;
                _tokenExpiresAt = expiresAt;
            }
        }

        /// <summary>Sets the refresh token for token renewal.</summary>
        /// <param name="token">Refresh token.</param>
        public void SetRefreshToken(string token)
        {
            lock (_stateLock)
            {
                _generation++;
                _refreshToken = token;
            }
        }

        /// <summary>Sets both access and refresh tokens.</summary>
        /// <param name="accessToken">JWT access token.</param>
        /// <param name="refreshToken">Refresh token for token renewal.</param>
        public void SetTokens(string accessToken, string refreshToken)
        {
            var expiresAt = ValidateAndExtractExpiry(accessToken);
            lock (_stateLock)
            {
                _generation++;
                _accessToken = accessToken;
                _refreshToken = refreshToken;
                _tokenExpiresAt = expiresAt;
            }
        }
    }
}
