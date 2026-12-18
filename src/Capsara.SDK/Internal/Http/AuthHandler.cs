using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Injects Bearer authentication tokens into outgoing requests and refreshes the token once on 401.</summary>
    internal sealed class AuthHandler : DelegatingHandler
    {
        private readonly Func<string?> _getToken;
        private readonly ITokenRefresher? _refresher;

        public AuthHandler(Func<string?> getToken)
            : base()
        {
            _getToken = getToken ?? throw new ArgumentNullException(nameof(getToken));
        }

        public AuthHandler(HttpMessageHandler innerHandler, Func<string?> getToken, ITokenRefresher? refresher = null)
            : base(innerHandler)
        {
            _getToken = getToken ?? throw new ArgumentNullException(nameof(getToken));
            _refresher = refresher;
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var sentToken = _getToken();
            SetBearer(request, sentToken);

            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);

            if (response.StatusCode != HttpStatusCode.Unauthorized || _refresher == null || !_refresher.CanRefresh || RequestOptions.WasRefreshed(request))
            {
                return response;
            }

            // A server that no longer accepts this SDK version is never re-authenticated
            if (await Exceptions.CapsaraException.IsSdkUpgradeRequiredAsync(response).ConfigureAwait(false))
            {
                return response;
            }

            RequestOptions.MarkRefreshed(request);

            // A refresh that another request finished after this one was sent is not repeated: the request is
            // sent again with the token that refresh stored
            RefreshOutcome outcome;
            try
            {
                outcome = await WaitAsync(_refresher.RefreshSharedAsync(sentToken), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The 401 is not returned when the refresh throws: it is released here
                response.Dispose();
                throw;
            }

            // The outcome of the refresh this request waited on, whatever a later refresh does
            if (!outcome.Refreshed)
            {
                if (outcome.Error != null)
                {
                    response.Dispose();
                    throw outcome.Error;
                }

                return response;
            }

            var currentToken = _getToken();
            response.Dispose();
            var retry = await CloneAsync(request).ConfigureAwait(false);
            SetBearer(retry, currentToken);

            return await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
        }

        private static void SetBearer(HttpRequestMessage request, string? token)
        {
            if (!string.IsNullOrEmpty(token))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }
        }

        private static async Task<HttpRequestMessage> CloneAsync(HttpRequestMessage request)
        {
            var clone = new HttpRequestMessage(request.Method, request.RequestUri)
            {
                Version = request.Version
            };

            foreach (var header in request.Headers)
            {
                clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            if (request.Content is ActivityContent activity)
            {
                clone.Content = activity.Copy();
            }
            else if (request.Content != null)
            {
                var body = await request.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                var content = new ByteArrayContent(body);
                foreach (var header in request.Content.Headers)
                {
                    if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    content.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }

                clone.Content = content;
            }

            return clone;
        }

        private static async Task<RefreshOutcome> WaitAsync(Task<RefreshOutcome> task, CancellationToken cancellationToken)
        {
            if (!cancellationToken.CanBeCanceled || task.IsCompleted)
            {
                return await task.ConfigureAwait(false);
            }

            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(() => cancelled.TrySetResult(true)))
            {
                var completed = await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false);
                if (completed != task)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }

            return await task.ConfigureAwait(false);
        }
    }
}
