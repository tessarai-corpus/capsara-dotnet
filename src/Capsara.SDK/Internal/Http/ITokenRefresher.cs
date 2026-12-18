using System;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Renews the access token when an authenticated request is rejected with 401.</summary>
    internal interface ITokenRefresher
    {
        /// <summary>Whether a refresh token is available.</summary>
        bool CanRefresh { get; }

        /// <summary>
        /// Refreshes the access token for a request that was answered 401 after it was sent with
        /// <paramref name="sentToken"/>; concurrent callers share one in-flight refresh, and each of them gets
        /// the outcome of that refresh, never the outcome of a later one. When no refresh is in flight and the
        /// access token held now is not the one the request carried, another refresh has already replaced it:
        /// the outcome is a success and no new refresh starts.
        /// </summary>
        /// <param name="sentToken">The access token the rejected request carried, or null.</param>
        /// <returns>The outcome of the refresh the caller waited on.</returns>
        Task<RefreshOutcome> RefreshSharedAsync(string? sentToken);
    }

    /// <summary>The outcome of one token refresh: whether it got a new access token, and why not when it failed.</summary>
    internal sealed class RefreshOutcome
    {
        /// <summary>The outcome of a refresh that got a new access token.</summary>
        public static readonly RefreshOutcome Succeeded = new RefreshOutcome(true, null);

        /// <summary>The outcome of a refresh that got nothing and has no error to give, such as one with no refresh token.</summary>
        public static readonly RefreshOutcome NotRefreshed = new RefreshOutcome(false, null);

        private RefreshOutcome(bool refreshed, Exception? error)
        {
            Refreshed = refreshed;
            Error = error;
        }

        /// <summary>Whether the refresh got a new access token.</summary>
        public bool Refreshed { get; }

        /// <summary>The error the refresh failed with, or null.</summary>
        public Exception? Error { get; }

        /// <summary>The outcome of a refresh that failed with this error.</summary>
        /// <param name="error">The error the refresh failed with.</param>
        /// <returns>The failed outcome.</returns>
        public static RefreshOutcome Failed(Exception error) => new RefreshOutcome(false, error);
    }
}
