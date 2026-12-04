using System;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>Renews the access token when an authenticated request is rejected with 401.</summary>
    internal interface ITokenRefresher
    {
        /// <summary>Whether a refresh token is available.</summary>
        bool CanRefresh { get; }

        /// <summary>Refreshes the access token; concurrent callers share one in-flight refresh.</summary>
        /// <returns>True if a new access token was obtained.</returns>
        Task<bool> RefreshSharedAsync();

        /// <summary>Gets the error from the last failed refresh, or null.</summary>
        /// <returns>The last refresh error, or null.</returns>
        Exception? GetLastRefreshError();
    }
}
