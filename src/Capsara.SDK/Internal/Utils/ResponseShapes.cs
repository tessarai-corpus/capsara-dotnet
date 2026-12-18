using System.Collections.Generic;
using System.Text.Json;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// The shapes of the account and audit answers, in the form of the capsa table: one member per line, its
    /// type and whether the server always writes it. The tables are the same text in every SDK, read in order,
    /// so that an answer with several faults names the same member everywhere.
    /// </summary>
    internal static class ResponseShapes
    {
        /// <summary>GET /api/capsas/{id}/audit.</summary>
        internal static readonly string[] AuditEntries =
        {
            "auditEntries A required",
            "auditEntries.* O required",
            "auditEntries.*.timestamp S required",
            "auditEntries.*.party S required",
            "auditEntries.*.action S required",
            "auditEntries.*.details O optional",
            "auditEntries.*.ipAddress S optional",
            "auditEntries.*.userAgent S optional",
            "auditEntries.*.onBehalfOf L optional",
            "auditEntries.*.onBehalfOfAll B optional",
            "pagination O optional",
            "pagination.page I optional",
            "pagination.limit I optional",
            "pagination.total I optional",
            "pagination.totalPages I optional",
        };

        /// <summary>GET /api/account/key/history.</summary>
        internal static readonly string[] KeyHistory =
        {
            "keyHistory A required",
            "keyHistory.* O required",
            "keyHistory.*.keyFingerprint S required",
            "keyHistory.*.rotatedAt S required",
            "keyHistory.*.rotatedBy S required",
            "keyHistory.*.reason S optional",
            "keyHistory.*.envelopesAffected I optional",
        };

        /// <summary>
        /// POST /api/account/key, and GET /api/account/key when it holds a bundle. A GET answer whose bundle is
        /// absent or null means the account has no key, and is not read against this table.
        /// </summary>
        internal static readonly string[] PublicKey =
        {
            "publicKeyBundle O required",
            "publicKeyFingerprint S required",
        };

        /// <summary>GET /api/capsas/{id}/files/{fileId}/download; its onBehalfOf member is read by its own rule.</summary>
        internal static readonly string[] DownloadUrl =
        {
            "downloadUrl S required",
            "expiresAt S optional",
            "fileId S optional",
        };

        /// <summary>Message of the INVALID_RESPONSE for an audit answer that is not what the server sends; the same text in every SDK.</summary>
        internal const string InvalidAuditResponseMessage = "The server returned an unexpected audit response body.";

        /// <summary>Message of the INVALID_RESPONSE for an account answer that is not what the server sends; the same text in every SDK.</summary>
        internal const string InvalidAccountResponseMessage = "The server returned an unexpected response body.";

        /// <summary>The details of an answer with a member at fault.</summary>
        internal static JsonElement Malformed(string member) =>
            JsonSerializer.SerializeToElement(new Dictionary<string, string>
            {
                ["reason"] = "MALFORMED_RESPONSE",
                ["member"] = member,
            });
    }
}
