using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// Checks for the capsa and file IDs a caller passes in, made before an ID is placed in a URL
    /// path: a value with "/", "?", "#" or ".." would otherwise address another route with the
    /// caller's token.
    /// </summary>
    internal static class CapsaIds
    {
        private const int MaxFileIdLength = 100;

        /// <summary>Refuses a capsa ID that does not match the ID pattern.</summary>
        /// <param name="capsaId">The ID to check.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR when the value is not a capsa ID.</exception>
        internal static void RequireCapsaId(string? capsaId)
        {
            if (!Suite.Matches(Suite.CapsaIdPattern, capsaId))
            {
                throw CapsaraException.ValidationError("Invalid capsa ID: expected \"capsa_\" followed by 22 URL-safe characters.");
            }
        }

        /// <summary>Refuses a file ID that does not match the ID pattern or is over 100 characters.</summary>
        /// <param name="fileId">The ID to check.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR when the value is not a file ID.</exception>
        internal static void RequireFileId(string? fileId)
        {
            if (fileId == null || fileId.Length > MaxFileIdLength || !Suite.Matches(Suite.FileIdPattern, fileId))
            {
                throw CapsaraException.ValidationError("Invalid file ID: expected \"file_\" followed by URL-safe characters and \".enc\", at most 100 characters.");
            }
        }
    }
}
