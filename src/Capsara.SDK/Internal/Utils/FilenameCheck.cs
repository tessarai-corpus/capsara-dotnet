using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// File name check for files added to a capsa.
    /// </summary>
    internal static class FilenameCheck
    {
        /// <summary>
        /// Describe why a file name cannot be sent, or return null if it can.
        /// </summary>
        /// <remarks>
        /// A sent name must be a plain file name: no "/" or "\", no control characters, no unpaired surrogate, not empty or only
        /// spaces, and not "." or "..". The message does not repeat the name.
        /// </remarks>
        /// <param name="name">The file name a sender supplied (null is treated as empty).</param>
        /// <returns>A message describing the problem, or null if the name can be sent.</returns>
        internal static string? SendProblem(string? name)
        {
            var value = name ?? string.Empty;
            if (value.IndexOf('/') >= 0 || value.IndexOf('\\') >= 0)
            {
                return "File name must not contain a path separator (\"/\" or \"\\\"). Pass the file name only.";
            }

            foreach (var c in value)
            {
                if (SafeFilename.IsControl(c))
                {
                    return "File name must not contain control characters.";
                }
            }

            if (!StrictJson.IsWellFormedUnicode(value))
            {
                return "File name must be well-formed Unicode text (no unpaired surrogate).";
            }

            if (value.Trim(' ').Length == 0)
            {
                return "File name must not be empty or only spaces.";
            }

            if (value == "." || value == "..")
            {
                return "File name must not be \".\" or \"..\".";
            }

            return null;
        }
    }
}
