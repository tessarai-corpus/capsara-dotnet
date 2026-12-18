using System;

namespace Capsara.SDK.Models
{
    /// <summary>Decrypted file result.</summary>
    public sealed class DecryptedFileResult
    {
        /// <summary>The file's ID in the capsa.</summary>
        public string FileId { get; internal set; } = string.Empty;

        /// <summary>Decrypted and decompressed file contents.</summary>
        public byte[] Data { get; set; } = Array.Empty<byte>();

        /// <summary>
        /// The file name exactly as the sender supplied it. It is untrusted and can hold path separators or
        /// other unsafe characters; do not use it as a path. Use <see cref="SafeFilename"/> to write the file.
        /// </summary>
        public string Filename { get; set; } = string.Empty;

        /// <summary>
        /// The file name made safe to write to disk: a single path segment with no separators, control
        /// characters, Windows-invalid characters or reserved device names, at most 255 UTF-8 bytes.
        /// Join it to a directory you chose. See <see cref="SanitizeFilename"/> for the rules.
        /// </summary>
        public string SafeFilename => SanitizeFilename(Filename);

        /// <summary>
        /// For a delegate: whom the server recorded this download for (the party IDs; empty when it
        /// recorded none). Null when the caller is not a delegate.
        /// </summary>
        public string[]? OnBehalfOf { get; internal set; }

        /// <summary>
        /// Turn an untrusted file name into a safe single path segment.
        /// </summary>
        /// <remarks>
        /// Rules, applied in order:
        /// <list type="number">
        /// <item><description>Keep only the part after the last "/" or "\".</description></item>
        /// <item><description>Remove control characters (U+0000 to U+001F and U+007F).</description></item>
        /// <item><description>Replace the characters Windows does not allow (&lt; &gt; : " | ? *) with "_".</description></item>
        /// <item><description>Trim leading and trailing spaces, and trailing dots.</description></item>
        /// <item><description>Cap the name at 255 UTF-8 bytes, keeping an extension of up to 32 bytes and never splitting a character.</description></item>
        /// <item><description>Use "file" for an empty result, and prefix "_" to ".", "..", and Windows reserved device names
        /// (CON, PRN, AUX, NUL, COM1 to COM9, LPT1 to LPT9, in any case, with or without an extension).</description></item>
        /// </list>
        /// </remarks>
        /// <param name="name">The untrusted file name (null is treated as empty).</param>
        /// <returns>A safe file name, never empty and at most 255 UTF-8 bytes.</returns>
        public static string SanitizeFilename(string name)
        {
            Internal.Utils.Arguments.Require("name", name);
            return Internal.Utils.SafeFilename.Sanitize(name);
        }
    }
}
