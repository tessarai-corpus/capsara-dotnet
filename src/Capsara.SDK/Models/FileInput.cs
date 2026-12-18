using System;
using System.IO;
using Capsara.SDK.Internal.Utils;

namespace Capsara.SDK.Models
{
    /// <summary>Input descriptor for a file to be encrypted and added to a capsa.</summary>
    public sealed class FileInput
    {
        /// <summary>Mutually exclusive with Data and Stream.</summary>
        public string? Path { get; set; }

        /// <summary>Mutually exclusive with Path and Stream.</summary>
        public byte[]? Data { get; set; }

        /// <summary>Mutually exclusive with Path and Data.</summary>
        public Stream? Stream { get; set; }

        /// <summary>Name of the file (encrypted before storage).</summary>
        public string Filename { get; set; } = string.Empty;

        /// <summary>Auto-detected if not specified.</summary>
        public string? Mimetype { get; set; }

        /// <summary>Whether to gzip-compress the file before encryption.</summary>
        public bool? Compress { get; set; }

        /// <summary>File-level expiration timestamp, after which the file is no longer accessible.</summary>
        public DateTimeOffset? ExpiresAt { get; set; }

        /// <summary>One-way transform reference (URL or @partyId/id).</summary>
        public string? Transform { get; set; }

        /// <summary>Creates a <see cref="FileInput"/> from a file system path.</summary>
        /// <param name="path">Absolute or relative path to the file.</param>
        /// <param name="filename">Override filename. Defaults to the file name from the path.</param>
        /// <param name="mimetype">MIME type. Auto-detected if null.</param>
        /// <returns>A new <see cref="FileInput"/> configured to read from the specified path.</returns>
        public static FileInput FromPath(string path, string? filename = null, string? mimetype = null)
        {
            Arguments.Require("path", path);
            return new FileInput
            {
                Path = path,
                Filename = filename ?? FileNameOf(path),
                Mimetype = mimetype
            };
        }

        // The last name of a path. .NET Framework's Path.GetFileName throws ArgumentException for a character it
        // does not allow in a path; such a path is not refused here: its file name is what follows the last
        // separator, and reading it fails when the capsa is built, as in every SDK.
        private static string FileNameOf(string path)
        {
            try
            {
                return System.IO.Path.GetFileName(path);
            }
            catch (ArgumentException)
            {
                var end = Math.Max(path.LastIndexOf('/'), path.LastIndexOf(System.IO.Path.DirectorySeparatorChar));
                return path.Substring(end + 1);
            }
        }

        /// <summary>Creates a <see cref="FileInput"/> from an in-memory byte array.</summary>
        /// <param name="data">Raw file contents.</param>
        /// <param name="filename">Name of the file.</param>
        /// <param name="mimetype">MIME type. Auto-detected if null.</param>
        /// <returns>A new <see cref="FileInput"/> configured with the specified byte data.</returns>
        public static FileInput FromBytes(byte[] data, string filename, string? mimetype = null)
        {
            Arguments.Require("data", data, "filename", filename);
            return new FileInput
            {
                Data = data,
                Filename = filename,
                Mimetype = mimetype
            };
        }

        /// <summary>
        /// Creates a <see cref="FileInput"/> from a readable stream. The builder reads it once, to its end,
        /// at build; it need not be seekable or report its length, and it is bounded by the maximum file size.
        /// </summary>
        /// <param name="stream">Stream containing the file contents.</param>
        /// <param name="filename">Name of the file.</param>
        /// <param name="mimetype">MIME type. Auto-detected if null.</param>
        /// <returns>A new <see cref="FileInput"/> configured to read from the specified stream.</returns>
        public static FileInput FromStream(Stream stream, string filename, string? mimetype = null)
        {
            Arguments.Require("stream", stream, "filename", filename);
            return new FileInput
            {
                Stream = stream,
                Filename = filename,
                Mimetype = mimetype
            };
        }

        /// <summary>Sets the MIME type and returns this instance for fluent chaining.</summary>
        /// <param name="mimetype">MIME type to assign.</param>
        /// <returns>This <see cref="FileInput"/> instance.</returns>
        public FileInput WithMimetype(string mimetype)
        {
            Arguments.Require("mimetype", mimetype);
            Mimetype = mimetype;
            return this;
        }

        /// <summary>Sends the file uncompressed and returns this instance.</summary>
        /// <returns>This <see cref="FileInput"/> instance.</returns>
        public FileInput WithoutCompression()
        {
            Compress = false;
            return this;
        }

        /// <summary>Sets the file-level expiration and returns this instance.</summary>
        /// <param name="expiresAt">Expiration timestamp for the file.</param>
        /// <returns>This <see cref="FileInput"/> instance.</returns>
        public FileInput WithExpiration(DateTimeOffset expiresAt)
        {
            ExpiresAt = expiresAt;
            return this;
        }

        /// <summary>Sets the one-way transform reference and returns this instance.</summary>
        /// <param name="transform">Transform reference (URL or @partyId/id).</param>
        /// <returns>This <see cref="FileInput"/> instance.</returns>
        public FileInput WithTransform(string transform)
        {
            Arguments.Require("transform", transform);
            Transform = transform;
            return this;
        }
    }
}
