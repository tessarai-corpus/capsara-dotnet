using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;

namespace Capsara.SDK.Internal.Upload
{
    /// <summary>
    /// Multipart form-data builder for capsa uploads (supports 1-500 capsas).
    /// </summary>
    internal sealed class MultipartBuilder
    {
        private static readonly byte[] Crlf = { (byte)'\r', (byte)'\n' };

        private readonly string _boundary;
        private readonly List<MultipartPart> _parts = new();
        private bool _metadataSet;

        public MultipartBuilder()
        {
            // Generate unique boundary
            var randomBytes = Crypto.SecureMemory.GenerateRandomBytes(16);
            _boundary = $"----CapsaBoundary{BitConverter.ToString(randomBytes).Replace("-", "").ToLowerInvariant()}";
        }

        /// <summary>
        /// Add capsa batch metadata (must be first).
        /// </summary>
        /// <param name="capsaCount">Number of capsas in request.</param>
        /// <param name="creator">Creator party ID.</param>
        public MultipartBuilder AddMetadata(int capsaCount, string creator)
        {
            if (_metadataSet)
            {
                throw new InvalidOperationException("Metadata already set");
            }

            _parts.Add(new MultipartPart
            {
                Name = "metadata",
                Content = MetadataJson(capsaCount, creator),
                ContentType = "application/json"
            });

            _metadataSet = true;
            return this;
        }

        /// <summary>The value of the metadata part, exactly as it is sent; the request planner counts its bytes.</summary>
        /// <param name="capsaCount">Number of capsas in request.</param>
        /// <param name="creator">Creator party ID.</param>
        /// <returns>JSON text of the metadata part.</returns>
        public static string MetadataJson(int capsaCount, string creator) => JsonSerializer.Serialize(new { capsaCount, creator });

        /// <summary>
        /// Add capsa metadata part with index.
        /// </summary>
        /// <param name="capsa">Capsa upload data.</param>
        /// <param name="capsaIndex">Capsa index in request.</param>
        public MultipartBuilder AddCapsaMetadata(object capsa, int capsaIndex)
        {
            if (!_metadataSet)
            {
                throw new InvalidOperationException("Must call AddMetadata() first");
            }

            _parts.Add(new MultipartPart
            {
                Name = $"capsa_{capsaIndex}",
                Content = SerializeCapsa(capsa),
                ContentType = "application/json"
            });
            return this;
        }

        private static readonly JsonSerializerOptions CapsaJsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };

        /// <summary>Serialize capsa metadata exactly as it is sent in its multipart part.</summary>
        /// <param name="capsa">Capsa upload data.</param>
        /// <returns>JSON text of the capsa part.</returns>
        public static string SerializeCapsa(object capsa) => JsonSerializer.Serialize(capsa, CapsaJsonOptions);

        /// <summary>
        /// Add file binary part with file ID.
        /// </summary>
        /// <param name="fileData">Encrypted file data.</param>
        /// <param name="fileId">File ID from metadata (should include .enc extension).</param>
        public MultipartBuilder AddFileBinary(byte[] fileData, string fileId)
        {
            if (!_metadataSet)
            {
                throw new InvalidOperationException("Must call AddMetadata() first");
            }

            _parts.Add(new MultipartPart
            {
                Name = "file",
                BinaryContent = fileData,
                ContentType = "application/octet-stream",
                Filename = fileId
            });
            return this;
        }

        /// <summary>
        /// Build the multipart body as its pieces, in order. Each file part is the array given to
        /// AddFileBinary, not a copy, so a request holds its encrypted files once.
        /// </summary>
        /// <returns>The pieces of the body, to be written one after another.</returns>
        public IReadOnlyList<byte[]> Build()
        {
            if (!_metadataSet)
            {
                throw new InvalidOperationException("Must call AddMetadata() first");
            }

            var pieces = new List<byte[]>(_parts.Count * 3 + 1);
            foreach (var part in _parts)
            {
                var head = new StringBuilder($"--{_boundary}\r\n");
                head.Append($"Content-Disposition: form-data; name=\"{part.Name}\"");
                if (!string.IsNullOrEmpty(part.Filename))
                {
                    head.Append($"; filename=\"{part.Filename}\"");
                }
                head.Append("\r\n");
                if (!string.IsNullOrEmpty(part.ContentType))
                {
                    head.Append($"Content-Type: {part.ContentType}\r\n");
                }
                head.Append("\r\n");
                pieces.Add(Encoding.UTF8.GetBytes(head.ToString()));

                if (part.BinaryContent != null)
                {
                    pieces.Add(part.BinaryContent);
                }
                else if (part.Content != null)
                {
                    pieces.Add(Encoding.UTF8.GetBytes(part.Content));
                }

                pieces.Add(Crlf);
            }

            pieces.Add(Encoding.UTF8.GetBytes($"--{_boundary}--\r\n"));
            return pieces;
        }

        /// <summary>
        /// Get the Content-Type header value.
        /// </summary>
        public string GetContentType() => $"multipart/form-data; boundary={_boundary}";

        /// <summary>
        /// Get the boundary string.
        /// </summary>
        public string GetBoundary() => _boundary;

        private sealed class MultipartPart
        {
            public string Name { get; set; } = string.Empty;
            public string? Content { get; set; }
            public byte[]? BinaryContent { get; set; }
            public string? ContentType { get; set; }
            public string? Filename { get; set; }
        }
    }
}
