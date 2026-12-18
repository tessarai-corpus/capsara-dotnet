using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Internal.Services
{
    /// <summary>One item of the downloads member of an open with downloads: a link to the file, or why there is none.</summary>
    internal sealed class DownloadItem
    {
        private DownloadItem(string fileId, string? downloadUrl, string? errorCode, string? errorMessage)
        {
            FileId = fileId;
            DownloadUrl = downloadUrl;
            ErrorCode = errorCode;
            ErrorMessage = errorMessage;
        }

        /// <summary>The file's ID.</summary>
        public string FileId { get; }

        /// <summary>The signed link, or null for an error item.</summary>
        public string? DownloadUrl { get; }

        /// <summary>The error code, or null for a link item.</summary>
        public string? ErrorCode { get; }

        /// <summary>The error message, or null for a link item.</summary>
        public string? ErrorMessage { get; }

        /// <summary>
        /// The IDs of the files an answer lists, in its order, or null when files is not a list of files with string IDs.
        /// </summary>
        /// <param name="capsa">The capsa as parsed.</param>
        internal static List<string>? FileIdsOf(JsonElement capsa)
        {
            if (capsa.ValueKind != JsonValueKind.Object
                || !capsa.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var fileIds = new List<string>();
            foreach (var file in files.EnumerateArray())
            {
                if (file.ValueKind != JsonValueKind.Object
                    || !file.TryGetProperty("fileId", out var fileId) || fileId.ValueKind != JsonValueKind.String)
                {
                    return null;
                }
                fileIds.Add(fileId.GetString()!);
            }
            return fileIds;
        }

        /// <summary>
        /// The download items of an answer, one per file in the order of the file IDs, or null when they are not
        /// what the server sends: an item per file and nothing else, each a link or an error with a code and a
        /// message, never both.
        /// </summary>
        /// <param name="downloads">The downloads member, or null when absent.</param>
        /// <param name="fileIds">The IDs of the files the answer lists, in its order.</param>
        internal static List<DownloadItem>? ItemsOf(JsonElement? downloads, List<string> fileIds)
        {
            if (downloads == null || downloads.Value.ValueKind != JsonValueKind.Array
                || downloads.Value.GetArrayLength() != fileIds.Count)
            {
                return null;
            }

            var byId = new Dictionary<string, DownloadItem>();
            foreach (var element in downloads.Value.EnumerateArray())
            {
                var read = ItemOf(element);
                if (read == null || byId.ContainsKey(read.FileId))
                {
                    return null;
                }
                byId[read.FileId] = read;
            }

            // Each item is taken once, so a file ID the capsa lists twice cannot use one item for both
            var items = new List<DownloadItem>();
            foreach (var fileId in fileIds)
            {
                if (!byId.TryGetValue(fileId, out var item))
                {
                    return null;
                }
                byId.Remove(fileId);
                items.Add(item);
            }
            return items;
        }

        /// <summary>The answer without its downloads member, which is not part of the capsa.</summary>
        internal static JsonElement Without(JsonElement capsa, string name)
        {
            using var buffer = new MemoryStream();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                foreach (var member in capsa.EnumerateObject())
                {
                    if (member.NameEquals(name)) continue;
                    member.WriteTo(writer);
                }
                writer.WriteEndObject();
            }
            using var document = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = StrictJson.MaxDepth * 2 });
            return document.RootElement.Clone();
        }

        private static DownloadItem? ItemOf(JsonElement item)
        {
            if (item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("fileId", out var fileIdElement) || fileIdElement.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            var fileId = fileIdElement.GetString()!;
            var hasError = item.TryGetProperty("error", out var error);
            var hasLink = item.TryGetProperty("downloadUrl", out var link);
            if (hasError && hasLink)
            {
                return null;
            }

            if (hasError)
            {
                if (error.ValueKind != JsonValueKind.Object
                    || !error.TryGetProperty("code", out var code) || code.ValueKind != JsonValueKind.String
                    || code.GetString()!.Length == 0
                    || !error.TryGetProperty("message", out var message) || message.ValueKind != JsonValueKind.String)
                {
                    return null;
                }
                return new DownloadItem(fileId, null, code.GetString(), message.GetString());
            }

            if (!hasLink || link.ValueKind != JsonValueKind.String || link.GetString()!.Length == 0)
            {
                return null;
            }
            return new DownloadItem(fileId, link.GetString(), null, null);
        }
    }
}
