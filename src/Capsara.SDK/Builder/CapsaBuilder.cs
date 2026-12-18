using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Internal.Upload;
using Capsara.SDK.Internal.Utils;
using Capsara.SDK.Models;

namespace Capsara.SDK.Builder
{
    /// <summary>Fluent capsa builder for creating encrypted capsas. Implements IDisposable to securely clear its key material.</summary>
    public sealed class CapsaBuilder : IDisposable
    {
        /// <summary>The server's rule for a file transform reference: @partyId/id; otherwise an http(s) URL.</summary>
        private static readonly System.Text.RegularExpressions.Regex TransformReference =
            new("^@[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

        /// <summary>Code reported when the recipient has no registered public key bundle.</summary>
        internal const string RecipientKeyNotFoundCode = "RECIPIENT_KEY_NOT_FOUND";

        private const string NoRecipientMessage =
            "Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.";

        private readonly string _creatorId;

        /// <summary>The creator's private key bundle as text, loaded when the capsa is built; null when a loaded bundle was given.</summary>
        private readonly string? _creatorPrivateKeyText;

        /// <summary>The creator's private key bundle, already validated; this builder's own copy.</summary>
        private readonly LoadedPrivateKeyBundle? _creatorKeys;
        private readonly SystemLimits _limits;
        private readonly List<RecipientConfig> _recipients = new();
        private bool _withoutCreatorAccess;
        private readonly List<FileInput> _files = new();

        /// <summary>The bytes of each stream input, read once at the first build so that a rebuild uses the same.</summary>
        private readonly Dictionary<FileInput, byte[]> _streamed = new();
        private DateTimeOffset? _expiresAt;
        private bool _disposed;

        private string? _subject;
        private string? _body;
        private readonly Dictionary<string, object> _structured = new();
        private CapsaMetadata _metadata = new();

        /// <summary>The subject set with <see cref="WithSubject"/> (encrypted before sending).</summary>
        public string? Subject => _subject;

        /// <summary>The body set with <see cref="WithBody"/> (encrypted before sending).</summary>
        public string? Body => _body;

        /// <summary>The structured data set with WithStructured (encrypted before sending), read-only.</summary>
        public IReadOnlyDictionary<string, object> Structured => new System.Collections.ObjectModel.ReadOnlyDictionary<string, object>(_structured);

        /// <summary>
        /// The unencrypted metadata set with <see cref="WithMetadata"/>: a copy, so changing it
        /// changes nothing.
        /// </summary>
        public CapsaMetadata Metadata => CopyMetadata(_metadata);

        /// <summary>The expiration set with <see cref="WithExpiration"/>, rounded down to the minute.</summary>
        public DateTimeOffset? ExpiresAt => _expiresAt;

        private static CapsaMetadata CopyMetadata(CapsaMetadata metadata) => new CapsaMetadata
        {
            Label = metadata.Label,
            Notes = metadata.Notes,
            Tags = metadata.Tags == null ? null : (string[])metadata.Tags.Clone(),
            RelatedPackages = metadata.RelatedPackages == null ? null : (string[])metadata.RelatedPackages.Clone()
        };

        private static DateTimeOffset RoundToMinute(DateTimeOffset dt) =>
            new DateTimeOffset(dt.Year, dt.Month, dt.Day, dt.Hour, dt.Minute, 0, dt.Offset);

        private const int FallbackMaxExpirationDays = 3650;

        /// <summary>Refusal for structured data that cannot be written as JSON; the same text in every sender SDK.</summary>
        internal const string StructuredNotSerializableMessage = "Cannot serialize structured data.";

        /// <summary>
        /// How a caller's objects are written as JSON, in structured data and JSON files: property names in
        /// camelCase, as the other SDKs write them. Dictionary keys and names set with JsonPropertyName stay
        /// exactly as given. The depth is left to the structured-depth rule, so only a cycle is refused here.
        /// </summary>
        internal static readonly JsonSerializerOptions CallerObjectJson = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            MaxDepth = 1024,
        };

        /// <summary>Refusal for structured data that is not a JSON object; the same text in every sender SDK.</summary>
        internal const string StructuredNotObjectMessage =
            "Structured data must be a JSON object (not an array, string, number or null).";

        /// <summary>Current time used for the expiration checks at build.</summary>
        internal Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

        /// <summary>Source of 12-byte AES-GCM IVs at build (tests only: lets a test force a repeated IV).</summary>
        internal Func<byte[]> IvSource { get; set; } = SecureMemory.GenerateIv;

        private static string ToUtcIso(DateTimeOffset dt) =>
            dt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>Formats a positive finite number the way JavaScript's Number#toString does.</summary>
        internal static string FormatNumber(double value)
        {
            var text = value.ToString("R", System.Globalization.CultureInfo.InvariantCulture);
            var exponentAt = text.IndexOfAny(new[] { 'E', 'e' });
            var mantissa = exponentAt < 0 ? text : text.Substring(0, exponentAt);
            var exponent = exponentAt < 0 ? 0 : int.Parse(text.Substring(exponentAt + 1), System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture);
            var pointAt = mantissa.IndexOf('.');
            var integerPart = pointAt < 0 ? mantissa : mantissa.Substring(0, pointAt);
            var digits = (integerPart + (pointAt < 0 ? string.Empty : mantissa.Substring(pointAt + 1))).TrimEnd('0');
            var n = integerPart.Length + exponent;
            var trimmed = digits.TrimStart('0');
            n -= digits.Length - trimmed.Length;
            digits = trimmed;
            if (digits.Length == 0) return "0";

            var k = digits.Length;
            if (k <= n && n <= 21) return digits + new string('0', n - k);
            if (0 < n && n <= 21) return digits.Substring(0, n) + "." + digits.Substring(n);
            if (-6 < n && n <= 0) return "0." + new string('0', -n) + digits;

            var e = n - 1;
            var sign = e < 0 ? "-" : "+";
            var head = k == 1 ? digits : digits.Substring(0, 1) + "." + digits.Substring(1);
            return head + "e" + sign + Math.Abs(e).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Create a new capsa builder
        /// </summary>
        /// <param name="creatorId">Creator party ID</param>
        /// <param name="creatorPrivateKey">Creator's private key bundle (its text)</param>
        /// <param name="limits">System limits for validation</param>
        internal CapsaBuilder(string creatorId, string creatorPrivateKey, SystemLimits? limits = null)
        {
            _creatorId = creatorId ?? throw new ArgumentNullException(nameof(creatorId));
            _creatorPrivateKeyText = creatorPrivateKey ?? throw new ArgumentNullException(nameof(creatorPrivateKey));
            if (creatorId.Length > ServerLimits.MaxPartyIdLength)
            {
                throw CapsaraException.ValidationError(
                    $"Party ID ({creatorId.Length} chars) exceeds server limit of {ServerLimits.MaxPartyIdLength} chars.");
            }
            _limits = limits ?? SystemLimits.Default;
        }

        /// <summary>Create a builder that signs with a private key bundle already loaded and validated.</summary>
        internal CapsaBuilder(string creatorId, LoadedPrivateKeyBundle creatorKeys, SystemLimits? limits = null)
        {
            _creatorId = creatorId ?? throw new ArgumentNullException(nameof(creatorId));
            if (creatorKeys == null) throw new ArgumentNullException(nameof(creatorKeys));
            if (creatorId.Length > ServerLimits.MaxPartyIdLength)
            {
                throw CapsaraException.ValidationError(
                    $"Party ID ({creatorId.Length} chars) exceeds server limit of {ServerLimits.MaxPartyIdLength} chars.");
            }
            _limits = limits ?? SystemLimits.Default;
            // The client may replace or clear its key while this builder is still in use
            _creatorKeys = creatorKeys.Copy();
        }

        /// <summary>
        /// Leave the creator out of the keychain. The capsa is still signed by the creator, but
        /// only the recipient (and its delegates) can open it: the sender cannot, and the key
        /// service's record for the creator, if there is one, is not used for the keychain.
        /// </summary>
        /// <remarks>
        /// Not allowed on a self-send, where the creator is the recipient: the build is refused
        /// with VALIDATION_ERROR and <c>details.reason</c> CREATOR_IS_RECIPIENT.
        /// </remarks>
        /// <returns>This builder.</returns>
        public CapsaBuilder WithoutCreatorAccess()
        {
            ThrowIfReleased();
            _withoutCreatorAccess = true;
            return this;
        }

        /// <summary>
        /// Sets the recipient with stated permissions and acting-for parties (tests only). The
        /// public AddRecipient always gives the recipient the read permission.
        /// </summary>
        internal CapsaBuilder SetRecipient(RecipientConfig recipient)
        {
            _recipients.Clear();
            _recipients.Add(recipient ?? throw new ArgumentNullException(nameof(recipient)));
            return this;
        }

        /// <summary>
        /// Add a recipient to the capsa. Call it again for each further recipient.
        /// </summary>
        /// <remarks>
        /// A capsa is one matter and may go to several recipients. Each recipient's registered
        /// delegates are added automatically at send time, so every party on the matter reaches
        /// the capsa with its own key. A recipient added twice counts once.
        /// The recipient may be the creator itself (a self-send); when the creator is the only
        /// recipient, the creator's own delegates are added, acting for the creator.
        /// </remarks>
        /// <param name="partyId">Party ID</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR (reason INVALID_PARTY_ID) for a party ID that is not 1 to 100 of the characters A-Z, a-z, 0-9, "_" and "-".</exception>
        public CapsaBuilder AddRecipient(string partyId)
        {
            ThrowIfReleased();
            Arguments.Require("partyId", partyId);
            CheckRecipientId(partyId);
            if (!_recipients.Any(recipient => recipient.PartyId == partyId))
            {
                _recipients.Add(new RecipientConfig(partyId, "read"));
            }
            return this;
        }

        /// <summary>
        /// Add several recipients to the capsa at once, in order. The same as calling
        /// AddRecipient() for each: a recipient given twice counts once. Nothing is added if any
        /// party ID is invalid.
        /// </summary>
        /// <param name="partyIds">Party IDs</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR (reason INVALID_PARTY_ID) for a party ID that is not 1 to 100 of the characters A-Z, a-z, 0-9, "_" and "-".</exception>
        public CapsaBuilder AddRecipients(params string[] partyIds)
        {
            ThrowIfReleased();
            Arguments.Require("partyIds", partyIds);
            foreach (var partyId in partyIds) CheckRecipientId(partyId);
            foreach (var partyId in partyIds) AddRecipient(partyId);
            return this;
        }

        /// <summary>
        /// Add several recipients to the capsa at once, in order. The same as calling
        /// AddRecipient() for each: a recipient given twice counts once. Nothing is added if any
        /// party ID is invalid.
        /// </summary>
        /// <param name="partyIds">Party IDs</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR (reason INVALID_PARTY_ID) for a party ID that is not 1 to 100 of the characters A-Z, a-z, 0-9, "_" and "-".</exception>
        public CapsaBuilder AddRecipients(IEnumerable<string> partyIds)
        {
            ThrowIfReleased();
            Arguments.Require("partyIds", partyIds);
            return AddRecipients(partyIds.ToArray());
        }

        /// <summary>A recipient's party ID is one the server accepts.</summary>
        private static void CheckRecipientId(string partyId)
        {
            PartyIds.Require(partyId);
        }

        /// <summary>
        /// Add a file to the capsa
        /// </summary>
        /// <param name="input">File input</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR for a file name that contains "/", "\" or control characters, is empty or only spaces, or is "." or ".."; no content source; or an unreadable path. TOO_MANY_FILES when the capsa already has the maximum number of files; FILE_TOO_LARGE for a file over the size limit.</exception>
        public CapsaBuilder AddFile(FileInput input)
        {
            ThrowIfReleased();
            Arguments.Require("input", input);
            var filenameProblem = FilenameCheck.SendProblem(input.Filename);
            if (filenameProblem != null)
            {
                throw CapsaraException.ValidationError(filenameProblem);
            }
            var fieldProblem = FileFieldProblem(input);
            if (fieldProblem != null)
            {
                throw CapsaraException.ValidationError(fieldProblem);
            }

            if (_files.Count >= _limits.MaxFilesPerCapsa)
            {
                throw CapsaraException.Refusal(
                    $"Cannot add file: capsa already has {_files.Count} files (max: {_limits.MaxFilesPerCapsa})", "TOO_MANY_FILES");
            }

            long fileSize;
            if (input.Data != null)
            {
                fileSize = input.Data.Length;
            }
            else if (!string.IsNullOrEmpty(input.Path))
            {
                try
                {
                    fileSize = new FileInfo(input.Path).Length;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException || ex is System.Security.SecurityException)
                {
                    throw CapsaraException.ValidationError($"Cannot read file \"{input.Path}\".", null, ex);
                }
            }
            else if (input.Stream != null)
            {
                // A stream is read when the capsa is built, under the same limit
                fileSize = 0;
            }
            else
            {
                throw CapsaraException.ValidationError(FileSourceMissingMessage);
            }

            if (fileSize > _limits.MaxFileSize)
            {
                throw CapsaraException.Refusal(
                    $"File \"{input.Filename}\" exceeds maximum size of {_limits.MaxFileSize / 1024 / 1024}MB ({fileSize} bytes)", "FILE_TOO_LARGE");
            }

            _files.Add(input);
            return this;
        }

        /// <summary>
        /// Add a file from a file path
        /// </summary>
        /// <param name="path">File path on disk</param>
        /// <param name="filename">Optional filename override (defaults to file name from path)</param>
        /// <param name="mimetype">Optional MIME type (auto-detected if not specified)</param>
        public CapsaBuilder AddFile(string path, string? filename = null, string? mimetype = null)
        {
            ThrowIfReleased();
            return AddFile(FileInput.FromPath(path, filename, mimetype));
        }

        /// <summary>
        /// Add a file from byte array
        /// </summary>
        /// <param name="data">File content as byte array</param>
        /// <param name="filename">Filename</param>
        /// <param name="mimetype">Optional MIME type (auto-detected if not specified)</param>
        public CapsaBuilder AddFile(byte[] data, string filename, string? mimetype = null)
        {
            ThrowIfReleased();
            return AddFile(FileInput.FromBytes(data, filename, mimetype));
        }

        /// <summary>
        /// Add a file from a stream. The stream is read once, to its end, when the capsa is built. It need
        /// not be seekable or report its length, and it is bounded by the maximum file size.
        /// </summary>
        /// <param name="stream">File content as stream</param>
        /// <param name="filename">Filename</param>
        /// <param name="mimetype">Optional MIME type (auto-detected if not specified)</param>
        public CapsaBuilder AddFile(Stream stream, string filename, string? mimetype = null)
        {
            ThrowIfReleased();
            return AddFile(FileInput.FromStream(stream, filename, mimetype));
        }

        /// <summary>
        /// Add multiple files from file paths
        /// </summary>
        /// <param name="paths">File paths on disk</param>
        public CapsaBuilder AddFiles(params string[] paths)
        {
            ThrowIfReleased();
            Arguments.Require("paths", paths);
            foreach (var path in paths)
            {
                AddFile(FileInput.FromPath(path));
            }
            return this;
        }

        /// <summary>
        /// Add multiple files from file paths
        /// </summary>
        /// <param name="paths">File paths on disk</param>
        public CapsaBuilder AddFiles(IEnumerable<string> paths)
        {
            ThrowIfReleased();
            Arguments.Require("paths", paths);
            foreach (var path in paths)
            {
                AddFile(FileInput.FromPath(path));
            }
            return this;
        }

        /// <summary>
        /// Add multiple files from FileInput objects
        /// </summary>
        /// <param name="files">File inputs</param>
        public CapsaBuilder AddFiles(params FileInput[] files)
        {
            ThrowIfReleased();
            Arguments.Require("files", files);
            foreach (var file in files)
            {
                AddFile(file);
            }
            return this;
        }

        /// <summary>
        /// Add multiple files from FileInput objects
        /// </summary>
        /// <param name="files">File inputs</param>
        public CapsaBuilder AddFiles(IEnumerable<FileInput> files)
        {
            ThrowIfReleased();
            Arguments.Require("files", files);
            foreach (var file in files)
            {
                AddFile(file);
            }
            return this;
        }

        /// <summary>
        /// Add a text file from string content
        /// </summary>
        /// <param name="filename">Filename (e.g., "notes.txt")</param>
        /// <param name="content">Text content</param>
        public CapsaBuilder AddTextFile(string filename, string content)
        {
            ThrowIfReleased();
            Arguments.Require("filename", filename, "content", content);
            var bytes = Encoding.UTF8.GetBytes(content);
            return AddFile(FileInput.FromBytes(bytes, filename, "text/plain"));
        }

        /// <summary>
        /// Add a JSON file from an object
        /// </summary>
        /// <param name="filename">Filename (e.g., "data.json")</param>
        /// <param name="data">Object to serialize as JSON</param>
        public CapsaBuilder AddJsonFile(string filename, object data)
        {
            ThrowIfReleased();
            Arguments.Require("filename", filename);
            string json;
            try
            {
                json = JsonSerializer.Serialize(data, CallerObjectJson);
            }
            catch (Exception ex) when (ex is JsonException || ex is NotSupportedException || ex is InvalidOperationException || ex is ArgumentException)
            {
                throw CapsaraException.ValidationError($"Cannot serialize JSON file \"{filename}\".", null, ex);
            }
            var bytes = Encoding.UTF8.GetBytes(json);
            return AddFile(FileInput.FromBytes(bytes, filename, "application/json"));
        }

        /// <summary>
        /// Set a structured data field
        /// </summary>
        /// <param name="key">Field key</param>
        /// <param name="value">Field value</param>
        public CapsaBuilder WithStructured(string key, object value)
        {
            ThrowIfReleased();
            Arguments.Require("key", key);
            RequireWellFormed(key, "The structured data");
            RequireWellFormedValue(value);
            RequireStructuredDepth(new[] { new KeyValuePair<string, object?>(key, value) });
            RequireSerializable(new[] { value });
            _structured[key] = value;
            return this;
        }

        /// <summary>Structured data that cannot be written as JSON, such as an object that refers to itself or a NaN or infinite number, is refused at the call.</summary>
        private static void RequireSerializable(IEnumerable<object?> values)
        {
            foreach (var value in values)
            {
                try
                {
                    JsonSerializer.Serialize(value, CallerObjectJson);
                }
                catch (Exception ex) when (ex is JsonException || ex is NotSupportedException || ex is InvalidOperationException || ex is ArgumentException)
                {
                    throw CapsaraException.ValidationError(StructuredNotSerializableMessage);
                }
            }
        }

        /// <summary>
        /// Structured data is read back under the nesting limit of 64 open arrays and objects, the root
        /// object included: data that would pass it with these members set is refused at the call.
        /// </summary>
        private void RequireStructuredDepth(IEnumerable<KeyValuePair<string, object?>> members)
        {
            var candidate = new Dictionary<string, object>(_structured);
            foreach (var member in members)
            {
                candidate[member.Key] = member.Value!;
            }
            if (StructuredDepth(candidate) > StrictJson.MaxDepth)
            {
                throw StructuredTooDeep();
            }
        }

        private static CapsaraException StructuredTooDeep() =>
            CapsaraException.Refusal(
                $"Structured data is nested deeper than {StrictJson.MaxDepth} levels.", CapsaraException.ValidationErrorCode, "STRUCTURED_TOO_DEEP");

        /// <summary>Why a file input's optional fields would be refused by the server, or null.</summary>
        private static string? FileFieldProblem(FileInput input)
        {
            if (input.Mimetype != null && input.Mimetype.Length > ServerLimits.MaxMimetypeLength)
            {
                return $"MIME type ({input.Mimetype.Length} chars) exceeds server limit of {ServerLimits.MaxMimetypeLength} chars.";
            }
            if (!string.IsNullOrEmpty(input.Transform))
            {
                if (input.Transform!.Length > ServerLimits.MaxTransformLength)
                {
                    return $"Transform ({input.Transform.Length} chars) exceeds server limit of {ServerLimits.MaxTransformLength} chars.";
                }
                if (!TransformReference.IsMatch(input.Transform) && !IsTransformUrl(input.Transform))
                {
                    return "Transform must be a valid URL (http/https) or a prefixed reference (@partyId/id).";
                }
                // A transform is signed, so it is printable ASCII with no space
                if (!Suite.Matches(Suite.TransformPattern, input.Transform))
                {
                    return "Transform must contain only printable ASCII characters and no spaces. Percent-encode any other character.";
                }
            }
            return null;
        }

        private static bool IsTransformUrl(string value) =>
            Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
            !string.IsNullOrEmpty(uri.Host) &&
            (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);

        /// <summary>
        /// Set multiple structured data fields from an object
        /// </summary>
        /// <param name="data">Object with properties to add as structured data</param>
        public CapsaBuilder WithStructured(object data)
        {
            ThrowIfReleased();
            Arguments.Require("data", data);
            // Structured data is a JSON object on the wire and every receiver refuses anything
            // else; an array, string, number or null here is refused rather than dropped. Data nested too deep
            // is refused for its depth before anything tries to write it
            if (StructuredDepth(data) > StrictJson.MaxDepth)
            {
                throw StructuredTooDeep();
            }

            string json;
            try
            {
                json = JsonSerializer.Serialize(data, CallerObjectJson);
            }
            catch (Exception ex) when (ex is JsonException || ex is NotSupportedException || ex is InvalidOperationException || ex is ArgumentException)
            {
                throw CapsaraException.ValidationError(StructuredNotSerializableMessage);
            }
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw CapsaraException.ValidationError(StructuredNotObjectMessage);
            }
            var members = new List<KeyValuePair<string, object?>>();
            foreach (var property in document.RootElement.EnumerateObject())
            {
                var name = ElementText(() => property.Name)!;
                RequireWellFormed(name, "The structured data");
                RequireWellFormedValue(property.Value);
                members.Add(new KeyValuePair<string, object?>(name, ConvertJsonElement(property.Value)));
            }
            RequireStructuredDepth(members);
            foreach (var member in members)
            {
                _structured[member.Key] = member.Value!;
            }
            return this;
        }

        /// <summary>
        /// Set all structured data from a dictionary
        /// </summary>
        /// <param name="data">Dictionary of structured data</param>
        public CapsaBuilder WithStructured(IDictionary<string, object> data)
        {
            ThrowIfReleased();
            Arguments.Require("data", data);
            foreach (var kvp in data)
            {
                RequireWellFormed(kvp.Key, "The structured data");
                RequireWellFormedValue(kvp.Value);
            }
            RequireStructuredDepth(data.Select(kvp => new KeyValuePair<string, object?>(kvp.Key, kvp.Value)));
            RequireSerializable(data.Values);
            foreach (var kvp in data)
            {
                _structured[kvp.Key] = kvp.Value;
            }
            return this;
        }

        /// <summary>
        /// Set the subject
        /// </summary>
        /// <param name="subject">Subject text</param>
        public CapsaBuilder WithSubject(string subject)
        {
            ThrowIfReleased();
            Arguments.Require("subject", subject);
            RequireWellFormed(subject, "The subject");
            _subject = subject;
            return this;
        }

        /// <summary>
        /// Set the body
        /// </summary>
        /// <param name="body">Body text</param>
        public CapsaBuilder WithBody(string body)
        {
            ThrowIfReleased();
            Arguments.Require("body", body);
            RequireWellFormed(body, "The body");
            _body = body;
            return this;
        }

        /// <summary>
        /// Set the unencrypted metadata (label, tags, notes, related packages). Replaces any metadata
        /// set before; the value is copied, so changing it afterwards changes nothing. Its limits are
        /// checked when the capsa is built.
        /// </summary>
        /// <param name="metadata">The metadata</param>
        public CapsaBuilder WithMetadata(CapsaMetadata metadata)
        {
            ThrowIfReleased();
            Arguments.Require("metadata", metadata);
            _metadata = CopyMetadata(metadata);
            return this;
        }

        /// <summary>
        /// Set the expiration, rounded down to the minute. It is checked at once (after now, and no
        /// further ahead than the server allows) and checked again when the capsa is sent.
        /// </summary>
        /// <param name="expiresAt">Expiration date/time</param>
        /// <exception cref="CapsaraException">INVALID_EXPIRATION (reason EXPIRATION_IN_PAST) for a date in the past; EXPIRATION_TOO_FAR for one further ahead than the server allows.</exception>
        public CapsaBuilder WithExpiration(DateTimeOffset expiresAt)
        {
            ThrowIfReleased();
            var rounded = RoundToMinute(expiresAt);
            CheckCapsaExpiration(rounded, Clock());
            _expiresAt = rounded;
            return this;
        }

        /// <summary>
        /// Refuses a capsa expiration in the past or further ahead than the server allows, the same
        /// at <see cref="WithExpiration"/> and when the capsa is built.
        /// </summary>
        private void CheckCapsaExpiration(DateTimeOffset expiresAt, DateTimeOffset now)
        {
            if (expiresAt <= now)
            {
                throw CapsaraException.Refusal(
                    $"Expiration {ToUtcIso(expiresAt)} is in the past. Set an expiration after the current time.", "INVALID_EXPIRATION", "EXPIRATION_IN_PAST");
            }

            var (latest, maxExpirationDays) = ExpirationWindow(now);
            if (expiresAt > latest)
            {
                throw CapsaraException.Refusal(
                    $"Expiration {ToUtcIso(expiresAt)} is more than {maxExpirationDays} days in the future. The latest allowed expiration is {maxExpirationDays} days from now.", "EXPIRATION_TOO_FAR");
            }
        }

        /// <summary>
        /// The latest expiration the server allows from the given time, and the day count as the
        /// refusals print it. A limit that is not a usable number takes the built-in fallback.
        /// </summary>
        private (DateTimeOffset Latest, string MaxDays) ExpirationWindow(DateTimeOffset now)
        {
            var maxDays = _limits.MaxExpirationDays;
            var days = maxDays > 0 && !double.IsInfinity(maxDays) && !double.IsNaN(maxDays)
                ? maxDays
                : FallbackMaxExpirationDays;
            var windowMs = days * 86_400_000d;
            var nowUtc = now.ToUniversalTime();
            var latest = windowMs < (DateTimeOffset.MaxValue - nowUtc).TotalMilliseconds - 1
                ? nowUtc.AddMilliseconds(windowMs)
                : DateTimeOffset.MaxValue;
            return (latest, FormatNumber(days));
        }

        private static object ConvertJsonElement(JsonElement element)
        {
            return element.ValueKind switch
            {
                JsonValueKind.String => element.GetString()!,
                JsonValueKind.Number => element.TryGetInt64(out var l) ? l : element.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null => null!,
                JsonValueKind.Array => element.EnumerateArray().Select(ConvertJsonElement).ToArray(),
                JsonValueKind.Object => element.EnumerateObject().ToDictionary(p => p.Name, p => ConvertJsonElement(p.Value)),
                _ => element.ToString()
            };
        }

        /// <summary>The recipients added, in the order they were added.</summary>
        /// <returns>The recipients' party IDs.</returns>
        public string[] GetRecipientIds() => _recipients.Select(r => r.PartyId).ToArray();

        /// <summary>How many files have been added.</summary>
        /// <returns>The file count.</returns>
        public int GetFileCount() => _files.Count;

        /// <summary>
        /// Build the capsa with encryption and signatures. A build that could be refused for more
        /// than one reason is refused for the first in a fixed order, the same in every SDK:
        /// the recipient's and delegates' permissions, then each file's content and media type,
        /// then the keys, then sizes and IVs after encryption.
        /// </summary>
        /// <param name="partyKeys">Public key bundles for the creator, the recipient and its delegates
        /// (other parties in the list are ignored)</param>
        /// <returns>Built capsa ready for upload</returns>
        /// <exception cref="CapsaraException">BUILD_FAILED with details { reason } when the capsa cannot be built; RECIPIENT_KEY_NOT_FOUND; VALIDATION_ERROR; or INVALID_PRIVATE_KEY, INVALID_PUBLIC_KEY, FINGERPRINT_MISMATCH or INVALID_RESPONSE with details { partyId } for a key the build cannot use.</exception>
        internal async Task<BuiltCapsa> BuildAsync(PartyKey[] partyKeys)
        {
            ThrowIfReleased();
            await ReadStreamsAsync().ConfigureAwait(false);

            // Each build has its own master key, overwritten when the build ends, whatever its
            // outcome. The built capsa carries it only wrapped.
            var masterKey = SecureMemory.GenerateMasterKey();
            LoadedPrivateKeyBundle? loadedHere = null;
            try
            {
                return await BuildWithAsync(masterKey, partyKeys, bundle => loadedHere = bundle).ConfigureAwait(false);
            }
            finally
            {
                SecureMemory.Clear(masterKey);
                loadedHere?.Dispose();
            }
        }

        /// <summary>One keychain entry the builder is about to make.</summary>
        private sealed class PlannedEntry
        {
            public PlannedEntry(string party, PartyKey? record, string[] permissions, string[]? actingFor, bool hasKey)
            {
                Party = party;
                Record = record;
                Permissions = permissions;
                ActingFor = actingFor;
                HasKey = hasKey;
            }

            public string Party { get; }

            /// <summary>
            /// The key service's record for the party. Null only for the creator's own entry when
            /// the service returned no record for the creator: that entry is built from the keys
            /// the creator holds either way.
            /// </summary>
            public PartyKey? Record { get; }

            public string[] Permissions { get; }

            public string[]? ActingFor { get; }

            /// <summary>False for a delegated recipient, whose entry carries no key.</summary>
            public bool HasKey { get; }

            public RawPublicKeys? Keys { get; set; }

            public string Fingerprint { get; set; } = string.Empty;
        }

        /// <summary>
        /// The keychain entries this capsa will have: the creator, each recipient and each delegate
        /// of a recipient, in the order of the key service's records. A delegate registered by
        /// several recipients has one entry acting for all of them, in the order the recipients
        /// were added. Every capsa has an entry for its creator: where the records hold none for
        /// the creator, that entry comes first, before the entries built from the records.
        /// </summary>
        private List<PlannedEntry> PlanKeychain(PartyKey[] partyKeys, List<RecipientConfig> recipients)
        {
            // A record with no id, or two records for one party, would give a party two entries
            // (or none that can be found): the key service's answer is refused as a whole
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var record in partyKeys)
            {
                if (record == null) continue;
                if (record.Id == null)
                {
                    throw new CapsaraException(KeyService.InvalidPartyKeysResponseMessage, CapsaraException.InvalidResponseCode, 0);
                }
                if (!seen.Add(record.Id))
                {
                    throw new CapsaraException(
                        KeyService.InvalidPartyKeysResponseMessage,
                        CapsaraException.InvalidResponseCode,
                        0,
                        JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["partyId"] = record.Id }),
                        null);
                }
            }

            var plan = new List<PlannedEntry>();
            if (!_withoutCreatorAccess && !partyKeys.Any(key => key != null && key.Id == _creatorId))
            {
                plan.Add(new PlannedEntry(_creatorId, null, Array.Empty<string>(), null, hasKey: true));
            }
            var selfSend = recipients.Count == 1 && recipients[0].PartyId == _creatorId;
            // Whom a delegate may act for: the recipients other than the creator, or the creator
            // alone when it sends to itself. The creator's own delegates are not added when it is
            // one of several recipients.
            var principalIds = selfSend
                ? new List<string> { _creatorId }
                : recipients.Select(recipient => recipient.PartyId).Where(id => id != _creatorId).ToList();
            foreach (var partyKey in partyKeys)
            {
                if (partyKey == null) continue;
                var isCreator = partyKey.Id == _creatorId;
                // Without creator access the service's record for the creator is not used at all
                if (isCreator && _withoutCreatorAccess) continue;
                var registeredFor = partyKey.IsDelegate ?? Array.Empty<string>();
                // Each recipient that registered this party as its delegate, named once
                var actingFor = principalIds.Where(id => id != partyKey.Id && registeredFor.Contains(id)).ToArray();
                var recipient = recipients.FirstOrDefault(item => item.PartyId == partyKey.Id);
                if (isCreator)
                {
                    // The creator's own entry, or its delegate entry when it is a delegate of a recipient
                    plan.Add(actingFor.Length > 0
                        ? new PlannedEntry(partyKey.Id, partyKey, new[] { "delegate" }, actingFor, hasKey: true)
                        : new PlannedEntry(partyKey.Id, partyKey, Array.Empty<string>(), null, hasKey: true));
                }
                else if (recipient != null)
                {
                    // A recipient is written as a recipient, also when it is a delegate of another
                    // recipient. A recipient with no permissions is a delegated recipient: its entry has no key.
                    var permissions = recipient.Permissions ?? Array.Empty<string>();
                    plan.Add(new PlannedEntry(partyKey.Id, partyKey, permissions, recipient.ActingFor, hasKey: permissions.Length > 0));
                }
                else if (actingFor.Length > 0)
                {
                    plan.Add(new PlannedEntry(partyKey.Id, partyKey, new[] { "delegate" }, actingFor, hasKey: true));
                }
            }
            return plan;
        }

        /// <summary>
        /// A key the build cannot use: INVALID_PRIVATE_KEY, INVALID_PUBLIC_KEY or
        /// FINGERPRINT_MISMATCH, status 0, with the party in details. The same codes and messages
        /// in every SDK.
        /// </summary>
        private static CapsaraException KeyError(SuiteException error, string partyId) =>
            new CapsaraException(
                error.Message,
                error.Code,
                0,
                JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["partyId"] = partyId }),
                null,
                error);

        /// <summary>
        /// A media type in the form that is signed: the text before the first ";", without leading
        /// and trailing spaces and tabs, with A to Z in lowercase. Null when the result is not a
        /// type/subtype media type. Receivers never normalize, so the value written here is the
        /// exact value in the file's digest.
        /// </summary>
        internal static string? NormalizeMimetype(string mimetype)
        {
            var end = mimetype.IndexOf(';');
            var text = (end < 0 ? mimetype : mimetype.Substring(0, end)).Trim(' ', '\t');
            var normalized = new StringBuilder(text.Length);
            foreach (var c in text)
            {
                normalized.Append(c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c);
            }
            var result = normalized.ToString();
            return Suite.Matches(Suite.MimetypePattern, result) && result.Length <= ServerLimits.MaxMimetypeLength ? result : null;
        }

        /// <summary>How many arrays and objects are open at once at the deepest point of a value (none for a scalar). Stops counting just past the limit.</summary>
        private static int StructuredDepth(object? value, int open = 0, HashSet<object>? ancestors = null)
        {
            if (open > StrictJson.MaxDepth) return open;
            var deepest = open;

            // A collection that holds itself, at any distance, has no JSON form at all: it is refused as such,
            // not for its depth
            var collection = value is System.Collections.IEnumerable && !(value is string) ? value : null;
            if (collection != null)
            {
                ancestors ??= new HashSet<object>(SameObject.Instance);
                if (!ancestors.Add(collection))
                {
                    throw CapsaraException.ValidationError(StructuredNotSerializableMessage);
                }
            }

            switch (value)
            {
                case JsonElement element:
                    if (element.ValueKind == JsonValueKind.Array)
                    {
                        deepest = open + 1;
                        foreach (var item in element.EnumerateArray()) deepest = Math.Max(deepest, StructuredDepth(item, open + 1));
                    }
                    else if (element.ValueKind == JsonValueKind.Object)
                    {
                        deepest = open + 1;
                        foreach (var member in element.EnumerateObject()) deepest = Math.Max(deepest, StructuredDepth(member.Value, open + 1));
                    }
                    break;
                case string _:
                    break;
                case System.Collections.IDictionary dictionary:
                    deepest = open + 1;
                    foreach (System.Collections.DictionaryEntry entry in dictionary) deepest = Math.Max(deepest, StructuredDepth(entry.Value, open + 1, ancestors));
                    break;
                case System.Collections.IEnumerable items:
                    deepest = open + 1;
                    foreach (var item in items) deepest = Math.Max(deepest, StructuredDepth(item, open + 1, ancestors));
                    break;
            }

            if (collection != null)
            {
                ancestors!.Remove(collection);
            }

            return deepest;
        }

        /// <summary>Compares objects by identity, so a collection is recognised wherever it appears.</summary>
        private sealed class SameObject : IEqualityComparer<object>
        {
            public static readonly SameObject Instance = new SameObject();

            public new bool Equals(object? x, object? y) => ReferenceEquals(x, y);

            public int GetHashCode(object obj) => System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(obj);
        }

        /// <summary>Refuses text with an unpaired surrogate: it has no UTF-8 form and is never replaced.</summary>
        /// <summary>Message of a file input with no source; the same text in every SDK.</summary>
        private const string FileSourceMissingMessage = "File input must have a path, data or a stream";

        /// <summary>Message of text with an unpaired surrogate; the same text in every SDK.</summary>
        internal static string UnpairedSurrogateMessage(string what) =>
            what + " is not well-formed Unicode: it holds an unpaired surrogate.";

        private static void RequireWellFormed(string? text, string what)
        {
            if (text != null && !StrictJson.IsWellFormedUnicode(text))
            {
                throw CapsaraException.ValidationError(UnpairedSurrogateMessage(what));
            }
        }

        /// <summary>
        /// The text a JSON element or member name holds. An unpaired surrogate escape in it makes System.Text.Json
        /// throw InvalidOperationException; that is refused as the unpaired surrogate it is.
        /// </summary>
        private static string? ElementText(Func<string?> read)
        {
            try
            {
                return read();
            }
            catch (InvalidOperationException)
            {
                throw CapsaraException.ValidationError(UnpairedSurrogateMessage("The structured data"));
            }
        }

        /// <summary>Refuses an unpaired surrogate in any string of a structured data value, member names included.</summary>
        private static void RequireWellFormedValue(object? value, int depth = 0)
        {
            if (depth > 200) return;
            switch (value)
            {
                case null:
                    return;
                case string text:
                    RequireWellFormed(text, "The structured data");
                    return;
                case JsonElement element:
                    switch (element.ValueKind)
                    {
                        case JsonValueKind.String:
                            RequireWellFormed(ElementText(() => element.GetString()), "The structured data");
                            break;
                        case JsonValueKind.Array:
                            foreach (var item in element.EnumerateArray()) RequireWellFormedValue(item, depth + 1);
                            break;
                        case JsonValueKind.Object:
                            foreach (var member in element.EnumerateObject())
                            {
                                RequireWellFormed(ElementText(() => member.Name), "The structured data");
                                RequireWellFormedValue(member.Value, depth + 1);
                            }
                            break;
                    }
                    return;
                case System.Collections.IDictionary dictionary:
                    foreach (System.Collections.DictionaryEntry entry in dictionary)
                    {
                        RequireWellFormed(entry.Key as string, "The structured data");
                        RequireWellFormedValue(entry.Value, depth + 1);
                    }
                    return;
                case System.Collections.IEnumerable items:
                    foreach (var item in items) RequireWellFormedValue(item, depth + 1);
                    return;
            }
        }

        /// <summary>True when the permissions stated for the recipient are exactly the set of its role (order is not significant).</summary>
        private static bool PermissionsFitRole(RecipientConfig recipient, bool selfSend)
        {
            var given = new HashSet<string>(recipient.Permissions ?? Array.Empty<string>(), StringComparer.Ordinal);
            // A self-send is read as the recipient's row: nothing but read has a key to open it
            if (selfSend) return given.SetEquals(new[] { "read" });
            var acting = recipient.ActingFor != null && recipient.ActingFor.Length > 0;
            if (acting) return given.SetEquals(new[] { "delegate" });
            return given.Count == 0 || given.SetEquals(new[] { "read" });
        }

        /// <summary>The text after the last "/" or backslash of a path.</summary>
        private static string LastPathSegment(string path)
        {
            var cut = path.LastIndexOfAny(new[] { '/', (char)92 });
            return cut < 0 ? path : path.Substring(cut + 1);
        }

        private long FileSizeForBuild(FileInput file)
        {
            if (file.Data != null) return file.Data.Length;
            if (!string.IsNullOrEmpty(file.Path))
            {
                try
                {
                    return new FileInfo(file.Path!).Length;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is NotSupportedException || ex is System.Security.SecurityException || ex is ArgumentException)
                {
                    throw CapsaraException.BuildFailed($"Cannot read file \"{file.Path}\".", "FILE_READ_FAILED", ex);
                }
            }
            if (_streamed.TryGetValue(file, out var read))
            {
                return read.Length;
            }
            throw CapsaraException.BuildFailed(FileSourceMissingMessage, "FILE_SOURCE_MISSING");
        }

        private async Task<BuiltCapsa> BuildWithAsync(byte[] masterKey, PartyKey[] partyKeys, Action<LoadedPrivateKeyBundle> ownsLoadedKey)
        {
            if (_recipients.Count == 0)
            {
                throw CapsaraException.BuildFailed(NoRecipientMessage, "NO_RECIPIENT");
            }
            var recipients = _recipients;

            // Text with an unpaired surrogate has no UTF-8 form: it is refused, never replaced
            if (_subject != null && !StrictJson.IsWellFormedUnicode(_subject))
            {
                throw CapsaraException.ValidationError(UnpairedSurrogateMessage("The subject"));
            }
            if (_body != null && !StrictJson.IsWellFormedUnicode(_body))
            {
                throw CapsaraException.ValidationError(UnpairedSurrogateMessage("The body"));
            }

            foreach (var member in _structured)
            {
                RequireWellFormed(member.Key, "The structured data");
                RequireWellFormedValue(member.Value);
            }

            // Structured data is read back under the nesting limit of 64 open arrays and objects, the
            // root object included: a deeper value could never be opened, so it is not built
            if (StructuredDepth(_structured) > StrictJson.MaxDepth)
            {
                throw CapsaraException.Refusal(
                    $"Structured data is nested deeper than {StrictJson.MaxDepth} levels.", CapsaraException.ValidationErrorCode, "STRUCTURED_TOO_DEEP");
            }

            if (_expiresAt == null)
            {
                throw CapsaraException.Refusal(
                    "Expiration is required. Call WithExpiration() with the date this capsa should " +
                    "expire, based on how long the record needs to be retained.", CapsaraException.ValidationErrorCode, "EXPIRATION_REQUIRED");
            }

            var now = Clock();
            CheckCapsaExpiration(_expiresAt.Value, now);

            // No-content guard, after the expiration as the server checks it: files, a subject, a body or structured data
            var hasContent = _files.Count > 0 || !string.IsNullOrEmpty(_subject) || !string.IsNullOrEmpty(_body) || _structured.Count > 0;
            if (!hasContent)
            {
                throw CapsaraException.Refusal(
                    "This capsa has no content: it needs a file, a subject, a body or structured data.", CapsaraException.NoContentCode);
            }
            var (latest, maxExpirationDays) = ExpirationWindow(now);

            partyKeys ??= Array.Empty<PartyKey>();
            // Every recipient needs a record, in the order they were added. A creator sending to
            // itself needs none: its entry is built from its own keys.
            foreach (var recipient in recipients)
            {
                if (recipient.PartyId != _creatorId && !partyKeys.Any(k => k != null && k.Id == recipient.PartyId && k.PublicKeyBundle != null))
                {
                    throw new CapsaraException(
                        $"Recipient {recipient.PartyId} has no registered public key bundle",
                        RecipientKeyNotFoundCode,
                        0,
                        JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["partyId"] = recipient.PartyId }),
                        null);
                }
            }

            var plan = PlanKeychain(partyKeys, recipients);

            // Before every other check on the keys: a party key record always states a
            // fingerprint. The key service's reader refuses an answer with a record that does
            // not; a record handed to the builder directly is held to the same rule, and the
            // fingerprint the builder computes is never used in its place.
            foreach (var entry in plan)
            {
                if (entry.Record != null && string.IsNullOrEmpty(entry.Record.Fingerprint))
                {
                    throw new CapsaraException(
                        KeyService.InvalidPartyKeysResponseMessage,
                        CapsaraException.InvalidResponseCode,
                        0,
                        JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["partyId"] = entry.Party }));
                }
            }

            // No value twice in an entry's permissions or actingFor, before anything is encrypted.
            // The recipients' stated values are looked at as stated, whichever entries they end up on.
            var statedAndPlanned = recipients
                .Select(recipient => (recipient.Permissions ?? Array.Empty<string>(), recipient.ActingFor))
                .Concat(plan.Select(entry => (entry.Permissions, entry.ActingFor)));
            foreach (var (permissions, actingFor) in statedAndPlanned)
            {
                if (CapsaShape.HasDuplicate(permissions) || (actingFor != null && CapsaShape.HasDuplicate(actingFor)))
                {
                    throw CapsaraException.ValidationError(ValidationMessages.DuplicateValue);
                }
            }

            // The permissions stated for each recipient have the content of its role: read, or none for a
            // delegated recipient; or delegate when the recipient acts for another party
            // (On a self-send the recipient's row is read, and a valid stated set is then ignored:
            // the creator's own entry carries none.)
            var selfSend = recipients.Count == 1 && recipients[0].PartyId == _creatorId;
            if (!recipients.All(recipient => PermissionsFitRole(recipient, selfSend)))
            {
                throw CapsaraException.Refusal("Keychain permissions do not match the role of the entry.", CapsaraException.InvalidPermissionsCode);
            }

            // When the creator is a recipient, its entry is the recipient's, so there is none to leave out
            if (_withoutCreatorAccess && recipients.Any(recipient => recipient.PartyId == _creatorId))
            {
                throw CapsaraException.Refusal(
                    "withoutCreatorAccess() cannot be used when the creator is a recipient: the creator's entry is the recipient's.",
                    CapsaraException.ValidationErrorCode,
                    "CREATOR_IS_RECIPIENT");
            }

            if (plan.Count > ServerLimits.MaxKeychainKeys)
            {
                throw CapsaraException.Refusal(
                    $"Keychain has {plan.Count} entries (creator, recipients and delegates), exceeding the server limit of {ServerLimits.MaxKeychainKeys}.", CapsaraException.ValidationErrorCode, "TOO_MANY_KEYCHAIN_ENTRIES");
            }

            // Each file in the order given: empty content, then the media type. (A file name that
            // cannot be sent, an empty one included, was refused when the file was added.)
            var mimetypes = new List<string>();
            foreach (var file in _files)
            {
                if (FileSizeForBuild(file) == 0)
                {
                    throw CapsaraException.Refusal(
                        $"File \"{file.Filename}\" is empty", CapsaraException.ValidationErrorCode, "EMPTY_FILE");
                }
                // An empty media type is unspecified. Only a file read from a path is looked up, by
                // the last segment of the path; any other input is application/octet-stream, as in every SDK
                var stated = !string.IsNullOrEmpty(file.Mimetype)
                    ? file.Mimetype!
                    : (!string.IsNullOrEmpty(file.Path) ? MimetypeLookup.Lookup(LastPathSegment(file.Path!)) : null) ?? "application/octet-stream";
                mimetypes.Add(NormalizeMimetype(stated) ?? throw CapsaraException.Refusal(
                    $"MIME type of \"{file.Filename}\" is not a valid media type (type/subtype, for example \"application/pdf\").", CapsaraException.ValidationErrorCode, "INVALID_MIMETYPE"));
            }

            // The keys: the creator's private key bundle; then the key service's record for the
            // creator, if there is one; then each other party's bundle in keychain order. Every
            // entry, the delegated recipient's included, is labelled with the fingerprint computed
            // from the bundle that was fetched for it, never with one it was told, and the stated
            // fingerprint must be the computed one. A bundle is validated before its fingerprint
            // is compared.
            var creatorKeys = _creatorKeys;
            if (creatorKeys == null)
            {
                try
                {
                    creatorKeys = KeyBundles.LoadPrivateBundle(_creatorPrivateKeyText);
                }
                catch (SuiteException ex)
                {
                    throw KeyError(ex, _creatorId);
                }
                // This build's own copy of the creator's private values
                ownsLoadedKey(creatorKeys);
            }

            foreach (var creatorPass in new[] { true, false })
            {
                foreach (var entry in plan)
                {
                    if ((entry.Party == _creatorId) != creatorPass) continue;
                    if (entry.Record == null)
                    {
                        // No record for the creator: nothing to compare, and the entry is the creator's own all the same
                        entry.Keys = creatorKeys.PublicKeys;
                        entry.Fingerprint = creatorKeys.Fingerprint;
                        continue;
                    }
                    try
                    {
                        var fetched = KeyBundles.CheckPublicBundle(entry.Record.PublicKeyBundle, entry.Record.Fingerprint, out var fingerprint);
                        if (creatorPass)
                        {
                            // The creator's own entry is built from the keys this creator holds,
                            // never from what the server returned for it: a substituted bundle
                            // would otherwise receive the master key under the creator's name. A
                            // record that is not the creator's own bundle is refused, and nothing
                            // is encrypted.
                            if (!string.Equals(fingerprint, creatorKeys.Fingerprint, StringComparison.Ordinal))
                            {
                                throw new SuiteException(SuiteCodes.FingerprintMismatch, "the bundle fetched for the creator is not the creator's own");
                            }
                            entry.Keys = creatorKeys.PublicKeys;
                            entry.Fingerprint = creatorKeys.Fingerprint;
                        }
                        else
                        {
                            entry.Keys = fetched;
                            entry.Fingerprint = fingerprint;
                        }
                    }
                    catch (SuiteException ex)
                    {
                        throw KeyError(ex, entry.Party);
                    }
                }
            }

            var packageId = $"capsa_{IdGenerator.Generate(22)}";
            using var aesProvider = AesGcmProviderFactory.Create();

            var encryptedFiles = new List<EncryptedFileData>();
            long totalSize = 0;

            for (var fileIndex = 0; fileIndex < _files.Count; fileIndex++)
            {
                var file = _files[fileIndex];
                byte[] fileData;
                try
                {
                    fileData = await ReadFileDataAsync(file).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is NotSupportedException || ex is System.Security.SecurityException)
                {
                    throw CapsaraException.BuildFailed($"Cannot read file \"{file.Path}\".", "FILE_READ_FAILED", ex);
                }

                var originalSize = fileData.Length;
                if (originalSize == 0)
                {
                    throw CapsaraException.Refusal(
                        $"File \"{file.Filename}\" is empty", CapsaraException.ValidationErrorCode, "EMPTY_FILE");
                }

                // Compress if needed (>= 150 bytes - gzip header breakeven point)
                bool compressed = false;
                string? compressionAlgorithm = null;
                if (file.Compress != false && CompressionProvider.ShouldCompress(originalSize))
                {
                    var compressionResult = CompressionProvider.CompressIfBeneficial(fileData);
                    fileData = compressionResult.CompressedData;
                    compressed = compressionResult.WasCompressed;
                    compressionAlgorithm = compressionResult.CompressionAlgorithm;
                }

                var contentIV = IvSource();
                var contentResult = aesProvider.Encrypt(fileData, masterKey, contentIV);

                // SHA-256 of the encrypted blob exactly as uploaded: the ciphertext, without the tag
                var hash = HashProvider.ComputeHash(contentResult.Ciphertext);

                var filenameIV = IvSource();
                var filenameBytes = Encoding.UTF8.GetBytes(file.Filename);
                var filenameResult = aesProvider.Encrypt(filenameBytes, masterKey, filenameIV);

                var encryptedFilenameStr = Base64Url.Encode(filenameResult.Ciphertext);
                if (encryptedFilenameStr.Length > ServerLimits.MaxEncryptedFilename)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted filename for \"{file.Filename.Substring(0, Math.Min(30, file.Filename.Length))}...\" ({encryptedFilenameStr.Length} chars) exceeds server limit of {ServerLimits.MaxEncryptedFilename} chars. Use a shorter filename.", CapsaraException.ValidationErrorCode, "FILENAME_TOO_LONG");
                }

                // INVALID_FILE_EXPIRATION means what it means on the server: a file expiry in the past
                // or later than the capsa's (a format error cannot happen with typed dates)
                if (file.ExpiresAt != null && RoundToMinute(file.ExpiresAt.Value) <= now)
                {
                    throw CapsaraException.Refusal(
                        $"Expiration for \"{file.Filename}\" ({ToUtcIso(RoundToMinute(file.ExpiresAt.Value))}) is in the past. Set an expiration after the current time.", CapsaraException.InvalidFileExpirationCode);
                }

                if (file.ExpiresAt != null && RoundToMinute(file.ExpiresAt.Value) > latest)
                {
                    throw CapsaraException.Refusal(
                        $"Expiration for \"{file.Filename}\" ({ToUtcIso(RoundToMinute(file.ExpiresAt.Value))}) is more than {maxExpirationDays} days in the future. The latest allowed expiration is {maxExpirationDays} days from now.", CapsaraException.InvalidFileExpirationCode, "FILE_EXPIRATION_TOO_FAR");
                }

                if (file.ExpiresAt != null && RoundToMinute(file.ExpiresAt.Value) > _expiresAt!.Value)
                {
                    throw CapsaraException.Refusal(
                        $"Expiration for \"{file.Filename}\" ({ToUtcIso(RoundToMinute(file.ExpiresAt.Value))}) is after the capsa expires ({ToUtcIso(_expiresAt.Value)}). A file cannot outlive the capsa that carries it.", CapsaraException.InvalidFileExpirationCode);
                }

                var fileMetadata = new EncryptedFile
                {
                    FileId = $"file_{IdGenerator.Generate(16)}.enc",
                    EncryptedFilename = encryptedFilenameStr,
                    FilenameIV = Base64Url.Encode(filenameIV),
                    FilenameAuthTag = Base64Url.Encode(filenameResult.AuthTagBytes),
                    IV = Base64Url.Encode(contentIV),
                    AuthTag = Base64Url.Encode(contentResult.AuthTagBytes),
                    Mimetype = mimetypes[fileIndex],
                    Size = contentResult.Ciphertext.Length,
                    Hash = hash,
                    HashAlgorithm = "SHA-256",
                    Compressed = compressed ? true : null,
                    CompressionAlgorithm = compressionAlgorithm,
                    OriginalSize = compressed ? originalSize : null,
                    ExpiresAt = file.ExpiresAt == null ? null : ToUtcIso(RoundToMinute(file.ExpiresAt.Value)),
                    Transform = string.IsNullOrEmpty(file.Transform) ? null : file.Transform
                };

                encryptedFiles.Add(new EncryptedFileData
                {
                    Metadata = fileMetadata,
                    Data = contentResult.Ciphertext
                });

                totalSize += contentResult.Ciphertext.Length;
            }

            if (totalSize > _limits.MaxTotalSize)
            {
                throw CapsaraException.Refusal(
                    $"Total capsa size {totalSize} bytes exceeds maximum of {_limits.MaxTotalSize / 1024 / 1024}MB", "ENVELOPE_TOO_LARGE");
            }

            var capsa = new CapsaUploadData
            {
                PackageId = packageId,
                Version = Suite.CapsaVersion,
                Suite = Suite.Id,
                KeyCommitment = KeyWrap.KeyCommitment(masterKey, packageId),
                Keychain = new CapsaKeychain(),
                AccessControl = new CapsaAccessControl
                {
                    ExpiresAt = _expiresAt == null ? null : ToUtcIso(_expiresAt.Value)
                },
                Files = encryptedFiles.Select(f => f.Metadata).ToArray()
            };

            // An empty text value is omitted, never encrypted: the capsa has none of the field's
            // three members, and an empty ciphertext could not be told from an absent field
            if (!string.IsNullOrEmpty(_subject))
            {
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(_subject), masterKey, iv);
                capsa.EncryptedSubject = Base64Url.Encode(result.Ciphertext);
                capsa.SubjectIV = Base64Url.Encode(iv);
                capsa.SubjectAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedSubject.Length > ServerLimits.MaxEncryptedSubject)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted subject ({capsa.EncryptedSubject.Length} chars) exceeds server limit of {ServerLimits.MaxEncryptedSubject} chars. Reduce subject length.", CapsaraException.ValidationErrorCode, "SUBJECT_TOO_LARGE");
                }
            }

            if (!string.IsNullOrEmpty(_body))
            {
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(_body), masterKey, iv);
                capsa.EncryptedBody = Base64Url.Encode(result.Ciphertext);
                capsa.BodyIV = Base64Url.Encode(iv);
                capsa.BodyAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedBody.Length > ServerLimits.MaxEncryptedBody)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted body ({capsa.EncryptedBody.Length} chars) exceeds server limit of {ServerLimits.MaxEncryptedBody} chars. Reduce body length.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
                }
            }

            if (_structured.Count > 0)
            {
                // Values can change after they were added: the same walk as at the call runs first, so a value
                // that now holds itself is refused as not serializable and one now too deep for its depth
                if (StructuredDepth(_structured) > StrictJson.MaxDepth)
                {
                    throw StructuredTooDeep();
                }

                string json;
                try
                {
                    json = JsonSerializer.Serialize(_structured, CallerObjectJson);
                }
                catch (Exception ex) when (ex is JsonException || ex is NotSupportedException || ex is InvalidOperationException || ex is ArgumentException)
                {
                    // Reachable only when a value changed after it was added; the error carries no serializer text
                    throw CapsaraException.ValidationError(StructuredNotSerializableMessage);
                }
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(json), masterKey, iv);
                capsa.EncryptedStructured = Base64Url.Encode(result.Ciphertext);
                capsa.StructuredIV = Base64Url.Encode(iv);
                capsa.StructuredAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedStructured.Length > ServerLimits.MaxEncryptedStructured)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted structured data ({capsa.EncryptedStructured.Length} chars) exceeds server limit of {ServerLimits.MaxEncryptedStructured} chars. Reduce structured data size.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
                }
            }

            if (!string.IsNullOrEmpty(_metadata.Label) ||
                _metadata.Tags?.Length > 0 ||
                !string.IsNullOrEmpty(_metadata.Notes) ||
                _metadata.RelatedPackages?.Length > 0)
            {
                if (_metadata.Label != null && _metadata.Label.Length > ServerLimits.MaxMetadataLabel)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata label ({_metadata.Label.Length} chars) exceeds server limit of {ServerLimits.MaxMetadataLabel} chars.", CapsaraException.ValidationErrorCode, "METADATA_LABEL_TOO_LONG");
                }
                if (_metadata.Tags != null && _metadata.Tags.Length > ServerLimits.MaxMetadataTags)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata tags count ({_metadata.Tags.Length}) exceeds server limit of {ServerLimits.MaxMetadataTags}.", CapsaraException.ValidationErrorCode, "TOO_MANY_TAGS");
                }
                if (_metadata.Tags != null)
                {
                    foreach (var tag in _metadata.Tags)
                    {
                        if (tag.Length > ServerLimits.MaxTagLength)
                        {
                            throw CapsaraException.Refusal(
                                $"Metadata tag \"{tag.Substring(0, Math.Min(20, tag.Length))}...\" ({tag.Length} chars) exceeds server limit of {ServerLimits.MaxTagLength} chars.", CapsaraException.ValidationErrorCode, "TAG_TOO_LONG");
                        }
                    }
                }
                if (_metadata.Notes != null && _metadata.Notes.Length > ServerLimits.MaxMetadataNotes)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata notes ({_metadata.Notes.Length} chars) exceeds server limit of {ServerLimits.MaxMetadataNotes} chars.", CapsaraException.ValidationErrorCode, "METADATA_NOTES_TOO_LONG");
                }
                if (_metadata.RelatedPackages != null && _metadata.RelatedPackages.Length > ServerLimits.MaxRelatedPackages)
                {
                    throw CapsaraException.Refusal(
                        $"Related packages count ({_metadata.RelatedPackages.Length}) exceeds server limit of {ServerLimits.MaxRelatedPackages}.", CapsaraException.ValidationErrorCode, "TOO_MANY_RELATED_PACKAGES");
                }
                if (_metadata.RelatedPackages != null)
                {
                    foreach (var related in _metadata.RelatedPackages)
                    {
                        if (related.Length > ServerLimits.MaxRelatedPackageLength)
                        {
                            throw CapsaraException.Refusal(
                                $"Related package reference \"{related.Substring(0, Math.Min(20, related.Length))}...\" ({related.Length} chars) exceeds server limit of {ServerLimits.MaxRelatedPackageLength} chars.", CapsaraException.ValidationErrorCode, "RELATED_PACKAGE_TOO_LONG");
                        }
                        // A related package is signed, so it must be a capsa ID
                        if (!Suite.Matches(Suite.CapsaIdPattern, related))
                        {
                            throw CapsaraException.ValidationError(
                                $"Related package reference \"{related.Substring(0, Math.Min(28, related.Length))}\" is not a capsa ID.");
                        }
                    }
                }
                capsa.Metadata = CopyMetadata(_metadata);
            }

            // One keychain entry per planned party. Each entry with a key gets its own
            // encapsulation, with a fresh ephemeral key, and a wrap key bound to this capsa, the
            // party and its bundle. Every entry gets its own random salt, with or without a key.
            var keychainEntries = new List<KeychainEntry>();
            foreach (var entry in plan)
            {
                var keyIV = IvSource();
                var encryptedKey = string.Empty;
                var kemCiphertext = string.Empty;
                if (entry.HasKey)
                {
                    KeyWrap.Encapsulate(entry.Keys!, out var kemCiphertextBytes, out var sharedSecret);
                    byte[]? wrapKey = null;
                    try
                    {
                        var binding = KeyWrap.Binding(packageId, entry.Party, entry.Fingerprint);
                        wrapKey = KeyWrap.DeriveWrapKey(sharedSecret, binding);
                        encryptedKey = Base64Url.Encode(KeyWrap.Wrap(wrapKey, keyIV, binding, masterKey));
                        kemCiphertext = Base64Url.Encode(kemCiphertextBytes);
                    }
                    finally
                    {
                        SecureMemory.Clear(sharedSecret);
                        SecureMemory.Clear(wrapKey);
                    }
                }
                keychainEntries.Add(new KeychainEntry
                {
                    Party = entry.Party,
                    EncryptedKey = encryptedKey,
                    KemCiphertext = kemCiphertext,
                    IV = Base64Url.Encode(keyIV),
                    Salt = Base64Url.Encode(SecureMemory.GenerateRandomBytes(Suite.SaltLength)),
                    Fingerprint = entry.Fingerprint,
                    Permissions = entry.Permissions,
                    ActingFor = entry.ActingFor
                });
            }
            capsa.Keychain.Keys = keychainEntries.ToArray();

            // After encryption and before signing: sizes in range, with a checked sum
            long checkedTotal = 0;
            foreach (var file in capsa.Files)
            {
                var inRange = file.Size >= 1 && file.Size <= Suite.MaxSize
                    && (file.OriginalSize == null || (file.OriginalSize.Value >= 1 && file.OriginalSize.Value <= Suite.MaxSize));
                if (inRange) checkedTotal += file.Size;
                if (!inRange || checkedTotal > Suite.MaxSize)
                {
                    throw CapsaraException.ValidationError(ValidationMessages.Size);
                }
            }

            // The signed string is built from the capsa exactly as it will be uploaded
            using (var unsigned = JsonDocument.Parse(MultipartBuilder.SerializeCapsa(capsa)))
            {
                // Then: every IV in the capsa is distinct, checked over the complete set before
                // signing. The server performs the same check and will reject duplicates.
                var ivs = CapsaDigests.AllIvs(unsigned.RootElement);
                if (CapsaShape.HasDuplicate(ivs))
                {
                    throw CapsaraException.Refusal(
                        "Duplicate IV detected across capsa fields. This indicates a CSPRNG failure. Do not send this capsa.", "DUPLICATE_IV");
                }

                var entryDigests = new List<string>();
                foreach (var entry in unsigned.RootElement.GetProperty("keychain").GetProperty("keys").EnumerateArray())
                {
                    entryDigests.Add(CapsaDigests.EntryDigest(packageId, _creatorId, entry));
                }
                var canonicalString = CapsaDigests.CanonicalString(
                    unsigned.RootElement, packageId, _creatorId, creatorKeys.Fingerprint, entryDigests);

                DualSignature.Sign(creatorKeys, SuiteBytes.Utf8(canonicalString), out var mlDsaSignature, out var ecdsaSignature);
                capsa.Signatures = new[]
                {
                    new CapsaSignature { Algorithm = Suite.MlDsaAlgorithm, Signature = Base64Url.Encode(mlDsaSignature) },
                    new CapsaSignature { Algorithm = Suite.EcdsaAlgorithm, Signature = Base64Url.Encode(ecdsaSignature) }
                };
            }

            var capsaJsonBytes = Encoding.UTF8.GetByteCount(MultipartBuilder.SerializeCapsa(capsa));
            if (capsaJsonBytes > ServerLimits.MaxJsonField)
            {
                throw CapsaraException.Refusal(
                    $"Capsa metadata ({capsaJsonBytes} bytes) exceeds the server limit of {ServerLimits.MaxJsonField} bytes per JSON field. Reduce the body, structured data or metadata.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
            }

            return new BuiltCapsa
            {
                Capsa = capsa,
                Files = encryptedFiles.ToArray(),
                RecipientKeyFingerprints = keychainEntries
                    .Select(entry => new RecipientKeyFingerprint { Party = entry.Party, Fingerprint = entry.Fingerprint })
                    .ToArray()
            };
        }


        private async Task<byte[]> ReadFileDataAsync(FileInput file)
        {
            if (file.Data != null)
            {
                return file.Data;
            }

            if (!string.IsNullOrEmpty(file.Path))
            {
#if NET6_0_OR_GREATER
                return await File.ReadAllBytesAsync(file.Path).ConfigureAwait(false);
#else
                return await Task.FromResult(File.ReadAllBytes(file.Path)).ConfigureAwait(false);
#endif
            }

            if (_streamed.TryGetValue(file, out var read))
            {
                return read;
            }

            throw CapsaraException.BuildFailed(FileSourceMissingMessage, "FILE_SOURCE_MISSING");
        }

        /// <summary>
        /// Reads each stream input to its end, once: a later build uses the same bytes. A stream longer than
        /// the file size limit is abandoned as soon as it passes it; the size reported is the first byte over it.
        /// </summary>
        private async Task ReadStreamsAsync()
        {
            foreach (var file in _files)
            {
                if (file.Data != null || !string.IsNullOrEmpty(file.Path) || file.Stream == null || _streamed.ContainsKey(file))
                {
                    continue;
                }

                var limit = _limits.MaxFileSize;
                using var received = new MemoryStream();
                var buffer = new byte[81920];
                CapsaraException? overLimit = null;
                try
                {
                    int read;
                    while ((read = await file.Stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0)
                    {
                        if (received.Length + read > limit)
                        {
                            overLimit = CapsaraException.Refusal(
                                $"File \"{file.Filename}\" exceeds maximum size of {limit / 1024 / 1024}MB ({limit + 1} bytes)", "FILE_TOO_LARGE");
                            throw overLimit;
                        }
                        received.Write(buffer, 0, read);
                    }
                }
                catch (Exception ex) when (!ReferenceEquals(ex, overLimit))
                {
                    // Whatever the caller's stream fails with, an SDK exception included, the file could not be read
                    throw CapsaraException.BuildFailed($"Cannot read the stream for \"{file.Filename}\".", "FILE_READ_FAILED", ex);
                }
                _streamed[file] = received.ToArray();
            }
        }

        /// <summary>The message of any use of a builder after it was released.</summary>
        internal const string BuilderReleasedMessage = "This builder was released and cannot be used: create a new one.";

        /// <summary>Throws BUILDER_RELEASED when this builder was released.</summary>
        internal void ThrowIfReleased()
        {
            if (_disposed)
                throw new CapsaraException(BuilderReleasedMessage, "BUILDER_RELEASED", 0);
        }

        /// <summary>
        /// Release what this builder holds: its copy of the creator's private key bundle, overwritten with zeros,
        /// and the recipients, files, content, metadata and expiration it was given. Every later add, set or build
        /// is refused with BUILDER_RELEASED. Safe to call twice.
        /// </summary>
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _creatorKeys?.Dispose();
            _recipients.Clear();
            _files.Clear();
            foreach (var bytes in _streamed.Values)
            {
                Array.Clear(bytes, 0, bytes.Length);
            }

            _streamed.Clear();
            _structured.Clear();
            _metadata = new CapsaMetadata();
            _subject = null;
            _body = null;
            _expiresAt = null;
            _withoutCreatorAccess = false;
        }
    }
}
