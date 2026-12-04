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
        /// <summary>Maximum keychain entries (creator + recipients + delegates).</summary>
        public const int MaxKeychainKeys = 100;
        /// <summary>Maximum encrypted subject length in characters (base64url).</summary>
        public const int MaxEncryptedSubject = 65_536;
        /// <summary>Maximum encrypted body length in characters (base64url).</summary>
        public const int MaxEncryptedBody = 1_048_576;
        /// <summary>Maximum encrypted structured data length in characters (base64url).</summary>
        public const int MaxEncryptedStructured = 1_048_576;
        /// <summary>Maximum metadata label length in characters.</summary>
        public const int MaxMetadataLabel = 512;
        /// <summary>Maximum number of metadata tags.</summary>
        public const int MaxMetadataTags = 100;
        /// <summary>Maximum length of each metadata tag in characters.</summary>
        public const int MaxTagLength = 100;
        /// <summary>Maximum metadata notes length in characters.</summary>
        public const int MaxMetadataNotes = 10_240;
        /// <summary>Maximum number of related packages.</summary>
        public const int MaxRelatedPackages = 50;
        /// <summary>Maximum party ID length in characters.</summary>
        public const int MaxPartyIdLength = 100;
        /// <summary>Maximum length of each related package reference in characters.</summary>
        public const int MaxRelatedPackageLength = 28;
        /// <summary>Maximum MIME type length in characters.</summary>
        public const int MaxMimetypeLength = 255;
        /// <summary>Maximum transform reference length in characters.</summary>
        public const int MaxTransformLength = 2_048;
        /// <summary>The server's rule for a file transform reference: @partyId/id; otherwise an http(s) URL.</summary>
        private static readonly System.Text.RegularExpressions.Regex TransformReference =
            new("^@[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
        /// <summary>Maximum encrypted filename length in characters (base64url).</summary>
        public const int MaxEncryptedFilename = 2_048;
        /// <summary>Maximum UTF-8 size in bytes of a capsa's JSON part in the upload request.</summary>
        public const int MaxCapsaJsonBytes = 1_048_576;

        /// <summary>Code reported when the recipient has no registered public key bundle.</summary>
        public const string RecipientKeyNotFoundCode = "RECIPIENT_KEY_NOT_FOUND";

        private const string NoRecipientMessage =
            "Capsa has no recipient. Call AddRecipient() with the party this capsa is sent to.";

        private readonly string _creatorId;

        /// <summary>The creator's private key bundle as text, loaded when the capsa is built; null when a loaded bundle was given.</summary>
        private readonly string? _creatorPrivateKeyText;

        /// <summary>The creator's private key bundle, already validated; this builder's own copy.</summary>
        private readonly LoadedPrivateKeyBundle? _creatorKeys;
        private readonly SystemLimits _limits;
        private readonly List<RecipientConfig> _recipients = new();
        private bool _withoutCreatorAccess;
        private readonly List<FileInput> _files = new();

        /// <summary>Stream position at AddFile.</summary>
        private readonly Dictionary<FileInput, long> _streamStarts = new();
        private DateTimeOffset? _expiresAt;
        private bool _disposed;

        /// <summary>Plaintext subject (encrypted before sending).</summary>
        public string? Subject { get; set; }
        /// <summary>Plaintext body (encrypted before sending).</summary>
        public string? Body { get; set; }
        /// <summary>Structured data fields (encrypted before sending).</summary>
        public Dictionary<string, object> Structured { get; } = new();

        /// <summary>
        /// Unencrypted metadata (visible to server for routing/display)
        /// </summary>
        public CapsaMetadata Metadata { get; } = new();

        /// <summary>Expiration date/time (rounded to minute granularity).</summary>
        public DateTimeOffset? ExpiresAt
        {
            get => _expiresAt;
            set
            {
                if (value == null)
                {
                    _expiresAt = null;
                    return;
                }
                _expiresAt = RoundToMinute(value.Value);
            }
        }

        private static DateTimeOffset RoundToMinute(DateTimeOffset dt) =>
            new DateTimeOffset(dt.Year, dt.Month, dt.Day, dt.Hour, dt.Minute, 0, dt.Offset);

        private const int FallbackMaxExpirationDays = 3650;

        /// <summary>Refusal for structured data that is not a JSON object; the same text in every sender SDK.</summary>
        public const string StructuredNotObjectMessage =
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
        public CapsaBuilder(string creatorId, string creatorPrivateKey, SystemLimits? limits = null)
        {
            _creatorId = creatorId ?? throw new ArgumentNullException(nameof(creatorId));
            _creatorPrivateKeyText = creatorPrivateKey ?? throw new ArgumentNullException(nameof(creatorPrivateKey));
            if (creatorId.Length > MaxPartyIdLength)
            {
                throw CapsaraException.ValidationError(
                    $"Party ID ({creatorId.Length} chars) exceeds server limit of {MaxPartyIdLength} chars.");
            }
            _limits = limits ?? SystemLimits.Default;
        }

        /// <summary>Create a builder that signs with a private key bundle already loaded and validated.</summary>
        internal CapsaBuilder(string creatorId, LoadedPrivateKeyBundle creatorKeys, SystemLimits? limits = null)
        {
            _creatorId = creatorId ?? throw new ArgumentNullException(nameof(creatorId));
            if (creatorKeys == null) throw new ArgumentNullException(nameof(creatorKeys));
            if (creatorId.Length > MaxPartyIdLength)
            {
                throw CapsaraException.ValidationError(
                    $"Party ID ({creatorId.Length} chars) exceeds server limit of {MaxPartyIdLength} chars.");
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
        /// Set the capsa's recipient (its principal).
        /// </summary>
        /// <remarks>
        /// A capsa goes to exactly one recipient. The recipient's registered delegates
        /// are added automatically at send time, each acting for this recipient, so
        /// several parties can still access the capsa through their own keys. To send
        /// to several recipients, use one builder per recipient and send them together
        /// in one batch with SendCapsasAsync().
        /// The recipient may be the creator itself (a self-send); the creator's own
        /// delegates are then added, acting for the creator.
        /// </remarks>
        /// <param name="partyId">Party ID</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR for an empty or too long party ID, or when a recipient has already been added.</exception>
        public CapsaBuilder AddRecipient(string partyId)
        {
            if (string.IsNullOrEmpty(partyId))
            {
                throw CapsaraException.ValidationError("Party ID cannot be empty.");
            }
            if (partyId.Length > MaxPartyIdLength)
            {
                throw CapsaraException.ValidationError(
                    $"Party ID ({partyId.Length} chars) exceeds server limit of {MaxPartyIdLength} chars.");
            }

            if (_recipients.Count > 0)
            {
                throw CapsaraException.ValidationError(
                    $"Capsa already has a recipient (\"{_recipients[0].PartyId}\"). A capsa goes to exactly one recipient; " +
                    "that recipient's delegates are added automatically. To send to several recipients, " +
                    "create one builder per recipient and send them together in one batch.");
            }
            _recipients.Add(new RecipientConfig(partyId, "read"));
            return this;
        }

        /// <summary>
        /// Add a file to the capsa
        /// </summary>
        /// <param name="input">File input</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR for a file name that contains "/", "\" or control characters, is empty or only spaces, or is "." or ".."; too many files; a file too large; no content source; or an unreadable path.</exception>
        public CapsaBuilder AddFile(FileInput input)
        {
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
                throw CapsaraException.ValidationError(
                    $"Cannot add file: capsa already has {_files.Count} files (max: {_limits.MaxFilesPerCapsa})");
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
                    throw CapsaraException.ValidationError($"Cannot read file \"{input.Path}\": {ex.Message}", null, ex);
                }
            }
            else if (input.Stream != null)
            {
                if (!input.Stream.CanSeek)
                {
                    throw CapsaraException.ValidationError("File stream must be seekable so a rebuild reads the same bytes");
                }

                fileSize = input.Stream.Length - input.Stream.Position;
                _streamStarts[input] = input.Stream.Position;
            }
            else
            {
                throw CapsaraException.ValidationError("File input must have Data, Path, or Stream");
            }

            if (fileSize > _limits.MaxFileSize)
            {
                throw CapsaraException.ValidationError(
                    $"File \"{input.Filename}\" exceeds maximum size of {_limits.MaxFileSize / 1024 / 1024}MB ({fileSize} bytes)");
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
            return AddFile(FileInput.FromData(data, filename, mimetype));
        }

        /// <summary>
        /// Add a file from a stream
        /// </summary>
        /// <param name="stream">File content as stream (must support Length property)</param>
        /// <param name="filename">Filename</param>
        /// <param name="mimetype">Optional MIME type (auto-detected if not specified)</param>
        public CapsaBuilder AddFile(Stream stream, string filename, string? mimetype = null)
        {
            return AddFile(FileInput.FromStream(stream, filename, mimetype));
        }

        /// <summary>
        /// Add multiple files from file paths
        /// </summary>
        /// <param name="paths">File paths on disk</param>
        public CapsaBuilder AddFiles(params string[] paths)
        {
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
        /// <param name="encoding">Optional encoding (defaults to UTF-8)</param>
        public CapsaBuilder AddTextFile(string filename, string content, Encoding? encoding = null)
        {
            var bytes = (encoding ?? Encoding.UTF8).GetBytes(content);
            return AddFile(FileInput.FromData(bytes, filename, "text/plain"));
        }

        /// <summary>
        /// Add a JSON file from an object
        /// </summary>
        /// <param name="filename">Filename (e.g., "data.json")</param>
        /// <param name="data">Object to serialize as JSON</param>
        /// <param name="options">Optional JSON serializer options</param>
        public CapsaBuilder AddJsonFile(string filename, object data, JsonSerializerOptions? options = null)
        {
            var json = JsonSerializer.Serialize(data, options);
            var bytes = Encoding.UTF8.GetBytes(json);
            return AddFile(FileInput.FromData(bytes, filename, "application/json"));
        }

        /// <summary>
        /// Set a structured data field
        /// </summary>
        /// <param name="key">Field key</param>
        /// <param name="value">Field value</param>
        public CapsaBuilder WithStructured(string key, object value)
        {
            RequireWellFormed(key, "Structured data member name");
            RequireWellFormedValue(value);
            Structured[key] = value;
            return this;
        }

        /// <summary>Why a file input's optional fields would be refused by the server, or null.</summary>
        private static string? FileFieldProblem(FileInput input)
        {
            if (input.Mimetype != null && input.Mimetype.Length > MaxMimetypeLength)
            {
                return $"MIME type ({input.Mimetype.Length} chars) exceeds server limit of {MaxMimetypeLength} chars.";
            }
            if (!string.IsNullOrEmpty(input.Transform))
            {
                if (input.Transform!.Length > MaxTransformLength)
                {
                    return $"Transform ({input.Transform.Length} chars) exceeds server limit of {MaxTransformLength} chars.";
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
            // Structured data is a JSON object on the wire and every receiver refuses anything
            // else; an array, string, number or null here is refused rather than dropped
            var json = JsonSerializer.Serialize(data);
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw CapsaraException.ValidationError(StructuredNotObjectMessage);
            }
            foreach (var property in document.RootElement.EnumerateObject())
            {
                RequireWellFormed(property.Name, "Structured data member name");
                RequireWellFormedValue(property.Value);
                Structured[property.Name] = ConvertJsonElement(property.Value);
            }
            return this;
        }

        /// <summary>
        /// Set all structured data from a dictionary
        /// </summary>
        /// <param name="data">Dictionary of structured data</param>
        public CapsaBuilder WithStructured(IDictionary<string, object> data)
        {
            foreach (var kvp in data)
            {
                RequireWellFormed(kvp.Key, "Structured data member name");
                RequireWellFormedValue(kvp.Value);
                Structured[kvp.Key] = kvp.Value;
            }
            return this;
        }

        /// <summary>
        /// Set the subject
        /// </summary>
        /// <param name="subject">Subject text</param>
        public CapsaBuilder WithSubject(string subject)
        {
            RequireWellFormed(subject, "Subject");
            Subject = subject;
            return this;
        }

        /// <summary>
        /// Set the body
        /// </summary>
        /// <param name="body">Body text</param>
        public CapsaBuilder WithBody(string body)
        {
            RequireWellFormed(body, "Body");
            Body = body;
            return this;
        }

        /// <summary>
        /// Set the expiration
        /// </summary>
        /// <param name="expiresAt">Expiration date/time</param>
        public CapsaBuilder WithExpiration(DateTimeOffset expiresAt)
        {
            ExpiresAt = expiresAt;
            return this;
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

        internal string[] GetRecipientIds() => _recipients.Select(r => r.PartyId).ToArray();

        internal int GetFileCount() => _files.Count;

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
        public async Task<BuiltCapsa> BuildAsync(PartyKey[] partyKeys)
        {
            ThrowIfDisposed();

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
        /// The keychain entries this capsa will have: the creator, the recipient and each delegate
        /// that acts for the recipient, in the order of the key service's records. Every capsa has
        /// an entry for its creator: where the records hold none for the creator, that entry comes
        /// first, before the entries built from the records.
        /// </summary>
        private List<PlannedEntry> PlanKeychain(PartyKey[] partyKeys, RecipientConfig principal)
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
            foreach (var partyKey in partyKeys)
            {
                if (partyKey == null) continue;
                // Without creator access the service's record for the creator is not used at all
                if (_withoutCreatorAccess && partyKey.Id == _creatorId && partyKey.Id != principal.PartyId) continue;
                var isCreator = partyKey.Id == _creatorId;
                var isPrincipal = partyKey.Id == principal.PartyId;
                // A delegate is included only when it acts for this capsa's recipient, and then
                // only on that recipient's behalf
                var actsForPrincipal = !isPrincipal && partyKey.IsDelegate != null && partyKey.IsDelegate.Contains(principal.PartyId);
                if (actsForPrincipal)
                {
                    // A delegate acts for the recipient and for nobody else, however the record lists it
                    plan.Add(new PlannedEntry(partyKey.Id, partyKey, new[] { "delegate" }, new[] { principal.PartyId }, hasKey: true));
                }
                else if (isCreator)
                {
                    // The creator always gets a key, with no permissions, also when it is the
                    // recipient: the recipient's permissions are never copied onto its entry
                    plan.Add(new PlannedEntry(partyKey.Id, partyKey, Array.Empty<string>(), null, hasKey: true));
                }
                else if (isPrincipal)
                {
                    // A recipient with no permissions is a delegated recipient: its entry has no key
                    var permissions = principal.Permissions ?? Array.Empty<string>();
                    plan.Add(new PlannedEntry(partyKey.Id, partyKey, permissions, principal.ActingFor, hasKey: permissions.Length > 0));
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
            return Suite.Matches(Suite.MimetypePattern, result) && result.Length <= MaxMimetypeLength ? result : null;
        }

        /// <summary>How many arrays and objects are open at once at the deepest point of a value (none for a scalar). Stops counting just past the limit.</summary>
        private static int StructuredDepth(object? value, int open = 0)
        {
            if (open > StrictJson.MaxDepth) return open;
            var deepest = open;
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
                    foreach (System.Collections.DictionaryEntry entry in dictionary) deepest = Math.Max(deepest, StructuredDepth(entry.Value, open + 1));
                    break;
                case System.Collections.IEnumerable items:
                    deepest = open + 1;
                    foreach (var item in items) deepest = Math.Max(deepest, StructuredDepth(item, open + 1));
                    break;
            }
            return deepest;
        }

        /// <summary>Refuses text with an unpaired surrogate: it has no UTF-8 form and is never replaced.</summary>
        private static void RequireWellFormed(string? text, string what)
        {
            if (text != null && !StrictJson.IsWellFormedUnicode(text))
            {
                throw CapsaraException.ValidationError(what + " must be well-formed Unicode text (no unpaired surrogate).");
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
                    RequireWellFormed(text, "Structured data");
                    return;
                case JsonElement element:
                    switch (element.ValueKind)
                    {
                        case JsonValueKind.String:
                            RequireWellFormed(element.GetString(), "Structured data");
                            break;
                        case JsonValueKind.Array:
                            foreach (var item in element.EnumerateArray()) RequireWellFormedValue(item, depth + 1);
                            break;
                        case JsonValueKind.Object:
                            foreach (var member in element.EnumerateObject())
                            {
                                RequireWellFormed(member.Name, "Structured data member name");
                                RequireWellFormedValue(member.Value, depth + 1);
                            }
                            break;
                    }
                    return;
                case System.Collections.IDictionary dictionary:
                    foreach (System.Collections.DictionaryEntry entry in dictionary)
                    {
                        RequireWellFormed(entry.Key as string, "Structured data member name");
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
                    throw CapsaraException.BuildFailed($"Cannot read file \"{file.Filename}\": {ex.Message}", "FILE_READ_FAILED", ex);
                }
            }
            if (file.Stream != null)
            {
                return file.Stream.Length - (_streamStarts.TryGetValue(file, out var start) ? start : file.Stream.Position);
            }
            throw CapsaraException.BuildFailed("File input must have Data, Path, or Stream", "FILE_SOURCE_MISSING");
        }

        private async Task<BuiltCapsa> BuildWithAsync(byte[] masterKey, PartyKey[] partyKeys, Action<LoadedPrivateKeyBundle> ownsLoadedKey)
        {
            if (_recipients.Count == 0)
            {
                throw CapsaraException.BuildFailed(NoRecipientMessage, "NO_RECIPIENT");
            }
            var principal = _recipients[0];

            // Text with an unpaired surrogate has no UTF-8 form: it is refused, never replaced
            if (Subject != null && !StrictJson.IsWellFormedUnicode(Subject))
            {
                throw CapsaraException.ValidationError("Subject must be well-formed Unicode text (no unpaired surrogate).");
            }
            if (Body != null && !StrictJson.IsWellFormedUnicode(Body))
            {
                throw CapsaraException.ValidationError("Body must be well-formed Unicode text (no unpaired surrogate).");
            }

            foreach (var member in Structured)
            {
                RequireWellFormed(member.Key, "Structured data member name");
                RequireWellFormedValue(member.Value);
            }

            // Structured data is read back under the nesting limit of 64 open arrays and objects, the
            // root object included: a deeper value could never be opened, so it is not built
            if (StructuredDepth(Structured) > StrictJson.MaxDepth)
            {
                throw CapsaraException.Refusal(
                    $"Structured data is nested deeper than {StrictJson.MaxDepth} levels.", CapsaraException.ValidationErrorCode, "STRUCTURED_TOO_DEEP");
            }

            // No-content guard: server requires files OR a message (subject/body)
            var hasContent = _files.Count > 0 || !string.IsNullOrEmpty(Subject) || !string.IsNullOrEmpty(Body) || Structured.Count > 0;
            if (!hasContent)
            {
                throw CapsaraException.Refusal(
                    "This capsa has no content: it needs a file, a subject, a body or structured data.", CapsaraException.NoContentCode);
            }

            if (_expiresAt == null)
            {
                throw CapsaraException.BuildFailed(
                    "Expiration is required. Call WithExpiration() with the date this capsa should " +
                    "expire, based on how long the record needs to be retained.", "EXPIRATION_REQUIRED");
            }

            var now = Clock();
            var maxDays = _limits.MaxExpirationDays;
            var maxExpirationDaysValue = maxDays.HasValue && maxDays.Value > 0 && !double.IsInfinity(maxDays.Value)
                ? maxDays.Value
                : FallbackMaxExpirationDays;
            var maxExpirationDays = FormatNumber(maxExpirationDaysValue);
            var windowMs = maxExpirationDaysValue * 86_400_000d;
            var nowUtc = now.ToUniversalTime();
            var latest = windowMs < (DateTimeOffset.MaxValue - nowUtc).TotalMilliseconds - 1
                ? nowUtc.AddMilliseconds(windowMs)
                : DateTimeOffset.MaxValue;

            if (_expiresAt.Value <= now)
            {
                throw CapsaraException.BuildFailed(
                    $"Expiration {ToUtcIso(_expiresAt.Value)} is in the past. Set an expiration after the current time.", "EXPIRATION_IN_PAST");
            }

            if (_expiresAt.Value > latest)
            {
                throw CapsaraException.BuildFailed(
                    $"Expiration {ToUtcIso(_expiresAt.Value)} is more than {maxExpirationDays} days in the future. The latest allowed expiration is {maxExpirationDays} days from now.", "EXPIRATION_TOO_FAR");
            }

            partyKeys ??= Array.Empty<PartyKey>();
            // A creator sending to itself needs no record: its entry is built from its own keys
            if (principal.PartyId != _creatorId && !partyKeys.Any(k => k != null && k.Id == principal.PartyId && k.PublicKeyBundle != null))
            {
                throw new CapsaraException(
                    $"Recipient \"{principal.PartyId}\" has no registered public key bundle, so this capsa cannot be encrypted for it.",
                    RecipientKeyNotFoundCode,
                    0);
            }

            var plan = PlanKeychain(partyKeys, principal);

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

            // No value twice in an entry's permissions or actingFor, before anything is encrypted
            foreach (var entry in plan)
            {
                if (CapsaShape.HasDuplicate(entry.Permissions) || (entry.ActingFor != null && CapsaShape.HasDuplicate(entry.ActingFor)))
                {
                    throw CapsaraException.ValidationError(ValidationMessages.DuplicateValue);
                }
            }

            // The permissions stated for the recipient have the content of its role: read, or none for a
            // delegated recipient; or delegate when the recipient acts for another party
            // (On a self-send the recipient's row is read, and a valid stated set is then ignored:
            // the creator's own entry carries none.)
            if (!PermissionsFitRole(principal, principal.PartyId == _creatorId))
            {
                throw CapsaraException.Refusal("Keychain permissions do not match the role of the entry.", CapsaraException.InvalidPermissionsCode);
            }

            // The creator is the recipient, so there is no entry to leave out
            if (_withoutCreatorAccess && principal.PartyId == _creatorId)
            {
                throw CapsaraException.Refusal(
                    "WithoutCreatorAccess cannot be used when the creator is the recipient.",
                    CapsaraException.ValidationErrorCode,
                    "CREATOR_IS_RECIPIENT");
            }

            if (plan.Count > MaxKeychainKeys)
            {
                throw CapsaraException.BuildFailed(
                    $"Keychain has {plan.Count} entries (creator, recipient and delegates), exceeding the server limit of {MaxKeychainKeys}.", "TOO_MANY_KEYCHAIN_ENTRIES");
            }

            // Each file in the order given: empty content, then the media type. (A file name that
            // cannot be sent, an empty one included, was refused when the file was added.)
            var mimetypes = new List<string>();
            foreach (var file in _files)
            {
                if (FileSizeForBuild(file) == 0)
                {
                    throw CapsaraException.BuildFailed(
                        $"File \"{file.Filename}\" is empty. The server rejects empty files.", "EMPTY_FILE");
                }
                // An empty media type is unspecified. Only a file read from a path is looked up, by
                // the last segment of the path; any other input is application/octet-stream, as in every SDK
                var stated = !string.IsNullOrEmpty(file.Mimetype)
                    ? file.Mimetype!
                    : (!string.IsNullOrEmpty(file.Path) ? MimetypeLookup.Lookup(LastPathSegment(file.Path!)) : null) ?? "application/octet-stream";
                mimetypes.Add(NormalizeMimetype(stated) ?? throw CapsaraException.BuildFailed(
                    $"MIME type of \"{file.Filename}\" is not a valid media type (type/subtype, for example \"application/pdf\").", "INVALID_MIMETYPE"));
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
                    throw CapsaraException.BuildFailed($"Cannot read file \"{file.Filename}\": {ex.Message}", "FILE_READ_FAILED", ex);
                }

                var originalSize = fileData.Length;
                if (originalSize == 0)
                {
                    throw CapsaraException.BuildFailed(
                        $"File \"{file.Filename}\" is empty. The server rejects empty files.", "EMPTY_FILE");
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
                if (encryptedFilenameStr.Length > MaxEncryptedFilename)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted filename for \"{file.Filename.Substring(0, Math.Min(30, file.Filename.Length))}...\" ({encryptedFilenameStr.Length} chars) exceeds server limit of {MaxEncryptedFilename} chars. Use a shorter filename.", CapsaraException.ValidationErrorCode, "FILENAME_TOO_LONG");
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
                throw CapsaraException.BuildFailed(
                    $"Total capsa size {totalSize} bytes exceeds maximum of {_limits.MaxTotalSize / 1024 / 1024}MB", "TOTAL_SIZE_EXCEEDED");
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
            if (!string.IsNullOrEmpty(Subject))
            {
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(Subject), masterKey, iv);
                capsa.EncryptedSubject = Base64Url.Encode(result.Ciphertext);
                capsa.SubjectIV = Base64Url.Encode(iv);
                capsa.SubjectAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedSubject.Length > MaxEncryptedSubject)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted subject ({capsa.EncryptedSubject.Length} chars) exceeds server limit of {MaxEncryptedSubject} chars. Reduce subject length.", CapsaraException.ValidationErrorCode, "SUBJECT_TOO_LARGE");
                }
            }

            if (!string.IsNullOrEmpty(Body))
            {
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(Body), masterKey, iv);
                capsa.EncryptedBody = Base64Url.Encode(result.Ciphertext);
                capsa.BodyIV = Base64Url.Encode(iv);
                capsa.BodyAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedBody.Length > MaxEncryptedBody)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted body ({capsa.EncryptedBody.Length} chars) exceeds server limit of {MaxEncryptedBody} chars. Reduce body length.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
                }
            }

            if (Structured.Count > 0)
            {
                var json = JsonSerializer.Serialize(Structured);
                var iv = IvSource();
                var result = aesProvider.Encrypt(Encoding.UTF8.GetBytes(json), masterKey, iv);
                capsa.EncryptedStructured = Base64Url.Encode(result.Ciphertext);
                capsa.StructuredIV = Base64Url.Encode(iv);
                capsa.StructuredAuthTag = Base64Url.Encode(result.AuthTagBytes);

                if (capsa.EncryptedStructured.Length > MaxEncryptedStructured)
                {
                    throw CapsaraException.Refusal(
                        $"Encrypted structured data ({capsa.EncryptedStructured.Length} chars) exceeds server limit of {MaxEncryptedStructured} chars. Reduce structured data size.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
                }
            }

            if (!string.IsNullOrEmpty(Metadata.Label) ||
                Metadata.Tags?.Length > 0 ||
                !string.IsNullOrEmpty(Metadata.Notes) ||
                Metadata.RelatedPackages?.Length > 0)
            {
                if (Metadata.Label != null && Metadata.Label.Length > MaxMetadataLabel)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata label ({Metadata.Label.Length} chars) exceeds server limit of {MaxMetadataLabel} chars.", CapsaraException.ValidationErrorCode, "METADATA_LABEL_TOO_LONG");
                }
                if (Metadata.Tags != null && Metadata.Tags.Length > MaxMetadataTags)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata tags count ({Metadata.Tags.Length}) exceeds server limit of {MaxMetadataTags}.", CapsaraException.ValidationErrorCode, "TOO_MANY_TAGS");
                }
                if (Metadata.Tags != null)
                {
                    foreach (var tag in Metadata.Tags)
                    {
                        if (tag.Length > MaxTagLength)
                        {
                            throw CapsaraException.Refusal(
                                $"Metadata tag \"{tag.Substring(0, Math.Min(20, tag.Length))}...\" ({tag.Length} chars) exceeds server limit of {MaxTagLength} chars.", CapsaraException.ValidationErrorCode, "TAG_TOO_LONG");
                        }
                    }
                }
                if (Metadata.Notes != null && Metadata.Notes.Length > MaxMetadataNotes)
                {
                    throw CapsaraException.Refusal(
                        $"Metadata notes ({Metadata.Notes.Length} chars) exceeds server limit of {MaxMetadataNotes} chars.", CapsaraException.ValidationErrorCode, "METADATA_NOTES_TOO_LONG");
                }
                if (Metadata.RelatedPackages != null && Metadata.RelatedPackages.Length > MaxRelatedPackages)
                {
                    throw CapsaraException.Refusal(
                        $"Related packages count ({Metadata.RelatedPackages.Length}) exceeds server limit of {MaxRelatedPackages}.", CapsaraException.ValidationErrorCode, "TOO_MANY_RELATED_PACKAGES");
                }
                if (Metadata.RelatedPackages != null)
                {
                    foreach (var related in Metadata.RelatedPackages)
                    {
                        if (related.Length > MaxRelatedPackageLength)
                        {
                            throw CapsaraException.Refusal(
                                $"Related package reference \"{related.Substring(0, Math.Min(20, related.Length))}...\" ({related.Length} chars) exceeds server limit of {MaxRelatedPackageLength} chars.", CapsaraException.ValidationErrorCode, "RELATED_PACKAGE_TOO_LONG");
                        }
                        // A related package is signed, so it must be a capsa ID
                        if (!Suite.Matches(Suite.CapsaIdPattern, related))
                        {
                            throw CapsaraException.ValidationError(
                                $"Related package reference \"{related.Substring(0, Math.Min(28, related.Length))}\" is not a capsa ID.");
                        }
                    }
                }
                capsa.Metadata = Metadata;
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
                    throw CapsaraException.BuildFailed(
                        "Duplicate IV detected across capsa fields. This indicates a CSPRNG failure. Do not send this capsa.", "DUPLICATE_IV");
                }

                string canonicalString;
                try
                {
                    var entryDigests = new List<string>();
                    foreach (var entry in unsigned.RootElement.GetProperty("keychain").GetProperty("keys").EnumerateArray())
                    {
                        entryDigests.Add(CapsaDigests.EntryDigest(packageId, _creatorId, entry));
                    }
                    canonicalString = CapsaDigests.CanonicalString(unsigned.RootElement, packageId, _creatorId, creatorKeys.Fingerprint, entryDigests);
                }
                catch (CanonicalException ex)
                {
                    throw CapsaraException.BuildFailed("The capsa cannot be signed: " + ex.Message + ".", "SIGNING_FAILED", ex);
                }

                DualSignature.Sign(creatorKeys, SuiteBytes.Utf8(canonicalString), out var mlDsaSignature, out var ecdsaSignature);
                capsa.Signatures = new[]
                {
                    new CapsaSignature { Algorithm = Suite.MlDsaAlgorithm, Signature = Base64Url.Encode(mlDsaSignature) },
                    new CapsaSignature { Algorithm = Suite.EcdsaAlgorithm, Signature = Base64Url.Encode(ecdsaSignature) }
                };
            }

            var capsaJsonBytes = Encoding.UTF8.GetByteCount(MultipartBuilder.SerializeCapsa(capsa));
            if (capsaJsonBytes > MaxCapsaJsonBytes)
            {
                throw CapsaraException.Refusal(
                    $"Capsa metadata ({capsaJsonBytes} bytes) exceeds the server limit of {MaxCapsaJsonBytes} bytes per JSON field. Reduce the body, structured data or metadata.", CapsaraException.FieldTooLargeCode, "CAPSA_JSON_TOO_LARGE");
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

            if (file.Stream != null)
            {
                if (_streamStarts.TryGetValue(file, out var start))
                {
                    file.Stream.Position = start;
                }

                using var ms = new MemoryStream();
                await file.Stream.CopyToAsync(ms).ConfigureAwait(false);
                return ms.ToArray();
            }

            throw CapsaraException.BuildFailed("File input must have Data, Path, or Stream", "FILE_SOURCE_MISSING");
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(CapsaBuilder));
        }

        /// <summary>
        /// Securely clear this builder's copy of the creator's private key bundle from memory.
        /// </summary>
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _creatorKeys?.Dispose();
        }
    }
}
