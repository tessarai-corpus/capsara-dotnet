using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Services;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using Xunit;
using Xunit.Sdk;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// Runs every behaviour row of the shared parity vectors that applies to .NET against the SDK:
    /// each row is its own test case, named by the row ID.
    /// </summary>
    [Collection("SharedKeys")]
    public class BehaviourVectorsTests
    {
        private const string Language = "dotnet";
        private const string FakeBaseUrl = "https://api.test.com";

        private readonly SharedKeyFixture _fixture;

        /// <summary>Initializes a new instance of the <see cref="BehaviourVectorsTests"/> class.</summary>
        /// <param name="fixture">The shared key bundles.</param>
        public BehaviourVectorsTests(SharedKeyFixture fixture)
        {
            _fixture = fixture;
        }

        /// <summary>The ID of every row that applies to .NET.</summary>
        /// <returns>One argument list per row.</returns>
        public static IEnumerable<object[]> Rows()
        {
            using var vectors = ParityVectors.Load();
            var ids = new List<object[]>();
            foreach (var row in vectors.RootElement.GetProperty("behaviour").GetProperty("rows").EnumerateArray())
            {
                if (AppliesToThisLanguage(row))
                {
                    ids.Add(new object[] { row.GetProperty("id").GetString()! });
                }
            }

            return ids;
        }

        /// <summary>Runs one row.</summary>
        /// <param name="id">The row ID.</param>
        /// <returns>The running test.</returns>
        [Theory]
        [MemberData(nameof(Rows))]
        public async Task Row(string id)
        {
            using var vectors = ParityVectors.Load();
            JsonElement? found = null;
            foreach (var candidate in vectors.RootElement.GetProperty("behaviour").GetProperty("rows").EnumerateArray())
            {
                if (candidate.GetProperty("id").GetString() == id)
                {
                    found = candidate;
                }
            }

            if (found == null)
            {
                throw new XunitException($"There is no row \"{id}\".");
            }

            var row = found.Value;
            if (!AppliesToThisLanguage(row))
            {
                throw new XunitException($"Row \"{id}\" does not apply to this SDK.");
            }

            if (!IsExpectedFail(row))
            {
                await ExecuteAsync(row);
                return;
            }

            Exception? failure = null;
            try
            {
                await ExecuteAsync(row);
            }
            catch (Exception ex)
            {
                failure = ex;
            }

            if (failure == null)
            {
                Assert.Fail($"Row \"{id}\" now passes. Remove its expectedFail mark.");
            }
        }

        private static bool AppliesToThisLanguage(JsonElement row)
        {
            if (!row.TryGetProperty("languages", out var languages))
            {
                return true;
            }

            return languages.EnumerateArray().Any(l => l.GetString() == Language);
        }

        private static bool IsExpectedFail(JsonElement row)
        {
            return row.TryGetProperty("expectedFail", out var mark)
                && mark.GetProperty("languages").EnumerateArray().Any(l => l.GetString() == Language);
        }

        private async Task ExecuteAsync(JsonElement row)
        {
            using var run = new RowRun(_fixture);
            var op = Str(row, "op");
            switch (op)
            {
                case "builder":
                    await RunBuilderAsync(run, row);
                    break;
                case "fileInput":
                    RunFileInput(run, row);
                    break;
                case "onBehalfOf":
                    RunOnBehalfOf(run, row);
                    break;
                case "client.construct":
                    RunConstruct(run, row);
                    break;
                case "proxy":
                    RunProxy(row);
                    break;
                case "client.call":
                    await RunClientCallAsync(run, row);
                    break;
                case "transport":
                    await RunTransportAsync(run, row);
                    break;
                case "nullArgument":
                    await RunNullArgumentAsync(run, row);
                    break;
                case "defaults":
                    RunDefaults(row);
                    break;
                case "withFiles":
                    await RunWithFilesAsync(row);
                    break;
                default:
                    throw Unknown("operation", op);
            }
        }

        // ---------------------------------------------------------------- opening a capsa with its files

        /// <summary>
        /// A getCapsaWithFiles row: a capsa of the shared PQ1 vectors served to the party of the response named,
        /// with a download item per file ("link" or "expired") and blob answers per file ("ok", "tampered" or a
        /// status), or with "values", one run per downloads member given.
        /// </summary>
        private static async Task RunWithFilesAsync(JsonElement row)
        {
            ValidateKeys(Get(row, "expect"), "error", "query", "apiRequests", "blobRequests", "files", "failed");
            if (!Has(row, "values") && !Has(row, "filesValues"))
            {
                await RunWithFilesOnceAsync(row, null, null);
                return;
            }

            if (Has(row, "values"))
            {
                foreach (var value in Get(row, "values").EnumerateArray())
                {
                    try
                    {
                        await RunWithFilesOnceAsync(row, value, null);
                    }
                    catch (Exception ex) when (!(ex is CapsaraException))
                    {
                        throw new XunitException("downloads=" + value.GetRawText() + ": " + ex.Message);
                    }
                }
            }

            // "filesValues" replaces the files member of the answer
            if (Has(row, "filesValues"))
            {
                foreach (var value in Get(row, "filesValues").EnumerateArray())
                {
                    try
                    {
                        await RunWithFilesOnceAsync(row, null, value);
                    }
                    catch (Exception ex) when (!(ex is CapsaraException))
                    {
                        throw new XunitException("files=" + value.GetRawText() + ": " + ex.Message);
                    }
                }
            }
        }

        private static string Pq1Path(params string[] parts)
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory != null && !File.Exists(Path.Combine(directory.FullName, "tests", "Capsara.SDK.Tests", "Fixtures", "pq1", "capsa.json")))
            {
                directory = directory.Parent;
            }

            if (directory == null)
            {
                throw new XunitException("The capsa vectors (Fixtures/pq1/capsa.json) were not found.");
            }

            return Path.Combine(new[] { directory.FullName, "tests", "Capsara.SDK.Tests", "Fixtures", "pq1" }.Concat(parts).ToArray());
        }

        private static JsonElement CapsaVector(string id)
        {
            using var document = JsonDocument.Parse(File.ReadAllText(Pq1Path("capsa.json")));
            foreach (var vector in document.RootElement.GetProperty("vectors").EnumerateArray())
            {
                if (vector.GetProperty("id").GetString() == id)
                {
                    return vector.Clone();
                }
            }

            throw new XunitException("Unknown capsa vector \"" + id + "\".");
        }

        private static async Task RunWithFilesOnceAsync(JsonElement row, JsonElement? downloadsValue, JsonElement? filesValue)
        {
            const string blobBase = "https://blob.example.com/files/";
            var reference = Get(row, "capsa");
            var vector = CapsaVector(Str(reference, "$capsaVector"));
            var served = vector.GetProperty("responses")[Has(reference, "response") ? Get(reference, "response").GetInt32() : 0];
            var partyId = served.GetProperty("partyId").GetString()!;
            var capsa = System.Text.Json.Nodes.JsonNode.Parse(served.GetProperty("capsa").GetRawText())!.AsObject();
            var fileIds = capsa["files"]!.AsArray().Select(f => (string)f!["fileId"]!).ToList();
            var vectorId = vector.GetProperty("id").GetString()!;

            var blobs = new Dictionary<string, byte[]>();
            var statuses = new Dictionary<string, int>();
            for (var i = 0; i < fileIds.Count; i++)
            {
                var answer = Has(row, "blobs") && Get(row, "blobs").GetArrayLength() > i ? Get(row, "blobs")[i] : default;
                if (answer.ValueKind == JsonValueKind.Number)
                {
                    statuses[fileIds[i]] = answer.GetInt32();
                    continue;
                }

                var bytes = File.ReadAllBytes(Pq1Path(vectorId, fileIds[i]));
                if (answer.ValueKind == JsonValueKind.String && answer.GetString() == "tampered")
                {
                    bytes[0] ^= 0xff;
                }
                blobs[fileIds[i]] = bytes;
            }

            System.Text.Json.Nodes.JsonNode downloadsMember;
            if (downloadsValue is JsonElement given)
            {
                var text = Regex.Replace(given.GetRawText(), "\"\\$(file|link)(\\d+)\"", m =>
                {
                    var fileId = fileIds[int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture)];
                    return "\"" + (m.Groups[1].Value == "file" ? fileId : blobBase + fileId) + "\"";
                });
                downloadsMember = System.Text.Json.Nodes.JsonNode.Parse(text)!;
            }
            else
            {
                var list = new System.Text.Json.Nodes.JsonArray();
                for (var i = 0; i < fileIds.Count; i++)
                {
                    var expired = Has(row, "items") && Get(row, "items")[i].GetString() == "expired";
                    list.Add(expired
                        ? new System.Text.Json.Nodes.JsonObject
                        {
                            ["fileId"] = fileIds[i],
                            ["error"] = new System.Text.Json.Nodes.JsonObject
                            {
                                ["code"] = "FILE_EXPIRED",
                                ["message"] = "This file has expired",
                                ["expiredAt"] = "2026-12-12T08:00:00.000Z",
                            },
                        }
                        : new System.Text.Json.Nodes.JsonObject
                        {
                            ["fileId"] = fileIds[i],
                            ["downloadUrl"] = blobBase + fileIds[i],
                            ["expiresAt"] = "2030-01-01T00:00:00.000Z",
                        });
                }
                downloadsMember = list;
            }

            // "filesServed" lists the capsa's files by index, as the answer gives them
            var answerCapsa = (System.Text.Json.Nodes.JsonObject)capsa.DeepClone();
            if (Has(row, "filesServed"))
            {
                var listed = new System.Text.Json.Nodes.JsonArray();
                foreach (var index in Get(row, "filesServed").EnumerateArray())
                {
                    listed.Add(capsa["files"]![index.GetInt32()]!.DeepClone());
                }
                answerCapsa["files"] = listed;
            }
            if (filesValue != null)
            {
                answerCapsa["files"] = System.Text.Json.Nodes.JsonNode.Parse(filesValue.Value.GetRawText());
            }
            answerCapsa["downloads"] = downloadsMember;
            var answerText = answerCapsa.ToJsonString();

            var opens = new List<Uri>();
            var apiRequests = 0;
            var blobRequests = 0;
            var handler = new StubHttpHandler(r =>
            {
                if (r.Path == "/api/auth/login")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, LoginJson(partyId));
                }

                if (r.Uri!.AbsoluteUri.StartsWith(blobBase, StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref blobRequests);
                    var fileId = r.Uri.AbsoluteUri.Substring(blobBase.Length);
                    if (statuses.TryGetValue(fileId, out var status))
                    {
                        return new System.Net.Http.HttpResponseMessage((HttpStatusCode)status) { Content = new System.Net.Http.StringContent("fault") };
                    }
                    return new System.Net.Http.HttpResponseMessage(HttpStatusCode.OK) { Content = new System.Net.Http.ByteArrayContent(blobs[fileId]) };
                }

                Interlocked.Increment(ref apiRequests);
                lock (opens)
                {
                    opens.Add(r.Uri);
                }
                if (Has(row, "respond"))
                {
                    var respond = Get(row, "respond");
                    return StubHttpHandler.Json((HttpStatusCode)Get(respond, "status").GetInt32(), Get(respond, "body").GetRawText());
                }
                return StubHttpHandler.Json(HttpStatusCode.OK, answerText);
            });

            var options = new CapsaraClientOptions { Transport = handler };
            options.Retry = new RetryConfig { MaxRetries = 0 };
            using var client = new CapsaraClient(FakeBaseUrl, options);
            await client.LoginAsync(new AuthCredentials(partyId, "password"));

            // The served party's key, none ("privateKey": false), or another vector's party's key
            var keyOf = Has(row, "privateKey") ? Get(row, "privateKey") : default;
            if (keyOf.ValueKind != JsonValueKind.False)
            {
                var owner = vector;
                var ownerId = partyId;
                if (keyOf.ValueKind == JsonValueKind.Object)
                {
                    owner = CapsaVector(Str(keyOf, "$capsaVector"));
                    ownerId = Str(keyOf, "partyId");
                }
                foreach (var party in owner.GetProperty("parties").EnumerateArray())
                {
                    if (party.GetProperty("partyId").GetString() == ownerId)
                    {
                        client.SetPrivateKey(party.GetProperty("privateKeyBundle").GetString()!);
                    }
                }
            }

            OnBehalfOf? onBehalfOf = null;
            if (Has(row, "onBehalfOf"))
            {
                var stated = Get(row, "onBehalfOf");
                onBehalfOf = stated.ValueKind == JsonValueKind.String && stated.GetString() == "all"
                    ? OnBehalfOf.All
                    : OnBehalfOf.Parties(Get(stated, "parties").EnumerateArray().Select(p => p.GetString()!).ToArray());
            }

            var capsaId = Has(row, "capsaId") ? Str(row, "capsaId") : (string)capsa["id"]!;
            CapsaWithFiles? result = null;
            CapsaraException? refusal = null;
            try
            {
                result = await client.GetCapsaWithFilesAsync(capsaId, onBehalfOf);
            }
            catch (CapsaraException ex)
            {
                refusal = ex;
            }

            var expect = Get(row, "expect");
            if (!Has(expect, "error") && refusal != null)
            {
                throw new XunitException("The call failed: " + refusal.Code + " " + refusal.Message);
            }

            foreach (var field in expect.EnumerateObject())
            {
                var value = field.Value;
                switch (field.Name)
                {
                    case "error":
                        Assert.True(refusal != null, "The call was not refused; expected " + value.GetRawText());
                        AssertError(refusal!, value);
                        break;
                    case "query":
                    {
                        Assert.Single(opens);
                        Assert.Equal("/api/capsas/" + (string)capsa["id"]!, opens[0].AbsolutePath);
                        var raw = opens[0].Query.TrimStart('?');
                        var pairs = raw.Length == 0
                            ? new List<string[]>()
                            : raw.Split('&').Select(pair =>
                            {
                                var eq = pair.IndexOf('=');
                                return new[] { Uri.UnescapeDataString(pair.Substring(0, eq)), Uri.UnescapeDataString(pair.Substring(eq + 1)) };
                            }).ToList();
                        var wanted = value.EnumerateArray().Select(p => p.EnumerateArray().Select(s => s.GetString()!).ToArray()).ToList();
                        Assert.Equal(wanted, pairs);
                        break;
                    }
                    case "apiRequests":
                        Assert.Equal(value.GetInt32(), apiRequests);
                        break;
                    case "blobRequests":
                        Assert.Equal(value.GetInt32(), blobRequests);
                        break;
                    case "files":
                    {
                        var expectedFiles = vector.GetProperty("expected").GetProperty("files");
                        var wantedHex = value.EnumerateArray().Select(i => expectedFiles[i.GetInt32()].GetProperty("contentHex").GetString()!).ToList();
                        var wantedNames = value.EnumerateArray().Select(i => expectedFiles[i.GetInt32()].GetProperty("filename").GetString()!).ToList();
                        // Each file returned carries its own file ID
                        Assert.Equal(value.EnumerateArray().Select(i => fileIds[i.GetInt32()]).ToList(), result!.Files.Select(f => f.FileId).ToList());
                        Assert.Equal(wantedHex, result.Files.Select(f => string.Concat(f.Data.Select(b => b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture)))).ToList());
                        Assert.Equal(wantedNames, result.Files.Select(f => f.Filename).ToList());
                        break;
                    }
                    case "failed":
                    {
                        var wanted = value.EnumerateArray().ToList();
                        Assert.Equal(wanted.Select(w => fileIds[Get(w, "file").GetInt32()]).ToList(), result!.FailedFiles.Select(f => f.FileId).ToList());
                        Assert.Equal(wanted.Select(w => Str(w, "code")).ToList(), result.FailedFiles.Select(f => f.Code).ToList());
                        for (var i = 0; i < wanted.Count; i++)
                        {
                            if (Has(wanted[i], "message"))
                            {
                                Assert.Equal(Str(wanted[i], "message"), result.FailedFiles[i].Message);
                            }
                        }
                        break;
                    }
                    default:
                        throw Unknown("expectation", field.Name);
                }
            }

            result?.Capsa.Dispose();
        }

        // ---------------------------------------------------------------- shared helpers

        private static XunitException Unknown(string kind, string word)
        {
            return new XunitException($"This runner does not handle the {kind} \"{word}\".");
        }

        private static bool Has(JsonElement element, string name)
        {
            return element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out _);
        }

        /// <summary>True when the member is there and is not null: a null counts as absent.</summary>
        private static bool HasValue(JsonElement element, string name) =>
            Has(element, name) && element.GetProperty(name).ValueKind != JsonValueKind.Null;

        private static JsonElement Get(JsonElement element, string name)
        {
            if (element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value))
            {
                return value;
            }

            throw new XunitException($"The row has no \"{name}\".");
        }

        private static string Str(JsonElement element, string name) => Get(element, name).GetString()!;

        private static string WhenFor(JsonElement row)
        {
            var when = Get(row, "when");
            return when.ValueKind == JsonValueKind.String ? when.GetString()! : Str(when, Language);
        }

        private static bool JsonEquals(JsonElement a, JsonElement b)
        {
            if (a.ValueKind != b.ValueKind)
            {
                return false;
            }

            switch (a.ValueKind)
            {
                case JsonValueKind.Object:
                    var left = a.EnumerateObject().ToList();
                    var right = b.EnumerateObject().ToList();
                    return left.Count == right.Count
                        && left.All(p => b.TryGetProperty(p.Name, out var other) && JsonEquals(p.Value, other));
                case JsonValueKind.Array:
                    var leftItems = a.EnumerateArray().ToList();
                    var rightItems = b.EnumerateArray().ToList();
                    return leftItems.Count == rightItems.Count
                        && leftItems.Select((item, i) => JsonEquals(item, rightItems[i])).All(same => same);
                case JsonValueKind.String:
                    return a.GetString() == b.GetString();
                case JsonValueKind.Number:
                    return a.GetDouble() == b.GetDouble();
                default:
                    return true;
            }
        }

        private static JsonElement ToElement(object? value) => JsonSerializer.SerializeToElement(value);

        private static void ValidateKeys(JsonElement expect, params string[] allowed)
        {
            if (expect.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            foreach (var property in expect.EnumerateObject())
            {
                if (!allowed.Contains(property.Name))
                {
                    throw Unknown("expectation", property.Name);
                }
            }
        }

        private static void AssertError(CapsaraException actual, JsonElement expected, string? path = null)
        {
            Assert.Equal(Str(expected, "code"), actual.Code);

            var reason = Get(expected, "reason");
            string? actualReason = null;
            if (actual.Details.HasValue
                && actual.Details.Value.ValueKind == JsonValueKind.Object
                && actual.Details.Value.TryGetProperty("reason", out var carried)
                && carried.ValueKind == JsonValueKind.String)
            {
                actualReason = carried.GetString();
            }

            if (reason.ValueKind == JsonValueKind.Null)
            {
                Assert.True(actualReason == null, $"The error carries the reason \"{actualReason}\", the row expects none.");
            }
            else
            {
                Assert.Equal(reason.GetString(), actualReason);
            }

            if (Has(expected, "message"))
            {
                Assert.Equal(Str(expected, "message").Replace("$path", path ?? "$path"), actual.Message);
            }

            if (Has(expected, "details"))
            {
                Assert.True(actual.Details.HasValue, "The error has no details.");
                Assert.True(
                    JsonEquals(Get(expected, "details"), actual.Details!.Value),
                    $"The error details are {actual.Details.Value.GetRawText()}, the row expects {Get(expected, "details").GetRawText()}.");
            }
        }

        private static object? ToObject(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    return element.GetString();
                case JsonValueKind.Number:
                    return element.TryGetInt64(out var whole) ? (object)whole : element.GetDouble();
                case JsonValueKind.True:
                    return true;
                case JsonValueKind.False:
                    return false;
                case JsonValueKind.Array:
                    return element.EnumerateArray().Select(ToObject).ToArray();
                case JsonValueKind.Object:
                    if (Has(element, "unpairedSurrogate"))
                    {
                        return UnpairedSurrogate;
                    }

                    // A number JSON cannot hold: "NaN", "Infinity" or "-Infinity"
                    if (Has(element, "nonFinite"))
                    {
                        return Str(element, "nonFinite") switch
                        {
                            "NaN" => double.NaN,
                            "Infinity" => double.PositiveInfinity,
                            "-Infinity" => double.NegativeInfinity,
                            var other => throw new InvalidOperationException("Unknown nonFinite value " + other),
                        };
                    }

                    return ToDictionary(element);
                default:
                    return null;
            }
        }

        private static Dictionary<string, object> ToDictionary(JsonElement element)
        {
            var dictionary = new Dictionary<string, object>();
            foreach (var property in element.EnumerateObject())
            {
                dictionary[property.Name] = ToObject(property.Value)!;
            }

            return dictionary;
        }

        private static readonly string UnpairedSurrogate = "a" + '\uD800' + "b";

        /// <summary>
        /// Bytes that do not compress, the same in every SDK's runner: the top byte of each step of the
        /// generator x = x * 1103515245 + 12345 (mod 2^32), from x = 1.
        /// </summary>
        private static byte[] RandomContent(int size)
        {
            var bytes = new byte[size];
            uint x = 1;
            for (var i = 0; i < size; i++)
            {
                x = unchecked(x * 1103515245u + 12345u);
                bytes[i] = (byte)(x >> 24);
            }
            return bytes;
        }

        private static byte[] Filled(int size)
        {
            var bytes = new byte[size];
            for (var i = 0; i < size; i++)
            {
                bytes[i] = 0x41;
            }

            return bytes;
        }

        private static DateTimeOffset InDays(double days) => DateTimeOffset.UtcNow.AddDays(days);

        private static DateTimeOffset RoundDownToMinute(DateTimeOffset value) =>
            new DateTimeOffset(value.Year, value.Month, value.Day, value.Hour, value.Minute, 0, value.Offset);

        // ---------------------------------------------------------------- per row state

        /// <summary>What one row needs while it runs: the creator, keys, text values and temporary files.</summary>
        private sealed class RowRun : IDisposable
        {
            private readonly SharedKeyFixture _fixture;
            private readonly Dictionary<string, TestKey> _named = new Dictionary<string, TestKey>();
            private readonly List<string> _temporaryFiles = new List<string>();

            public RowRun(SharedKeyFixture fixture)
            {
                _fixture = fixture;
                CreatorId = TestHelpers.GeneratePartyId();
            }

            public string CreatorId { get; }

            public TestKey CreatorKey => _fixture.PrimaryKey;

            public string? LastPath { get; set; }

            public TestKey Named(string name)
            {
                if (!_named.TryGetValue(name, out var key))
                {
                    switch (_named.Count)
                    {
                        case 0: key = _fixture.PrimaryKey; break;
                        case 1: key = _fixture.SecondaryKey; break;
                        case 2: key = _fixture.TertiaryKey; break;
                        default: key = TestKeys.Generate(); break;
                    }

                    _named[name] = key;
                }

                return key;
            }

            public string KeyText(JsonElement key)
            {
                var kind = Str(key, "key");
                switch (kind)
                {
                    case "generated":
                        return Named(Str(key, "name")).PrivateKeyBundle;
                    case "text":
                        return Str(key, "text");
                    default:
                        throw Unknown("key", kind);
                }
            }

            public string MakeFile()
            {
                var path = Path.GetTempFileName();
                File.WriteAllBytes(path, Filled(16));
                _temporaryFiles.Add(path);
                LastPath = path;
                return path;
            }

            public string MissingPath() =>
                LastPath = Path.Combine(Path.GetTempPath(), "capsara-missing-" + Guid.NewGuid().ToString("N") + ".bin");

            public string Text(JsonElement value)
            {
                if (value.ValueKind == JsonValueKind.String)
                {
                    var text = value.GetString()!;
                    return text == "$creator" ? CreatorId : text;
                }

                if (value.ValueKind == JsonValueKind.Object)
                {
                    if (Has(value, "unpairedSurrogate"))
                    {
                        return UnpairedSurrogate;
                    }

                    if (Has(value, "repeat"))
                    {
                        var unit = Str(value, "repeat");
                        var builder = new StringBuilder(Has(value, "prefix") ? Str(value, "prefix") : string.Empty);
                        var count = Get(value, "count").GetInt32();
                        for (var i = 0; i < count; i++)
                        {
                            builder.Append(unit);
                        }

                        return builder.ToString();
                    }
                }

                throw new XunitException($"The row has a text value this runner does not know: {value.GetRawText()}.");
            }

            public List<string> TextList(JsonElement value)
            {
                var items = new List<string>();
                if (value.ValueKind == JsonValueKind.Array)
                {
                    items.AddRange(value.EnumerateArray().Select(Text));
                }
                else if (Has(value, "sequence"))
                {
                    var prefix = Str(value, "sequence");
                    for (var i = 0; i < Get(value, "count").GetInt32(); i++)
                    {
                        items.Add(prefix + i);
                    }
                }
                else if (Has(value, "fill"))
                {
                    var item = Text(Get(value, "fill"));
                    for (var i = 0; i < Get(value, "count").GetInt32(); i++)
                    {
                        items.Add(item);
                    }
                }
                else
                {
                    throw new XunitException($"The row has a list value this runner does not know: {value.GetRawText()}.");
                }

                return items;
            }

            public OnBehalfOf OnBehalf(JsonElement value)
            {
                if (value.ValueKind == JsonValueKind.String && value.GetString() == "all")
                {
                    return OnBehalfOf.All;
                }

                if (Has(value, "parties"))
                {
                    return OnBehalfOf.Parties(TextList(Get(value, "parties")));
                }

                throw new XunitException($"The row has an onBehalfOf value this runner does not know: {value.GetRawText()}.");
            }

            public void Dispose()
            {
                foreach (var path in _temporaryFiles)
                {
                    try
                    {
                        File.Delete(path);
                    }
                    catch (IOException)
                    {
                    }
                }
            }
        }

        // ---------------------------------------------------------------- builder

        /// <summary>A builder under test, with the clock the row moves and the expiration last set.</summary>
        private sealed class BuilderCtx
        {
            public BuilderCtx(RowRun run, CapsaBuilder builder)
            {
                Run = run;
                Builder = builder;
                builder.Clock = () => DateTimeOffset.UtcNow + Skew;
            }

            public RowRun Run { get; }

            public CapsaBuilder Builder { get; }

            public TimeSpan Skew { get; set; }

            public DateTimeOffset? LastExpiration { get; set; }
        }

        private static SystemLimits LimitsFor(JsonElement row)
        {
            using var vectors = ParityVectors.Load();
            var fallback = vectors.RootElement.GetProperty("limits").GetProperty("fallback");
            var limits = new SystemLimits
            {
                MaxFileSize = fallback.GetProperty("maxFileSize").GetInt64(),
                MaxFilesPerCapsa = fallback.GetProperty("maxFilesPerCapsa").GetInt32(),
                MaxTotalSize = fallback.GetProperty("maxTotalSize").GetInt64(),
                MaxRequestSize = fallback.GetProperty("maxRequestSize").GetInt64(),
                MaxRequestFieldBytes = fallback.GetProperty("maxRequestFieldBytes").GetInt64(),
                MaxFilesPerRequest = fallback.GetProperty("maxFilesPerRequest").GetInt32(),
                MaxCapsasPerRequest = fallback.GetProperty("maxCapsasPerRequest").GetInt32(),
                MaxExpirationDays = fallback.GetProperty("maxExpirationDays").GetDouble(),
            };

            if (Has(row, "limits"))
            {
                foreach (var limit in Get(row, "limits").EnumerateObject())
                {
                    switch (limit.Name)
                    {
                        case "maxFileSize": limits.MaxFileSize = limit.Value.GetInt64(); break;
                        case "maxFilesPerCapsa": limits.MaxFilesPerCapsa = limit.Value.GetInt32(); break;
                        case "maxTotalSize": limits.MaxTotalSize = limit.Value.GetInt64(); break;
                        case "maxRequestSize": limits.MaxRequestSize = limit.Value.GetInt64(); break;
                        case "maxRequestFieldBytes": limits.MaxRequestFieldBytes = limit.Value.GetInt64(); break;
                        case "maxFilesPerRequest": limits.MaxFilesPerRequest = limit.Value.GetInt32(); break;
                        case "maxCapsasPerRequest": limits.MaxCapsasPerRequest = limit.Value.GetInt32(); break;
                        case "maxExpirationDays": limits.MaxExpirationDays = limit.Value.GetDouble(); break;
                        default: throw Unknown("limit", limit.Name);
                    }
                }
            }

            return limits;
        }

        private async Task RunBuilderAsync(RowRun run, JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "error", "state", "stateAfter", "built");
            var when = WhenFor(row);
            if (when != "call" && when != "send")
            {
                throw Unknown("when", when);
            }

            using var builder = new CapsaBuilder(run.CreatorId, run.CreatorKey.PrivateKeyBundle, LimitsFor(row));
            var ctx = new BuilderCtx(run, builder);

            if (Has(row, "ready") && Get(row, "ready").GetBoolean())
            {
                builder.AddRecipient("party_recipient");
                builder.WithSubject("subject");
                ctx.LastExpiration = InDays(30);
                builder.WithExpiration(ctx.LastExpiration.Value);
            }

            var steps = Get(row, "steps").EnumerateArray().ToList();
            var hasError = Has(expect, "error");

            if (when == "call")
            {
                if (hasError)
                {
                    Assert.True(steps.Count > 0, "A row that expects an error has no step to refuse.");
                    foreach (var step in steps.Take(steps.Count - 1))
                    {
                        ApplyStep(ctx, step);
                    }

                    CapsaraException? refused = null;
                    try
                    {
                        ApplyStep(ctx, steps[steps.Count - 1]);
                    }
                    catch (CapsaraException ex)
                    {
                        refused = ex;
                    }

                    Assert.True(refused != null, "The last step succeeded, the row expects it to be refused.");
                    AssertError(refused!, Get(expect, "error"), run.LastPath);
                }
                else
                {
                    foreach (var step in steps)
                    {
                        ApplyStep(ctx, step);
                    }
                }

                if (Has(expect, "state"))
                {
                    CheckBuilderState(ctx, Get(expect, "state"));
                }

                if (Has(expect, "stateAfter"))
                {
                    CheckBuilderState(ctx, Get(expect, "stateAfter"));
                }

                return;
            }

            foreach (var step in steps)
            {
                ApplyStep(ctx, step);
            }

            if (Has(expect, "state"))
            {
                CheckBuilderState(ctx, Get(expect, "state"));
            }

            var keys = new List<PartyKey> { run.CreatorKey.ForParty(run.CreatorId) };
            foreach (var id in builder.GetRecipientIds())
            {
                if (id != run.CreatorId && !id.StartsWith("party_nokey", StringComparison.Ordinal))
                {
                    keys.Add(run.CreatorKey.ForParty(id));
                }
            }

            BuiltCapsa? built = null;
            CapsaraException? buildError = null;
            try
            {
                built = await builder.BuildAsync(keys.ToArray());
            }
            catch (CapsaraException ex)
            {
                buildError = ex;
            }

            if (hasError)
            {
                Assert.True(buildError != null, "The build succeeded, the row expects it to be refused.");
                AssertError(buildError!, Get(expect, "error"));
                return;
            }

            if (buildError != null)
            {
                throw new XunitException($"The build was refused with {buildError.Code}: {buildError.Message}");
            }

            if (Has(expect, "built"))
            {
                CheckBuilt(run, Get(expect, "built"), built!);
            }
        }

        private static void ApplyStep(BuilderCtx ctx, JsonElement step)
        {
            var run = ctx.Run;
            var builder = ctx.Builder;
            var name = Str(step, "do");
            switch (name)
            {
                case "addRecipient":
                    builder.AddRecipient(run.Text(Get(step, "id")));
                    break;
                case "addRecipients":
                    builder.AddRecipients(run.TextList(Get(step, "ids")));
                    break;
                case "withSubject":
                    builder.WithSubject(run.Text(Get(step, "text")));
                    break;
                case "withBody":
                    builder.WithBody(run.Text(Get(step, "text")));
                    break;
                case "withExpiration":
                    var expiration = InDays(Get(step, "inDays").GetDouble());
                    builder.WithExpiration(expiration);
                    ctx.LastExpiration = expiration;
                    break;
                case "advanceClock":
                    ctx.Skew += TimeSpan.FromDays(Get(step, "days").GetDouble());
                    break;
                case "withMetadata":
                    var metadata = MetadataOf(run, Get(step, "metadata"));
                    builder.WithMetadata(metadata);
                    if (Has(step, "thenMutate") && Get(step, "thenMutate").GetBoolean())
                    {
                        metadata.Label = "changed";
                        if (metadata.Tags != null && metadata.Tags.Length > 0)
                        {
                            metadata.Tags[0] = "changed";
                        }
                    }

                    break;
                case "withStructured":
                    // {"$notSerializable": true} is data that refers to itself, as for addJsonFile
                    builder.WithStructured(Has(Get(step, "data"), "$notSerializable")
                        ? (IDictionary<string, object>)JsonDataOf(Get(step, "data"))
                        : (IDictionary<string, object>)ToDictionary(Get(step, "data")));
                    break;
                case "withStructuredField":
                    builder.WithStructured(Str(step, "key"), ToObject(Get(step, "value"))!);
                    break;
                case "withStructuredNested":
                    builder.WithStructured((IDictionary<string, object>)Nested(Get(step, "depth").GetInt32()));
                    break;
                case "withoutCreatorAccess":
                    builder.WithoutCreatorAccess();
                    break;
                case "release":
                    builder.Dispose();
                    break;
                case "addFile":
                    {
                        var input = MakeFileInput(run, Get(step, "file"));
                        builder.AddFile(input);
                        if (Has(step, "clearSource") && Get(step, "clearSource").GetBoolean())
                        {
                            // The caller empties the input after adding it: the build finds no source
                            input.Path = null;
                            input.Data = null;
                            input.Stream = null;
                        }

                        break;
                    }
                case "addFiles":
                    builder.AddFiles(Get(step, "files").EnumerateArray().Select(f => MakeFileInput(run, f)).ToArray());
                    break;
                case "addFileFromBytes":
                    builder.AddFile(Filled(Get(step, "size").GetInt32()), run.Text(Get(step, "filename")), OptionalText(run, step, "mimetype"));
                    break;
                case "addFileFromPath":
                    builder.AddFile(Get(step, "exists").GetBoolean() ? run.MakeFile() : run.MissingPath());
                    break;
                case "addFilesFromPaths":
                    var count = Get(step, "count").GetInt32();
                    var exists = Get(step, "exists").GetBoolean();
                    var paths = new List<string>();
                    for (var i = 0; i < count; i++)
                    {
                        paths.Add(!exists && i == count - 1 ? run.MissingPath() : run.MakeFile());
                    }

                    builder.AddFiles(paths);
                    break;
                case "addFileFromStream":
                    Stream stream = Has(step, "fails") && Get(step, "fails").GetBoolean() ? new FailingStream() : new MemoryStream(Filled(Get(step, "size").GetInt32()));
                    builder.AddFile(stream, run.Text(Get(step, "filename")), OptionalText(run, step, "mimetype"));
                    break;
                case "addTextFile":
                    builder.AddTextFile(run.Text(Get(step, "filename")), run.Text(Get(step, "content")));
                    break;
                case "addJsonFile":
                    builder.AddJsonFile(run.Text(Get(step, "filename")), JsonDataOf(Get(step, "data")));
                    break;
                default:
                    throw Unknown("step", name);
            }
        }

        /// <summary>A stream whose every read fails.</summary>
        private sealed class FailingStream : MemoryStream
        {
            public override int Read(byte[] buffer, int offset, int count) => throw new IOException("the stream broke");

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                Task.FromException<int>(new IOException("the stream broke"));
#if NET
            public override int Read(Span<byte> buffer) => throw new IOException("the stream broke");

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
                new ValueTask<int>(Task.FromException<int>(new IOException("the stream broke")));
#endif
        }

        /// <summary>The data of an addJsonFile step; {"$notSerializable": true} is an object that refers to itself, which no JSON serializer writes.</summary>
        private static object JsonDataOf(JsonElement data)
        {
            if (Has(data, "$notSerializable"))
            {
                var cycle = new Dictionary<string, object>();
                cycle["self"] = cycle;
                return cycle;
            }

            return ToObject(data)!;
        }

        private static string? OptionalText(RowRun run, JsonElement element, string name) =>
            Has(element, name) && Get(element, name).ValueKind != JsonValueKind.Null ? run.Text(Get(element, name)) : null;

        private static Dictionary<string, object> Nested(int depth)
        {
            var outer = new Dictionary<string, object>();
            var current = outer;
            for (var level = 2; level <= depth; level++)
            {
                var inner = new Dictionary<string, object>();
                current["k"] = inner;
                current = inner;
            }

            return outer;
        }

        private static CapsaMetadata MetadataOf(RowRun run, JsonElement value)
        {
            var metadata = new CapsaMetadata();
            foreach (var member in value.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "label": metadata.Label = run.Text(member.Value); break;
                    case "notes": metadata.Notes = run.Text(member.Value); break;
                    case "tags": metadata.Tags = run.TextList(member.Value).ToArray(); break;
                    case "relatedPackages": metadata.RelatedPackages = run.TextList(member.Value).ToArray(); break;
                    default: throw Unknown("metadata member", member.Name);
                }
            }

            return metadata;
        }

        /// <summary>The bytes of a file input: the payload of a gzip case when it names one, otherwise its size of 0x41.</summary>
        private static byte[] BytesOf(JsonElement file)
        {
            if (!file.TryGetProperty("content", out var content))
            {
                return Filled(Get(file, "size").GetInt32());
            }

            foreach (var member in content.EnumerateObject())
            {
                if (member.Name != "gzipCase") throw Unknown("file content member", member.Name);
            }

            return ParityVectors.GzipCaseNamed(Get(content, "gzipCase").GetString()!);
        }

        private static FileInput MakeFileInput(RowRun run, JsonElement file)
        {
            var source = Str(file, "source");
            var filename = OptionalText(run, file, "filename");
            var mimetype = OptionalText(run, file, "mimetype");
            FileInput input;
            switch (source)
            {
                case "bytes":
                    input = FileInput.FromBytes(BytesOf(file), filename ?? string.Empty, mimetype);
                    break;
                case "path":
                    var path = Get(file, "exists").GetBoolean() ? run.MakeFile() : run.MissingPath();
                    run.LastPath = path;
                    input = FileInput.FromPath(path, filename, mimetype);
                    break;
                case "stream":
                    input = FileInput.FromStream(new MemoryStream(Filled(Get(file, "size").GetInt32())), filename ?? string.Empty, mimetype);
                    break;
                case "none":
                    input = new FileInput { Filename = filename ?? string.Empty };
                    break;
                default:
                    throw Unknown("file source", source);
            }

            if (Has(file, "with"))
            {
                foreach (var change in Get(file, "with").EnumerateArray())
                {
                    var name = Str(change, "do");
                    switch (name)
                    {
                        case "withMimetype":
                            input.WithMimetype(run.Text(Get(change, "value")));
                            break;
                        case "withTransform":
                            input.WithTransform(run.Text(Get(change, "value")));
                            break;
                        case "withExpiration":
                            input.WithExpiration(InDays(Get(change, "inDays").GetDouble()));
                            break;
                        case "withoutCompression":
                            input.WithoutCompression();
                            break;
                        default:
                            throw Unknown("file change", name);
                    }
                }
            }

            return input;
        }

        private static void CheckBuilderState(BuilderCtx ctx, JsonElement state)
        {
            var run = ctx.Run;
            var builder = ctx.Builder;
            foreach (var member in state.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "recipientIds":
                        Assert.Equal(run.TextList(member.Value), builder.GetRecipientIds().ToList());
                        break;
                    case "fileCount":
                        Assert.Equal(member.Value.GetInt32(), builder.GetFileCount());
                        break;
                    case "subject":
                        Assert.Equal(member.Value.ValueKind == JsonValueKind.Null ? null : run.Text(member.Value), builder.Subject);
                        break;
                    case "body":
                        Assert.Equal(member.Value.ValueKind == JsonValueKind.Null ? null : run.Text(member.Value), builder.Body);
                        break;
                    case "structured":
                        var structured = ToElement(builder.Structured);
                        Assert.True(
                            JsonEquals(member.Value, structured),
                            $"The structured data is {structured.GetRawText()}, the row expects {member.Value.GetRawText()}.");
                        break;
                    case "metadata":
                        CheckMetadata(run, member.Value, builder.Metadata);
                        break;
                    case "expiresAt":
                        var expected = member.Value.GetString();
                        if (expected == "unset")
                        {
                            Assert.Null(builder.ExpiresAt);
                        }
                        else if (expected == "set")
                        {
                            Assert.NotNull(builder.ExpiresAt);
                            if (ctx.LastExpiration.HasValue)
                            {
                                Assert.Equal(RoundDownToMinute(ctx.LastExpiration.Value), builder.ExpiresAt!.Value);
                            }
                        }
                        else
                        {
                            throw Unknown("expiresAt value", expected ?? "null");
                        }

                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static void CheckMetadata(RowRun run, JsonElement expected, CapsaMetadata actual)
        {
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "label":
                    case "notes":
                    case "tags":
                    case "relatedPackages":
                        break;
                    default:
                        throw Unknown("metadata member", member.Name);
                }
            }

            Assert.Equal(Has(expected, "label") ? run.Text(Get(expected, "label")) : null, actual.Label);
            Assert.Equal(Has(expected, "notes") ? run.Text(Get(expected, "notes")) : null, actual.Notes);
            Assert.Equal(Has(expected, "tags") ? run.TextList(Get(expected, "tags")) : null, actual.Tags?.ToList());
            Assert.Equal(
                Has(expected, "relatedPackages") ? run.TextList(Get(expected, "relatedPackages")) : null,
                actual.RelatedPackages?.ToList());
        }

        private static void CheckBuilt(RowRun run, JsonElement expected, BuiltCapsa built)
        {
            var parties = built.Capsa.Keychain.Keys.Select(k => k.Party).ToList();
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "keychainParties":
                        var wanted = member.Value.EnumerateArray().Select(run.Text).ToList();
                        Assert.Equal(wanted.OrderBy(p => p, StringComparer.Ordinal).ToList(), parties.OrderBy(p => p, StringComparer.Ordinal).ToList());
                        break;
                    case "keychainCount":
                        Assert.Equal(member.Value.GetInt32(), parties.Count);
                        break;
                    case "fileCount":
                        Assert.Equal(member.Value.GetInt32(), built.Capsa.Files.Length);
                        break;
                    case "files":
                        var index = 0;
                        foreach (var wantedFile in member.Value.EnumerateArray())
                        {
                            Assert.True(index < built.Capsa.Files.Length, $"The capsa has no file {index}.");
                            CheckBuiltFile(wantedFile, built.Capsa.Files[index]);
                            index++;
                        }

                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static void CheckBuiltFile(JsonElement expected, EncryptedFile file)
        {
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "mimetype":
                        Assert.Equal(member.Value.GetString(), file.Mimetype);
                        break;
                    case "transform":
                        Assert.Equal(member.Value.GetString(), file.Transform);
                        break;
                    case "compressed":
                        Assert.Equal(member.Value.GetBoolean(), file.Compressed == true);
                        break;
                    case "expires":
                        Assert.Equal(member.Value.GetBoolean(), !string.IsNullOrEmpty(file.ExpiresAt));
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        // ---------------------------------------------------------------- fileInput and onBehalfOf

        private static void RunFileInput(RowRun run, JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "filename", "mimetype", "transform", "compress", "expiresAt");
            var input = MakeFileInput(run, Get(row, "file"));

            foreach (var member in expect.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "filename":
                        var filename = member.Value.GetString();
                        Assert.Equal(filename == "$pathBasename" ? Path.GetFileName(run.LastPath) : filename, input.Filename);
                        break;
                    case "mimetype":
                        Assert.Equal(member.Value.ValueKind == JsonValueKind.Null ? null : member.Value.GetString(), input.Mimetype);
                        break;
                    case "transform":
                        Assert.Equal(member.Value.ValueKind == JsonValueKind.Null ? null : member.Value.GetString(), input.Transform);
                        break;
                    case "compress":
                        if (member.Value.ValueKind == JsonValueKind.False)
                        {
                            Assert.Equal(false, input.Compress);
                        }
                        else if (member.Value.ValueKind == JsonValueKind.String && member.Value.GetString() == "default")
                        {
                            Assert.NotEqual(false, input.Compress);
                        }
                        else
                        {
                            throw Unknown("compress value", member.Value.GetRawText());
                        }

                        break;
                    case "expiresAt":
                        var wanted = member.Value.GetString();
                        if (wanted != "set" && wanted != "unset")
                        {
                            throw Unknown("expiresAt value", wanted ?? "null");
                        }

                        Assert.Equal(wanted == "set", input.ExpiresAt.HasValue);
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static void RunOnBehalfOf(RowRun run, JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "isAll", "partyIds");
            var value = run.OnBehalf(Get(row, "value"));

            foreach (var member in expect.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "isAll":
                        Assert.Equal(member.Value.GetBoolean(), value.IsAll);
                        break;
                    case "partyIds":
                        Assert.Equal(run.TextList(member.Value), value.PartyIds.ToList());
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        // ---------------------------------------------------------------- client options

        /// <summary>The loggers a row's options asked for, which record what they receive.</summary>
        private sealed class Recorders
        {
            public ConcurrentQueue<string> Client { get; } = new ConcurrentQueue<string>();

            public ConcurrentQueue<string> Retry { get; } = new ConcurrentQueue<string>();
        }

        private static CapsaraClientOptions OptionsFor(RowRun run, JsonElement row, Recorders recorders, bool retriesOffByDefault)
        {
            var options = new CapsaraClientOptions();
            if (retriesOffByDefault)
            {
                options.Retry = new RetryConfig { MaxRetries = 0 };
            }

            if (!Has(row, "options"))
            {
                return options;
            }

            foreach (var option in Get(row, "options").EnumerateObject())
            {
                switch (option.Name)
                {
                    case "accessToken":
                        options.AccessToken = option.Value.GetString();
                        break;
                    case "previousPrivateKeys":
                        options.PreviousPrivateKeys = option.Value.EnumerateArray().Select(run.KeyText).ToList();
                        break;
                    case "retry":
                        var retry = new RetryConfig();
                        foreach (var setting in option.Value.EnumerateObject())
                        {
                            switch (setting.Name)
                            {
                                case "maxRetries": retry.MaxRetries = setting.Value.GetInt32(); break;
                                case "baseDelayMs": retry.BaseDelay = TimeSpan.FromMilliseconds(setting.Value.GetDouble()); break;
                                case "maxDelayMs": retry.MaxDelay = TimeSpan.FromMilliseconds(setting.Value.GetDouble()); break;
                                case "enableLogging": retry.EnableLogging = setting.Value.GetBoolean(); break;
                                case "logger":
                                    if (setting.Value.GetBoolean())
                                    {
                                        retry.Logger = recorders.Retry.Enqueue;
                                    }

                                    break;
                                default: throw Unknown("retry option", setting.Name);
                            }
                        }

                        retry.Sleeper = (_, _) => Task.CompletedTask;
                        options.Retry = retry;
                        break;
                    case "timeout":
                        var timeout = new HttpTimeoutConfig();
                        foreach (var setting in option.Value.EnumerateObject())
                        {
                            var span = TimeSpan.FromMilliseconds(setting.Value.GetDouble());
                            switch (setting.Name)
                            {
                                case "connectMs": timeout.ConnectTimeout = span; break;
                                case "apiMs": timeout.ApiTimeout = span; break;
                                case "downloadMs": timeout.DownloadTimeout = span; break;
                                case "uploadMs": timeout.UploadTimeout = span; break;
                                default: throw Unknown("timeout option", setting.Name);
                            }
                        }

                        options.Timeout = timeout;
                        break;
                    case "maxBatchSize":
                        options.MaxBatchSize = option.Value.GetInt32();
                        break;
                    case "maxDecompressedSize":
                        options.MaxDecompressedSize = option.Value.GetInt64();
                        break;
                    case "cacheTtlMs":
                        options.CacheTTL = TimeSpan.FromMilliseconds(option.Value.GetDouble());
                        break;
                    case "clientLogger":
                        if (option.Value.GetBoolean())
                        {
                            options.Logger = recorders.Client.Enqueue;
                        }

                        break;
                    default:
                        throw Unknown("option", option.Name);
                }
            }

            return options;
        }

        // The number of previous private keys a client holds has no public accessor: it is read
        // from the key ring the client keeps in its private _privateKeys field, from the ring's
        // private _previous list.
        private static int PreviousKeysHeld(CapsaraClient client)
        {
            var flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var ring = typeof(CapsaraClient).GetField("_privateKeys", flags)?.GetValue(client)
                ?? throw new XunitException("The client has no _privateKeys field.");
            var previous = ring.GetType().GetField("_previous", flags)?.GetValue(ring)
                ?? throw new XunitException("The key ring has no _previous list.");
            return ((System.Collections.ICollection)previous).Count;
        }

        // ---------------------------------------------------------------- client.construct

        /// <summary>
        /// The proxies a client takes from the environment the row gives, as "host:port" for https and http URLs
        /// (null for none), or the refusal of that environment.
        /// </summary>
        private static void RunProxy(JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "proxies", "taken", "error", "errorWithout");
            if (!Has(row, "values"))
            {
                RunProxyEnvironment(expect, Get(row, "env").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString(), StringComparer.Ordinal));
                return;
            }

            foreach (var value in Get(row, "values").EnumerateArray())
            {
                try
                {
                    RunProxyEnvironment(expect, new Dictionary<string, string?>(StringComparer.Ordinal) { ["HTTPS_PROXY"] = value.GetString() });
                }
                catch (Exception ex)
                {
                    throw new Xunit.Sdk.XunitException("HTTPS_PROXY=\"" + value.GetString() + "\": " + ex.Message);
                }
            }
        }

        private static void RunProxyEnvironment(JsonElement expect, Dictionary<string, string?> env)
        {
            Capsara.SDK.Internal.Http.ProxySettings? settings = null;
            CapsaraException? refused = null;
            try
            {
                settings = Capsara.SDK.Internal.Http.ProxySettings.From(name => env.TryGetValue(name, out var value) ? value : null);
            }
            catch (CapsaraException ex)
            {
                refused = ex;
            }

            static string? HostPort(Uri? proxy) => proxy == null ? null : proxy.Host + ":" + proxy.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (Has(expect, "taken") && Get(expect, "taken").GetBoolean())
            {
                Assert.True(refused == null, "The proxies were refused: " + refused);
            }

            if (Has(expect, "proxies"))
            {
                Assert.True(refused == null, "The proxies were refused: " + refused);
                var proxies = Get(expect, "proxies");
                Assert.Equal(Get(proxies, "https").ValueKind == JsonValueKind.Null ? null : Get(proxies, "https").GetString(), HostPort(settings!.HttpsProxy));
                Assert.Equal(Get(proxies, "http").ValueKind == JsonValueKind.Null ? null : Get(proxies, "http").GetString(), HostPort(settings!.HttpProxy));
            }

            if (Has(expect, "error"))
            {
                Assert.True(refused != null, "The proxies were taken, the row expects them to be refused.");
                AssertError(refused!, Get(expect, "error"));
            }

            if (Has(expect, "errorWithout"))
            {
                var texts = TextsOf(refused!);
                foreach (var forbidden in Get(expect, "errorWithout").EnumerateArray())
                {
                    Assert.False(texts.Contains(forbidden.GetString()!), "The error shows \"" + forbidden.GetString() + "\".");
                }
            }
        }

        private static void RunConstruct(RowRun run, JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "error", "baseUrl", "isAuthenticated", "previousKeysHeld");
            var recorders = new Recorders();
            var options = OptionsFor(run, row, recorders, false);

            // A client that holds a session logs out when it is disposed; this answers that without a network
            options.Transport = new StubHttpHandler(_ => StubHttpHandler.Json(HttpStatusCode.OK, "{}"));

            var baseUrlValue = Get(row, "baseUrl");
            var baseUrl = baseUrlValue.ValueKind == JsonValueKind.Null ? null : baseUrlValue.GetString();

            CapsaraClient? client = null;
            CapsaraException? refused = null;
            try
            {
                client = new CapsaraClient(baseUrl!, options);
            }
            catch (CapsaraException ex)
            {
                refused = ex;
            }

            try
            {
                if (Has(expect, "error"))
                {
                    Assert.True(refused != null, "The client was constructed, the row expects it to be refused.");
                    AssertError(refused!, Get(expect, "error"));
                    return;
                }

                if (refused != null)
                {
                    throw new XunitException($"The client was refused with {refused.Code}: {refused.Message}");
                }

                foreach (var member in expect.EnumerateObject())
                {
                    switch (member.Name)
                    {
                        case "baseUrl":
                            Assert.Equal(member.Value.GetString(), client!.BaseUrl);
                            break;
                        case "isAuthenticated":
                            Assert.Equal(member.Value.GetBoolean(), client!.IsAuthenticated);
                            break;
                        case "previousKeysHeld":
                            Assert.Equal(member.Value.GetInt32(), PreviousKeysHeld(client!));
                            break;
                        default:
                            throw Unknown("expectation", member.Name);
                    }
                }
            }
            finally
            {
                client?.Dispose();
            }
        }

        // ---------------------------------------------------------------- transport

        /// <summary>
        /// Every text a caller can read from an error: its message, string form, details and the readable
        /// members of it and of everything in its inner-exception chain. Stack traces are left out: they name
        /// source files, not requests.
        /// </summary>
        private static string TextsOf(Exception error)
        {
            var texts = new List<string>();
            var seen = new HashSet<Exception>();
            var pending = new Stack<Exception>();
            pending.Push(error);
            while (pending.Count > 0)
            {
                var current = pending.Pop();
                if (!seen.Add(current))
                {
                    continue;
                }

                texts.Add(current.Message);
                texts.Add(string.Join("\n", current.ToString().Split('\n').Where(line => !line.TrimStart().StartsWith("at ", StringComparison.Ordinal))));
                foreach (System.Collections.DictionaryEntry item in current.Data)
                {
                    texts.Add(Convert.ToString(item.Key, System.Globalization.CultureInfo.InvariantCulture) + "=" + Convert.ToString(item.Value, System.Globalization.CultureInfo.InvariantCulture));
                }

                foreach (var property in current.GetType().GetProperties(BindingFlags.Instance | BindingFlags.Public))
                {
                    if (property.GetIndexParameters().Length > 0 || property.Name == "StackTrace" || property.Name == "TargetSite")
                    {
                        continue;
                    }

                    object? member;
                    try
                    {
                        member = property.GetValue(current);
                    }
                    catch (TargetInvocationException)
                    {
                        continue;
                    }

                    switch (member)
                    {
                        case null:
                            break;
                        case Exception inner:
                            pending.Push(inner);
                            break;
                        case IEnumerable<Exception> inners:
                            foreach (var item in inners)
                            {
                                pending.Push(item);
                            }

                            break;
                        case string text:
                            texts.Add(text);
                            break;
                        case JsonElement json:
                            texts.Add(json.ToString());
                            break;
                        case Uri uri:
                            texts.Add(uri.OriginalString);
                            break;
                        case ValueType value:
                            texts.Add(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
                            break;
                    }
                }
            }

            return string.Join("\n", texts);
        }

        private static async Task<object?> TransportCallAsync(RowRun run, JsonElement call, CapsaraClient client)
        {
            var name = Str(call, "name");
            string[] allowed;
            switch (name)
            {
                case "downloadBlob": allowed = new[] { "name", "capsaId", "fileId", "signedSize" }; break;
                case "getAuditEntries": allowed = new[] { "name", "capsaId", "times" }; break;
                case "createAuditEntry": allowed = new[] { "name", "capsaId", "entry", "times" }; break;
                case "deleteCapsa": allowed = new[] { "name", "capsaId" }; break;
                case "login": allowed = new[] { "name", "credentials" }; break;
                case "sendCapsas": allowed = new[] { "name", "capsas", "fileBytes", "fileRandom" }; break;
                case "addPublicKey": allowed = new[] { "name", "key" }; break;
                default: throw Unknown("transport call", name);
            }

            foreach (var member in call.EnumerateObject())
            {
                if (!allowed.Contains(member.Name))
                {
                    throw Unknown(name + " member", member.Name);
                }
            }

            switch (name)
            {
                case "getAuditEntries":
                    // Made that many times in a row, one by one; the first failure ends the row
                    var times = Has(call, "times") ? Get(call, "times").GetInt32() : 1;
                    object? entries = null;
                    for (var i = 0; i < times; i++)
                    {
                        entries = await client.GetAuditEntriesAsync(Str(call, "capsaId"));
                    }

                    return entries;
                case "createAuditEntry":
                    var wanted = Get(call, "entry");
                    var entry = new CreateAuditEntryRequest { Action = Str(wanted, "action") };
                    if (Has(wanted, "details"))
                    {
                        entry.Details = ToDictionary(Get(wanted, "details"));
                    }

                    // Made that many times in a row, one by one; the first failure ends the row
                    var entryTimes = Has(call, "times") ? Get(call, "times").GetInt32() : 1;
                    object? recorded = null;
                    for (var i = 0; i < entryTimes; i++)
                    {
                        recorded = await client.CreateAuditEntryAsync(Str(call, "capsaId"), entry);
                    }

                    return recorded;
                case "deleteCapsa":
                    await client.DeleteCapsaAsync(Str(call, "capsaId"));
                    return null;
                case "login":
                    var credentials = Get(call, "credentials");
                    return await client.LoginAsync(new AuthCredentials(Str(credentials, "partyId"), Str(credentials, "password")));
                case "sendCapsas":
                    // The call logs in, sets the creator's key and sends the row's number of capsas (one by default),
                    // each with one file of "fileBytes" bytes when it is set
                    await client.LoginAsync(new AuthCredentials(run.CreatorId, "pw"));
                    client.SetPrivateKey(run.CreatorKey.PrivateKeyBundle);
                    var count = Has(call, "capsas") ? Get(call, "capsas").GetInt32() : 1;
                    var builders = new List<CapsaBuilder>();
                    try
                    {
                        for (var i = 0; i < count; i++)
                        {
                            var builder = await client.CreateCapsaBuilderAsync();
                            builders.Add(builder);
                            builder.AddRecipient("party_recipient").WithSubject("subject").WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
                            if (Has(call, "fileBytes"))
                            {
                                var size = Get(call, "fileBytes").GetInt32();
                                var content = Has(call, "fileRandom") && Get(call, "fileRandom").GetBoolean() ? RandomContent(size) : Filled(size);
                                builder.AddFile(content, "file.txt", "text/plain");
                            }
                        }

                        return await client.SendCapsasAsync(builders.ToArray());
                    }
                    finally
                    {
                        foreach (var builder in builders)
                        {
                            builder.Dispose();
                        }
                    }

                case "addPublicKey":
                    var generated = run.Named(Str(Get(call, "key"), "name"));
                    return await client.AddPublicKeyAsync(generated.PublicKeyBundle, generated.Fingerprint);
                default:
                    // The signed path of DownloadFileAsync and DownloadFileToAsync: from the download URL to the bytes checked against the signed size
                    var service = (DownloadService)(typeof(CapsaraClient).GetField("_downloadService", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(client)
                        ?? throw new XunitException("The client has no _downloadService field."));
                    var result = await service.DownloadSignedBlobAsync(Str(call, "capsaId"), Str(call, "fileId"), Get(call, "signedSize").GetInt64());
                    return result.Data;
            }
        }

        private static string DescribeChain(Exception? error)
        {
            var parts = new List<string>();
            for (var current = error; current != null; current = current.InnerException)
            {
                parts.Add(current.GetType().Name + ": " + current.Message);
            }

            return string.Join(" <- ", parts);
        }

        private static async Task RunTransportAsync(RowRun run, JsonElement row)
        {
            var expect = Get(row, "expect");
            ValidateKeys(expect, "error", "requests", "retries", "bytes", "errorWithout", "sendResult", "httpVersion", "refreshKeys", "auditKeys", "sendBodies");
            var call = Get(row, "call");
            var sending = Str(call, "name") == "sendCapsas";

            // A session row starts with no token and logs in; the login is answered outside the script, and a
            // refresh takes the next script entry like any other request
            var session = Has(row, "session") && Get(row, "session").GetBoolean();

            // A send needs a login, the limits and the parties' keys before the request under test
            Dictionary<string, (int Status, string Body)>? fixedAnswers = null;
            if (sending)
            {
                var creator = run.Named("creator");
                var recipient = run.Named("recipient");
                object Party(string id, TestKey key) => new Dictionary<string, object> { ["id"] = id, ["publicKeyBundle"] = key.PublicKeyBundle, ["fingerprint"] = key.Fingerprint };
                fixedAnswers = new Dictionary<string, (int Status, string Body)>
                {
                    ["POST /api/auth/login"] = (200, LoginJson(run.CreatorId)),
                    ["GET /api/limits"] = (500, "{}"),
                    ["POST /api/party/keys"] = (200, JsonSerializer.Serialize(new { parties = new[] { Party(run.CreatorId, creator), Party("party_recipient", recipient) } })),
                };
            }

            if (session)
            {
                fixedAnswers ??= new Dictionary<string, (int Status, string Body)>();
                fixedAnswers["POST /api/auth/login"] = (200, JsonSerializer.Serialize(new
                {
                    party = new { id = run.CreatorId, email = "test@example.com", name = "Test User", kind = "user" },
                    accessToken = "access-1",
                    refreshToken = "refresh-1",
                    expiresIn = 900,
                }));
            }

            if (Has(row, "downloadRespond"))
            {
                // The download URL answer of the row, in place of the fault server's own
                var downloadRespond = Get(row, "downloadRespond");
                fixedAnswers ??= new Dictionary<string, (int Status, string Body)>();
                fixedAnswers["GET /api/capsas/" + Str(call, "capsaId") + "/files/" + Str(call, "fileId") + "/download"] =
                    (Get(downloadRespond, "status").GetInt32(), Get(downloadRespond, "body").GetRawText());
            }

            using var server = new TransportFaultServer(Get(row, "script"), fixedAnswers, sending ? "POST /api/party/keys" : null);

            // Retries are off unless the row sets them; the client holds a token, so nothing logs in (a send logs in)
            var recorders = new Recorders();
            var options = OptionsFor(run, row, recorders, true);
            if (!sending && !session)
            {
                options.AccessToken = "access-1";
            }

            // Each retry is recorded
            options.Retry!.EnableLogging = true;
            options.Retry.Logger = recorders.Retry.Enqueue;
            var blob = Str(call, "name") == "downloadBlob";
            using var client = new CapsaraClient(blob || sending ? server.Origin : server.ScriptOrigin, options);

            object? result = null;
            Exception? refusal = null;
            if (session)
            {
                await client.LoginAsync(new AuthCredentials(run.CreatorId, "pw"));
            }

            try
            {
                result = await TransportCallAsync(run, call, client);
            }
            catch (Exception ex)
            {
                refusal = ex;
            }

            // A row that expects no refusal expects the call to succeed, whatever else it counts
            if (!Has(expect, "error") && !Has(expect, "errorWithout") && refusal != null)
            {
                throw new XunitException("The call was refused: " + refusal);
            }

            foreach (var member in expect.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "error":
                        Assert.True(refusal != null, "The call was not refused, the row expects " + member.Value.GetRawText());
                        var refused = refusal as CapsaraException
                            ?? throw new XunitException("The call was refused with " + refusal!.GetType().Name + ": " + refusal.Message);
                        AssertError(refused, member.Value);
                        break;
                    case "requests":
                        Assert.True(member.Value.GetInt32() == server.Served.Count, "The server answered " + string.Join(", ", server.Served) + "; the row expects " + member.Value.GetInt32() + " requests.");
                        break;
                    case "retries":
                        Assert.True(member.Value.GetInt32() == recorders.Retry.Count(m => m.StartsWith("[Capsara SDK] Retry ", StringComparison.Ordinal)), "The retry messages are " + string.Join(", ", recorders.Retry) + "; the row expects " + member.Value.GetInt32() + " retries. The call failed with " + DescribeChain(refusal));
                        break;
                    case "httpVersion":
                        // Every request the script served used this version
                        foreach (var version in server.ServedVersions)
                        {
                            Assert.Equal(member.Value.GetString(), version);
                        }

                        break;
                    case "sendResult":
                        Assert.True(refusal == null, "The call was refused: " + refusal);
                        var sent = Assert.IsType<SendResult>(result);
                        Assert.Equal(Get(member.Value, "successful").GetInt32(), sent.Successful);
                        Assert.Equal(Get(member.Value, "failed").GetInt32(), sent.Failed);
                        if (Has(member.Value, "code"))
                        {
                            Assert.Equal(Str(member.Value, "code"), sent.Errors![0].Code);
                        }

                        if (Has(member.Value, "message"))
                        {
                            Assert.Equal(Str(member.Value, "message"), sent.Errors![0].Error);
                        }

                        if (Has(member.Value, "details"))
                        {
                            var details = sent.Errors![0].Details;
                            Assert.True(details.HasValue, "The first failure has no details.");
                            Assert.True(
                                JsonEquals(Get(member.Value, "details"), details!.Value),
                                $"The failure details are {details.Value.GetRawText()}, the row expects {Get(member.Value, "details").GetRawText()}.");
                        }

                        if (Has(member.Value, "retryAfter"))
                        {
                            Assert.Equal((int?)Get(member.Value, "retryAfter").GetInt32(), sent.Errors![0].RetryAfter);
                        }

                        if (Has(member.Value, "requestId"))
                        {
                            Assert.Equal(Str(member.Value, "requestId"), sent.Errors![0].RequestId);
                        }

                        break;
                    case "bytes":
                        Assert.True(refusal == null, "The call was refused: " + refusal);
                        Assert.Equal(member.Value.GetInt32(), ((byte[])result!).Length);
                        break;
                    case "refreshKeys":
                        AssertIdempotencyKeys(server, member.Value, "^POST /api/auth/refresh$", "refreshes");
                        break;
                    case "sendBodies":
                        AssertSendBodies(server, member.Value);
                        break;
                    case "auditKeys":
                        AssertIdempotencyKeys(server, member.Value, "^POST /api/capsas/[^/]+/audit$", "audit entries");
                        break;
                    case "errorWithout":
                        Assert.True(refusal != null, "The call was expected to fail.");
                        var texts = TextsOf(refusal!);
                        foreach (var forbidden in member.Value.EnumerateArray())
                        {
                            Assert.False(texts.Contains(forbidden.GetString()!), "The error shows \"" + forbidden.GetString() + "\".");
                        }

                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        /// <summary>
        /// Exactly <c>count</c> served requests matched the request pattern (the refresh, or an audit entry), each with
        /// one Idempotency-Key of 22 base64url characters that decode to 16 bytes; with <c>same</c> true all equal,
        /// with false no two equal.
        /// </summary>
        private static void AssertIdempotencyKeys(TransportFaultServer server, JsonElement expected, string request, string what)
        {
            ValidateKeys(expected, "count", "same");
            var served = server.Served;
            var keys = server.ServedKeys;
            var refreshKeys = new List<string?>();
            for (var i = 0; i < served.Count; i++)
            {
                if (Regex.IsMatch(served[i], request))
                {
                    refreshKeys.Add(keys[i]);
                }
            }

            Assert.True(
                Get(expected, "count").GetInt32() == refreshKeys.Count,
                "The server answered " + string.Join(", ", served) + "; the row expects " + Get(expected, "count").GetInt32() + " " + what + ".");
            foreach (var key in refreshKeys)
            {
                Assert.True(key != null, "One of the " + what + " carried no Idempotency-Key.");
                Assert.True(Regex.IsMatch(key!, "^[A-Za-z0-9_-]{21}[AQgw]$"), "One of the " + what + " carried a malformed Idempotency-Key.");
                Assert.Equal(16, Capsara.SDK.Internal.Crypto.Base64Url.Decode(key!).Length);
            }

            if (Has(expected, "same"))
            {
                var distinct = refreshKeys.Distinct(StringComparer.Ordinal).Count();
                if (Get(expected, "same").GetBoolean())
                {
                    Assert.True(distinct == 1, "The " + what + " carried " + distinct + " different keys; the row expects one.");
                }
                else
                {
                    Assert.True(distinct == refreshKeys.Count, "Two of the " + what + " carried the same key; the row expects each to differ.");
                }
            }
        }

        /// <summary>
        /// The body of each send the script answered after reading it in full: exactly <c>count</c> of them; with
        /// <c>same</c> true all byte for byte equal, with false no two equal.
        /// </summary>
        private static void AssertSendBodies(TransportFaultServer server, JsonElement expected)
        {
            ValidateKeys(expected, "count", "same");
            var served = server.Served;
            var hashes = server.ServedBodyHashes;
            var sends = new List<string?>();
            for (var i = 0; i < served.Count; i++)
            {
                if (served[i] == "POST /api/capsas")
                {
                    sends.Add(hashes[i]);
                }
            }

            Assert.True(
                Get(expected, "count").GetInt32() == sends.Count,
                "The server answered " + string.Join(", ", served) + "; the row expects " + Get(expected, "count").GetInt32() + " sends.");
            Assert.True(sends.All(hash => hash != null), "A send was answered before its body was read in full.");
            if (Has(expected, "same"))
            {
                var distinct = sends.Distinct(StringComparer.Ordinal).Count();
                if (Get(expected, "same").GetBoolean())
                {
                    Assert.True(distinct == 1, "The sends carried " + distinct + " different bodies; the row expects one.");
                }
                else
                {
                    Assert.True(distinct == sends.Count, "Two sends carried the same body; the row expects each to differ.");
                }
            }
        }

        // ---------------------------------------------------------------- null arguments

        /// <summary>Calls the member with every required argument null: the overload that takes exactly those.</summary>
        private static async Task CallWithNullsAsync(RowRun run, JsonElement call)
        {
            var name = Str(call, "type") + "." + Str(call, "member");
            switch (name)
            {
                case "CapsaraClient.constructor":
                    new CapsaraClient(null!).Dispose();
                    return;
                case "CapsaraClient.verifyCapsa":
                    CapsaraClient.VerifyCapsa(null!, null!);
                    return;
                case "ExpectedCreatorKey.fromBundle":
                    ExpectedCreatorKey.FromBundle(null!);
                    return;
                case "ExpectedCreatorKey.fromFingerprint":
                    ExpectedCreatorKey.FromFingerprint(null!);
                    return;
                case "OnBehalfOf.parties":
                    OnBehalfOf.Parties((string[])null!);
                    return;
                case "FileInput.fromBytes":
                    FileInput.FromBytes(null!, null!);
                    return;
                case "FileInput.fromPath":
                    FileInput.FromPath(null!);
                    return;
                case "FileInput.fromStream":
                    FileInput.FromStream(null!, null!);
                    return;
                case "FileInput.withMimetype":
                    FileInput.FromBytes(new byte[] { 0x41 }, "a.txt").WithMimetype(null!);
                    return;
                case "FileInput.withTransform":
                    FileInput.FromBytes(new byte[] { 0x41 }, "a.txt").WithTransform(null!);
                    return;
                case "AuthCredentials.constructor":
                    new AuthCredentials(null!, null!);
                    return;
                case "CreateAuditEntryRequest.constructor":
                    new CreateAuditEntryRequest(null!);
                    return;
                case "DecryptedFileResult.sanitizeFilename":
                    DecryptedFileResult.SanitizeFilename(null!);
                    return;
                case "GeneratedKeyBundle.constructor":
                    new GeneratedKeyBundle(null!, null!, null!);
                    return;
                case "PublicKeyBundle.constructor":
                    new PublicKeyBundle(null!, null!, null!, null!);
                    return;
                case "PublicKeyBundle.fromJson":
                    PublicKeyBundle.FromJson(null!);
                    return;
                case "FileInput.constructor":
                    throw new XunitException(".NET's FileInput constructor takes no argument, so there is no filename to leave null.");
            }

            if (Str(call, "type") == "CapsaBuilder")
            {
                using var builder = new CapsaBuilder(run.CreatorId, run.CreatorKey.PrivateKeyBundle, null);
                CallOnBuilder(name, builder);
                return;
            }

            using var client = new CapsaraClient("http://127.0.0.1:1");
            await CallOnClientAsync(name, client);
        }

        private static void CallOnBuilder(string name, CapsaBuilder builder)
        {
            switch (name)
            {
                case "CapsaBuilder.addFile": builder.AddFile((FileInput)null!); return;
                case "CapsaBuilder.addFiles": builder.AddFiles((string[])null!); return;
                case "CapsaBuilder.addJsonFile": builder.AddJsonFile(null!, null!); return;
                case "CapsaBuilder.addRecipient": builder.AddRecipient(null!); return;
                case "CapsaBuilder.addRecipients": builder.AddRecipients((string[])null!); return;
                case "CapsaBuilder.addTextFile": builder.AddTextFile(null!, null!); return;
                case "CapsaBuilder.withBody": builder.WithBody(null!); return;
                case "CapsaBuilder.withMetadata": builder.WithMetadata(null!); return;
                case "CapsaBuilder.withStructured": builder.WithStructured((object)null!); return;
                case "CapsaBuilder.withSubject": builder.WithSubject(null!); return;
                default: throw Unknown("member", name);
            }
        }

        private static async Task CallOnClientAsync(string name, CapsaraClient client)
        {
            switch (name)
            {
                case "CapsaraClient.addPreviousPrivateKey": client.AddPreviousPrivateKey(null!); return;
                case "CapsaraClient.addPreviousPrivateKeys": client.AddPreviousPrivateKeys((string[])null!); return;
                case "CapsaraClient.addPublicKey": await client.AddPublicKeyAsync(null!, null!); return;
                case "CapsaraClient.createAuditEntry": await client.CreateAuditEntryAsync(null!, null!); return;
                case "CapsaraClient.deleteCapsa": await client.DeleteCapsaAsync(null!); return;
                case "CapsaraClient.downloadFile": await client.DownloadFileAsync(null!, null!); return;
                case "CapsaraClient.downloadFileTo": await client.DownloadFileToAsync(null!, null!, null!); return;
                case "CapsaraClient.getAuditEntries": await client.GetAuditEntriesAsync(null!); return;
                case "CapsaraClient.getCapsa": await client.GetCapsaAsync(null!); return;
                case "CapsaraClient.getCapsaRaw": await client.GetCapsaRawAsync(null!); return;
                case "CapsaraClient.getCapsaWithFiles": await client.GetCapsaWithFilesAsync(null!); return;
#pragma warning disable CS0618
                case "CapsaraClient.getDecryptedCapsa": await client.GetDecryptedCapsaAsync(null!); return;
#pragma warning restore CS0618
                case "CapsaraClient.login": await client.LoginAsync(null!); return;
                case "CapsaraClient.sendCapsas": await client.SendCapsasAsync(null!); return;
                case "CapsaraClient.setPrivateKey": client.SetPrivateKey(null!); return;
                default: throw Unknown("member", name);
            }
        }

        private static async Task RunNullArgumentAsync(RowRun run, JsonElement row)
        {
            ValidateKeys(Get(row, "expect"), "error");
            Exception? refusal = null;
            try
            {
                await CallWithNullsAsync(run, Get(row, "call"));
            }
            catch (Exception ex)
            {
                refusal = ex;
            }

            var refused = refusal as CapsaraException
                ?? throw new XunitException(refusal == null
                    ? "The call was not refused, the row expects " + Get(Get(row, "expect"), "error").GetRawText()
                    : "The call failed with " + refusal.GetType().Name + ": " + refusal.Message);
            AssertError(refused, Get(Get(row, "expect"), "error"));
        }

        // ---------------------------------------------------------------- client.call

        private static string LoginJson(string partyId) =>
            TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse(partyId));

        /// <summary>A value with every key placeholder replaced: {"$publicBundle": name} is the public bundle of that generated key, {"$fingerprint": name} its fingerprint.</summary>
        private static object? WithKeys(RowRun run, JsonElement value)
        {
            switch (value.ValueKind)
            {
                case JsonValueKind.Array:
                    return value.EnumerateArray().Select(item => WithKeys(run, item)).ToList();
                case JsonValueKind.Object:
                    if (value.TryGetProperty("$publicBundle", out var bundle))
                    {
                        return ToElement(run.Named(bundle.GetString()!).PublicKeyBundle);
                    }

                    if (value.TryGetProperty("$fingerprint", out var fingerprint))
                    {
                        return run.Named(fingerprint.GetString()!).Fingerprint;
                    }

                    var copy = new Dictionary<string, object?>();
                    foreach (var member in value.EnumerateObject())
                    {
                        copy[member.Name] = WithKeys(run, member.Value);
                    }

                    return copy;
                default:
                    return value;
            }
        }

        private static JsonElement WithKeysResolved(RowRun run, JsonElement value) => ToElement(WithKeys(run, value));

        private static async Task RunClientCallAsync(RowRun run, JsonElement row)
        {
            var expect = WithKeysResolved(run, Get(row, "expect"));
            ValidateKeys(
                expect,
                "error",
                "sent",
                "request",
                "requests",
                "result",
                "statuses",
                "actions",
                "builder",
                "keyBundle",
                "previousKeysHeld",
                "callbackError",
                "callbackCalled",
                "retryMessages",
                "retryLog",
                "logWithout",
                "clientLogIncludes",
                "refreshes");

            var respondStatus = 500;
            var respondBody = "{}";
            if (Has(row, "respond"))
            {
                var respond = Get(row, "respond");
                respondStatus = Get(respond, "status").GetInt32();
                respondBody = WithKeysResolved(run, Get(respond, "body")).GetRawText();
            }

            var loginJson = LoginJson(run.CreatorId);
            var loginStatus = HttpStatusCode.OK;
            if (Has(row, "loginRespond"))
            {
                var loginRespond = Get(row, "loginRespond");
                loginStatus = (HttpStatusCode)Get(loginRespond, "status").GetInt32();
                loginJson = Get(loginRespond, "body").GetRawText();
            }

            // A refresh gets the row's refresh answer, when it gives one
            JsonElement? refreshAnswer = Has(row, "refreshRespond") ? Get(row, "refreshRespond") : null;
            var handler = new StubHttpHandler(r =>
            {
                if (r.Path == "/api/auth/login")
                {
                    return StubHttpHandler.Json(loginStatus, loginJson);
                }

                if (r.Path == "/api/auth/refresh" && refreshAnswer is JsonElement refresh)
                {
                    return StubHttpHandler.Json((HttpStatusCode)Get(refresh, "status").GetInt32(), Get(refresh, "body").GetRawText());
                }

                return StubHttpHandler.Json((HttpStatusCode)respondStatus, respondBody);
            });

            var recorders = new Recorders();
            var options = OptionsFor(run, row, recorders, true);
            options.Transport = handler;
            var client = new CapsaraClient(FakeBaseUrl, options);
            var made = new List<CapsaBuilder>();
            try
            {
                if (Has(row, "setup"))
                {
                    foreach (var entry in Get(row, "setup").EnumerateArray())
                    {
                        var name = entry.GetString()!;
                        switch (name)
                        {
                            case "login":
                                await client.LoginAsync(new AuthCredentials(run.CreatorId, "password"));
                                break;
                            case "setPrivateKey":
                                client.SetPrivateKey(run.CreatorKey.PrivateKeyBundle);
                                break;
                            case "close":
                                client.Dispose();
                                break;
                            case "loginFails":
                                try
                                {
                                    await client.LoginAsync(new AuthCredentials(run.CreatorId, "password"));
                                }
                                catch (CapsaraException)
                                {
                                }

                                break;
                            case "getLimits":
                                await client.GetLimitsAsync();
                                break;
                            case "clearCache":
                                client.ClearCache();
                                break;
                            default:
                                throw Unknown("setup entry", name);
                        }
                    }
                }

                var before = handler.Requests.Count;
                var call = Get(row, "call");
                var state = new CallState();
                object? result = null;
                Exception? thrown = null;
                try
                {
                    result = await CallAsync(run, client, call, made, state);
                }
                catch (Exception ex)
                {
                    thrown = ex;
                }

                var requests = handler.Requests.Skip(before).ToList();
                CheckCall(run, client, expect, result, thrown, requests, recorders, state);

                if (result is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }
            finally
            {
                foreach (var builder in made)
                {
                    builder.Dispose();
                }

                client.Dispose();
            }
        }

        /// <summary>What a call leaves behind for the expectations: the exception its callback threw and whether it ran.</summary>
        private sealed class CallState
        {
            public Exception? CallbackFailure { get; set; }

            public bool CallbackCalled { get; set; }
        }

        private static async Task<object?> CallAsync(RowRun run, CapsaraClient client, JsonElement call, List<CapsaBuilder> made, CallState state)
        {
            var name = Str(call, "name");
            OnBehalfOf? onBehalf = HasValue(call, "onBehalfOf") ? run.OnBehalf(Get(call, "onBehalfOf")) : null;
            switch (name)
            {
                case "getCapsa":
                    return await client.GetCapsaAsync(run.Text(Get(call, "capsaId")), onBehalf);
                case "getCapsaRaw":
                    return await client.GetCapsaRawAsync(run.Text(Get(call, "capsaId")), onBehalf);
                case "getDecryptedCapsa":
#pragma warning disable CS0618
                    return await client.GetDecryptedCapsaAsync(run.Text(Get(call, "capsaId")), onBehalf);
#pragma warning restore CS0618
                case "deleteCapsa":
                    await client.DeleteCapsaAsync(run.Text(Get(call, "capsaId")));
                    return null;
                case "getAuditEntries":
                    if (onBehalf != null)
                    {
                        throw Unknown("argument of getAuditEntries", "onBehalfOf");
                    }

                    if (Has(call, "filters"))
                    {
                        var auditFilters = new GetAuditEntriesFilters();
                        if (Has(Get(call, "filters"), "page"))
                        {
                            auditFilters.Page = Get(Get(call, "filters"), "page").GetInt32();
                        }

                        if (Has(Get(call, "filters"), "limit"))
                        {
                            auditFilters.Limit = Get(Get(call, "filters"), "limit").GetInt32();
                        }

                        if (Has(Get(call, "filters"), "party"))
                        {
                            auditFilters.Party = Get(Get(call, "filters"), "party").GetString();
                        }

                        return await client.GetAuditEntriesAsync(run.Text(Get(call, "capsaId")), auditFilters);
                    }

                    return await client.GetAuditEntriesAsync(run.Text(Get(call, "capsaId")));
                case "downloadFile":
                    return await client.DownloadFileAsync(run.Text(Get(call, "capsaId")), run.Text(Get(call, "fileId")), onBehalf);
                case "downloadFileTo":
                    using (var destination = new MemoryStream())
                    {
                        return await client.DownloadFileToAsync(run.Text(Get(call, "capsaId")), run.Text(Get(call, "fileId")), destination, onBehalf);
                    }

                case "createAuditEntry":
                    var wantedEntry = Get(call, "entry");
                    var entry = new CreateAuditEntryRequest { Action = Str(wantedEntry, "action") };
                    if (Has(wantedEntry, "details"))
                    {
                        // {"$notSerializable": true} is data that refers to itself, as for addJsonFile
                        entry.Details = Has(Get(wantedEntry, "details"), "$notSerializable")
                            ? (Dictionary<string, object>)JsonDataOf(Get(wantedEntry, "details"))
                            : ToDictionary(Get(wantedEntry, "details"));
                    }

                    if (HasValue(wantedEntry, "onBehalfOf"))
                    {
                        entry.OnBehalfOf = run.OnBehalf(Get(wantedEntry, "onBehalfOf"));
                    }

                    return await client.CreateAuditEntryAsync(run.Text(Get(call, "capsaId")), entry);
                case "listCapsas":
                    CapsaListFilters? filters = null;
                    if (Has(call, "filters"))
                    {
                        filters = new CapsaListFilters();
                        foreach (var filter in Get(call, "filters").EnumerateObject())
                        {
                            switch (filter.Name)
                            {
                                case "startDate": filters.StartDate = filter.Value.GetString(); break;
                                case "endDate": filters.EndDate = filter.Value.GetString(); break;
                                case "expiringBefore": filters.ExpiringBefore = filter.Value.GetString(); break;
                                case "createdBy": filters.CreatedBy = filter.Value.GetString(); break;
                                default: throw Unknown("filter", filter.Name);
                            }
                        }
                    }

                    return await client.ListCapsasAsync(filters);
                case "login":
                    var credentials = Get(call, "credentials");
                    return await client.LoginAsync(new AuthCredentials(Str(credentials, "partyId"), Str(credentials, "password")));
                case "logout":
                    return await client.LogoutAsync();
                case "isAuthenticated":
                    return client.IsAuthenticated;
                case "clearCache":
                    client.ClearCache();
                    return null;
                case "close":
                    for (var i = 0; i < Get(call, "times").GetInt32(); i++)
                    {
                        client.Dispose();
                    }

                    return null;
                case "createCapsaBuilder":
                    var created = await client.CreateCapsaBuilderAsync();
                    made.Add(created);
                    return created;
                case "sendCapsas":
                    var builders = new List<CapsaBuilder>();
                    foreach (var wanted in Get(call, "builders").EnumerateArray())
                    {
                        var builder = await client.CreateCapsaBuilderAsync();
                        made.Add(builder);
                        builders.Add(builder);
                        var ctx = new BuilderCtx(run, builder);
                        foreach (var step in Get(wanted, "steps").EnumerateArray())
                        {
                            ApplyStep(ctx, step);
                        }
                    }

                    return await client.SendCapsasAsync(builders.ToArray());
                case "getLimits":
                    return await client.GetLimitsAsync();
                case "setPrivateKey":
                    client.SetPrivateKey(run.KeyText(Get(call, "key")));
                    return null;
                case "addPreviousPrivateKey":
                    client.AddPreviousPrivateKey(run.KeyText(Get(call, "key")));
                    return null;
                case "addPublicKey":
                    var generated = run.Named(Str(Get(call, "key"), "name"));
                    // The bundle given: the generated public one, an object stated by the row, that one with
                    // members added, or the generated private key bundle
                    var given = generated.PublicKeyBundle;
                    if (Has(call, "bundle"))
                    {
                        var stated = Get(call, "bundle");
                        if (stated.ValueKind == JsonValueKind.String && stated.GetString() == "private")
                        {
                            given = PublicKeyBundle.FromJson(generated.PrivateKeyBundle);
                        }
                        else if (Has(stated, "value"))
                        {
                            given = PublicKeyBundle.FromJson(Get(stated, "value").GetRawText());
                        }
                        else if (Has(stated, "publicPlus"))
                        {
                            var plus = System.Text.Json.Nodes.JsonNode.Parse(generated.PublicKeyBundle.ToJson())!.AsObject();
                            foreach (var member in Get(stated, "publicPlus").EnumerateObject())
                            {
                                plus[member.Name] = System.Text.Json.Nodes.JsonNode.Parse(member.Value.GetRawText());
                            }
                            given = PublicKeyBundle.FromJson(plus.ToJsonString());
                        }
                    }
                    return await client.AddPublicKeyAsync(given, generated.Fingerprint);
                case "addPreviousPrivateKeys":
                    client.AddPreviousPrivateKeys(Get(call, "keys").EnumerateArray().Select(run.KeyText).ToArray());
                    return null;
                case "getCurrentPublicKey":
                    return await client.GetCurrentPublicKeyAsync();
                case "getKeyHistory":
                    return await client.GetKeyHistoryAsync();
                case "rotateKey":
                    var callback = Str(call, "callback");
                    if (callback != "fails" && callback != "succeeds")
                    {
                        throw Unknown("callback", callback);
                    }

                    var rotation = new RotateKeyOptions
                    {
                        OnKeyBundleGenerated = _ =>
                        {
                            state.CallbackCalled = true;
                            if (callback == "fails")
                            {
                                state.CallbackFailure = new InvalidOperationException("The callback failed.");
                                throw state.CallbackFailure;
                            }

                            return Task.CompletedTask;
                        },
                    };
                    return await client.RotateKeyAsync(rotation);
                case "generateKeyBundle":
                    return CapsaraClient.GenerateKeyBundle();
                case "generateKeyBundleAsync":
                    return await CapsaraClient.GenerateKeyBundleAsync();
                case "verifyCapsa":
                    // A null fingerprint leaves the options with no expected creator key
                    var verifyOptions = HasValue(call, "expectedCreatorKeyFingerprint")
                        ? new VerifyCapsaOptions { ExpectedCreatorKey = ExpectedCreatorKey.FromFingerprint(Str(call, "expectedCreatorKeyFingerprint")) }
                        : Has(call, "expectedCreatorKeyFingerprint") ? new VerifyCapsaOptions() : null;
                    return CapsaraClient.VerifyCapsa(CapsaTextOf(Get(call, "capsaText")), run.Text(Get(call, "capsaId")), verifyOptions);
                default:
                    throw Unknown("call", name);
            }
        }

        /// <summary>
        /// The capsa text of a verify row: a string is itself, {"$capsaVector": id, "response": n} is the capsa of
        /// that response of that vector of this SDK's copy of pq1/capsa.json, as JSON text.
        /// </summary>
        private static string CapsaTextOf(JsonElement value)
        {
            if (value.ValueKind == JsonValueKind.String)
            {
                return value.GetString()!;
            }

            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory != null && !File.Exists(Path.Combine(directory.FullName, "tests", "Capsara.SDK.Tests", "Fixtures", "pq1", "capsa.json")))
            {
                directory = directory.Parent;
            }

            if (directory == null)
            {
                throw new XunitException("The capsa vectors (Fixtures/pq1/capsa.json) were not found.");
            }

            using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory.FullName, "tests", "Capsara.SDK.Tests", "Fixtures", "pq1", "capsa.json")));
            var wanted = Str(value, "$capsaVector");
            var response = Has(value, "response") ? Get(value, "response").GetInt32() : 0;
            foreach (var vector in document.RootElement.GetProperty("vectors").EnumerateArray())
            {
                if (vector.GetProperty("id").GetString() == wanted)
                {
                    return vector.GetProperty("responses")[response].GetProperty("capsa").GetRawText();
                }
            }

            throw new XunitException("Unknown capsa vector \"" + wanted + "\".");
        }

        private static void CheckCall(
            RowRun run,
            CapsaraClient client,
            JsonElement expect,
            object? result,
            Exception? thrown,
            List<RecordedRequest> requests,
            Recorders recorders,
            CallState state)
        {
            var needsResult = new[] { "result", "statuses", "actions", "builder", "keyBundle" }.Any(key => Has(expect, key));
            if (Has(expect, "error"))
            {
                Assert.True(thrown != null, "The call succeeded, the row expects it to be refused.");
                var refused = thrown as CapsaraException;
                if (refused == null)
                {
                    throw new XunitException($"The call failed with {thrown!.GetType().Name}, not a CapsaraException: {thrown.Message}");
                }

                AssertError(refused, Get(expect, "error"));
            }
            else if (needsResult && thrown != null)
            {
                throw new XunitException($"The call failed with {thrown.GetType().Name}: {thrown.Message}");
            }

            foreach (var member in expect.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "error":
                        break;
                    case "sent":
                        Assert.Equal(member.Value.GetBoolean(), requests.Count > 0);
                        break;
                    case "requests":
                        Assert.Equal(member.Value.GetInt32(), requests.Count);
                        break;
                    case "refreshes":
                        Assert.Equal(member.Value.GetInt32(), requests.Count(r => r.Path == "/api/auth/refresh"));
                        break;
                    case "request":
                        CheckRequest(member.Value, requests);
                        break;
                    case "result":
                        CheckResult(member.Value, result);
                        break;
                    case "statuses":
                        CheckStatuses(member.Value, result);
                        break;
                    case "actions":
                        CheckActions(member.Value, result);
                        break;
                    case "builder":
                        CheckReturnedBuilder(run, member.Value, result);
                        break;
                    case "keyBundle":
                        CheckKeyBundle(member.Value, result, client);
                        break;
                    case "previousKeysHeld":
                        Assert.Equal(member.Value.GetInt32(), PreviousKeysHeld(client));
                        break;
                    case "callbackError":
                        Assert.True(member.Value.GetBoolean(), "A callbackError of false is not handled.");
                        Assert.NotNull(state.CallbackFailure);
                        Assert.Same(state.CallbackFailure, thrown);
                        break;
                    case "callbackCalled":
                        Assert.Equal(member.Value.GetBoolean(), state.CallbackCalled);
                        break;
                    case "retryMessages":
                        foreach (var logger in member.Value.EnumerateObject())
                        {
                            switch (logger.Name)
                            {
                                case "client":
                                    Assert.Equal(logger.Value.GetBoolean(), !recorders.Client.IsEmpty);
                                    break;
                                case "retry":
                                    Assert.Equal(logger.Value.GetBoolean(), !recorders.Retry.IsEmpty);
                                    break;
                                default:
                                    throw Unknown("logger", logger.Name);
                            }
                        }

                        break;
                    case "retryLog":
                        // The messages the retry logger received, word for word and in order
                        Assert.Equal(member.Value.EnumerateArray().Select(m => m.GetString()!).ToList(), recorders.Retry.ToList());
                        break;
                    case "clientLogIncludes":
                        foreach (var message in member.Value.EnumerateArray())
                        {
                            Assert.Contains(message.GetString(), recorders.Client);
                        }

                        break;
                    case "logWithout":
                        var logged = string.Join(" | ", recorders.Retry.Concat(recorders.Client));
                        foreach (var forbidden in member.Value.EnumerateArray())
                        {
                            Assert.False(logged.Contains(forbidden.GetString()!), "A log message holds \"" + forbidden.GetString() + "\": " + logged);
                        }

                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static void CheckRequest(JsonElement expected, List<RecordedRequest> requests)
        {
            Assert.True(requests.Count > 0, "No request reached the fake after the set-up.");
            var first = requests[0];
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "method":
                        Assert.Equal(member.Value.GetString(), first.Method.Method);
                        break;
                    case "path":
                        Assert.Equal(member.Value.GetString(), first.Path);
                        break;
                    case "query":
                        var wanted = member.Value.EnumerateArray().Select(pair => new[] { pair[0].GetString()!, pair[1].GetString()! }).ToList();
                        var actual = QueryPairs(first.Uri?.Query ?? string.Empty);
                        Assert.Equal(wanted.Select(p => p[0] + "=" + p[1]).ToList(), actual.Select(p => p[0] + "=" + p[1]).ToList());
                        break;
                    case "body":
                        Assert.NotNull(first.Body);
                        using (var body = JsonDocument.Parse(first.Body!))
                        {
                            Assert.True(
                                JsonEquals(member.Value, body.RootElement),
                                $"The request body is {body.RootElement.GetRawText()}, the row expects {member.Value.GetRawText()}.");
                        }

                        break;
                    case "accept":
                        Assert.Equal(member.Value.GetString(), first.Accept);
                        break;
                    case "authorization":
                        Assert.Equal(member.Value.ValueKind == JsonValueKind.Null ? null : member.Value.GetString(), first.Authorization);
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static List<string[]> QueryPairs(string rawQuery)
        {
            var pairs = new List<string[]>();
            var text = rawQuery.TrimStart('?');
            if (text.Length == 0)
            {
                return pairs;
            }

            foreach (var part in text.Split('&'))
            {
                var at = part.IndexOf('=');
                var name = at < 0 ? part : part.Substring(0, at);
                var value = at < 0 ? string.Empty : part.Substring(at + 1);
                pairs.Add(new[] { Uri.UnescapeDataString(name), Uri.UnescapeDataString(value) });
            }

            return pairs;
        }

        private static void CheckResult(JsonElement expected, object? result)
        {
            switch (expected.ValueKind)
            {
                case JsonValueKind.Null:
                    Assert.Null(result);
                    return;
                case JsonValueKind.True:
                case JsonValueKind.False:
                    Assert.Equal(expected.GetBoolean(), Assert.IsType<bool>(result));
                    return;
                case JsonValueKind.Object:
                    Assert.NotNull(result);
                    foreach (var member in expected.EnumerateObject())
                    {
                        var property = result!.GetType().GetProperty(
                            member.Name,
                            BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
                        Assert.True(property != null, $"The result has no member \"{member.Name}\".");
                        var actual = ToElement(property!.GetValue(result));
                        Assert.True(
                            JsonEquals(member.Value, actual),
                            $"The result member \"{member.Name}\" is {actual.GetRawText()}, the row expects {member.Value.GetRawText()}.");
                    }

                    return;
                default:
                    throw Unknown("result", expected.GetRawText());
            }
        }

        // The status is an enum here: an unknown status does not keep its text, so only "unknown" is checked.
        private static void CheckStatuses(JsonElement expected, object? result)
        {
            var list = Assert.IsType<CapsaListResponse>(result);
            var wanted = expected.EnumerateArray().ToList();
            Assert.Equal(wanted.Count, list.Capsas.Length);
            for (var i = 0; i < wanted.Count; i++)
            {
                var status = Get(wanted[i], "status");
                CapsaStatus? expectedStatus;
                if (status.ValueKind == JsonValueKind.Null)
                {
                    expectedStatus = null;
                }
                else
                {
                    switch (status.GetString())
                    {
                        case "active": expectedStatus = CapsaStatus.Active; break;
                        case "expired": expectedStatus = CapsaStatus.Expired; break;
                        case "soft_deleted": expectedStatus = CapsaStatus.SoftDeleted; break;
                        case "unknown": expectedStatus = CapsaStatus.Unknown; break;
                        default: throw Unknown("status", status.GetString() ?? "null");
                    }
                }

                Assert.Equal(expectedStatus, list.Capsas[i].Status);
            }
        }

        // The action is plain text here, so an unknown action equals its raw text.
        private static void CheckActions(JsonElement expected, object? result)
        {
            var list = Assert.IsType<GetAuditEntriesResponse>(result);
            var wanted = expected.EnumerateArray().ToList();
            Assert.Equal(wanted.Count, list.AuditEntries.Length);
            for (var i = 0; i < wanted.Count; i++)
            {
                var action = Str(wanted[i], "action");
                var text = action == "unknown" ? Str(wanted[i], "raw") : action;
                Assert.Equal(text, list.AuditEntries[i].Action);
            }
        }

        private static void CheckReturnedBuilder(RowRun run, JsonElement expected, object? result)
        {
            var builder = Assert.IsType<CapsaBuilder>(result);
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "recipientIds":
                        Assert.Equal(run.TextList(member.Value), builder.GetRecipientIds().ToList());
                        break;
                    case "fileCount":
                        Assert.Equal(member.Value.GetInt32(), builder.GetFileCount());
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }
        }

        private static void CheckKeyBundle(JsonElement expected, object? result, CapsaraClient client)
        {
            var bundle = Assert.IsType<GeneratedKeyBundle>(result);
            foreach (var member in expected.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "suite":
                        Assert.Equal(member.Value.GetString(), bundle.Suite);
                        break;
                    case "fingerprintPattern":
                        Assert.Matches(new Regex(member.Value.GetString()!), bundle.PublicKeyFingerprint);
                        break;
                    default:
                        throw Unknown("expectation", member.Name);
                }
            }

            client.SetPrivateKey(bundle.PrivateKeyBundle);
        }

        // ---------------------------------------------------------------- defaults

        private static void RunDefaults(JsonElement row)
        {
            var retry = new RetryConfig();
            var timeout = new HttpTimeoutConfig();
            var options = new CapsaraClientOptions();
            foreach (var value in Get(row, "values").EnumerateObject())
            {
                double actual;
                switch (value.Name)
                {
                    case "retry.maxRetries":
                        actual = retry.MaxRetries;
                        break;
                    case "retry.baseDelayMs":
                        actual = retry.BaseDelay.TotalMilliseconds;
                        break;
                    case "retry.maxDelayMs":
                        actual = retry.MaxDelay.TotalMilliseconds;
                        break;
                    case "retry.enableLogging":
                        Assert.Equal(value.Value.GetBoolean(), retry.EnableLogging);
                        continue;
                    case "timeout.connectMs":
                        actual = timeout.ConnectTimeout.TotalMilliseconds;
                        break;
                    case "timeout.apiMs":
                        actual = timeout.ApiTimeout.TotalMilliseconds;
                        break;
                    case "timeout.downloadMs":
                        actual = timeout.DownloadTimeout.TotalMilliseconds;
                        break;
                    case "timeout.uploadMs":
                        actual = timeout.UploadTimeout.TotalMilliseconds;
                        break;
                    case "maxBatchSize":
                        actual = options.MaxBatchSize;
                        break;
                    case "maxDecompressedSize":
                        actual = options.MaxDecompressedSize;
                        break;
                    case "cacheTtlMs":
                        // The options hold no value; the cache applies its own default, in its private _ttl field
                        Assert.Null(options.CacheTTL);
                        var ttl = typeof(CapsaCache).GetField("_ttl", BindingFlags.Instance | BindingFlags.NonPublic)
                            ?? throw new XunitException("The cache has no _ttl field.");
                        actual = ((TimeSpan)ttl.GetValue(new CapsaCache())!).TotalMilliseconds;
                        break;
                    default:
                        throw Unknown("default", value.Name);
                }

                Assert.Equal(value.Value.GetDouble(), actual);
            }
        }
    }
}
