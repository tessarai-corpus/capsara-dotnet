#if NET6_0_OR_GREATER
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace Capsara.SDK.Tests.Surface
{
    /// <summary>
    /// The public API matches the API surface manifest, a copy of which this project carries
    /// in Fixtures/api-surface.json. The test reads the SDK assembly by reflection and fails
    /// on any difference, in either direction. The surface is the same on net48, so it runs on
    /// net10.0 only, where reflection reports nullability.
    /// </summary>
    /// <remarks>
    /// surface-baseline.json lists known differences still to be closed; a listed difference that no
    /// longer occurs fails the test too, so the list only shrinks. SURFACE_DUMP=&lt;file&gt; writes the
    /// surface; SURFACE_WRITE_BASELINE=1 rewrites the baseline from the differences found.
    /// <para>
    /// The manifest also forbids any public member named for a master key or private key material,
    /// apart from the few it names. That check reads the real API and ignores the baseline.
    /// </para>
    /// </remarks>
    public class ApiSurfaceTests
    {
        private static readonly string Here = Path.Combine(FindProjectDirectory(), "Surface");

        private readonly List<string> missing;
        private readonly List<string> extra;
        private readonly List<string> forbidden;
        private readonly Baseline known;

        public ApiSurfaceTests()
        {
            var actual = SurfaceExtractor.Extract();
            using var manifest = ReadManifest();
            var expected = ManifestLines(manifest.RootElement);
            forbidden = ForbiddenLines(actual, manifest.RootElement);
            known = LoadBaseline();

            var dump = Environment.GetEnvironmentVariable("SURFACE_DUMP");
            if (!string.IsNullOrEmpty(dump)) File.WriteAllLines(dump, actual);

            var actualSet = new HashSet<string>(actual, StringComparer.Ordinal);
            var expectedSet = new HashSet<string>(expected, StringComparer.Ordinal);
            missing = expected.Where(l => !actualSet.Contains(l)).ToList();
            extra = actual.Where(l => !expectedSet.Contains(l)).ToList();

            if (Environment.GetEnvironmentVariable("SURFACE_WRITE_BASELINE") == "1")
            {
                var json = JsonSerializer.Serialize(new Baseline { Missing = missing, Extra = extra }, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
                File.WriteAllText(Path.Combine(Here, "surface-baseline.json"), json + "\n");
            }
        }

        [Fact]
        public void HasEveryTypeAndMemberTheManifestLists()
        {
            Assert.DoesNotContain(missing, l => !known.Missing.Contains(l));
        }

        [Fact]
        public void HasNoPublicTypeOrMemberTheManifestDoesNotList()
        {
            Assert.DoesNotContain(extra, l => !known.Extra.Contains(l));
        }

        [Fact]
        public void HasNoPublicMemberThatReadsOrWritesAMasterKeyOrPrivateKeyMaterial()
        {
            Assert.Empty(forbidden);
        }

        [Fact]
        public void ListsInTheBaselineOnlyDifferencesThatStillOccur()
        {
            Assert.DoesNotContain(known.Missing, l => !missing.Contains(l));
            Assert.DoesNotContain(known.Extra, l => !extra.Contains(l));
        }

        private static JsonDocument ReadManifest()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "api-surface.json");
            return JsonDocument.Parse(File.ReadAllText(path));
        }

        /// <summary>
        /// The public lines the forbidden-members rule refuses: a type or member named for a master
        /// key or private key material that the rule does not name. Only the name counts, so a
        /// parameter or a return type is not looked at.
        /// </summary>
        private static List<string> ForbiddenLines(List<string> actual, JsonElement manifest)
        {
            var rule = manifest.GetProperty("forbiddenMembers");
            var patterns = rule.GetProperty("patterns").EnumerateArray().Select(p => p.GetString()!).ToList();
            if (patterns.Count == 0) throw new InvalidOperationException("The manifest has no forbidden-members rule.");

            var permittedOwners = new HashSet<string>(StringComparer.Ordinal);
            var permittedLines = new HashSet<string>(StringComparer.Ordinal);
            var entries = rule.GetProperty("exceptions").EnumerateArray().Concat(rule.GetProperty("outsideTheRule").EnumerateArray());
            foreach (var entry in entries)
            {
                foreach (var type in manifest.GetProperty("types").EnumerateArray())
                {
                    var name = type.GetProperty("names").GetProperty("dotnet");
                    if (name.ValueKind != JsonValueKind.String || type.GetProperty("name").GetString() != entry.GetProperty("type").GetString()) continue;
                    var owner = name.GetString()!;
                    if (!entry.TryGetProperty("member", out var permitted))
                    {
                        permittedOwners.Add(owner);
                        continue;
                    }
                    foreach (var member in type.GetProperty("members").EnumerateArray())
                    {
                        if (member.GetProperty("name").GetString() != permitted.GetString() || !member.TryGetProperty("dotnet", out var sigs)) continue;
                        foreach (var sig in sigs.EnumerateArray()) permittedLines.Add($"{owner}::{sig.GetString()}");
                    }
                }
            }

            var refused = new List<string>();
            foreach (var line in actual)
            {
                string owner;
                string name;
                var at = line.IndexOf("::", StringComparison.Ordinal);
                if (line.StartsWith("type ", StringComparison.Ordinal))
                {
                    owner = line.Substring(5).Split(' ', '<')[0];
                    name = owner;
                }
                else if (at < 0)
                {
                    owner = string.Empty;
                    name = line;
                }
                else
                {
                    owner = line.Substring(0, at);
                    name = owner + "::" + NameOf(line.Substring(at + 2));
                }
                var normalized = name.ToLowerInvariant().Replace("_", string.Empty);
                if (patterns.Any(p => normalized.Contains(p)) && !permittedOwners.Contains(owner) && !permittedLines.Contains(line))
                {
                    refused.Add(line);
                }
            }
            return refused;
        }

        /// <summary>A signature up to its parameters or type: the part that names the member.</summary>
        private static string NameOf(string signature)
        {
            var end = signature.Length > 1 ? signature.IndexOfAny(new[] { '(', ':', '<', '=' }, 1) : -1;
            return end < 0 ? signature : signature.Substring(0, end);
        }

        private static List<string> ManifestLines(JsonElement manifest)
        {
            var lines = new List<string>();
            foreach (var type in manifest.GetProperty("types").EnumerateArray())
            {
                var name = type.GetProperty("names").GetProperty("dotnet");
                if (name.ValueKind != JsonValueKind.String) continue;
                var owner = name.GetString()!;
                lines.Add($"type {owner} {type.GetProperty("decl").GetProperty("dotnet").GetString()}");
                foreach (var member in type.GetProperty("members").EnumerateArray())
                {
                    if (!member.TryGetProperty("dotnet", out var sigs)) continue;
                    foreach (var sig in sigs.EnumerateArray()) lines.Add($"{owner}::{sig.GetString()}");
                }
            }
            lines.Sort(StringComparer.Ordinal);
            return lines;
        }

        private static Baseline LoadBaseline()
        {
            var path = Path.Combine(Here, "surface-baseline.json");
            if (!File.Exists(path)) return new Baseline();
            return JsonSerializer.Deserialize<Baseline>(File.ReadAllText(path)) ?? new Baseline();
        }

        private static string FindProjectDirectory()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Capsara.SDK.Tests.csproj"))) dir = dir.Parent;
            return dir?.FullName ?? AppContext.BaseDirectory;
        }

        private sealed class Baseline
        {
            [System.Text.Json.Serialization.JsonPropertyName("missing")]
            public List<string> Missing { get; set; } = new List<string>();

            [System.Text.Json.Serialization.JsonPropertyName("extra")]
            public List<string> Extra { get; set; } = new List<string>();
        }
    }
}
#endif
