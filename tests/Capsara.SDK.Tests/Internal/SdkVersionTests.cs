using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Capsara.SDK.Internal;
using Capsara.SDK.Internal.Http;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>The version the SDK reports must be the project's Version, not a hardcoded string.</summary>
    public class SdkVersionTests
    {
        [Fact]
        public void Version_MatchesProjectVersion()
        {
            SdkVersion.Version.Should().Be(ReadProjectVersion());
        }

        [Fact]
        public void UserAgentAndVersionHeader_CarryProjectVersion()
        {
            var expected = ReadProjectVersion();
            using var client = HttpClientFactory.Create("https://api.test.com", () => null);

            client.DefaultRequestHeaders.GetValues("X-SDK-Version").Single().Should().Be(expected);
            string.Join(" ", client.DefaultRequestHeaders.GetValues("User-Agent"))
                .Should().StartWith($"Capsara-SDK-dotnet/{expected} (");
        }

        [Fact]
        public void BuildUserAgent_AppendsCustomAgent()
        {
            SdkVersion.BuildUserAgent("MyApp/2.0").Should().Be($"{SdkVersion.BuildUserAgent()} MyApp/2.0");
            SdkVersion.BuildUserAgent().Should().StartWith($"Capsara-SDK-dotnet/{SdkVersion.Version} (");
        }

        private static string ReadProjectVersion()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null)
            {
                var csproj = Path.Combine(dir.FullName, "src", "Capsara.SDK", "Capsara.SDK.csproj");
                if (File.Exists(csproj))
                {
                    var match = Regex.Match(File.ReadAllText(csproj), "<Version>([^<]+)</Version>");
                    match.Success.Should().BeTrue("the project file declares a Version");
                    return match.Groups[1].Value.Trim();
                }
                dir = dir.Parent;
            }

            throw new InvalidOperationException("Capsara.SDK.csproj not found above the test output directory");
        }
    }
}
