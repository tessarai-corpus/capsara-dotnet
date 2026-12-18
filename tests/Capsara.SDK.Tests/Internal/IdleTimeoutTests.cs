using System.IO;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// The activity-reporting request content used by the idle timeout. The timeout itself is tested in RealTimeoutTests.
    /// </summary>
    public class IdleTimeoutTests
    {
        [Fact]
        public async Task Copy_ReportsActivityThroughOriginal()
        {
            var original = new ActivityContent(new[] { new byte[ActivityContent.ChunkSize] });
            var calls = 0;
            original.OnActivity = () => calls++;

            var copy = original.Copy();
            await copy.CopyToAsync(new MemoryStream());

            calls.Should().Be(1);
        }
    }
}
