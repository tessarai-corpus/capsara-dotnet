using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Internal.Http;
using Capsara.SDK.Internal.Upload;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Internal
{
    /// <summary>
    /// The upload body: its pieces carry each encrypted file as given, and the content writes them without joining them.
    /// </summary>
    public class MultipartBodyTests
    {
        [Fact]
        public void Build_ReturnsEachFilePartAsTheArrayItWasGiven()
        {
            var first = new byte[16];
            var second = Enumerable.Repeat((byte)2, 16).ToArray();
            var builder = new MultipartBuilder().AddMetadata(1, "party_creator");
            builder.AddCapsaMetadata(new { subject = "Files" }, 0);
            builder.AddFileBinary(first, "file_0.enc").AddFileBinary(second, "file_1.enc");

            var pieces = builder.Build();

            pieces.Count(piece => ReferenceEquals(piece, first)).Should().Be(1);
            pieces.Count(piece => ReferenceEquals(piece, second)).Should().Be(1);
        }

        [Fact]
        public async Task Content_WritesThePiecesInOrderAndDeclaresTheirLength()
        {
            var builder = new MultipartBuilder().AddMetadata(1, "party_creator");
            builder.AddFileBinary(Encoding.UTF8.GetBytes("data"), "file_0.enc");
            var boundary = builder.GetBoundary();
            using var content = new ActivityContent(builder.Build());

            using var written = new MemoryStream();
            await content.CopyToAsync(written);

            Encoding.UTF8.GetString(written.ToArray()).Should().Be(
                $"--{boundary}\r\n"
                + "Content-Disposition: form-data; name=\"metadata\"\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"capsaCount\":1,\"creator\":\"party_creator\"}\r\n"
                + $"--{boundary}\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"file_0.enc\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n"
                + "data\r\n"
                + $"--{boundary}--\r\n");
            content.Headers.ContentLength.Should().Be(written.Length);
        }

        [Fact]
        public async Task Content_ReportsActivityForEveryChunkOfEveryPiece()
        {
            var pieces = new[] { new byte[ActivityContent.ChunkSize + 1], new byte[3] };
            using var content = new ActivityContent(pieces);
            var calls = 0;
            content.OnActivity = () => calls++;

            using var written = new MemoryStream();
            await content.CopyToAsync(written);

            written.Length.Should().Be(ActivityContent.ChunkSize + 4);
            calls.Should().Be(3);
        }
    }
}
