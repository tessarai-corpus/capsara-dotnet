using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

namespace Capsara.SDK.Internal.Http
{
    /// <summary>The text of an answer's body.</summary>
    internal static class ContentText
    {
        /// <summary>
        /// The body as UTF-8 text, whatever charset its Content-Type names. The API always answers in UTF-8, and
        /// HttpContent.ReadAsStringAsync throws InvalidOperationException for a charset the runtime does not know,
        /// such as the windows-1252 of a proxy's error page on .NET 8.
        /// </summary>
        internal static async Task<string> ReadAsUtf8Async(this HttpContent content)
        {
            var bytes = await content.ReadAsByteArrayAsync().ConfigureAwait(false);
            return Encoding.UTF8.GetString(bytes);
        }
    }
}
