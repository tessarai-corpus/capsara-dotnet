using System.Threading;
using System.Threading.Tasks;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>Key bundle generation.</summary>
    internal static class KeyGenerator
    {
        /// <summary>Generate a key bundle: the public bundle to register, the private bundle text and the fingerprint.</summary>
        public static GeneratedKeyBundle GenerateKeyBundle() => KeyBundles.Generate();

        /// <summary>Generate a key bundle on a thread pool thread.</summary>
        public static Task<GeneratedKeyBundle> GenerateKeyBundleAsync(CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                return GenerateKeyBundle();
            }, cancellationToken);
        }
    }
}
