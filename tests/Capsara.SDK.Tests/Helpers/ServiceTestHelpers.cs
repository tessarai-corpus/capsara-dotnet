using System.Linq;
using System.Text.Json.Nodes;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Upload;

namespace Capsara.SDK.Tests.Helpers
{
    /// <summary>
    /// Helpers for the service and client tests that serve a built capsa through a mocked transport.
    /// </summary>
    public static class ServiceTestHelpers
    {
        /// <summary>
        /// Replace the keychain entries of a capsa response with every entry of the built capsa, the
        /// way a server answers the creator or an administrator who sees the whole keychain.
        /// </summary>
        /// <param name="response">The response object from <see cref="TestHelpers.ResponseObjectFor"/>; changed in place.</param>
        /// <param name="built">The built capsa the response was made from.</param>
        /// <param name="firstParty">Party whose entry comes first, or null to keep the built order.</param>
        /// <returns>The same response object.</returns>
        public static JsonObject WithFullKeychain(JsonObject response, BuiltCapsa built, string? firstParty = null)
        {
            var uploaded = JsonNode.Parse(MultipartBuilder.SerializeCapsa(built.Capsa))!.AsObject();
            var entries = uploaded["keychain"]!["keys"]!.AsArray().Select(e => e!.DeepClone()).ToList();
            if (firstParty != null)
            {
                entries = entries.OrderBy(e => e!["party"]!.GetValue<string>() == firstParty ? 0 : 1).ToList();
            }

            var keys = new JsonArray();
            foreach (var entry in entries) keys.Add(entry);
            response["keychain"]!["keys"] = keys;
            return response;
        }
    }
}
