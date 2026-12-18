using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Text.Json;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>Whom a delegate acts for in one call, checked and put into a request.</summary>
    internal static class OnBehalfOfRules
    {
        /// <summary>Code of every onBehalfOf refusal, the server's.</summary>
        internal const string InvalidCode = "INVALID_ON_BEHALF_OF";

        /// <summary>Message of the INVALID_ON_BEHALF_OF for an onBehalfOf on an audit entry that is not attributed; the server's text.</summary>
        internal const string NotAttributableMessage = "onBehalfOf applies only to processed entries.";

        /// <summary>Message of the INVALID_ON_BEHALF_OF for an onBehalfOf value that cannot be sent.</summary>
        internal const string InvalidMessage = "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

        /// <summary>The member of a capsa response in which the server states whom it recorded a delegate's open for.</summary>
        private const string MemberName = "onBehalfOf";

        /// <summary>The most party IDs one list may hold, as many as a delegate entry's actingFor.</summary>
        private const int MaxParties = 100;

        /// <summary>
        /// Refuses an onBehalfOf value before any request: an empty list, a value that is not a
        /// party ID, a party named twice, or more than 100 parties.
        /// </summary>
        /// <param name="value">The value to check; null is allowed.</param>
        /// <exception cref="CapsaraException">INVALID_ON_BEHALF_OF with the server's reason: malformed, then duplicate.</exception>
        internal static void Require(OnBehalfOf? value)
        {
            if (value == null || value.IsAll) return;
            var ids = value.PartyIds;
            var wellFormed = ids.Count > 0
                && ids.Count <= MaxParties
                && ids.All(id => Suite.Matches(Suite.PartyIdPattern, id));
            if (!wellFormed)
            {
                throw CapsaraException.Refusal(InvalidMessage, InvalidCode, "malformed");
            }
            if (new HashSet<string>(ids, StringComparer.Ordinal).Count != ids.Count)
            {
                throw CapsaraException.Refusal(InvalidMessage, InvalidCode, "duplicate");
            }
        }

        /// <summary>
        /// Refuses an onBehalfOf on an audit entry of an action the server does not attribute: only a
        /// processed entry says whom it is for.
        /// </summary>
        /// <param name="value">The value a caller gave; null is allowed.</param>
        /// <param name="action">The action of the audit entry.</param>
        /// <exception cref="CapsaraException">INVALID_ON_BEHALF_OF with reason not_attributable.</exception>
        internal static void RequireAttributable(OnBehalfOf? value, string? action)
        {
            if (value != null && action != "processed")
            {
                throw CapsaraException.Refusal(NotAttributableMessage, InvalidCode, "not_attributable");
            }
        }

        /// <summary>The query string for a GET request: repeated onBehalfOf, or onBehalfOfAll=true. Empty when not given.</summary>
        /// <param name="value">The checked value.</param>
        /// <param name="first">True when the string starts the query.</param>
        /// <returns>The query text, with its leading "?" or "&amp;".</returns>
        internal static string Query(OnBehalfOf? value, bool first)
        {
            if (value == null) return string.Empty;
            var lead = first ? "?" : "&";
            if (value.IsAll) return lead + "onBehalfOfAll=true";
            return lead + string.Join("&", value.PartyIds.Select(id => "onBehalfOf=" + Uri.EscapeDataString(id)));
        }

        /// <summary>A key that tells two values apart, for requests that are shared while in flight.</summary>
        /// <param name="value">The value.</param>
        /// <returns>The key; empty when not given.</returns>
        internal static string Key(OnBehalfOf? value)
        {
            if (value == null) return string.Empty;
            return value.IsAll ? "*all" : string.Join(",", value.PartyIds);
        }

        /// <summary>
        /// Takes the <c>onBehalfOf</c> member, with which the server states whom it recorded a
        /// delegate's open for, off a capsa response. The member is not part of the capsa, so the
        /// capsa that is returned is the response without it.
        /// </summary>
        /// <param name="capsa">The parsed response object.</param>
        /// <param name="capsaId">The capsa that was requested.</param>
        /// <param name="recorded">
        /// The party IDs, an empty list when the server recorded none; null when the member is absent.
        /// </param>
        /// <returns>The response without the member.</returns>
        /// <exception cref="CapsaraCapsaException">INVALID_RESPONSE when the member is not a list of party IDs.</exception>
        internal static JsonElement Take(JsonElement capsa, string capsaId, out string[]? recorded)
        {
            recorded = null;
            if (capsa.ValueKind != JsonValueKind.Object || !capsa.TryGetProperty(MemberName, out var stated))
            {
                return capsa;
            }

            if (stated.ValueKind != JsonValueKind.Array)
            {
                throw CapsaraCapsaException.InvalidCapsaResponse(capsaId);
            }

            var parties = new List<string>();
            foreach (var item in stated.EnumerateArray())
            {
                var id = item.ValueKind == JsonValueKind.String ? item.GetString() : null;
                if (id == null || !Suite.Matches(Suite.PartyIdPattern, id))
                {
                    throw CapsaraCapsaException.InvalidCapsaResponse(capsaId);
                }
                parties.Add(id);
            }
            recorded = parties.ToArray();

            using var buffer = new MemoryStream();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                foreach (var member in capsa.EnumerateObject())
                {
                    if (member.NameEquals(MemberName)) continue;
                    member.WriteTo(writer);
                }
                writer.WriteEndObject();
            }
            using var document = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = StrictJson.MaxDepth * 2 });
            return document.RootElement.Clone();
        }
    }
}
