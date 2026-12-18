using System.Collections.Generic;
using System.Text.Json;
using Capsara.SDK.Exceptions;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>
    /// The shape of a capsa as the server returns it, checked before a raw capsa is handed out: every
    /// member the server always writes is present with its type, and a member it may leave out is
    /// either absent or has its type. The table is the same text in every SDK, read in order, so that
    /// a response with several faults names the same member everywhere.
    /// </summary>
    internal static class RawCapsaShape
    {
        /// <summary>
        /// One member per entry: its path (an asterisk stands for every element of an array), its type
        /// and whether the server always writes it. Types: S string, N number, I a size (an integer from 0 to
        /// 2^53 - 1), P a file size (an integer from 1 to 2^53 - 1), B boolean, O object, A array, L array of strings. A member under one that is absent is not looked at.
        /// </summary>
        private static readonly string[] Shape =
        {
            "id S required",
            "createdAt S required",
            "updatedAt S required",
            "creator S required",
            "keyCommitment S required",
            "status S optional",
            "totalSize I required",
            "signatures A required",
            "signatures.* O required",
            "signatures.*.algorithm S required",
            "signatures.*.signature S required",
            "creatorSigningKeys O optional",
            "creatorSigningKeys.mlDsa87PublicKey S required",
            "creatorSigningKeys.ecdsaP384PublicKey S required",
            "creatorSigningKeys.encryptionKeysHash S required",
            "keychain O required",
            "keychain.keys A required",
            "keychain.keys.* O required",
            "keychain.keys.*.party S required",
            "keychain.keys.*.fingerprint S required",
            "keychain.keys.*.encryptedKey S required",
            "keychain.keys.*.kemCiphertext S required",
            "keychain.keys.*.iv S required",
            "keychain.keys.*.salt S required",
            "keychain.keys.*.permissions L required",
            "keychain.keys.*.actingFor L optional",
            "keychain.keys.*.revoked B optional",
            "keychain.digests L optional",
            "files A required",
            "files.* O required",
            "files.*.fileId S required",
            "files.*.encryptedFilename S required",
            "files.*.filenameIV S required",
            "files.*.filenameAuthTag S required",
            "files.*.iv S required",
            "files.*.authTag S required",
            "files.*.mimetype S required",
            "files.*.hash S required",
            "files.*.hashAlgorithm S required",
            "files.*.size P required",
            "files.*.expiresAt S optional",
            "files.*.compressed B optional",
            "files.*.compressionAlgorithm S optional",
            "files.*.originalSize P optional",
            "files.*.transform S optional",
            "encryptedStructured S optional",
            "structuredIV S optional",
            "structuredAuthTag S optional",
            "encryptedSubject S optional",
            "subjectIV S optional",
            "subjectAuthTag S optional",
            "encryptedBody S optional",
            "bodyIV S optional",
            "bodyAuthTag S optional",
            "accessControl O required",
            "accessControl.expiresAt S optional",
            "metadata O optional",
            "metadata.label S optional",
            "metadata.tags L optional",
            "metadata.notes S optional",
            "metadata.relatedPackages L optional",
        };

        /// <summary>The body of a capsa list as the server returns it, in the same form.</summary>
        private static readonly string[] ListShape =
        {
            "capsas A required",
            "capsas.* O required",
            "capsas.*.id S required",
            "capsas.*.createdAt S required",
            "capsas.*.creator S required",
            "capsas.*.status S optional",
            "capsas.*.expiresAt S optional",
        };

        /// <summary>
        /// The first member of a capsa list body that is not what the server writes, or null when the capsas and
        /// every entry are. An entry's ID is never empty.
        /// </summary>
        internal static string? ListFault(JsonElement body)
        {
            foreach (var line in ListShape)
            {
                var rule = line.Split(' ');
                var member = Fault(body, rule[0].Split('.'), rule[1], rule[2] == "required", 0, new List<string>());
                if (member != null) return member;
            }
            var index = 0;
            foreach (var entry in body.GetProperty("capsas").EnumerateArray())
            {
                if (entry.GetProperty("id").GetString()!.Length == 0)
                {
                    return "capsas." + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".id";
                }
                index++;
            }
            return null;
        }

        /// <summary>Message of the INVALID_RESPONSE for a capsa the server returned in another shape; the same text in every SDK.</summary>
        internal static string MalformedCapsaMessage(string capsaId) =>
            "The server returned an unexpected response body for capsa " + capsaId + ".";

        /// <summary>Refuses a capsa response that is not in the shape the server writes.</summary>
        /// <exception cref="CapsaraCapsaException">INVALID_RESPONSE with details.reason MALFORMED_CAPSA and details.member, the first member at fault.</exception>
        internal static void Check(JsonElement capsa, string capsaId)
        {
            // A capsa of another version or suite is refused exactly as GetCapsaAsync refuses it, before its shape is looked at
            Decryptor.CapsaDecryptor.CheckFormat(capsa, capsaId);
            CheckMembers(capsa, capsaId);
        }

        /// <summary>Refuses a capsa response whose members are not the ones the server writes, with their types.</summary>
        /// <exception cref="CapsaraCapsaException">INVALID_RESPONSE with details.reason MALFORMED_CAPSA and details.member, the first member at fault.</exception>
        internal static void CheckMembers(JsonElement capsa, string capsaId)
        {
            foreach (var line in Shape)
            {
                var rule = line.Split(' ');
                var member = Fault(capsa, rule[0].Split('.'), rule[1], rule[2] == "required", 0, new List<string>());
                if (member != null)
                {
                    var details = new Dictionary<string, string>
                    {
                        ["capsaId"] = capsaId,
                        ["reason"] = "MALFORMED_CAPSA",
                        ["member"] = member,
                    };
                    throw new CapsaraCapsaException(MalformedCapsaMessage(capsaId), CapsaraException.InvalidResponseCode, 0, JsonSerializer.SerializeToElement(details), null, null);
                }
            }
        }

        /// <summary>The first member of a body that breaks a rule of a table, read in order, or null.</summary>
        internal static string? ShapeFault(JsonElement body, string[] table)
        {
            foreach (var line in table)
            {
                var rule = line.Split(' ');
                var member = Fault(body, rule[0].Split('.'), rule[1], rule[2] == "required", 0, new List<string>());
                if (member != null) return member;
            }
            return null;
        }

        private static bool HasType(JsonElement value, string type)
        {
            switch (type)
            {
                case "S":
                    return value.ValueKind == JsonValueKind.String;
                case "N":
                    return value.ValueKind == JsonValueKind.Number;
                case "I":
                    return IsSize(value, 0);
                case "P":
                    return IsSize(value, 1);
                case "B":
                    return value.ValueKind == JsonValueKind.True || value.ValueKind == JsonValueKind.False;
                case "O":
                    return value.ValueKind == JsonValueKind.Object;
                case "A":
                    return value.ValueKind == JsonValueKind.Array;
                default:
                    if (value.ValueKind != JsonValueKind.Array) return false;
                    foreach (var item in value.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String) return false;
                    }
                    return true;
            }
        }

        /// <summary>Whether a value is a number that is an integer from 0 to 2^53 - 1, however it was written.</summary>
        private static bool IsSize(JsonElement value, int smallest)
        {
            if (value.ValueKind != JsonValueKind.Number) return false;
            // The value the number has as a double decides, as in every SDK
            if (!value.TryGetDouble(out var number)) return false;
            return number >= smallest && number <= 9007199254740991d && System.Math.Floor(number) == number;
        }

        /// <summary>The path of the first member that breaks a rule under a holder, or null.</summary>
        private static string? Fault(JsonElement holder, string[] path, string type, bool required, int depth, List<string> at)
        {
            var step = path[depth];
            var last = depth == path.Length - 1;
            if (step == "*")
            {
                if (holder.ValueKind != JsonValueKind.Array) return null;
                var index = 0;
                foreach (var item in holder.EnumerateArray())
                {
                    var here = new List<string>(at) { index.ToString(System.Globalization.CultureInfo.InvariantCulture) };
                    var found = last
                        ? (HasType(item, type) ? null : string.Join(".", here))
                        : Fault(item, path, type, required, depth + 1, here);
                    if (found != null) return found;
                    index++;
                }
                return null;
            }
            // A member under an absent one, or under one of another type, is the business of that member's own rule
            if (holder.ValueKind != JsonValueKind.Object) return null;
            var next = new List<string>(at) { step };
            var present = holder.TryGetProperty(step, out var value) && value.ValueKind != JsonValueKind.Null;
            if (!last)
            {
                return present && (value.ValueKind == JsonValueKind.Object || value.ValueKind == JsonValueKind.Array)
                    ? Fault(value, path, type, required, depth + 1, next)
                    : null;
            }
            if (!present) return required ? string.Join(".", next) : null;
            return HasType(value, type) ? null : string.Join(".", next);
        }
    }
}
