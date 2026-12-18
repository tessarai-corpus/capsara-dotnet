using Capsara.SDK.Exceptions;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>Check for the party IDs a caller passes in.</summary>
    internal static class PartyIds
    {
        /// <summary>Message of the VALIDATION_ERROR for a party ID that is empty or only white space; the same text in every SDK.</summary>
        internal const string EmptyMessage = "Party ID cannot be empty.";

        /// <summary>Message of the VALIDATION_ERROR for a party ID with a character the server does not allow; the same text in every SDK.</summary>
        internal const string InvalidMessage = "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";

        /// <summary>The most characters a party ID may have.</summary>
        private const int MaxLength = 100;

        /// <summary>Whether a party ID is null, empty or made only of white space.</summary>
        /// <param name="partyId">The ID a caller gave.</param>
        internal static bool IsBlank(string? partyId)
        {
            if (partyId == null) return true;
            foreach (var c in partyId)
            {
                if (!IsWhiteSpace(c)) return false;
            }
            return true;
        }

        /// <summary>
        /// Refuses, at the call and before any request, a party ID the server would refuse: one that is
        /// empty or only white space, longer than 100 characters, or holding any character other than
        /// A-Z, a-z, 0-9, "_" and "-".
        /// </summary>
        /// <param name="partyId">The ID a caller gave.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR with <c>details.reason</c> INVALID_PARTY_ID.</exception>
        internal static void Require(string? partyId)
        {
            if (IsBlank(partyId))
            {
                throw Invalid(EmptyMessage);
            }
            if (partyId!.Length > MaxLength)
            {
                throw Invalid($"Party ID ({partyId.Length} chars) exceeds server limit of {MaxLength} chars.");
            }
            foreach (var c in partyId)
            {
                var allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
                if (!allowed)
                {
                    throw Invalid(InvalidMessage);
                }
            }
        }

        /// <summary>Whether a value is a party ID the SDK takes: 1 to 100 characters, each A-Z, a-z, 0-9, "_" or "-".</summary>
        internal static bool IsValid(string? partyId)
        {
            if (string.IsNullOrEmpty(partyId) || partyId!.Length > MaxLength)
            {
                return false;
            }

            foreach (var c in partyId)
            {
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
                {
                    return false;
                }
            }

            return true;
        }

        private static CapsaraException Invalid(string message)
        {
            return CapsaraException.Refusal(message, CapsaraException.ValidationErrorCode, "INVALID_PARTY_ID");
        }

        // The Unicode White_Space characters, the same set in every SDK and on every framework
        private static bool IsWhiteSpace(int c)
        {
            return (c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680
                || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F
                || c == 0x3000;
        }
    }
}
