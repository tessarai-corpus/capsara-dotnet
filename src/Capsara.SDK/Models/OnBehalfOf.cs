using System;
using System.Collections.Generic;
using System.Linq;
using Capsara.SDK.Internal.Utils;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// Whom a delegate acts for in one call: one or more of the recipients it acts for on the
    /// capsa, or all of them. Leave it out to let the server record the action for the
    /// delegate's only recipient; a delegate shared by several recipients that leaves it out is
    /// seen by none of them. The value is checked before any request is sent.
    /// </summary>
    public sealed class OnBehalfOf
    {
        private readonly string[] _partyIds;

        private OnBehalfOf(string[] partyIds, bool all)
        {
            _partyIds = partyIds;
            IsAll = all;
        }

        /// <summary>All the recipients the delegate acts for on the capsa.</summary>
        public static OnBehalfOf All { get; } = new OnBehalfOf(Array.Empty<string>(), true);

        /// <summary>True for <see cref="All"/>.</summary>
        public bool IsAll { get; }

        /// <summary>The party IDs named; empty for <see cref="All"/>.</summary>
        public IReadOnlyList<string> PartyIds => _partyIds;

        /// <summary>The named recipients.</summary>
        /// <param name="partyIds">One or more distinct party IDs.</param>
        /// <returns>The value to pass to a call.</returns>
        public static OnBehalfOf Parties(params string[] partyIds)
        {
            Arguments.Require("partyIds", partyIds);
            return new OnBehalfOf((string[])partyIds.Clone(), false);
        }

        /// <summary>The named recipients.</summary>
        /// <param name="partyIds">One or more distinct party IDs.</param>
        /// <returns>The value to pass to a call.</returns>
        public static OnBehalfOf Parties(IEnumerable<string> partyIds)
        {
            Arguments.Require("partyIds", partyIds);
            return new OnBehalfOf(partyIds.ToArray(), false);
        }
    }
}
