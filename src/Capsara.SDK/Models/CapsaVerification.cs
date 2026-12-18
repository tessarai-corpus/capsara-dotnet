using System.Collections.Generic;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// What verifying a capsa established. It exists only for a capsa whose two creator signatures
    /// both verified: a capsa that fails is refused with an exception, never returned with a flag.
    /// </summary>
    public sealed class CapsaVerification
    {
        private static readonly IReadOnlyList<string> SignatureAlgorithms = System.Array.AsReadOnly(new[] { "ML-DSA-87", "ECDSA-P384-SHA384" });

        internal CapsaVerification(string capsaId, string suite, string creator, string creatorKeyFingerprint)
        {
            CapsaId = capsaId;
            Suite = suite;
            Creator = creator;
            CreatorKeyFingerprint = creatorKeyFingerprint;
        }

        /// <summary>Both creator signatures verified. Always true.</summary>
        public bool Verified => true;

        /// <summary>The capsa that was verified. The ID is part of what the creator signed.</summary>
        public string CapsaId { get; }

        /// <summary>Cryptographic suite: "CAPSARA-PQ1".</summary>
        public string Suite { get; }

        /// <summary>The party that created and signed the capsa.</summary>
        public string Creator { get; }

        /// <summary>
        /// Fingerprint of the creator key bundle both signatures were verified against, computed from
        /// the signing keys the capsa carries. To know that this key is the creator's, compare it with
        /// a fingerprint obtained from the creator, or with the server's attestation in the capsa's
        /// "created" audit entry (details.attestation.creatorKeyFingerprint).
        /// </summary>
        public string CreatorKeyFingerprint { get; }

        /// <summary>The two signature algorithms, both required: "ML-DSA-87", then "ECDSA-P384-SHA384".</summary>
        public IReadOnlyList<string> Algorithms => SignatureAlgorithms;
    }
}
