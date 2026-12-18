using Capsara.SDK.Internal.Utils;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// The creator key a capsa must have been signed with, for <see cref="VerifyCapsaOptions"/>: the
    /// fingerprint of the creator's key bundle, or the bundle itself.
    /// </summary>
    public sealed class ExpectedCreatorKey
    {
        private ExpectedCreatorKey(string? fingerprint, PublicKeyBundle? publicKeyBundle)
        {
            Fingerprint = fingerprint;
            PublicKeyBundle = publicKeyBundle;
        }

        /// <summary>The fingerprint given, or null for <see cref="FromBundle"/>.</summary>
        public string? Fingerprint { get; }

        /// <summary>The public key bundle given, or null for <see cref="FromFingerprint"/>.</summary>
        public PublicKeyBundle? PublicKeyBundle { get; }

        /// <summary>The creator's key, by its fingerprint.</summary>
        /// <param name="fingerprint">64 lowercase hex characters.</param>
        public static ExpectedCreatorKey FromFingerprint(string fingerprint)
        {
            Arguments.Require("fingerprint", fingerprint);
            return new ExpectedCreatorKey(fingerprint, null);
        }

        /// <summary>The creator's key, as its public key bundle.</summary>
        /// <param name="publicKeyBundle">The creator's public key bundle.</param>
        public static ExpectedCreatorKey FromBundle(PublicKeyBundle publicKeyBundle)
        {
            Arguments.Require("publicKeyBundle", publicKeyBundle);
            return new ExpectedCreatorKey(null, publicKeyBundle);
        }
    }
}
