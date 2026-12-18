namespace Capsara.SDK.Models
{
    /// <summary>Options of <see cref="CapsaraClient.VerifyCapsa(string, string, VerifyCapsaOptions?)"/>.</summary>
    public sealed class VerifyCapsaOptions
    {
        /// <summary>
        /// The creator key the capsa must have been signed with. A capsa signed with any other key is
        /// refused with FINGERPRINT_MISMATCH. Null expects no particular key.
        /// </summary>
        public ExpectedCreatorKey? ExpectedCreatorKey { get; set; }
    }
}
