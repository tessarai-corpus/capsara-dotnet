namespace Capsara.SDK.Builder
{
    /// <summary>Server-aligned validation constants, the same in every SDK.</summary>
    public static class ServerLimits
    {
        /// <summary>Maximum keychain entries (creator + recipients + delegates).</summary>
        public const int MaxKeychainKeys = 100;
        /// <summary>Maximum encrypted subject length in characters (base64url).</summary>
        public const int MaxEncryptedSubject = 65_536;
        /// <summary>Maximum encrypted body length in characters (base64url).</summary>
        public const int MaxEncryptedBody = 1_048_576;
        /// <summary>Maximum encrypted structured data length in characters (base64url).</summary>
        public const int MaxEncryptedStructured = 1_048_576;
        /// <summary>Maximum metadata label length in characters.</summary>
        public const int MaxMetadataLabel = 512;
        /// <summary>Maximum number of metadata tags.</summary>
        public const int MaxMetadataTags = 100;
        /// <summary>Maximum length of each metadata tag in characters.</summary>
        public const int MaxTagLength = 100;
        /// <summary>Maximum metadata notes length in characters.</summary>
        public const int MaxMetadataNotes = 10_240;
        /// <summary>Maximum number of related packages.</summary>
        public const int MaxRelatedPackages = 50;
        /// <summary>Maximum party ID length in characters.</summary>
        public const int MaxPartyIdLength = 100;
        /// <summary>Maximum length of each related package reference in characters.</summary>
        public const int MaxRelatedPackageLength = 28;
        /// <summary>Maximum MIME type length in characters.</summary>
        public const int MaxMimetypeLength = 255;
        /// <summary>Maximum transform reference length in characters.</summary>
        public const int MaxTransformLength = 2_048;
        /// <summary>Maximum encrypted filename length in characters (base64url).</summary>
        public const int MaxEncryptedFilename = 2_048;
        /// <summary>Maximum UTF-8 size in bytes of one JSON part in the upload request (the serialized capsa).</summary>
        public const int MaxJsonField = 1_048_576;
    }
}
