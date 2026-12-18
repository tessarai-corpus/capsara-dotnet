using System;
using System.Text.RegularExpressions;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>Names, lengths and patterns of the CAPSARA-PQ1 suite, the same in every SDK and on the server.</summary>
    internal static class Suite
    {
        /// <summary>Suite identifier.</summary>
        public const string Id = "CAPSARA-PQ1";

        /// <summary>Capsa format version.</summary>
        public const string CapsaVersion = "3.0.0";

        /// <summary>Algorithm name of the first signature.</summary>
        public const string MlDsaAlgorithm = "ML-DSA-87";

        /// <summary>Algorithm name of the second signature.</summary>
        public const string EcdsaAlgorithm = "ECDSA-P384-SHA384";

        /// <summary>The <c>type</c> member of a private key bundle.</summary>
        public const string PrivateBundleType = "capsara-private-key-bundle";

        public const int MlKemPublicLength = 1568;
        public const int MlKemCiphertextLength = 1568;
        public const int MlKemSeedLength = 64;
        public const int MlDsaPublicLength = 2592;
        public const int MlDsaSignatureLength = 4627;
        public const int MlDsaSeedLength = 32;
        public const int P384PublicLength = 97;
        public const int P384ScalarLength = 48;
        public const int EcdsaSignatureLength = 96;
        public const int KemCiphertextLength = 1665;
        public const int MasterKeyLength = 32;
        public const int EncryptedKeyLength = 48;
        public const int IvLength = 12;
        public const int TagLength = 16;
        public const int SaltLength = 16;
        public const int FingerprintLength = 32;

        /// <summary>The largest size a file, or the sum of a capsa's files, may have: 2^53 - 1.</summary>
        public const long MaxSize = 9007199254740991L;

        // Every pattern matches the whole value: \A and \z, never $, which in .NET also matches
        // before a trailing line break.
        private const RegexOptions Options = RegexOptions.CultureInvariant;

        public static readonly Regex CapsaIdPattern = new(@"\Acapsa_[A-Za-z0-9_-]{22}\z", Options);
        public static readonly Regex PartyIdPattern = new(@"\A[A-Za-z0-9_-]{1,100}\z", Options);
        public static readonly Regex Hex64Pattern = new(@"\A[a-f0-9]{64}\z", Options);
        public static readonly Regex PermissionPattern = new(@"\A[a-z_]{1,32}\z", Options);
        public static readonly Regex FileIdPattern = new(@"\Afile_[A-Za-z0-9_-]+\.enc\z", Options);
        public static readonly Regex MimetypePattern = new(
            @"\A[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}\z", Options);
        public static readonly Regex TransformPattern = new(@"\A[\x21-\x7e]{1,2048}\z", Options);

        /// <summary>A version with at most five digits per number and no leading zero.</summary>
        public static readonly Regex VersionPattern = new(
            @"\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})(?:[-+][0-9A-Za-z.+-]{1,64})?\z", Options);

        /// <summary>True when the value is a string that matches the pattern from start to end.</summary>
        public static bool Matches(Regex pattern, string? value) => value != null && pattern.IsMatch(value);
    }

    /// <summary>Error codes of the suite.</summary>
    internal static class SuiteCodes
    {
        public const string UnsupportedSuite = "UNSUPPORTED_SUITE";
        public const string InvalidPublicKey = "INVALID_PUBLIC_KEY";
        public const string FingerprintMismatch = "FINGERPRINT_MISMATCH";
        public const string InvalidPrivateKey = "INVALID_PRIVATE_KEY";
        public const string InvalidSignatureSet = "INVALID_SIGNATURE_SET";
        public const string InvalidSignatureEncoding = "INVALID_SIGNATURE_ENCODING";
        public const string SignatureVerificationFailed = "SIGNATURE_VERIFICATION_FAILED";
        public const string SignatureKeyMissing = "SIGNATURE_KEY_MISSING";
        public const string InvalidKemCiphertext = "INVALID_KEM_CIPHERTEXT";
        public const string InvalidEncryptedKey = "INVALID_ENCRYPTED_KEY";
        public const string InvalidKeychain = "INVALID_KEYCHAIN";
        public const string KeyDecryptionFailed = "KEY_DECRYPTION_FAILED";
        public const string ValidationError = "VALIDATION_ERROR";
        public const string NoEncryptedKey = "NO_ENCRYPTED_KEY";
        public const string NotInKeychain = "NOT_IN_KEYCHAIN";
        public const string PrivateKeyNotAvailable = "PRIVATE_KEY_NOT_AVAILABLE";
        public const string ContentDecryptionFailed = "CONTENT_DECRYPTION_FAILED";
        public const string FileHashMismatch = "FILE_HASH_MISMATCH";
        public const string FileNotFound = "FILE_NOT_FOUND";
        public const string DownloadFailed = "DOWNLOAD_FAILED";

        /// <summary>The one message a caller sees for a code, the same in every SDK.</summary>
        public static string MessageFor(string code)
        {
            switch (code)
            {
                case UnsupportedSuite:
                    return "This capsa uses a version or cryptographic suite that is not supported here. If you are using a Capsara SDK, upgrade to the latest version.";
                case InvalidPublicKey:
                    return "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.";
                case FingerprintMismatch:
                    return "Public key fingerprint does not match the public key.";
                case InvalidPrivateKey:
                    return "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle.";
                case InvalidSignatureSet:
                    return "Signatures are invalid: exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature are required.";
                case InvalidSignatureEncoding:
                    return "Signature encoding is invalid.";
                case SignatureVerificationFailed:
                    return "Signature verification failed.";
                case SignatureKeyMissing:
                    return "Capsa has no creator signing keys; its signatures cannot be verified.";
                case InvalidKemCiphertext:
                    return "Invalid KEM ciphertext: not a valid CAPSARA-PQ1 ciphertext.";
                case InvalidEncryptedKey:
                    return "Invalid encrypted key: not a valid CAPSARA-PQ1 wrapped key.";
                case InvalidKeychain:
                    return "Invalid keychain entry: encryptedKey and kemCiphertext must both be present or both be empty.";
                case KeyDecryptionFailed:
                    return "Master key decryption failed.";
                case ValidationError:
                    return "Invalid capsa.";
                case NoEncryptedKey:
                    return "This party has no encrypted key in the keychain. It may be a delegated recipient without direct access.";
                case NotInKeychain:
                    return "This party is not in the capsa keychain. Cannot decrypt.";
                case PrivateKeyNotAvailable:
                    return "None of the configured private key bundles matches the key this capsa was encrypted to. " +
                        "If this account rotated its key, add the earlier private key bundle with AddPreviousPrivateKey().";
                case ContentDecryptionFailed:
                    return "Failed to decrypt the content of this capsa.";
                case FileHashMismatch:
                    return "File content does not match its signed hash.";
                case FileNotFound:
                    return "The requested file is not in this capsa.";
                case DownloadFailed:
                    return "The file could not be downloaded, decrypted or decompressed.";
                default:
                    throw new ArgumentOutOfRangeException(nameof(code), code, "Not a suite code");
            }
        }
    }

    /// <summary>Fixed VALIDATION_ERROR messages for the causes every SDK and the server word the same way.</summary>
    internal static class ValidationMessages
    {
        public const string Salt = "Invalid keychain entry: salt must be 16 bytes.";
        public const string DuplicateValue = "Invalid keychain entry: permissions and actingFor must not contain duplicate values.";
        public const string KeyCommitment = "Invalid capsa: keyCommitment must be 64 lowercase hex characters.";
        public const string PartyTwice = "Invalid keychain: a party appears more than once.";
        public const string DuplicateMember = "Invalid JSON: duplicate member name.";
        public const string NotUnicode = "Invalid JSON: text is not well-formed Unicode.";
        public const string VersionType = "Invalid capsa: version and suite must be strings.";
        public const string Size = "Invalid capsa: file sizes must be integers from 1 to 9007199254740991 and their total must not exceed 9007199254740991.";
    }

    /// <summary>
    /// A failure of a suite rule. <see cref="Exception.Message"/> is the caller-facing text;
    /// <see cref="Detail"/> says what was wrong, for logs and tests. It never holds key material
    /// and is never shown to a caller.
    /// </summary>
    internal sealed class SuiteException : Exception
    {
        public SuiteException(string code, string detail)
            : this(code, detail, SuiteCodes.MessageFor(code))
        {
        }

        public SuiteException(string code, string detail, string message)
            : base(message)
        {
            Code = code;
            Detail = detail;
        }

        /// <summary>One of <see cref="SuiteCodes"/>.</summary>
        public string Code { get; }

        /// <summary>What was wrong.</summary>
        public string Detail { get; }

        /// <summary>The fingerprint of the caller's entry, set for PRIVATE_KEY_NOT_AVAILABLE when an entry was found.</summary>
        public string? Fingerprint { get; init; }

        /// <summary>Members this failure adds to the details of the error a caller sees.</summary>
        public System.Collections.Generic.IReadOnlyDictionary<string, string>? Details { get; init; }

        /// <summary>A VALIDATION_ERROR for a capsa whose shape is wrong.</summary>
        public static SuiteException Shape(string detail) =>
            new(SuiteCodes.ValidationError, detail, "Invalid capsa: " + detail + ".");

        /// <summary>A VALIDATION_ERROR with a message fixed for its cause.</summary>
        public static SuiteException Shape(string detail, string message) =>
            new(SuiteCodes.ValidationError, detail, message);
    }
}
