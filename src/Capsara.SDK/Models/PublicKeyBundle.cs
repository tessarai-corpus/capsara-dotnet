using System;
using System.Text.Json;
using System.Text.Json.Serialization;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Models
{
    /// <summary>
    /// A party's public key bundle: four raw public keys, base64url-encoded, under the suite name.
    /// A bundle received from the server holds whatever JSON was sent, valid or not; it is validated
    /// where it is used, and an invalid one fails there with INVALID_PUBLIC_KEY.
    /// </summary>
    [JsonConverter(typeof(PublicKeyBundleConverter))]
    public sealed class PublicKeyBundle
    {
        /// <summary>Create a bundle from its four base64url-encoded public keys.</summary>
        /// <param name="mlKem1024PublicKey">ML-KEM-1024 encapsulation key.</param>
        /// <param name="ecdhP384PublicKey">P-384 key agreement key, uncompressed point.</param>
        /// <param name="mlDsa87PublicKey">ML-DSA-87 public key.</param>
        /// <param name="ecdsaP384PublicKey">P-384 signature key, uncompressed point.</param>
        public PublicKeyBundle(string mlKem1024PublicKey, string ecdhP384PublicKey, string mlDsa87PublicKey, string ecdsaP384PublicKey)
        {
            Internal.Utils.Arguments.Require("mlKem1024PublicKey", mlKem1024PublicKey, "ecdhP384PublicKey", ecdhP384PublicKey);
            Internal.Utils.Arguments.Require("mlDsa87PublicKey", mlDsa87PublicKey, "ecdsaP384PublicKey", ecdsaP384PublicKey);
            Json = JsonSerializer.SerializeToElement(new System.Collections.Generic.Dictionary<string, string>
            {
                ["suite"] = Internal.Crypto.Suite.Id,
                ["mlKem1024PublicKey"] = mlKem1024PublicKey ?? throw new ArgumentNullException(nameof(mlKem1024PublicKey)),
                ["ecdhP384PublicKey"] = ecdhP384PublicKey ?? throw new ArgumentNullException(nameof(ecdhP384PublicKey)),
                ["mlDsa87PublicKey"] = mlDsa87PublicKey ?? throw new ArgumentNullException(nameof(mlDsa87PublicKey)),
                ["ecdsaP384PublicKey"] = ecdsaP384PublicKey ?? throw new ArgumentNullException(nameof(ecdsaP384PublicKey)),
            });
        }

        internal PublicKeyBundle(JsonElement json)
        {
            Json = json.Clone();
        }

        /// <summary>The bundle exactly as it was received or built.</summary>
        internal JsonElement Json { get; }

        /// <summary>Cryptographic suite name ("CAPSARA-PQ1"), or null when the bundle has none.</summary>
        public string? Suite => KeyBundles.StringMember(Json, "suite");

        /// <summary>ML-KEM-1024 encapsulation key (base64url), or null when the bundle has none.</summary>
        public string? MlKem1024PublicKey => KeyBundles.StringMember(Json, "mlKem1024PublicKey");

        /// <summary>P-384 key agreement key (base64url, uncompressed point), or null when the bundle has none.</summary>
        public string? EcdhP384PublicKey => KeyBundles.StringMember(Json, "ecdhP384PublicKey");

        /// <summary>ML-DSA-87 public key (base64url), or null when the bundle has none.</summary>
        public string? MlDsa87PublicKey => KeyBundles.StringMember(Json, "mlDsa87PublicKey");

        /// <summary>P-384 signature key (base64url, uncompressed point), or null when the bundle has none.</summary>
        public string? EcdsaP384PublicKey => KeyBundles.StringMember(Json, "ecdsaP384PublicKey");

        /// <summary>
        /// Read a public key bundle from its JSON text, as saved by <see cref="ToJson"/>. The bundle is read as it
        /// stands and is not validated here: it is validated wherever it is used, and a bundle that is not valid is
        /// refused there with INVALID_PUBLIC_KEY.
        /// </summary>
        /// <param name="json">The bundle's JSON text.</param>
        /// <exception cref="CapsaraException">INVALID_PUBLIC_KEY when the text cannot be read as JSON at all.</exception>
        public static PublicKeyBundle FromJson(string json)
        {
            Internal.Utils.Arguments.Require("json", json);
            try
            {
                return new PublicKeyBundle(KeyBundles.ReadPublicBundleText(json));
            }
            catch (SuiteException ex)
            {
                throw new CapsaraException(ex.Message, ex.Code, 0, null, null, ex);
            }
        }

        /// <summary>The bundle as JSON text for saving to a file: fixed member order, two-space indentation, one trailing newline.</summary>
        /// <exception cref="CapsaraException">INVALID_PUBLIC_KEY when the bundle is not valid.</exception>
        public string ToJson()
        {
            try
            {
                return KeyBundles.PublicBundleText(this);
            }
            catch (SuiteException ex)
            {
                throw new CapsaraException(ex.Message, ex.Code, 0, null, null, ex);
            }
        }

        /// <summary>The bundle's fingerprint: 64 lowercase hex characters computed from the four keys.</summary>
        /// <exception cref="CapsaraException">INVALID_PUBLIC_KEY when the bundle is not valid.</exception>
        public string Fingerprint()
        {
            try
            {
                return KeyBundles.FingerprintOf(KeyBundles.ValidatePublicBundle(this));
            }
            catch (SuiteException ex)
            {
                throw new CapsaraException(ex.Message, ex.Code, 0, null, null, ex);
            }
        }
    }

    /// <summary>Reads a public key bundle as whatever JSON value the server sent, and writes it back unchanged.</summary>
    internal sealed class PublicKeyBundleConverter : JsonConverter<PublicKeyBundle>
    {
        public override bool HandleNull => false;

        public override PublicKeyBundle Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            using var document = JsonDocument.ParseValue(ref reader);
            return new PublicKeyBundle(document.RootElement);
        }

        public override void Write(Utf8JsonWriter writer, PublicKeyBundle value, JsonSerializerOptions options)
        {
            value.Json.WriteTo(writer);
        }
    }

    /// <summary>
    /// What a received capsa carries of its creator's key bundle: the two signing keys and the hash
    /// of the two encryption keys. It is enough to verify both signatures and to compute the
    /// creator's fingerprint.
    /// </summary>
    public sealed class CreatorSigningKeys
    {
        /// <summary>ML-DSA-87 public key (base64url).</summary>
        [JsonPropertyName("mlDsa87PublicKey")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string MlDsa87PublicKey { get; set; } = string.Empty;

        /// <summary>P-384 signature key (base64url, uncompressed point).</summary>
        [JsonPropertyName("ecdsaP384PublicKey")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string EcdsaP384PublicKey { get; set; } = string.Empty;

        /// <summary>SHA-256 over the creator's two encryption keys, 64 lowercase hex characters.</summary>
        [JsonPropertyName("encryptionKeysHash")]
        [JsonRequired]
        [JsonConverter(typeof(RequiredConverter<string>))]
        public string EncryptionKeysHash { get; set; } = string.Empty;
    }

    /// <summary>Result of key bundle generation.</summary>
    public sealed class GeneratedKeyBundle
    {
        /// <summary>The public key bundle to register with AddPublicKeyAsync().</summary>
        public PublicKeyBundle PublicKeyBundle { get; }

        /// <summary>
        /// The private key bundle text: the value SetPrivateKey() takes. It is plaintext secret
        /// material; storing it securely is the application's responsibility.
        /// </summary>
        public string PrivateKeyBundle { get; }

        /// <summary>Fingerprint of the public key bundle, 64 lowercase hex characters.</summary>
        public string PublicKeyFingerprint { get; }

        /// <summary>Cryptographic suite name: "CAPSARA-PQ1".</summary>
        public string Suite => Internal.Crypto.Suite.Id;

        /// <summary>Initializes a new instance of the <see cref="GeneratedKeyBundle"/> class.</summary>
        /// <param name="publicKeyBundle">Public key bundle.</param>
        /// <param name="privateKeyBundle">Private key bundle text.</param>
        /// <param name="publicKeyFingerprint">Fingerprint of the public key bundle.</param>
        public GeneratedKeyBundle(PublicKeyBundle publicKeyBundle, string privateKeyBundle, string publicKeyFingerprint)
        {
            Internal.Utils.Arguments.Require("publicKeyBundle", publicKeyBundle, "privateKeyBundle", privateKeyBundle, "publicKeyFingerprint", publicKeyFingerprint);
            PublicKeyBundle = publicKeyBundle;
            PrivateKeyBundle = privateKeyBundle;
            PublicKeyFingerprint = publicKeyFingerprint;
        }
    }

    /// <summary>The party and key fingerprint of one keychain entry of a capsa that was built.</summary>
    public sealed class RecipientKeyFingerprint
    {
        /// <summary>Party ID of the keychain entry.</summary>
        [JsonPropertyName("party")]
        public string Party { get; set; } = string.Empty;

        /// <summary>Fingerprint computed from the key bundle the entry was built for.</summary>
        [JsonPropertyName("fingerprint")]
        public string Fingerprint { get; set; } = string.Empty;
    }

    /// <summary>
    /// Reads a file size as a whole number judged by its value, so that 1000, 1000.0 and 1e3 are
    /// the same size. A value that is not a whole number from 1 to 2^53 - 1 is refused, never read
    /// as a value the server did not send.
    /// </summary>
    internal sealed class SizeConverter : JsonConverter<long>
    {
        public override bool HandleNull => true;

        public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Number)
            {
                using var document = JsonDocument.ParseValue(ref reader);
                if (SuiteNumbers.TryReadSize(document.RootElement, out var size)) return size;
            }

            throw new JsonException("a file size must be an integer from 1 to 9007199254740991");
        }

        public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options)
        {
            writer.WriteNumberValue(value);
        }
    }

    /// <summary>As <see cref="SizeConverter"/>, for a size that may be absent.</summary>
    internal sealed class OptionalSizeConverter : JsonConverter<long?>
    {
        public override long? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null) return null;
            if (reader.TokenType == JsonTokenType.Number)
            {
                using var document = JsonDocument.ParseValue(ref reader);
                if (SuiteNumbers.TryReadSize(document.RootElement, out var size)) return size;
            }

            throw new JsonException("a file size must be an integer from 1 to 9007199254740991");
        }

        public override void Write(Utf8JsonWriter writer, long? value, JsonSerializerOptions options)
        {
            if (value.HasValue) writer.WriteNumberValue(value.Value);
            else writer.WriteNullValue();
        }
    }
}
