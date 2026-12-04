using System;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>The suite's primitives from Bouncy Castle, the same code on every target framework.</summary>
    internal sealed class BouncyCastleSuiteBackend : ISuiteBackend
    {
        private static readonly X9ECParameters P384Curve = CustomNamedCurves.GetByName("secp384r1");
        private static readonly ECDomainParameters P384 = new(P384Curve);
        private static readonly SecureRandom Random = new();

        public byte[] Sha256(byte[] data) => Digest(new Sha256Digest(), data);

        public byte[] Sha3_256(byte[] data) => Digest(new Sha3Digest(256), data);

        public byte[] HkdfSha256(byte[] inputKey, byte[] salt, byte[] info, int length)
        {
            var hkdf = new HkdfBytesGenerator(new Sha256Digest());
            hkdf.Init(new HkdfParameters(inputKey, salt, info));
            var output = new byte[length];
            hkdf.GenerateBytes(output, 0, length);
            return output;
        }

        public byte[] HmacSha256(byte[] key, byte[] data)
        {
            var hmac = new HMac(new Sha256Digest());
            hmac.Init(new KeyParameter(key));
            hmac.BlockUpdate(data, 0, data.Length);
            var output = new byte[hmac.GetMacSize()];
            hmac.DoFinal(output, 0);
            return output;
        }

        public byte[] AesGcmSeal(byte[] key, byte[] iv, byte[] associatedData, byte[] plaintext)
        {
            var cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(true, new AeadParameters(new KeyParameter(key), Suite.TagLength * 8, iv, associatedData));
            var output = new byte[cipher.GetOutputSize(plaintext.Length)];
            var written = cipher.ProcessBytes(plaintext, 0, plaintext.Length, output, 0);
            written += cipher.DoFinal(output, written);
            if (written != output.Length) throw new InvalidOperationException("AES-GCM produced an unexpected length");
            return output;
        }

        public byte[]? AesGcmOpen(byte[] key, byte[] iv, byte[] associatedData, byte[] ciphertextAndTag)
        {
            if (ciphertextAndTag.Length < Suite.TagLength) return null;
            var cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(false, new AeadParameters(new KeyParameter(key), Suite.TagLength * 8, iv, associatedData));
            var output = new byte[cipher.GetOutputSize(ciphertextAndTag.Length)];
            try
            {
                var written = cipher.ProcessBytes(ciphertextAndTag, 0, ciphertextAndTag.Length, output, 0);
                written += cipher.DoFinal(output, written);
                if (written != output.Length)
                {
                    SecureMemory.Clear(output);
                    return null;
                }
                return output;
            }
            catch (InvalidCipherTextException)
            {
                SecureMemory.Clear(output);
                return null;
            }
        }

        public bool IsMlKemPublicKey(byte[] publicKey)
        {
            if (publicKey.Length != Suite.MlKemPublicLength) return false;
            try
            {
                // The import runs the encapsulation key check and refuses a key that fails it
                MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, publicKey);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public byte[] MlKemPublicKey(byte[] seed)
        {
            RequireLength(seed, Suite.MlKemSeedLength, nameof(seed));
            return MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, seed).GetPublicKeyEncoded();
        }

        public void MlKemEncapsulate(byte[] publicKey, out byte[] ciphertext, out byte[] sharedSecret)
        {
            var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
            // The library draws the encapsulation randomness itself
            encapsulator.Init(MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, publicKey));
            ciphertext = new byte[encapsulator.EncapsulationLength];
            sharedSecret = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
        }

        public byte[] MlKemDecapsulate(byte[] seed, byte[] ciphertext)
        {
            RequireLength(seed, Suite.MlKemSeedLength, nameof(seed));
            RequireLength(ciphertext, Suite.MlKemCiphertextLength, nameof(ciphertext));
            var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
            decapsulator.Init(MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, seed));
            var sharedSecret = new byte[decapsulator.SecretLength];
            decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
            return sharedSecret;
        }

        public byte[] MlDsaPublicKey(byte[] seed)
        {
            RequireLength(seed, Suite.MlDsaSeedLength, nameof(seed));
            return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, seed).GetPublicKeyEncoded();
        }

        public byte[] MlDsaSign(byte[] seed, byte[] message)
        {
            RequireLength(seed, Suite.MlDsaSeedLength, nameof(seed));
            // Hedged signing is asked for explicitly: not the deterministic variant, and with a random source
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            signer.Init(true, new ParametersWithRandom(
                MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, seed), Random));
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
        }

        public bool MlDsaVerify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey.Length != Suite.MlDsaPublicLength || signature.Length != Suite.MlDsaSignatureLength) return false;
            try
            {
                var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
                verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, publicKey));
                verifier.BlockUpdate(message, 0, message.Length);
                return verifier.VerifySignature(signature);
            }
            catch (Exception)
            {
                // A library exception during verification counts as "does not verify"
                return false;
            }
        }

        public bool IsP384Point(byte[] uncompressedPoint)
        {
            try
            {
                ImportPoint(uncompressedPoint);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public byte[] P384GenerateScalar()
        {
            var generator = new ECKeyPairGenerator();
            generator.Init(new ECKeyGenerationParameters(P384, Random));
            var privateKey = (ECPrivateKeyParameters)generator.GenerateKeyPair().Private;
            return BigIntegers.AsUnsignedByteArray(Suite.P384ScalarLength, privateKey.D);
        }

        public byte[] P384PublicKey(byte[] scalar)
        {
            RequireLength(scalar, Suite.P384ScalarLength, nameof(scalar));
            return P384.G.Multiply(new BigInteger(1, scalar)).Normalize().GetEncoded(false);
        }

        public byte[] P384Ecdh(byte[] scalar, byte[] peerPoint)
        {
            RequireLength(scalar, Suite.P384ScalarLength, nameof(scalar));
            var agreement = new ECDHBasicAgreement();
            agreement.Init(new ECPrivateKeyParameters(new BigInteger(1, scalar), P384));
            // The library returns the x-coordinate as an integer, which drops leading zero bytes
            return BigIntegers.AsUnsignedByteArray(Suite.P384ScalarLength, agreement.CalculateAgreement(ImportPoint(peerPoint)));
        }

        public byte[] EcdsaSign(byte[] scalar, byte[] message)
        {
            RequireLength(scalar, Suite.P384ScalarLength, nameof(scalar));
            var signer = new ECDsaSigner();
            signer.Init(true, new ParametersWithRandom(new ECPrivateKeyParameters(new BigInteger(1, scalar), P384), Random));
            var components = signer.GenerateSignature(Digest(new Sha384Digest(), message));
            var signature = new byte[Suite.EcdsaSignatureLength];
            Array.Copy(BigIntegers.AsUnsignedByteArray(48, components[0]), 0, signature, 0, 48);
            Array.Copy(BigIntegers.AsUnsignedByteArray(48, components[1]), 0, signature, 48, 48);
            return signature;
        }

        public bool EcdsaVerify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (signature.Length != Suite.EcdsaSignatureLength) return false;
            try
            {
                var r = new byte[48];
                var s = new byte[48];
                Array.Copy(signature, 0, r, 0, 48);
                Array.Copy(signature, 48, s, 0, 48);
                var verifier = new ECDsaSigner();
                verifier.Init(false, ImportPoint(publicKey));
                // Any valid (r, s) is accepted, whether s is in the lower half of the order or not
                return verifier.VerifySignature(Digest(new Sha384Digest(), message), new BigInteger(1, r), new BigInteger(1, s));
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>Decodes an uncompressed point and has the library check it is on the curve and not infinity.</summary>
        private static ECPublicKeyParameters ImportPoint(byte[] uncompressedPoint)
        {
            if (uncompressedPoint.Length != Suite.P384PublicLength || uncompressedPoint[0] != 0x04)
            {
                throw new ArgumentException("Not an uncompressed P-384 point", nameof(uncompressedPoint));
            }
            return new ECPublicKeyParameters(P384.Curve.DecodePoint(uncompressedPoint), P384);
        }

        private static byte[] Digest(IDigest digest, byte[] data)
        {
            digest.BlockUpdate(data, 0, data.Length);
            var output = new byte[digest.GetDigestSize()];
            digest.DoFinal(output, 0);
            return output;
        }

        private static void RequireLength(byte[] value, int length, string name)
        {
            if (value == null || value.Length != length) throw new ArgumentException("Unexpected length", name);
        }
    }

    /// <summary>The backend the SDK uses.</summary>
    internal static class SuiteBackend
    {
        /// <summary>The one backend, stateless and safe to share between threads.</summary>
        public static ISuiteBackend Instance { get; } = new BouncyCastleSuiteBackend();
    }
}
