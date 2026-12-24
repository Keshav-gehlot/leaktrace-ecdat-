package org.leaktrace.agent;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/**
 * What the shared Python files take from the `cryptography` package on a computer: ML-DSA (FIPS 204, pure, no context) and
 * ML-KEM (FIPS 203) from Bouncy Castle, HKDF too, AES-GCM from Android itself. Only byte arrays go in and out; phone_crypto.py
 * calls it. No Android class is used here, so tests/test_phone_crypto.py can run it on a computer against NIST's test vectors.
 */
public final class Crypto {
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() { }

    private static MLDSAPrivateKeyParameters dsaKey(int set, byte[] seed) { return new MLDSAPrivateKeyParameters(dsa(set), seed); }

    private static MLDSAParameters dsa(int set) {
        if (set == 87) return MLDSAParameters.ml_dsa_87;
        if (set == 65) return MLDSAParameters.ml_dsa_65;
        throw new IllegalArgumentException("ML-DSA-" + set);
    }

    private static MLKEMParameters kem(int set) {
        if (set == 1024) return MLKEMParameters.ml_kem_1024;
        if (set == 768) return MLKEMParameters.ml_kem_768;
        throw new IllegalArgumentException("ML-KEM-" + set);
    }

    public static byte[] dsaPublic(int set, byte[] seed) { return dsaKey(set, seed).getPublicKeyParameters().getEncoded(); }

    public static byte[] dsaSign(int set, byte[] seed, byte[] message) throws Exception {
        MLDSASigner s = new MLDSASigner();
        s.init(true, new ParametersWithRandom(dsaKey(set, seed), RANDOM));
        s.update(message, 0, message.length);
        return s.generateSignature();
    }

    public static boolean dsaVerify(int set, byte[] key, byte[] message, byte[] signature, byte[] context) {
        MLDSASigner s = new MLDSASigner();
        s.init(false, new ParametersWithContext(new MLDSAPublicKeyParameters(dsa(set), key), context));
        s.update(message, 0, message.length);
        return s.verifySignature(signature);
    }

    public static byte[] kemPublic(int set, byte[] seed) { return new MLKEMPrivateKeyParameters(kem(set), seed).getPublicKeyParameters().getEncoded(); }

    /** The shared secret, 32 bytes. A ciphertext that is not for this key gives another secret, as FIPS 203 wants it. */
    public static byte[] kemOpen(int set, byte[] seed, byte[] ciphertext) {
        return new MLKEMExtractor(new MLKEMPrivateKeyParameters(kem(set), seed)).extractSecret(ciphertext);
    }

    /** The shared secret (32 bytes) and then its ciphertext. */
    public static byte[] kemMake(int set, byte[] key) {
        SecretWithEncapsulation s = new MLKEMGenerator(RANDOM).generateEncapsulated(new MLKEMPublicKeyParameters(kem(set), key));
        byte[] secret = s.getSecret(), text = s.getEncapsulation(), out = Arrays.copyOf(secret, 32 + text.length);
        System.arraycopy(text, 0, out, 32, text.length);
        return out;
    }

    public static byte[] hkdf(byte[] secret, byte[] salt, byte[] info, int length) {
        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest());
        g.init(new HKDFParameters(secret, salt.length == 0 ? null : salt, info));
        byte[] out = new byte[length];
        g.generateBytes(out, 0, length);
        return out;
    }

    public static byte[] aesSeal(byte[] key, byte[] nonce, byte[] data, byte[] aad) throws GeneralSecurityException {
        return aes(Cipher.ENCRYPT_MODE, key, nonce, data, aad);
    }

    /** Null when the tag does not fit. */
    public static byte[] aesOpen(byte[] key, byte[] nonce, byte[] data, byte[] aad) throws GeneralSecurityException {
        if (data.length < 16) return null;
        try {
            return aes(Cipher.DECRYPT_MODE, key, nonce, data, aad);
        } catch (AEADBadTagException e) {
            return null;
        }
    }

    private static byte[] aes(int mode, byte[] key, byte[] nonce, byte[] data, byte[] aad) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        c.updateAAD(aad);
        return c.doFinal(data);
    }
}
