package org.leaktrace.agent;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Locks the person's private keys with a key that Android's key store never gives out, so a copied file is worth nothing. bridge.py calls it. */
public final class Vault {
    private static final String STORE = "AndroidKeyStore", NAME = "leaktrace-keys";

    private Vault() { }

    private static SecretKey key(boolean make) throws Exception {
        KeyStore s = KeyStore.getInstance(STORE);
        s.load(null);
        if (s.containsAlias(NAME)) return (SecretKey) s.getKey(NAME, null);
        if (!make) throw new GeneralSecurityException("the phone has no key for it any more");
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        g.init(new KeyGenParameterSpec.Builder(NAME, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return g.generateKey();
    }

    /** The nonce Android chose (12 bytes) and what it locked. */
    public static synchronized byte[] lock(byte[] open) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] shut = c.doFinal(open), out = Arrays.copyOf(c.getIV(), 12 + shut.length);
        System.arraycopy(shut, 0, out, 12, shut.length);
        return out;
    }

    public static synchronized byte[] unlock(byte[] kept) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, kept, 0, 12));
        return c.doFinal(kept, 12, kept.length - 12);
    }
}
