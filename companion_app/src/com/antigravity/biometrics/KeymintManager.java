package com.antigravity.biometrics;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/**
 * KeymintManager: Enforces hardware-backed ECDSA P-256 signing inside
 * Nothing Phone (2a) MediaTek Dimensity 7200 Pro Keymint TEE.
 *
 * Keys generated here require BIOMETRIC_STRONG optical fingerprint authentication
 * for EVERY signature generation (timeout = 0 seconds).
 */
public class KeymintManager {
    public static final String KEY_ALIAS = "NothingPhone2aBioKey_v1";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String SIG_ALGORITHM = "SHA256withECDSA";

    private final KeyStore keyStore;

    public KeymintManager() throws Exception {
        keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
    }

    public boolean hasKey() throws Exception {
        return keyStore.containsAlias(KEY_ALIAS);
    }

    public PublicKey getOrCreateKey() throws Exception {
        if (!hasKey()) {
            generateHardwareKey();
        }
        return keyStore.getCertificate(KEY_ALIAS).getPublicKey();
    }

    private void generateHardwareKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);

        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            // Strict biometric binding: Require BIOMETRIC_STRONG for every single invocation
            .setUserAuthenticationRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        }

        kpg.initialize(builder.build());
        kpg.generateKeyPair();
    }

    public Signature initSignature() throws Exception {
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(KEY_ALIAS, null);
        Signature signature = Signature.getInstance(SIG_ALGORITHM);
        signature.initSign(privateKey);
        return signature;
    }
}
