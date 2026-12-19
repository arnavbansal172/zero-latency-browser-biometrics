package com.antigravity.biometrics;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.PublicKey;
import java.security.Signature;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/**
 * MainActivity: Coordinates Nothing Phone (2a) optical in-display fingerprint prompt,
 * hardware Keymint signing, and host socket transmission.
 */
public class MainActivity extends Activity implements NetworkClient.MessageListener {
    private TextView statusText;
    private KeymintManager keymintManager;
    private NetworkClient networkClient;
    private final Executor mainExecutor = Executors.newSingleThreadExecutor();
    private CancellationSignal cancellationSignal;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        statusText = new TextView(this);
        statusText.setText("Initializing Nothing Phone (2a) Hardware Security...");
        statusText.setTextSize(16);
        statusText.setPadding(32, 64, 32, 64);
        setContentView(statusText);

        try {
            keymintManager = new KeymintManager();
            PublicKey pubKey = keymintManager.getOrCreateKey();
            statusText.setText("Keymint TEE Ready. Connecting to Linux Host (port 8443)...");

            networkClient = new NetworkClient(this);
            byte[] encoded = pubKey.getEncoded();
            if (encoded != null) {
                networkClient.setDevicePublicKey(encoded);
            }

            // Default connection: 127.0.0.1 (ADB reverse loopback) or Wi-Fi 6 IP
            networkClient.connect("127.0.0.1", 8443);
        } catch (Exception e) {
            statusText.setText("Init Error: " + e.getMessage());
        }
    }

    @Override
    public void onConnectionStateChanged(boolean connected, String message) {
        runOnUiThread(() -> statusText.setText(message));
    }

    @Override
    public void onPromptRequest(long requestId, byte[] challengeNonce, byte[] orderDigest, String title, String summary) {
        runOnUiThread(() -> {
            try {
                Signature signature = keymintManager.initSignature();
                BiometricPrompt.CryptoObject cryptoObject = new BiometricPrompt.CryptoObject(signature);

                BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                    .setTitle(title)
                    .setSubtitle("Confirm on Nothing Phone (2a)")
                    .setDescription(summary)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButton("Reject", mainExecutor, (dialog, which) -> {
                        sendPromptResponse(requestId, (byte) 2 /* BIO_STATUS_REJECTED */, new byte[0]);
                    })
                    .build();

                cancellationSignal = new CancellationSignal();
                prompt.authenticate(
                    cryptoObject,
                    cancellationSignal,
                    mainExecutor,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            try {
                                Signature sig = result.getCryptoObject().getSignature();
                                // DEFECT D REMEDIATION: Align signing payload with C daemon contract
                                // Daemon verifies hardware signature directly over order_digest (32 bytes)
                                sig.update(orderDigest);
                                byte[] signatureBytes = sig.sign();

                                sendPromptResponse(requestId, (byte) 1 /* BIO_STATUS_APPROVED */, signatureBytes);
                                runOnUiThread(() -> statusText.setText("Biometric Signature Successfully Generated!"));
                            } catch (Exception e) {
                                sendPromptResponse(requestId, (byte) 7 /* BIO_STATUS_INTERNAL_ERROR */, new byte[0]);
                            }
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, CharSequence errString) {
                            sendPromptResponse(requestId, (byte) 2 /* BIO_STATUS_REJECTED */, new byte[0]);
                            runOnUiThread(() -> statusText.setText("Auth Error: " + errString));
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            runOnUiThread(() -> statusText.setText("Fingerprint not recognized. Try again."));
                        }
                    }
                );
            } catch (Exception e) {
                statusText.setText("Prompt Error: " + e.getMessage());
            }
        });
    }

    private void sendPromptResponse(long requestId, byte statusCode, byte[] signature) {
        // Construct 402-byte BioNetChallengeRespPayload matching C struct
        ByteBuffer bb = ByteBuffer.allocate(402).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(requestId);
        bb.put(statusCode); // 1 = BIO_STATUS_APPROVED, 2 = BIO_STATUS_REJECTED
        bb.put((byte) 3); // biometric_class = 3 (BIOMETRIC_STRONG)
        bb.putShort((short) 0); // reserved
        bb.putLong(System.currentTimeMillis() / 1000L); // approval_timestamp_sec
        bb.put(new byte[32]); // ephemeral_phone_pk (32 bytes)

        // 64-byte hardware signature (DER or raw r||s format)
        byte[] sig64 = new byte[64];
        if (signature != null) {
            System.arraycopy(signature, 0, sig64, 0, Math.min(signature.length, 64));
        }
        bb.put(sig64);

        bb.put(new byte[12]); // chacha_iv
        bb.put(new byte[16]); // poly1305_tag
        bb.putShort((short) 0); // encrypted_secret_len = 0
        bb.put(new byte[256]); // encrypted_secret (256 bytes)

        networkClient.sendFrame(NetworkClient.MSG_CHALLENGE_RESP, requestId, bb.array());
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (cancellationSignal != null) cancellationSignal.cancel();
        if (networkClient != null) networkClient.closeQuietly();
    }
}
