package com.antigravity.biometrics;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.zip.CRC32;

/**
 * NetworkClient: Low-latency TCP socket client communicating with Linux host daemon
 * on port 8443 (via USB ADB reverse loopback 127.0.0.1 or local Wi-Fi 6 subnet).
 *
 * Wire Framing:
 * 24-byte BioFrameHeader matching include/biometric_bridge.h:
 * [4B Magic: 0x42494F31 ("BIO1")]
 * [2B Version: 1]
 * [2B MsgType]
 * [8B RequestId]
 * [4B PayloadLength]
 * [4B CRC32 of payload]
 * Followed immediately by [Payload] (0 to 4096 bytes).
 */
public class NetworkClient {
    public static final int MAGIC               = 0x42494F31; // "BIO1"
    public static final short PROTOCOL_VERSION  = 1;

    public static final short MSG_HELLO_REQ     = 0x0001; // Phone -> Host
    public static final short MSG_HELLO_RESP    = 0x0002; // Host -> Phone
    public static final short MSG_CHALLENGE_REQ = 0x0010; // Host -> Phone
    public static final short MSG_CHALLENGE_RESP = 0x0011; // Phone -> Host
    public static final short MSG_PING          = 0x0020; // Bidirectional
    public static final short MSG_PONG          = 0x0021; // Bidirectional
    public static final short MSG_CANCEL_PROMPT = 0x0030; // Host -> Phone
    public static final short MSG_DEVICE_DISCONNECT = 0x0040; // Bidirectional

    public interface MessageListener {
        void onPromptRequest(long requestId, byte[] challengeNonce, byte[] orderDigest, String title, String summary);
        void onConnectionStateChanged(boolean connected, String message);
    }

    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    private volatile boolean running = false;
    private final MessageListener listener;
    private byte[] devicePublicKey = new byte[65];

    public NetworkClient(MessageListener listener) {
        this.listener = listener;
    }

    public void setDevicePublicKey(byte[] pubKey) {
        if (pubKey != null) {
            this.devicePublicKey = new byte[65];
            System.arraycopy(pubKey, 0, this.devicePublicKey, 0, Math.min(pubKey.length, 65));
        }
    }

    public void connect(String host, int port) {
        new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    listener.onConnectionStateChanged(false, "Connecting to " + host + ":" + port + "...");
                    socket = new Socket();
                    socket.connect(new InetSocketAddress(host, port), 3000);
                    socket.setTcpNoDelay(true); // Disable Nagle's algorithm for sub-millisecond dispatch
                    in = new DataInputStream(socket.getInputStream());
                    out = new DataOutputStream(socket.getOutputStream());
                    running = true;
                    listener.onConnectionStateChanged(true, "Connected to host daemon: " + host + ":" + port);

                    // Send initial handshake frame with BioNetHelloReqPayload (200 bytes)
                    byte[] helloPayload = buildHelloPayload("Nothing Phone (2a) A065", devicePublicKey);
                    sendFrame(MSG_HELLO_REQ, 1L, helloPayload);

                    // Continuous packet intake loop
                    while (running) {
                        byte[] hdrBytes = new byte[24];
                        in.readFully(hdrBytes);

                        ByteBuffer bbHdr = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN);
                        int magic = bbHdr.getInt();
                        if (magic != MAGIC) {
                            throw new Exception("Invalid magic header: 0x" + Integer.toHexString(magic));
                        }
                        short version = bbHdr.getShort();
                        if (version != PROTOCOL_VERSION) {
                            throw new Exception("Unsupported protocol version: " + version);
                        }
                        short msgType = bbHdr.getShort();
                        long requestId = bbHdr.getLong();
                        int len = bbHdr.getInt();
                        int expectedCrc = bbHdr.getInt();

                        if (len < 0 || len > 4096) {
                            throw new Exception("Frame payload length out of bounds: " + len);
                        }

                        byte[] payload = new byte[len];
                        if (len > 0) {
                            in.readFully(payload);
                            CRC32 crc = new CRC32();
                            crc.update(payload);
                            if ((int) crc.getValue() != expectedCrc) {
                                throw new Exception("CRC32 mismatch on received frame! Expected: " +
                                                    expectedCrc + ", calculated: " + (int) crc.getValue());
                            }
                        }

                        handleFrame(msgType, requestId, payload);
                    }
                } catch (Exception e) {
                    listener.onConnectionStateChanged(false, "Disconnected: " + e.getMessage());
                    closeQuietly();
                    try { Thread.sleep(2000); } catch (InterruptedException ie) { break; }
                }
            }
        }).start();
    }

    private byte[] buildHelloPayload(String model, byte[] pubKey) {
        ByteBuffer bb = ByteBuffer.allocate(200).order(ByteOrder.LITTLE_ENDIAN);
        byte[] modelBytes = new byte[32];
        if (model != null) {
            byte[] m = model.getBytes();
            System.arraycopy(m, 0, modelBytes, 0, Math.min(m.length, 31));
        }
        bb.put(modelBytes);

        byte[] keyBytes = new byte[65];
        if (pubKey != null) {
            System.arraycopy(pubKey, 0, keyBytes, 0, Math.min(pubKey.length, 65));
        }
        bb.put(keyBytes);

        bb.put(new byte[31]); // reserved
        bb.putLong(System.currentTimeMillis() / 1000L); // connect_timestamp_sec
        bb.put(new byte[64]); // signature placeholder
        return bb.array();
    }

    private void handleFrame(short msgType, long requestId, byte[] payload) {
        if (msgType == MSG_CHALLENGE_REQ) {
            if (payload.length < 428) return;
            ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN);
            long reqId = bb.getLong();
            byte[] nonce = new byte[32];
            byte[] digest = new byte[32];
            byte[] ephemHostPk = new byte[32];
            bb.get(nonce);
            bb.get(digest);
            bb.get(ephemHostPk);

            long timestampSec = bb.getLong();
            int timeoutSec = bb.getInt();
            byte checkpointType = bb.get();
            bb.get(new byte[3]); // reserved
            long amountPaisa = bb.getLong();

            byte[] symbolBytes = new byte[32];
            bb.get(symbolBytes);
            String symbol = new String(symbolBytes).trim();

            int qty = bb.getInt();
            double price = bb.getDouble();

            byte[] domainBytes = new byte[64];
            bb.get(domainBytes);
            String domain = new String(domainBytes).trim();

            byte[] selectorBytes = new byte[64];
            bb.get(selectorBytes);

            byte[] displayBytes = new byte[128];
            bb.get(displayBytes);
            String displayText = new String(displayBytes).trim();

            String title = "Authorize " + (!symbol.isEmpty() ? symbol : "Checkpoint");
            String summary = !displayText.isEmpty() ? displayText :
                             (domain + " (" + (amountPaisa / 100.0) + " INR)");

            listener.onPromptRequest(reqId, nonce, digest, title, summary);
        } else if (msgType == MSG_PING) {
            sendFrame(MSG_PONG, requestId, new byte[0]);
        }
    }

    public synchronized void sendFrame(short msgType, long requestId, byte[] payload) {
        try {
            if (out == null) return;
            byte[] data = (payload != null) ? payload : new byte[0];
            CRC32 crc = new CRC32();
            if (data.length > 0) {
                crc.update(data);
            }
            int crcVal = (data.length > 0) ? (int) crc.getValue() : 0;

            ByteBuffer hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            hdr.putInt(MAGIC);
            hdr.putShort(PROTOCOL_VERSION);
            hdr.putShort(msgType);
            hdr.putLong(requestId);
            hdr.putInt(data.length);
            hdr.putInt(crcVal);

            out.write(hdr.array());
            if (data.length > 0) {
                out.write(data);
            }
            out.flush();
        } catch (Exception e) {
            running = false;
        }
    }

    public void closeQuietly() {
        running = false;
        try { if (in != null) in.close(); } catch (Exception ignored) {}
        try { if (out != null) out.close(); } catch (Exception ignored) {}
        try { if (socket != null) socket.close(); } catch (Exception ignored) {}
    }
}
