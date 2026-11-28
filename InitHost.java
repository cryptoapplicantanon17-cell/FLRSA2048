package opencrypto.jcmathlib;

import java.math.BigInteger;
import javax.smartcardio.*;
import java.security.SecureRandom;
import static opencrypto.jcmathlib.HostUtils.*; 
 
import apdu4j.core.APDUBIBO;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import apdu4j.core.BIBO;

// GlobalPlatform imports
import pro.javacard.gp.GPCardKeys;
import pro.javacard.capfile.AID;
import pro.javacard.gp.GPKeyInfo;
import pro.javacard.gp.keys.PlaintextKeys;
import pro.javacard.gp.GPException;
import pro.javacard.gp.GPSecureChannelVersion;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.GPSession.APDUMode;


import java.io.IOException;
import java.security.GeneralSecurityException;


import java.util.EnumSet;
import java.util.Arrays; // Added for Arrays.copyOfRange

import static apdu4j.core.HexUtils.hex2bin;
import static pro.javacard.gp.GPCardKeys.KeyPurpose;



// CORRECTED HELPER CLASS (Fix 2 & 3)
class CardChannelToBIBOWrapper implements BIBO {
    private final CardChannel channel;

    public CardChannelToBIBOWrapper(CardChannel channel) {
        this.channel = channel;
    }

    // FIX 1: Removed 'throws IOException'
    @Override
    public byte[] transceive(byte[] command) {
        try {
            // Using the fully qualified name for the standard CommandAPDU
            return channel.transmit(new javax.smartcardio.CommandAPDU(command)).getBytes();
        } catch (CardException e) {
            // FIX 2: Wraps the exception in a RuntimeException
            throw new RuntimeException("Card communication failed", e);
        }
    }

    // close() must not declare an exception
    @Override
    public void close() {
        // Optional
    }
}
public class InitHost {
    // GlobalPlatform constants
    private static final int KEY_VERSION = 0;
    private static final byte[] KEY_ENC_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    private static final byte[] KEY_MAC_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    private static final byte[] KEY_DEK_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    public static final AID DEFAULT_ISD_AID = new AID(hex2bin("A000000151000000")); 


    public static final AID APPLET_AID = new AID(hex2bin("4A434D6174684C69625554"));

    // Applet commands
    final static byte CLA_CALC = (byte) 0x80;
      final static byte INS_DO_CALC = (byte) 0x03;
    final static byte INS_INIT = (byte) 0x03;
    final static byte INS_GET_RESULT = (byte) 0x04;
    final static byte INS_ACCUMULATE_DATA = (byte) 0x05;
    final static byte INS_ACCU_X_BLOCK0 = (byte) 0x06;
    final static byte INS_ACCU_X_BLOCK1 = (byte) 0x07;
 

    // --- KEY SIZE (2048 BITS) ---
    private final static short KEY_SIZE_BYTES = 256; 
    
    // --- FRAGMENTATION ---
    private static final int MAX_FRAGMENT_SIZE = 128; // 2 blocks of 128 bytes for 256 bytes

    
    // --- Constants extracted from InitHost.java (256 bytes / 512 hex chars) ---
    // --- Constants extracted from InitHost.java (256 bytes / 512 hex chars) ---

    

     public static final byte[] N_BYTES = {
    // ----------------------------------------------------
    // Section 1 (00 - 63)
    (byte) 0xBD, (byte) 0xB6, (byte) 0xF7, (byte) 0x1E, (byte) 0x47, (byte) 0x4C, (byte) 0xAE, (byte) 0xAC, // 00 - 07
    (byte) 0x59, (byte) 0xB7, (byte) 0x8B, (byte) 0x58, (byte) 0xC3, (byte) 0x0A, (byte) 0x80, (byte) 0x2A, // 08 - 15
    (byte) 0xA4, (byte) 0xCB, (byte) 0x74, (byte) 0xB5, (byte) 0xF5, (byte) 0xE9, (byte) 0xA2, (byte) 0x8B, // 16 - 23
    (byte) 0xE1, (byte) 0x8E, (byte) 0x46, (byte) 0x96, (byte) 0x21, (byte) 0xED, (byte) 0x99, (byte) 0x7A, // 24 - 31
    (byte) 0x75, (byte) 0x62, (byte) 0x81, (byte) 0x28, (byte) 0x4C, (byte) 0x8D, (byte) 0x3B, (byte) 0x4F, // 32 - 39
    (byte) 0x86, (byte) 0x17, (byte) 0xEA, (byte) 0xB6, (byte) 0x6E, (byte) 0x03, (byte) 0x02, (byte) 0x72, // 40 - 47
    (byte) 0x9E, (byte) 0x22, (byte) 0xE8, (byte) 0xD7, (byte) 0x74, (byte) 0xFB, (byte) 0x39, (byte) 0x25, // 48 - 55
    (byte) 0x0A, (byte) 0x46, (byte) 0x73, (byte) 0x9D, (byte) 0xFB, (byte) 0xF7, (byte) 0x24, (byte) 0x59, // 56 - 63

    // Section 2 (64 - 127)
    (byte) 0x49, (byte) 0x94, (byte) 0x96, (byte) 0x1D, (byte) 0x05, (byte) 0x1E, (byte) 0xB0, (byte) 0x61, // 64 - 71
    (byte) 0x29, (byte) 0x85, (byte) 0x45, (byte) 0xFE, (byte) 0xD2, (byte) 0x04, (byte) 0xA8, (byte) 0x09, // 72 - 79
    (byte) 0xB5, (byte) 0x16, (byte) 0x6B, (byte) 0xE9, (byte) 0x9C, (byte) 0x2E, (byte) 0x40, (byte) 0x70, // 80 - 87
    (byte) 0x5A, (byte) 0x3B, (byte) 0xAC, (byte) 0x3D, (byte) 0x7A, (byte) 0x67, (byte) 0x82, (byte) 0x2F, // 88 - 95
    (byte) 0x87, (byte) 0x12, (byte) 0xAF, (byte) 0xC5, (byte) 0x62, (byte) 0x5F, (byte) 0xD9, (byte) 0xA5, // 96 - 103
    (byte) 0x89, (byte) 0xB1, (byte) 0x57, (byte) 0xD6, (byte) 0x30, (byte) 0xE5, (byte) 0xCC, (byte) 0xC6, // 104 - 111
    (byte) 0xFC, (byte) 0x0E, (byte) 0x0E, (byte) 0x40, (byte) 0xD1, (byte) 0x3D, (byte) 0x38, (byte) 0xCC, // 112 - 119
    (byte) 0xAA, (byte) 0x06, (byte) 0x2A, (byte) 0x5E, (byte) 0xA3, (byte) 0x86, (byte) 0x6E, (byte) 0x51, // 120 - 127

    // Section 3 (128 - 191)
    (byte) 0x72, (byte) 0xDC, (byte) 0x9F, (byte) 0xDD, (byte) 0x0C, (byte) 0xE3, (byte) 0xEA, (byte) 0xDF, // 128 - 135
    (byte) 0x26, (byte) 0x71, (byte) 0x69, (byte) 0x4B, (byte) 0x45, (byte) 0x9F, (byte) 0x22, (byte) 0x96, // 136 - 143
    (byte) 0x46, (byte) 0xFE, (byte) 0xC2, (byte) 0xF6, (byte) 0x2F, (byte) 0x8E, (byte) 0x28, (byte) 0x69, // 144 - 151
    (byte) 0x32, (byte) 0x46, (byte) 0xF1, (byte) 0x86, (byte) 0xDE, (byte) 0x90, (byte) 0x2D, (byte) 0x05, // 152 - 159
    (byte) 0x08, (byte) 0x4F, (byte) 0xA8, (byte) 0x4C, (byte) 0x85, (byte) 0x05, (byte) 0x02, (byte) 0xBD, // 160 - 167
    (byte) 0x17, (byte) 0x0C, (byte) 0x7B, (byte) 0xC4, (byte) 0x0A, (byte) 0x4E, (byte) 0xCD, (byte) 0xC9, // 168 - 175
    (byte) 0x3E, (byte) 0x6B, (byte) 0xC0, (byte) 0x5F, (byte) 0x81, (byte) 0xBF, (byte) 0xDE, (byte) 0x9D, // 176 - 183
    (byte) 0x21, (byte) 0x30, (byte) 0xFA, (byte) 0x45, (byte) 0xDD, (byte) 0xEF, (byte) 0xDC, (byte) 0x01, // 184 - 191

    // Section 4 (192 - 255)
    (byte) 0xD9, (byte) 0x78, (byte) 0x94, (byte) 0x86, (byte) 0xA8, (byte) 0x7A, (byte) 0x2A, (byte) 0x60, // 192 - 199
    (byte) 0xBE, (byte) 0x63, (byte) 0x84, (byte) 0x67, (byte) 0x6F, (byte) 0xAC, (byte) 0x96, (byte) 0xC6, // 200 - 207
    (byte) 0x67, (byte) 0x3C, (byte) 0x17, (byte) 0xE8, (byte) 0xA2, (byte) 0xE7, (byte) 0x82, (byte) 0xBF, // 208 - 215
    (byte) 0x99, (byte) 0x3B, (byte) 0xDB, (byte) 0x40, (byte) 0x14, (byte) 0x35, (byte) 0x0C, (byte) 0xA0, // 216 - 223
    (byte) 0x02, (byte) 0xDF, (byte) 0x83, (byte) 0x76, (byte) 0xC3, (byte) 0xEC, (byte) 0xF2, (byte) 0xEB, // 224 - 231
    (byte) 0x99, (byte) 0x26, (byte) 0xA1, (byte) 0x49, (byte) 0x4F, (byte) 0x75, (byte) 0x80, (byte) 0x1E, // 232 - 239
    (byte) 0x0C, (byte) 0x7D, (byte) 0x64, (byte) 0x21, (byte) 0x01, (byte) 0x87, (byte) 0x9D, (byte) 0x30, // 240 - 247
    (byte) 0x9C, (byte) 0x6E, (byte) 0x22, (byte) 0x51, (byte) 0x35, (byte) 0xD6, (byte) 0xAB, (byte) 0x83  // 248 - 255
};

public static final byte[] COEFF2_BYTES = {
    // ----------------------------------------------------
    // Section 1 (00 - 63)
    (byte) 0x48, (byte) 0xF6, (byte) 0x88, (byte) 0x21, (byte) 0x18, (byte) 0xBA, (byte) 0xCB, (byte) 0x03, // 00 - 07
    (byte) 0xAD, (byte) 0x9E, (byte) 0x9C, (byte) 0xC8, (byte) 0xC5, (byte) 0xD0, (byte) 0x24, (byte) 0x50, // 08 - 15
    (byte) 0x04, (byte) 0xAB, (byte) 0x1F, (byte) 0xC9, (byte) 0xE0, (byte) 0xA5, (byte) 0x8E, (byte) 0xE8, // 16 - 23
    (byte) 0x81, (byte) 0xA6, (byte) 0xB7, (byte) 0xCA, (byte) 0xB9, (byte) 0xD6, (byte) 0x38, (byte) 0xD6, // 24 - 31
    (byte) 0x5A, (byte) 0xAC, (byte) 0x61, (byte) 0xF5, (byte) 0x6F, (byte) 0x86, (byte) 0xEE, (byte) 0x36, // 32 - 39
    (byte) 0x14, (byte) 0x8D, (byte) 0x01, (byte) 0x0B, (byte) 0x7A, (byte) 0x10, (byte) 0xAC, (byte) 0x6C, // 40 - 47
    (byte) 0xF8, (byte) 0xA8, (byte) 0xB7, (byte) 0xA0, (byte) 0x55, (byte) 0x1E, (byte) 0x81, (byte) 0x56, // 48 - 55
    (byte) 0xCC, (byte) 0xB5, (byte) 0xC7, (byte) 0xF1, (byte) 0xC8, (byte) 0xC4, (byte) 0xAF, (byte) 0x91, // 56 - 63

    // Section 2 (64 - 127)
    (byte) 0x25, (byte) 0xC6, (byte) 0xC3, (byte) 0x6E, (byte) 0xEC, (byte) 0x70, (byte) 0x26, (byte) 0x38, // 64 - 71
    (byte) 0x27, (byte) 0xA5, (byte) 0x53, (byte) 0x41, (byte) 0x9F, (byte) 0xB9, (byte) 0x06, (byte) 0x51, // 72 - 79
    (byte) 0x05, (byte) 0x1C, (byte) 0xE8, (byte) 0x5E, (byte) 0x79, (byte) 0xCA, (byte) 0x72, (byte) 0x1D, // 80 - 87
    (byte) 0xD2, (byte) 0x08, (byte) 0x5F, (byte) 0xC2, (byte) 0xC4, (byte) 0x05, (byte) 0x2A, (byte) 0xE9, // 88 - 95
    (byte) 0x7A, (byte) 0xC6, (byte) 0x76, (byte) 0x70, (byte) 0xE4, (byte) 0xDA, (byte) 0x9E, (byte) 0xCA, // 96 - 103
    (byte) 0x9E, (byte) 0x16, (byte) 0xAA, (byte) 0xC0, (byte) 0x6E, (byte) 0xBA, (byte) 0x33, (byte) 0x84, // 104 - 111
    (byte) 0x0F, (byte) 0xBE, (byte) 0x42, (byte) 0x87, (byte) 0xF5, (byte) 0xEB, (byte) 0x06, (byte) 0x55, // 112 - 119
    (byte) 0xE4, (byte) 0xA8, (byte) 0x77, (byte) 0x46, (byte) 0xE1, (byte) 0xDE, (byte) 0x75, (byte) 0x22, // 120 - 127

    // Section 3 (128 - 191)
    (byte) 0x1D, (byte) 0x4E, (byte) 0xCE, (byte) 0x44, (byte) 0x1E, (byte) 0x29, (byte) 0x40, (byte) 0x51, // 128 - 135
    (byte) 0x71, (byte) 0x94, (byte) 0x01, (byte) 0x56, (byte) 0xAE, (byte) 0xF8, (byte) 0x22, (byte) 0x26, // 136 - 143
    (byte) 0xA4, (byte) 0xE3, (byte) 0x37, (byte) 0x13, (byte) 0x2E, (byte) 0xFC, (byte) 0x47, (byte) 0xBA, // 144 - 151
    (byte) 0x77, (byte) 0x80, (byte) 0x22, (byte) 0x73, (byte) 0xC9, (byte) 0x73, (byte) 0xA6, (byte) 0xA0, // 152 - 159
    (byte) 0x02, (byte) 0x3F, (byte) 0x69, (byte) 0x34, (byte) 0xB7, (byte) 0xDF, (byte) 0x10, (byte) 0x79, // 160 - 167
    (byte) 0x8C, (byte) 0x52, (byte) 0x7E, (byte) 0x09, (byte) 0xBA, (byte) 0x4C, (byte) 0x18, (byte) 0xEC, // 168 - 175
    (byte) 0x0A, (byte) 0x1B, (byte) 0xFC, (byte) 0x8F, (byte) 0x99, (byte) 0x50, (byte) 0xF3, (byte) 0xA4, // 176 - 183
    (byte) 0x14, (byte) 0xC0, (byte) 0xE3, (byte) 0x06, (byte) 0xC4, (byte) 0xF9, (byte) 0x17, (byte) 0x34, // 184 - 191

    // Section 4 (192 - 255)
    (byte) 0x5D, (byte) 0x6E, (byte) 0x9B, (byte) 0x8D, (byte) 0xD1, (byte) 0xF1, (byte) 0x0E, (byte) 0x60, // 192 - 199
    (byte) 0x8B, (byte) 0x8B, (byte) 0x3F, (byte) 0x98, (byte) 0xB5, (byte) 0x89, (byte) 0x1C, (byte) 0x61, // 200 - 207
    (byte) 0xB2, (byte) 0xA2, (byte) 0x39, (byte) 0x82, (byte) 0x0B, (byte) 0xCF, (byte) 0x26, (byte) 0x18, // 208 - 215
    (byte) 0x81, (byte) 0xEA, (byte) 0xDB, (byte) 0xC2, (byte) 0x8C, (byte) 0xD8, (byte) 0x7A, (byte) 0x0B, // 216 - 223
    (byte) 0x82, (byte) 0xF7, (byte) 0x29, (byte) 0x41, (byte) 0xC6, (byte) 0xFC, (byte) 0x02, (byte) 0x4C, // 224 - 231
    (byte) 0x5D, (byte) 0xA0, (byte) 0x22, (byte) 0x14, (byte) 0xAA, (byte) 0x02, (byte) 0xE8, (byte) 0xD4, // 232 - 239
    (byte) 0x5D, (byte) 0x1B, (byte) 0xE6, (byte) 0x57, (byte) 0x5B, (byte) 0x25, (byte) 0x35, (byte) 0xAD, // 240 - 247
    (byte) 0x7D, (byte) 0xB6, (byte) 0xE3, (byte) 0x8B, (byte) 0xE2, (byte) 0xD5, (byte) 0x2D, (byte) 0xC1  // 248 - 255
};


public static final byte[] INV6_BYTES = {
     // 16 - 23
    (byte) 0x1F, (byte) 0x9E, (byte) 0x7E, (byte) 0x85, (byte) 0x0B, (byte) 0xE2, (byte) 0x1D, (byte) 0x1C, // 0 - 7
    (byte) 0xB9, (byte) 0x9E, (byte) 0x97, (byte) 0x39, (byte) 0x75, (byte) 0xD7, (byte) 0x15, (byte) 0x5C, // 8 - 15
    (byte) 0x70, (byte) 0xCC, (byte) 0x93, (byte) 0x73, (byte) 0xA8, (byte) 0xFC, (byte) 0x45, (byte) 0xC1, // 16 - 23
    (byte) 0xFA, (byte) 0xED, (byte) 0x0B, (byte) 0xC3, (byte) 0xB0, (byte) 0x52, (byte) 0x44, (byte) 0x3F, // 24 - 31
    (byte) 0x13, (byte) 0x90, (byte) 0x6A, (byte) 0xDC, (byte) 0x0C, (byte) 0xC2, (byte) 0x34, (byte) 0x8D, // 32 - 39
    (byte) 0x41, (byte) 0x03, (byte) 0xFC, (byte) 0x73, (byte) 0xBD, (byte) 0x00, (byte) 0x80, (byte) 0x68, // 40 - 47
    (byte) 0x6F, (byte) 0xB0, (byte) 0x7C, (byte) 0x23, (byte) 0xE8, (byte) 0xD4, (byte) 0x89, (byte) 0x86, // 48 - 55
    (byte) 0x2C, (byte) 0x61, (byte) 0x13, (byte) 0x44, (byte) 0xFF, (byte) 0x53, (byte) 0xDB, (byte) 0x64, // 56 - 63
    (byte) 0x36, (byte) 0xEE, (byte) 0x19, (byte) 0x04, (byte) 0xD6, (byte) 0x2F, (byte) 0xC8, (byte) 0x10, // 64 - 71
    (byte) 0x31, (byte) 0x96, (byte) 0x36, (byte) 0x55, (byte) 0x23, (byte) 0x00, (byte) 0xC6, (byte) 0xAC, // 72 - 79
    (byte) 0x48, (byte) 0xD9, (byte) 0x11, (byte) 0xFC, (byte) 0x44, (byte) 0xB2, (byte) 0x60, (byte) 0x12, // 80 - 87
    (byte) 0xB9, (byte) 0xB4, (byte) 0x9C, (byte) 0xB4, (byte) 0xE9, (byte) 0xBB, (byte) 0xEB, (byte) 0x07, // 88 - 95
    (byte) 0xEB, (byte) 0xD8, (byte) 0x72, (byte) 0xA0, (byte) 0xE5, (byte) 0xBA, (byte) 0xA4, (byte) 0x46, // 96 - 103
    (byte) 0x41, (byte) 0x9D, (byte) 0x8E, (byte) 0xA3, (byte) 0xB2, (byte) 0xD0, (byte) 0xF7, (byte) 0x76, // 104 - 111
    (byte) 0x7F, (byte) 0x57, (byte) 0xAD, (byte) 0x0A, (byte) 0xCD, (byte) 0x8A, (byte) 0x34, (byte) 0x22, // 112 - 119
    (byte) 0x1C, (byte) 0x56, (byte) 0x5C, (byte) 0x65, (byte) 0x1B, (byte) 0x41, (byte) 0x12, (byte) 0x62, // 120 - 127
    (byte) 0xE8, (byte) 0x7A, (byte) 0x1A, (byte) 0xA4, (byte) 0xD7, (byte) 0x7B, (byte) 0x51, (byte) 0xCF, // 128 - 135
    (byte) 0xDB, (byte) 0xBD, (byte) 0x91, (byte) 0x8C, (byte) 0x8B, (byte) 0x9A, (byte) 0x85, (byte) 0xC3, // 136 - 143
    (byte) 0xB6, (byte) 0x7F, (byte) 0xCB, (byte) 0x29, (byte) 0x07, (byte) 0xED, (byte) 0x06, (byte) 0xBC, // 144 - 151
    (byte) 0x33, (byte) 0x0B, (byte) 0xD2, (byte) 0xEB, (byte) 0xCF, (byte) 0xC2, (byte) 0xB2, (byte) 0x2B, // 152 - 159
    (byte) 0x81, (byte) 0x62, (byte) 0x9C, (byte) 0x0C, (byte) 0xC0, (byte) 0xD6, (byte) 0x2B, (byte) 0x1F, // 160 - 167
    (byte) 0x83, (byte) 0xD7, (byte) 0x69, (byte) 0xF6, (byte) 0x01, (byte) 0xB7, (byte) 0xCC, (byte) 0xF6, // 168 - 175
    (byte) 0xDF, (byte) 0xBC, (byte) 0xA0, (byte) 0x0F, (byte) 0xEA, (byte) 0xF5, (byte) 0x4F, (byte) 0xC4, // 176 - 183
    (byte) 0xDA, (byte) 0xDD, (byte) 0x7F, (byte) 0x0B, (byte) 0xA4, (byte) 0xFD, (byte) 0x4F, (byte) 0x55, // 184 - 191
    (byte) 0xA4, (byte) 0x3E, (byte) 0xC3, (byte) 0x6B, (byte) 0xC6, (byte) 0xBF, (byte) 0x07, (byte) 0x10, // 192 - 199
    (byte) 0x1F, (byte) 0xBB, (byte) 0x40, (byte) 0xBB, (byte) 0xE7, (byte) 0xF2, (byte) 0x19, (byte) 0x21, // 200 - 207
    (byte) 0x11, (byte) 0x34, (byte) 0xAE, (byte) 0xA6, (byte) 0xC5, (byte) 0xD1, (byte) 0x40, (byte) 0x75, // 208 - 215
    (byte) 0x44, (byte) 0x34, (byte) 0xA4, (byte) 0x8A, (byte) 0xAE, (byte) 0x08, (byte) 0xD7, (byte) 0x70, // 216 - 223
    (byte) 0x00, (byte) 0x7A, (byte) 0x95, (byte) 0xE9, (byte) 0x20, (byte) 0xA7, (byte) 0x7D, (byte) 0xD1, // 224 - 231
    (byte) 0xEE, (byte) 0xDB, (byte) 0xC5, (byte) 0x8C, (byte) 0x37, (byte) 0xE8, (byte) 0xEA, (byte) 0xAF, // 232 - 239
    (byte) 0xAC, (byte) 0xBF, (byte) 0x90, (byte) 0xB0, (byte) 0x2A, (byte) 0xEB, (byte) 0xEF, (byte) 0x88, // 240 - 247
    (byte) 0x1A, (byte) 0x12, (byte) 0x5B, (byte) 0x0D, (byte) 0x88, (byte) 0xF9, (byte) 0x1C, (byte) 0x96  // 248 - 255

};


    
// The array is padded with 254 leading zeros to reach 256 bytes
// The array is padded with 254 leading zeros to reach 256 bytes
public static final byte[] DELTA_BYTES = {
    // 254 bytes of 0x00 padding (0 to 253)
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, 
    (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x07, (byte) 0x3C  
       
    // Actual value (0x73C) - The last two bytes
   
};


    // Accumulation of x (P1=0x01)
    
final static byte INS_INIT_N_BLOCK0 = (byte) 0x11;
final static byte INS_INIT_N_BLOCK1 = (byte) 0x12;

// Initialization of coeff2 (P1=0x02)
final static byte INS_INIT_COEFF2_BLOCK0 = (byte) 0x13;
final static byte INS_INIT_COEFF2_BLOCK1 = (byte) 0x14;


final static byte INS_INIT_INV6_BLOCK0 = (byte) 0x15;
final static byte INS_INIT_INV6_BLOCK1 = (byte) 0x16;

final static byte INS_INIT_DELTA_BLOCK0 = (byte) 0x17;
final static byte INS_INIT_DELTA_BLOCK1 = (byte) 0x18;



    public static void main(String[] args) {
        try {
            CardTerminal terminal = HostUtils.connectToCard();
            if (terminal == null) return;
            
            Card card = terminal.connect("*");
            
            APDUBIBO apduChannel = new APDUBIBO(new CardChannelToBIBOWrapper(card.getBasicChannel()));

            System.out.println(" Connection to the card established for the CALCULATION.");

            // Calculation step
           
            // Execution of the fragmented calculation
            fragmentedInitializeBigNat(apduChannel,(byte) 0x01,N_BYTES);
            fragmentedInitializeBigNat(apduChannel,(byte) 0x02,COEFF2_BYTES);
            fragmentedInitializeBigNat(apduChannel,(byte) 0x03,INV6_BYTES);
            fragmentedInitializeBigNat(apduChannel,(byte) 0x04,DELTA_BYTES);

            // ---------------------------------------------------------------
            // The rest of the verification and disconnection logic
            // ---------------------------------------------------------------

     
            
            card.disconnect(false);
            System.out.println("\n Card disconnected.");
            
        } catch (Exception e) {
            System.err.println("\n Critical error during the calculation: " + e.getMessage());
            e.printStackTrace();
        }
    }

     private static void fragmentedInitializeBigNat(APDUBIBO apduchannel, byte p1, byte[] x_bytes) throws CardException {
        
        byte currentIns;
        byte finalIns;
        System.out.println("Fragmenting x (" + x_bytes.length + " bytes) into blocks of " + MAX_FRAGMENT_SIZE + " bytes for the calculation.");
        PlaintextKeys keys = PlaintextKeys.fromKeys(KEY_ENC_BYTES, KEY_MAC_BYTES, KEY_DEK_BYTES);
        keys.setVersion(KEY_VERSION);
        
        // The session is created with the ISD AID for authentication
        GPSession session = new GPSession(apduchannel, DEFAULT_ISD_AID);
        
        // Session mode set to MAC ONLY (for step 2)
        EnumSet<APDUMode> sessionSecurityLevel = EnumSet.of(APDUMode.MAC); 
        
        // Declaration of the response variables
        byte[] rawResponse;
        apdu4j.core.ResponseAPDU response;
        
        // --- STEP 1: Manual ISD Selection (PLAIN mode) ---
        System.out.println("Manually selecting the ISD " + DEFAULT_ISD_AID + "...");
        
        CommandAPDU isdSelectApdu = new CommandAPDU(0x00, 0xA4, 0x04, 0x00, DEFAULT_ISD_AID.getBytes());
        try {
            rawResponse = apduchannel.transceive(isdSelectApdu.getBytes());
            ResponseAPDU isdSelectResponse = new ResponseAPDU(rawResponse);
            if (isdSelectResponse.getSW() != 0x9000) {
                System.err.println("   - ISD selection failed (SW: " + Integer.toHexString(isdSelectResponse.getSW()) + ")");
                throw new CardException("ISD selection failed before secure channel open.");
            }
            System.out.println("   - ISD selected (SW: 9000)");
        } catch (RuntimeException e) { 
             System.err.println("   - Transmission error during ISD selection: " + e.getMessage());
             throw new CardException("ISD selection failed.", e);
        }

        // --- STEP 2: Opening the Secure Channel (on the ISD) ---
        try {
            System.out.println("Opening Secure Session (MAC ONLY for establishment)...");
            session.openSecureChannel(keys,
            new GPSecureChannelVersion(GPSecureChannelVersion.SCP.SCP03, KEY_VERSION),
            null,
            sessionSecurityLevel); 
            System.out.println("Secure Session OK (MAC ONLY).");
        } catch (Exception e) { 
             System.err.println("Failed to open the secure channel. Error: " + e.getMessage());
             e.printStackTrace();
             throw new CardException("Failed to open the secure channel.", e);
        }
            
        // --- STEP 3: Applet Selection (PLAIN mode) ---
        System.out.println("Selecting the Applet " + APPLET_AID + "...");
        CommandAPDU selectApdu = new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID.getBytes());
        
        try {
            // Use the raw APDU channel (PLAIN) for Applet selection
            rawResponse = apduchannel.transceive(selectApdu.getBytes()); 
            ResponseAPDU selectResponse = new ResponseAPDU(rawResponse);
            
            if (selectResponse.getSW() != 0x9000) {
                 System.err.println("   - Applet selection failed (SW: " + Integer.toHexString(selectResponse.getSW()) + ")");
                 throw new CardException("Applet selection failed in secure channel.");
            }
            System.out.println("   - Applet selected (SW: 9000)");
        } catch (RuntimeException e) { 
             System.err.println("   - Transmission error during Applet selection: " + e.getMessage());
             throw new CardException("Applet selection failed (IO Error).", e);
        }

// Accumulation of x (P1=0x01)


        int offset = 0;
        byte blockCount = 0; 
        //apdu4j.core.ResponseAPDU response = null;
         byte[] fragment;
            if (p1 == 0x01) {
            currentIns = INS_INIT_N_BLOCK0;
            finalIns = INS_INIT_N_BLOCK1;
        } else if (p1 == 0x02) {
            currentIns = INS_INIT_COEFF2_BLOCK0;
            finalIns = INS_INIT_COEFF2_BLOCK1;
        } else if (p1 == 0x03) {
            currentIns = INS_INIT_INV6_BLOCK0;
            finalIns = INS_INIT_INV6_BLOCK1;
        }
        else  {
            currentIns = INS_INIT_DELTA_BLOCK0;
            finalIns = INS_INIT_DELTA_BLOCK1;
        
        }
         
        while (offset < x_bytes.length) {
            int length = Math.min(MAX_FRAGMENT_SIZE, x_bytes.length - offset);
            System.out.println("length:"+length);
            fragment = Arrays.copyOfRange(x_bytes, offset, offset + length);
            BigInteger fragmentbi = new BigInteger(1,fragment);
            System.out.println("fragment:"+fragmentbi.toString(16));
            byte insToSend = currentIns;
             if (blockCount == 1) { 
                insToSend = finalIns;
            }
            // APDU: CLA=80, INS=03, P1=00, P2={BlockIndex}, Lc={FragmentSize}, DATA
           // CommandAPDU calcApdu = new CommandAPDU(CLA_CALC, INS_DO_CALC, 0x00, blockCount, fragment);
            //CommandAPDU calcApdu = new CommandAPDU((byte)0x84, INS_DO_CALC, 0x00, blockCount, fragment);
            //CommandAPDU accuApdu = new CommandAPDU((byte)0x84, INS_ACCUMULATE_DATA, 0x00, blockCount, fragment);
            CommandAPDU accuApdu = new CommandAPDU(CLA_CALC, insToSend, 0x00, 0x00, fragment);
            // session.transmit() applies the MAC and transmits to the selected Applet
            try {
                response = session.transmit(accuApdu); 
            } catch (IOException e) {
                System.err.println("Transmission error for calculation block " + blockCount + ".");
                throw new CardException("Calculation failed due to secure channel error.", e);
            }
            
            if (response.getSW() != 0x9000) {
                System.err.println("   - Failure or unexpected status for block " + blockCount + " (SW: " + Integer.toHexString(response.getSW()) + ")");
                throw new CardException("Calculation failed at fragmented block " + blockCount + ".");
            }
            
            System.out.println("   - Block " + blockCount + " of x sent (SW: 9000)");

            offset += length;
            blockCount++;
        }
        
         System.out.println("   - All blocks of x sent. The calculation is finished on the card (SW: 9000).");
        CommandAPDU finalCalcApdu = new CommandAPDU((byte)0x84, INS_DO_CALC, 0x00, 0x00);
        System.out.println(" Commands OK!");
       
        try {
            // The final response contains the execution status (9000), NOT the full result.
            System.out.println(" session transmit?");
            response = session.transmit(finalCalcApdu);
            System.out.println(" session transmit OK");

           /* if (response.getSW() != 0x9000) {
                System.err.println("   - Failed to trigger the final calculation (SW: " + Integer.toHexString(response.getSW()) + ")");
                throw new CardException("Failed to trigger final calculation.");
            }*/
        } catch (IOException e) {
            // ADDED CATCH BLOCK TO HANDLE THE IOException
            throw new CardException("Failed to transmit final calculation command.", e);
        }
     }

     private static byte[] hexStringToByteArray(String s) {
    int len = s.length();
    if (len % 2 != 0) {
        throw new IllegalArgumentException("Hex string must have an even length.");
    }
    byte[] data = new byte[len / 2];
    for (int i = 0; i < len; i += 2) {
        data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                             + Character.digit(s.charAt(i+1), 16));
    }
    return data;
}
    }

