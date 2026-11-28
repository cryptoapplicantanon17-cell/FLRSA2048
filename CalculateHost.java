package opencrypto.jcmathlib;

import java.math.BigInteger;
import javax.smartcardio.*;
import java.security.SecureRandom;
import static opencrypto.jcmathlib.HostUtils.*; 
 
import apdu4j.core.APDUBIBO;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import apdu4j.core.BIBO;

// Imports GlobalPlatform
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
import java.util.Arrays; // Ajouté pour Arrays.copyOfRange

import static apdu4j.core.HexUtils.hex2bin;
import static pro.javacard.gp.GPCardKeys.KeyPurpose;

import java.awt.Toolkit;

public class CalculateHost {
    // Constantes GlobalPlatform
    private static final int KEY_VERSION = 0;
    private static final byte[] KEY_ENC_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    private static final byte[] KEY_MAC_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    private static final byte[] KEY_DEK_BYTES = hexStringToByteArray("404142434445464748494A4B4C4D4E4F");
    public static final AID DEFAULT_ISD_AID = new AID(hex2bin("A000000151000000")); 


    public static final AID APPLET_AID = new AID(hex2bin("4A434D6174684C69625554"));

    // Commandes Applet
    final static byte CLA_CALC = (byte) 0x80;
    final static byte INS_DO_CALC = (byte) 0x03;
    final static byte INS_GET_RESULT = (byte) 0x04;
    final static byte INS_ACCUMULATE_DATA = (byte) 0x05;
    final static byte INS_ACCU_X_BLOCK0 = (byte) 0x06;
    final static byte INS_ACCU_X_BLOCK1 = (byte) 0x07;
 

    // --- TAILLE DE CLÉ (2048 BITS) ---
    private final static short KEY_SIZE_BYTES = 256; 
    
    // --- FRAGMENTATION ---
    private static final int MAX_FRAGMENT_SIZE = 128; // 2 blocs de 128 bytes pour 256 bytes

    
    // --- Constantes extraites de InitHost.java (256 bytes / 512 hex chars) ---
    // --- Constantes extraites de InitHost.java (256 bytes / 512 hex chars) ---
 
    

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

     public static final byte[] x_bytes = {
    // ----------------------------------------------------
    // Section 1 (00 - 63)
    (byte) 0x11, (byte) 0xFF, (byte) 0xF7, (byte) 0x1E, (byte) 0x47, (byte) 0x4C, (byte) 0xAE, (byte) 0xAC, // 00 - 07
    (byte) 0x59, (byte) 0xB7, (byte) 0x8B, (byte) 0x58, (byte) 0xC3, (byte) 0x0A, (byte) 0x80, (byte) 0x2A, // 08 - 15
    (byte) 0xA4, (byte) 0xCB, (byte) 0xFE, (byte) 0xB5, (byte) 0xF5, (byte) 0xE9, (byte) 0xA2, (byte) 0x8B, // 16 - 23
    (byte) 0xE1, (byte) 0x8E, (byte) 0x46, (byte) 0x96, (byte) 0x21, (byte) 0xED, (byte) 0x99, (byte) 0x7A, // 24 - 31
    (byte) 0x75, (byte) 0x62, (byte) 0x81, (byte) 0x34, (byte) 0x4C, (byte) 0x8D, (byte) 0x3B, (byte) 0x4F, // 32 - 39
    (byte) 0x86, (byte) 0x17, (byte) 0xEA, (byte) 0xB6, (byte) 0x6E, (byte) 0x03, (byte) 0x02, (byte) 0x72, // 40 - 47
    (byte) 0x9E, (byte) 0x22, (byte) 0xE8, (byte) 0xD7, (byte) 0x74, (byte) 0xFB, (byte) 0x39, (byte) 0x25, // 48 - 55
    (byte) 0x0A, (byte) 0x46, (byte) 0x73, (byte) 0x9D, (byte) 0xFB, (byte) 0xF7, (byte) 0x24, (byte) 0x59, // 56 - 63

    // Section 2 (64 - 127)
    (byte) 0x49, (byte) 0x94, (byte) 0x96, (byte) 0x1D, (byte) 0x05, (byte) 0x1E, (byte) 0xB0, (byte) 0x61, // 64 - 71
    (byte) 0x29, (byte) 0x85, (byte) 0x45, (byte) 0xFE, (byte) 0xD2, (byte) 0x04, (byte) 0xA8, (byte) 0x09, // 72 - 79
    (byte) 0xB5, (byte) 0x16, (byte) 0x6B, (byte) 0xE9, (byte) 0x9C, (byte) 0x2E, (byte) 0x40, (byte) 0x70, // 80 - 87
    (byte) 0x5A, (byte) 0x3B, (byte) 0xAC, (byte) 0x3D, (byte) 0xEE, (byte) 0x67, (byte) 0x82, (byte) 0x2F, // 88 - 95
    (byte) 0x87, (byte) 0x12, (byte) 0xAF, (byte) 0xC5, (byte) 0x62, (byte) 0x5F, (byte) 0xD9, (byte) 0xA5, // 96 - 103
    (byte) 0x89, (byte) 0xB1, (byte) 0x57, (byte) 0xD6, (byte) 0x30, (byte) 0xE5, (byte) 0xCC, (byte) 0xC6, // 104 - 111
    (byte) 0xFC, (byte) 0x0E, (byte) 0x0E, (byte) 0x40, (byte) 0xD1, (byte) 0x3D, (byte) 0x38, (byte) 0xCC, // 112 - 119
    (byte) 0xAA, (byte) 0x06, (byte) 0x2A, (byte) 0x5E, (byte) 0xA3, (byte) 0x86, (byte) 0x6E, (byte) 0x51, // 120 - 127

    // Section 3 (128 - 191)
    (byte) 0x72, (byte) 0xDC, (byte) 0x9F, (byte) 0xDD, (byte) 0x0C, (byte) 0xE3, (byte) 0xEA, (byte) 0xDF, // 128 - 135
    (byte) 0x26, (byte) 0x71, (byte) 0x69, (byte) 0x4B, (byte) 0x45, (byte) 0xAE, (byte) 0x22, (byte) 0x96, // 136 - 143
    (byte) 0x46, (byte) 0xFE, (byte) 0xC2, (byte) 0xF6, (byte) 0x2F, (byte) 0x8E, (byte) 0x28, (byte) 0x69, // 144 - 151
    (byte) 0x32, (byte) 0x46, (byte) 0xF1, (byte) 0x86, (byte) 0xDE, (byte) 0x90, (byte) 0x2D, (byte) 0x05, // 152 - 159
    (byte) 0x08, (byte) 0x4F, (byte) 0xA8, (byte) 0x4C, (byte) 0x85, (byte) 0x05, (byte) 0x02, (byte) 0xBD, // 160 - 167
    (byte) 0x17, (byte) 0x0C, (byte) 0x7B, (byte) 0xC4, (byte) 0x0A, (byte) 0x11, (byte) 0xCD, (byte) 0xC9, // 168 - 175
    (byte) 0x3E, (byte) 0x6B, (byte) 0xC0, (byte) 0x5F, (byte) 0x81, (byte) 0xBF, (byte) 0xDE, (byte) 0x9D, // 176 - 183
    (byte) 0x21, (byte) 0x30, (byte) 0xFA, (byte) 0x45, (byte) 0xDD, (byte) 0xEF, (byte) 0xDC, (byte) 0x01, // 184 - 191

    // Section 4 (192 - 255)
    (byte) 0xD9, (byte) 0x78, (byte) 0x94, (byte) 0x86, (byte) 0x12, (byte) 0x7A, (byte) 0x2A, (byte) 0x60, // 192 - 199
    (byte) 0xBE, (byte) 0x63, (byte) 0x84, (byte) 0x67, (byte) 0x6F, (byte) 0xAC, (byte) 0x96, (byte) 0xC6, // 200 - 207
    (byte) 0x67, (byte) 0x3C, (byte) 0x17, (byte) 0xE8, (byte) 0xA2, (byte) 0xE7, (byte) 0x82, (byte) 0xBF, // 208 - 215
    (byte) 0x99, (byte) 0x3B, (byte) 0xDB, (byte) 0x11, (byte) 0x14, (byte) 0x35, (byte) 0x0C, (byte) 0xA0, // 216 - 223
    (byte) 0x02, (byte) 0xDF, (byte) 0x83, (byte) 0x76, (byte) 0xC3, (byte) 0xEC, (byte) 0xF2, (byte) 0xEB, // 224 - 231
    (byte) 0x99, (byte) 0x26, (byte) 0xA1, (byte) 0x49, (byte) 0x4F, (byte) 0x23, (byte) 0x80, (byte) 0x1E, // 232 - 239
    (byte) 0x0C, (byte) 0x7D, (byte) 0x64, (byte) 0x21, (byte) 0x01, (byte) 0x87, (byte) 0x9D, (byte) 0x30, // 240 - 247
    (byte) 0x9C, (byte) 0x6E, (byte) 0x22, (byte) 0x51, (byte) 0x35, (byte) 0xD6, (byte) 0x24, (byte) 0x83  // 248 - 255
};

public static final byte[] E_BYTES = {
    // Ligne 1 (00-15)
    (byte) 0x43, (byte) 0x77, (byte) 0x7b, (byte) 0x61, (byte) 0x0f, (byte) 0x3d, (byte) 0x6e, (byte) 0x15, 
    (byte) 0x48, (byte) 0x11, (byte) 0xd2, (byte) 0x62, (byte) 0xfb, (byte) 0xc3, (byte) 0x2b, (byte) 0x47, 
    
    // Ligne 2 (16-31)
    (byte) 0x31, (byte) 0x1e, (byte) 0x97, (byte) 0xb9, (byte) 0x97, (byte) 0xd3, (byte) 0x16, (byte) 0xb7, 
    (byte) 0xd4, (byte) 0x34, (byte) 0x60, (byte) 0xc7, (byte) 0x77, (byte) 0x70, (byte) 0xe6, (byte) 0x86, 
    
    // Ligne 3 (32-47)
    (byte) 0xe8, (byte) 0x56, (byte) 0xe2, (byte) 0x56, (byte) 0x65, (byte) 0xfd, (byte) 0xd0, (byte) 0xb2, 
    (byte) 0x6c, (byte) 0x5f, (byte) 0x75, (byte) 0xca, (byte) 0xee, (byte) 0xc8, (byte) 0xa1, (byte) 0x1f, 
    
    // Ligne 4 (48-63)
    (byte) 0xf0, (byte) 0xe6, (byte) 0x7e, (byte) 0x6f, (byte) 0x29, (byte) 0x01, (byte) 0x92, (byte) 0x9e, 
    (byte) 0x03, (byte) 0x51, (byte) 0x4f, (byte) 0xb1, (byte) 0x43, (byte) 0x09, (byte) 0x95, (byte) 0x47, 
    
    // Ligne 5 (64-79)
    (byte) 0x41, (byte) 0x79, (byte) 0x50, (byte) 0x1d, (byte) 0x5b, (byte) 0x47, (byte) 0xc9, (byte) 0x48, 
    (byte) 0x9e, (byte) 0xfa, (byte) 0xcc, (byte) 0x15, (byte) 0xab, (byte) 0x68, (byte) 0x34, (byte) 0x83, 
    
    // Ligne 6 (80-95)
    (byte) 0xff, (byte) 0xea, (byte) 0xba, (byte) 0x54, (byte) 0x1e, (byte) 0x8c, (byte) 0x37, (byte) 0x66, 
    (byte) 0x85, (byte) 0x2d, (byte) 0x60, (byte) 0x8a, (byte) 0x0e, (byte) 0x34, (byte) 0x94, (byte) 0x14, 
    
    // Ligne 7 (96-111)
    (byte) 0x25, (byte) 0x7c, (byte) 0xa3, (byte) 0xbf, (byte) 0xaf, (byte) 0x58, (byte) 0x97, (byte) 0xec, 
    (byte) 0xce, (byte) 0x83, (byte) 0x9c, (byte) 0x49, (byte) 0x6a, (byte) 0x33, (byte) 0x19, (byte) 0x90, 
    
    // Ligne 8 (112-127)
    (byte) 0xf1, (byte) 0x38, (byte) 0x8c, (byte) 0x23, (byte) 0x4c, (byte) 0xd1, (byte) 0x41, (byte) 0xc1, 
    (byte) 0xde, (byte) 0x97, (byte) 0xdd, (byte) 0x8a, (byte) 0xae, (byte) 0x24, (byte) 0x73, (byte) 0x6f, 
    
    // Ligne 9 (128-143)
    (byte) 0x25, (byte) 0xa6, (byte) 0x33, (byte) 0x55, (byte) 0xfe, (byte) 0x5a, (byte) 0x6c, (byte) 0xc6, 
    (byte) 0x8e, (byte) 0x78, (byte) 0xa3, (byte) 0x80, (byte) 0xa7, (byte) 0x34, (byte) 0xd6, (byte) 0x27, 
    
    // Ligne 10 (144-159)
    (byte) 0x36, (byte) 0x83, (byte) 0xd1, (byte) 0x68, (byte) 0x88, (byte) 0x4d, (byte) 0xaf, (byte) 0xa5, 
    (byte) 0x92, (byte) 0x8b, (byte) 0x83, (byte) 0x29, (byte) 0x51, (byte) 0xa3, (byte) 0x68, (byte) 0x71, 
    
    // Ligne 11 (160-175)
    (byte) 0x5d, (byte) 0x14, (byte) 0xe6, (byte) 0x07, (byte) 0x38, (byte) 0xc7, (byte) 0xdb, (byte) 0xc8, 
    (byte) 0xd8, (byte) 0x6d, (byte) 0x72, (byte) 0x8d, (byte) 0x8e, (byte) 0x7f, (byte) 0x7c, (byte) 0x63, 
    
    // Ligne 12 (176-191)
    (byte) 0x66, (byte) 0xe5, (byte) 0xf1, (byte) 0xda, (byte) 0x18, (byte) 0x6f, (byte) 0xac, (byte) 0x39, 
    (byte) 0xca, (byte) 0x27, (byte) 0x6d, (byte) 0x6d, (byte) 0x06, (byte) 0x1f, (byte) 0x76, (byte) 0x43, 
    
    // Ligne 13 (192-207)
    (byte) 0xd8, (byte) 0x34, (byte) 0x0d, (byte) 0xea, (byte) 0x45, (byte) 0xf3, (byte) 0x6e, (byte) 0x58, 
    (byte) 0xfb, (byte) 0x9e, (byte) 0x93, (byte) 0x3e, (byte) 0x75, (byte) 0xf1, (byte) 0x16, (byte) 0xf7, 
    
    // Ligne 14 (208-223)
    (byte) 0x3a, (byte) 0x26, (byte) 0x05, (byte) 0xc2, (byte) 0xed, (byte) 0xea, (byte) 0x20, (byte) 0x0f, 
    (byte) 0xc3, (byte) 0xf9, (byte) 0xe0, (byte) 0xc4, (byte) 0xbd, (byte) 0xca, (byte) 0x73, (byte) 0x91, 
    
    // Ligne 15 (224-239)
    (byte) 0x4f, (byte) 0x8a, (byte) 0x31, (byte) 0xe0, (byte) 0x6d, (byte) 0x84, (byte) 0x30, (byte) 0x8b, 
    (byte) 0xe3, (byte) 0x6d, (byte) 0xec, (byte) 0x5f, (byte) 0x01, (byte) 0x26, (byte) 0xf4, (byte) 0x49, 
    
    // Ligne 16 (240-255)
    (byte) 0x3d, (byte) 0x20, (byte) 0xce, (byte) 0xef, (byte) 0xcb, (byte) 0x01, (byte) 0x73, (byte) 0xf7, 
    (byte) 0x07, (byte) 0x1d, (byte) 0x34, (byte) 0x74, (byte) 0xb4, (byte) 0x45, (byte) 0x56, (byte) 0xc7 
};


    
// Le tableau est complété de 254 zéros non significatifs pour atteindre 256 bytes
// Le tableau est complété de 254 zéros non significatifs pour atteindre 256 bytes


    // Accumulation de x (P1=0x01)
    public static void main(String[] args) {
        try {
            CardTerminal terminal = HostUtils.connectToCard();
            if (terminal == null) return;
            
            Card card = terminal.connect("*");
            
            APDUBIBO apduChannel = new APDUBIBO(new CardChannelToBIBOWrapper(card.getBasicChannel()));

            System.out.println(" Connexion à la carte établie pour le CALCUL.");

            // Étape de Calcul
            /*byte[] x_bytes = new byte[KEY_SIZE_BYTES];
            new SecureRandom().nextBytes(x_bytes); */
            
                   System.out.println("\n--- Déclenchement du Calcul Complexe (CLA=80, INS=03) ---");
            System.out.println("Entité x (" + KEY_SIZE_BYTES + " bytes) générée aléatoirement.");

            // Exécution du calcul fragmenté
            byte[] T_bytes = doComplexCalculation(apduChannel,x_bytes);

            // ---------------------------------------------------------------
            // Le reste de la logique de vérification et de déconnexion
            // ---------------------------------------------------------------
                BigInteger T_actual = new BigInteger(1,T_bytes);
                
                BigInteger e = new BigInteger(1,E_BYTES);
                BigInteger x = new BigInteger(1,x_bytes);
                BigInteger N = new BigInteger(1,N_BYTES);
                BigInteger xretour = T_actual.modPow(e,N);

                if (xretour.compareTo(x)==0) {
                    System.out.println("Succes ! le challenge a été rempli");
                    Toolkit.getDefaultToolkit().beep(); 
                    System.out.println("Le bip a été émis (si supporté par le système)."+"A ne pas afficher en prod");
                } else {
                    System.err.println(" Échec! Les résultats ne correspondent pas.");
                }
            
     
            
            card.disconnect(false);
            System.out.println("\n Déconnexion de la carte.");
            
        } catch (Exception e) {
            System.err.println("\n Erreur critique lors du calcul : " + e.getMessage());
            e.printStackTrace();
        }
    }

     private static byte[] doComplexCalculation(APDUBIBO apduchannel, byte[] x_bytes) throws CardException {
        

        System.out.println("Fragmentation de x (" + x_bytes.length + " bytes) par blocs de " + MAX_FRAGMENT_SIZE + " bytes pour le calcul.");
        PlaintextKeys keys = PlaintextKeys.fromKeys(KEY_ENC_BYTES, KEY_MAC_BYTES, KEY_DEK_BYTES);
        keys.setVersion(KEY_VERSION);
        
        // La session est créée avec l'AID de l'ISD pour l'authentification
        GPSession session = new GPSession(apduchannel, DEFAULT_ISD_AID);
        
        // Mode de session à MAC SEULEMENT (pour l'étape 2)
        EnumSet<APDUMode> sessionSecurityLevel = EnumSet.of(APDUMode.MAC); 
        
        // Déclaration des variables de réponse
        byte[] rawResponse;
        apdu4j.core.ResponseAPDU response;
        
        // --- ÉTAPE 1: Sélection Manuelle de l'ISD (Mode PLAIN) ---
        System.out.println("Sélection manuelle de l'ISD " + DEFAULT_ISD_AID + "...");
        
        CommandAPDU isdSelectApdu = new CommandAPDU(0x00, 0xA4, 0x04, 0x00, DEFAULT_ISD_AID.getBytes());
        try {
            rawResponse = apduchannel.transceive(isdSelectApdu.getBytes());
            ResponseAPDU isdSelectResponse = new ResponseAPDU(rawResponse);
            if (isdSelectResponse.getSW() != 0x9000) {
                System.err.println("   - Échec de la sélection de l'ISD (SW: " + Integer.toHexString(isdSelectResponse.getSW()) + ")");
                throw new CardException("ISD selection failed before secure channel open.");
            }
            System.out.println("   - ISD sélectionné (SW: 9000)");
        } catch (RuntimeException e) { 
             System.err.println("   - Erreur de transmission de la sélection de l'ISD: " + e.getMessage());
             throw new CardException("ISD selection failed.", e);
        }

        // --- ÉTAPE 2: Ouverture du Canal Sécurisé (sur l'ISD) ---
        try {
            System.out.println("Ouverture Session Sécurisée (MAC SEULEMENT pour établissement)...");
            session.openSecureChannel(keys,
            new GPSecureChannelVersion(GPSecureChannelVersion.SCP.SCP03, KEY_VERSION),
            null,
            sessionSecurityLevel); 
            System.out.println("Session Sécurisée OK (MAC SEULEMENT).");
        } catch (Exception e) { 
             System.err.println("Échec de l'ouverture du canal sécurisé. Erreur: " + e.getMessage());
             e.printStackTrace();
             throw new CardException("Échec de l'ouverture du canal sécurisé.", e);
        }
            
        // --- ÉTAPE 3: Sélection de l'Applet (Mode PLAIN) ---
        System.out.println("Sélection de l'Applet " + APPLET_AID + "...");
        CommandAPDU selectApdu = new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID.getBytes());
        
        try {
            // Utiliser le canal APDU brut (PLAIN) pour la sélection de l'Applet
            rawResponse = apduchannel.transceive(selectApdu.getBytes()); 
            ResponseAPDU selectResponse = new ResponseAPDU(rawResponse);
            
            if (selectResponse.getSW() != 0x9000) {
                 System.err.println("   - Échec de la sélection de l'Applet (SW: " + Integer.toHexString(selectResponse.getSW()) + ")");
                 throw new CardException("Applet selection failed in secure channel.");
            }
            System.out.println("   - Applet sélectionnée (SW: 9000)");
        } catch (RuntimeException e) { 
             System.err.println("   - Erreur de transmission de la sélection de l'Applet: " + e.getMessage());
             throw new CardException("Applet selection failed (IO Error).", e);
        }

// Accumulation de x (P1=0x01)


        int offset = 0;
        byte blockCount = 0; 
        //apdu4j.core.ResponseAPDU response = null;
         byte[] fragment;
         
        while (offset < x_bytes.length) {
            int length = Math.min(MAX_FRAGMENT_SIZE, x_bytes.length - offset);
            System.out.println("length:"+length);
            fragment = Arrays.copyOfRange(x_bytes, offset, offset + length);
            BigInteger fragmentbi = new BigInteger(1,fragment);
            System.out.println("fragment:"+fragmentbi.toString(16));
            byte insToSend = INS_ACCU_X_BLOCK0;
             if (blockCount == 1) { 
                insToSend = INS_ACCU_X_BLOCK1;
            }
            // APDU : CLA=80, INS=03, P1=00, P2={BlockIndex}, Lc={FragmentSize}, DATA
           // CommandAPDU calcApdu = new CommandAPDU(CLA_CALC, INS_DO_CALC, 0x00, blockCount, fragment);
            //CommandAPDU calcApdu = new CommandAPDU((byte)0x84, INS_DO_CALC, 0x00, blockCount, fragment);
            //CommandAPDU accuApdu = new CommandAPDU((byte)0x84, INS_ACCUMULATE_DATA, 0x00, blockCount, fragment);
            CommandAPDU accuApdu = new CommandAPDU(CLA_CALC, insToSend, 0x00, 0x00, fragment);
            // session.transmit() applique le MAC et transmet à l'Applet sélectionnée
            try {
                response = session.transmit(accuApdu); 
            } catch (IOException e) {
                System.err.println("Erreur de transmission pour le bloc de calcul " + blockCount + ".");
                throw new CardException("Calcul failed due to secure channel error.", e);
            }
            
            if (response.getSW() != 0x9000) {
                System.err.println("   - Échec ou statut inattendu du bloc " + blockCount + " (SW: " + Integer.toHexString(response.getSW()) + ")");
                throw new CardException("Calcul failed at fragmented block " + blockCount + ".");
            }
            
            System.out.println("   - Bloc " + blockCount + " de x envoyé (SW: 9000)");

            offset += length;
            blockCount++;
        }
        
         System.out.println("   - Tous les blocs de x envoyés. Le calcul est terminé sur la carte (SW: 9000).");
        CommandAPDU finalCalcApdu = new CommandAPDU((byte)0x84, INS_DO_CALC, 0x00, 0x00);
        System.out.println(" Commandes OK !");
       
        try {
            // La réponse finale contient le statut de l'exécution (9000), PAS le résultat complet.
            System.out.println(" session transmit?");
            response = session.transmit(finalCalcApdu);
            System.out.println(" session transmit OK");

           /* if (response.getSW() != 0x9000) {
                System.err.println("   - Échec du déclenchement du calcul final (SW: " + Integer.toHexString(response.getSW()) + ")");
                throw new CardException("Failed to trigger final calculation.");
            }*/
        } catch (IOException e) {
            // AJOUT DU BLOC CATCH POUR GÉRER L'IOException
            throw new CardException("Failed to transmit final calculation command.", e);
        }
        return getResult(session); 
    }


  private static byte[] getResult(GPSession session) throws CardException {
        // Le résultat T de 256 bytes sera assemblé ici
        byte[] T_bytes = new byte[KEY_SIZE_BYTES];
        
        //System.out.println("\n--- Récupération du Résultat Fragmenté (T) ---");

        for (byte blockIndex = 0; blockIndex < KEY_SIZE_BYTES / MAX_FRAGMENT_SIZE; blockIndex++) {
            try {
                // INS_GET_RESULT (0x04)
                // P1 = blockIndex (0x00 ou 0x01)
                // P2 = 0x00
                // Le = MAX_FRAGMENT_SIZE (128 bytes)
                CommandAPDU getResultApdu = new CommandAPDU(CLA_CALC, INS_GET_RESULT, 0x00, blockIndex, MAX_FRAGMENT_SIZE);
                ResponseAPDU response = session.transmit(getResultApdu);

                if (response.getSW() == 0x9000 ) {
                   System.out.println("   - Fragment " + blockIndex + " reçu (SW: 9000)."+" Attention : A ne pas afficher en prod");
                    // Assembler le fragment dans le tableau final
                    System.arraycopy(response.getData(), 0, T_bytes, blockIndex * MAX_FRAGMENT_SIZE, MAX_FRAGMENT_SIZE);
                    BigInteger T_bloc = new BigInteger(1,response.getData());
                    System.out.println("bloc de T numero "+ blockIndex+": "+ T_bloc.toString(16)+" Attention : A ne pas afficher en prod");
                } else {
                    System.err.println("   - Échec de la récupération du fragment " + blockIndex + " (SW: " + Integer.toHexString(response.getSW()) + ")");
                    throw new CardException("Failed to get calculation result fragment " + blockIndex + ".");
                }
            } catch (IOException e) {
                throw new CardException("Failed to transmit get result command for fragment " + blockIndex + ".", e);
            }
        }
        
        //System.out.println("Résultat T (256 bytes) entièrement réassemblé.");
        BigInteger Tbit = new BigInteger(1,T_bytes);
        System.out.println("Resultat avec fragemention :"+Tbit.toString(16)+" Attention : A ne pas afficher en prod");
        return T_bytes;
    }


    // --- Fonctions utilitaires ---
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
