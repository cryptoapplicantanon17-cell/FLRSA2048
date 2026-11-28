package opencrypto.jcmathlib;

import javacard.framework.*;
import opencrypto.jcmathlib.BigNat;
import opencrypto.jcmathlib.ResourceManager;


import javacard.security.KeyBuilder;
import javacard.security.RSAPrivateKey;
import javacardx.crypto.Cipher;



public class ComplexCalcApplet extends Applet {
    private RSAPrivateKey rsaKey;
    private Cipher rsaCipher;
    private BigNat x_accu; 
    private short init_storage_offset = 0;
    private BigNat init_big_nat_ref;
    private byte[] init_accumulation_buffer; 

    // Commands
    final static byte CLA_INIT = (byte) 0x80;
    final static byte CLA_CALC = (byte) 0x80;
    
    // --- Old commands (Kept, but not recommended for fragmentation) ---
    final static byte INS_INIT = (byte) 0x10; 
    final static byte INS_DO_CALC = (byte) 0x03;
    final static byte INS_ACCUMULATE_DATA = (byte) 0x05;
    
    // --- NEW INSTRUCTIONS for Fragmentation (P1 and P2 fixed to 0x00 on the Host side) ---
    final static byte INS_GET_RESULT = (byte) 0x04; // Result retrieval (Fragmented)
    
    // Accumulation of x (256 bytes)
    final static byte INS_ACCU_X_BLOCK0 = (byte) 0x06; 
    final static byte INS_ACCU_X_BLOCK1 = (byte) 0x07; // Finalization of the accumulation of x

    // Initialization of the Constants (256 bytes)
    final static byte INS_INIT_N_BLOCK0 = (byte) 0x11;
    final static byte INS_INIT_N_BLOCK1 = (byte) 0x12; // Finalization of n
    final static byte INS_INIT_COEFF2_BLOCK0 = (byte) 0x13;
    final static byte INS_INIT_COEFF2_BLOCK1 = (byte) 0x14; // Finalization of coeff2
    final static byte INS_INIT_INV6_BLOCK0 = (byte) 0x15;
    final static byte INS_INIT_INV6_BLOCK1 = (byte) 0x16; // Finalization of inv6
    final static byte INS_INIT_DELTA_BLOCK0 = (byte) 0x17;
    final static byte INS_INIT_DELTA_BLOCK1 = (byte) 0x18; // Finalization of delta
    final static short BUFFER_MARGIN = 20;
    //private byte result_fragment_index;
    private byte[] result_fragment_index_array;

    // --- Size Constants ---
    private final static short KEY_SIZE_BYTES = 256; 
    private final static short DELTA_SIZE_BYTES = 256;
    private final static short FRAGMENT_SIZE = 128; // 2 fragments of 128 bytes for 256 bytes
    private BigNat EXP_TWO; 
    private BigNat EXP_THREE;
    // --- PERSISTENT OBJECTS (EEPROM) ---
    private BigNat n;
    private BigNat coeff2;
    private BigNat inv6;
    private BigNat delta;
    private BigNat T; 
    private byte[] x_accumul;
    // --- TRANSIENT OBJECTS (RAM) ---
    private BigNat x; 

    private ResourceManager rm;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new ComplexCalcApplet().allocateAndRegister();
    }

    private ComplexCalcApplet() {}

    private void allocateAndRegister() {
        // KEEP 512 FOR INSTALLATION (physical constraint)
        // Fix for the constructor error: rm = new ResourceManager(type, size);
        rm = new ResourceManager(JCSystem.MEMORY_TYPE_PERSISTENT, (short) 2048); 
        // The rm.init() call does not exist or is not needed in this version, so it is removed

        // PERSISTENT allocations (EEPROM)
        // Fix: BigNat objects must be allocated with MEMORY_TYPE_PERSISTENT (0), not (byte) 0
        n      = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
       coeff2 = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        inv6   = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        delta  = new BigNat(DELTA_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        T      = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        
        // New accumulation buffer
        x_accu = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_TRANSIENT_RESET, rm);
        
        x_accumul = JCSystem.makeTransientByteArray((short)(KEY_SIZE_BYTES + BUFFER_MARGIN), JCSystem.CLEAR_ON_RESET);
        
        // TRANSIENT allocations (RAM)
        x = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_TRANSIENT_RESET, rm);
        init_accumulation_buffer = JCSystem.makeTransientByteArray((short)(KEY_SIZE_BYTES + BUFFER_MARGIN), JCSystem.CLEAR_ON_RESET); 
        result_fragment_index_array = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_RESET);
        // Fix: The BigNat objects EXP_TWO/THREE must be persistent or transient.
        // We leave them PERSISTENT as in your code, but we fix the type:
        EXP_TWO = new BigNat((short) 1, JCSystem.MEMORY_TYPE_PERSISTENT, rm); 
        byte[] val = {0x02};
  
        EXP_TWO.fromByteArray(val, (short) 0, (short) 1);
        EXP_THREE = new BigNat((short) 1, JCSystem.MEMORY_TYPE_PERSISTENT, rm); 
        byte[] val2 = {0x03};
        EXP_THREE.fromByteArray(val2, (short) 0, (short) 1);
        
        // RSA ALLOCATION FOR modExp ACCELERATION
        rsaKey = (RSAPrivateKey) KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_PRIVATE,
            (short) (KEY_SIZE_BYTES*8), 
            false
        );
        rsaCipher = Cipher.getInstance(
            Cipher.ALG_RSA_NOPAD, 
            false
        );

        register();
    }
    
    /**
     * Modular exponentiation (base^exp mod mod) using RSA acceleration.
     */
   private void modExp_Accelerated(BigNat base, BigNat exp, BigNat mod, BigNat result) {
    
    // 1. Load the modulus (n) and the exponent (delta) into the RSA key
    short size = mod.length();
    byte[] tmp = new byte[size];
    short sizeexp = exp.length();
    byte[] tmpexp = new byte[sizeexp];

    // Copy the value of the BigNat 'mod' into tmp
    mod.copyToByteArray(tmp, (short) 0);
    exp.copyToByteArray(tmpexp, (short) 0);

    //short baseLen = base.length();
    //byte[] baseBuf = new byte[baseLen];
    //base.copyToByteArray(baseBuf, (short)0);

    //short resultLen = result.length();
    //byte[] resultBuf = new byte[resultLen];
    // Load into the RSA key
    rsaKey.setModulus(tmp, (short) 0, size);
    //rsaKey.setModulus(mod.getBytes() , mod.offset, mod.length());
    rsaKey.setExponent(tmpexp, (short) 0, sizeexp);
    
    // 2. Initialize the Cipher in DECRYPT mode
    rsaCipher.init(rsaKey, Cipher.MODE_DECRYPT);

    // 3. Execute the operation (RSA decryption is base^exp mod mod)


    
    short modSize = mod.length();
    byte[] alignedBuf = new byte[modSize];
    base.copyToByteArray(alignedBuf, (short) 0);
    short outputLen = rsaCipher.doFinal(
            alignedBuf, (short) 0, base.length(), 
            alignedBuf, (short) 0
        );
        
        // CRITICAL FIX (ZERO FIX): Alignment of the result in alignedBuf
        short offset = (short) (modSize - outputLen);
        
        // 1. Move the actual data to leave room for the leading zeros
        Util.arrayCopy(alignedBuf, (short) 0, alignedBuf, offset, outputLen);
        
        // 2. Fill the space with zeros
        Util.arrayFill(alignedBuf, (short) 0, offset, (byte) 0x00);
        
        // 3. Final copy of the aligned buffer into the BigNat 'result'
        result.fromByteArray(alignedBuf, (short) 0, modSize); 
        result.setSize(modSize); // 4-argument version if available
        rm.refreshAfterReset();
        /*
        tmp = null;
        tmpexp = null;
        alignedBuf = null;*/


}
 /**
     * Handles the accumulation of the variable x via fragmentation.
     * Determines the offset from the INS. P1 and P2 are ignored (fixed to 0x00).
     */
    private void doAccumulation(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS]; // Fix: Using buf[ISO7816.OFFSET_INS]
        
        // P1 and P2 are ignored and must be 0x00 in the Host APDU.
        
        short len = apdu.setIncomingAndReceive(); // Should be 128
        short off = ISO7816.OFFSET_CDATA;
        
        short storage_offset = 0; // Default: Block 0 (INS_ACCU_X_BLOCK0)
        //boolean isFinalBlock = false;
        // 1. Determining the offset based on the INS
        
        // --- Length check ---
       if (ins == INS_ACCU_X_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
              
            }

        JCSystem.beginTransaction();
 
        // --- Copying the fragment into the accumulation buffer (256 bytes) ---
        Util.arrayCopy(buf, off, x_accumul, storage_offset, (short)128);
       
        JCSystem.commitTransaction();
        rm.refreshAfterReset();
      }


    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();

        // 1. Handling Applet selection
        if (selectingApplet()) {
            return;
        }
        
        byte cla = buf[ISO7816.OFFSET_CLA];
        byte ins = buf[ISO7816.OFFSET_INS]; // Fix: Using buf[ISO7816.OFFSET_INS]
        
        // --- 2. Handling INITIALIZATION commands (CLA_INIT = 0xB0) ---
        
            switch (ins) {
                // Old command (does not support non-zero P1/P2)
             
                // New INS for fragmentation (must be handled by initConstants)
                case INS_INIT_N_BLOCK0:
                case INS_INIT_N_BLOCK1:
                case INS_INIT_COEFF2_BLOCK0:
                case INS_INIT_COEFF2_BLOCK1:
                case INS_INIT_INV6_BLOCK0:
                case INS_INIT_INV6_BLOCK1:
                case INS_INIT_DELTA_BLOCK0:
                case INS_INIT_DELTA_BLOCK1:
                    initConstants(apdu);
                    return;
                case INS_ACCUMULATE_DATA: // Old command
                case INS_ACCU_X_BLOCK0: // New block 0
                case INS_ACCU_X_BLOCK1: // New block 1
                    doAccumulation(apdu); 
                    return;
                    
                case INS_DO_CALC: // 0x03: Final calculation
                    doCalc(apdu);
                    return;
                    
                case INS_GET_RESULT: // 0x04: Result retrieval
                    getResult(apdu);
                    return;

                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED); 
            }

        }
        
        // --- 3. Handling CALCULATION commands (CLA_CALC = 0x80) ---
      
                // Old command or New INS for accumulation
                
       
        
    private void initConstants(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS]; // Fix: Using buf[ISO7816.OFFSET_INS]
        
        // --- If the Host uses the old INS_INIT command (non-zero P1/P2) ---
        // This branch is kept for compatibility, but should fail with SCP03 if P2 != 0x00

        // --- NEW LOGIC: INS_INIT_X_BLOCKY (P1/P2 are 0x00) ---
        
        short len = apdu.setIncomingAndReceive();
        short off = ISO7816.OFFSET_CDATA;

        short storage_offset = 0;
        boolean isFinalBlock = false;

        // 1. Determining the object (BigNat) and the offset based on the INS
        if (ins == INS_INIT_N_BLOCK0 || ins == INS_INIT_N_BLOCK1) {
            init_big_nat_ref = n;
            if (ins == INS_INIT_N_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
                isFinalBlock = true;
            }
        } else if (ins == INS_INIT_COEFF2_BLOCK0 || ins == INS_INIT_COEFF2_BLOCK1) {
            init_big_nat_ref = coeff2;
            if (ins == INS_INIT_COEFF2_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
                isFinalBlock = true;
            }
        } else if (ins == INS_INIT_INV6_BLOCK0 || ins == INS_INIT_INV6_BLOCK1) {
            init_big_nat_ref = inv6;
            if (ins == INS_INIT_INV6_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
                isFinalBlock = true;
            }
        } else if (ins == INS_INIT_DELTA_BLOCK0 || ins == INS_INIT_DELTA_BLOCK1) {
            init_big_nat_ref = delta;
            if (ins == INS_INIT_DELTA_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
                isFinalBlock = true;
            }
        } else {
            // Should be handled by process, but in case of a direct call
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }

        // Safety check: each fragment must be 128 bytes
      

        // --- Start of the Transaction (CRITICAL) ---
        JCSystem.beginTransaction(); 

        // 2. Copying the fragment into the temporary buffer
        Util.arrayCopy(buf, off, init_accumulation_buffer, storage_offset,( short)128); 

        // 3. Finalization IF this is the final block (INS_X_BLOCK1)
        if (isFinalBlock) { 
            // Writing the full 256 bytes into the permanent BigNat
            init_big_nat_ref.fromByteArray(init_accumulation_buffer, (short) 0, KEY_SIZE_BYTES);
        }
        
        // --- End of the Transaction and Release of Resources (CRITICAL for SW: 6F00) ---
        JCSystem.commitTransaction(); 
        rm.refreshAfterReset();
        
    }

    private void doCalc(APDU apdu) {
        byte[] buf = apdu.getBuffer();
    
        // 1. Load the BigNat x with the full 256 bytes of the accumulation buffer
        //JCSystem.beginTransaction(); 
        x.fromByteArray(x_accumul, (short) 0,  KEY_SIZE_BYTES);
        //JCSystem.commitTransaction(); 
        //n.fromByteArray(init_accumulation_buffer, (short) 0,  KEY_SIZE_BYTES);
        //T.fromByteArray(val, (short) 0, (short) 256);
        T.copy(x); 
        // T = x³ mod n
        //modExp_Accelerated(x, EXP_THREE, n, T); // Fix: modExp_Accelerated is a method of the Applet
        T.modMult(x,n);
        T.modMult(x,n);
        
        // x³ - x
        T.modSub(x, n);
        // * coeff2
        T.modMult(coeff2, n);
        // * inv6
         T.modMult(inv6, n);
        // + x
        T.modAdd(x, n); 
  
        // 2. Computing the Right-Hand Part: x = x^Δ
        //x.modExp(delta,n);
        modExp_Accelerated(x, delta, n, x);
        // 3. Final Calculation: T = T * x^Δ
        T.modMult(x,n);

        // The Applet must now wait for an INS_GET_RESULT command to send the fragmented response.
        // We no longer call apdu.sendBytesLong() here.
        
        // SW: 9000 is returned implicitly.
        JCSystem.beginTransaction();
        // No transaction needed anymore.
        
        Util.arrayFillNonAtomic(result_fragment_index_array, (short) 0, (short) 1, (byte) 0); // Resetting the index
        JCSystem.commitTransaction();
        rm.refreshAfterReset();
    }

    /**
     * Retrieves the result (T) in 128-byte fragments.
     * P1 is used for the block index (0 or 1) of T. P2 must be 0x00.
     */
    private void getResult(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        
        // P1 is used for the block index (0 or 1)
        
        // Get Le (required length)
        short le = apdu.setOutgoing(); 
        short fragment_len = le; // Should be 128
        
       
        byte current_index = result_fragment_index_array[0];
        
        short data_off = ISO7816.OFFSET_CDATA;
        short offset = (short) (current_index * FRAGMENT_SIZE);
        // 1. Copy T (256 bytes) into the APDU buffer 
         byte[] buf2 = new byte[256];
         byte[] bufpart = new byte[128];
        T.copyToByteArray(buf2, (short) 0); 

        // 2. Move the requested fragment to the beginning of the data area
       Util.arrayCopy(buf2,offset,bufpart, (short)0, (short)128);
       
        // 3. Send the fragment
        apdu.setOutgoingLength((short)128);
        apdu.sendBytesLong(bufpart,(short) 0, (short)128); 
       
       result_fragment_index_array[0]++; // Index becomes 1 (then 2)
       
    }
}