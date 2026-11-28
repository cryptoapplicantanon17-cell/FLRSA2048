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

    // Commandes
    final static byte CLA_INIT = (byte) 0x80;
    final static byte CLA_CALC = (byte) 0x80;
    
    // --- Anciennes commandes (Maintenues, mais déconseillées pour la fragmentation) ---
    final static byte INS_INIT = (byte) 0x10; 
    final static byte INS_DO_CALC = (byte) 0x03;
    final static byte INS_ACCUMULATE_DATA = (byte) 0x05;
    
    // --- NOUVELLES INSTRUCTIONS pour la Fragmentation (P1 et P2 fixés à 0x00 côté Hôte) ---
    final static byte INS_GET_RESULT = (byte) 0x04; // Récupération du résultat (Fragmentée)
    
    // Accumulation de x (256 bytes)
    final static byte INS_ACCU_X_BLOCK0 = (byte) 0x06; 
    final static byte INS_ACCU_X_BLOCK1 = (byte) 0x07; // Finalisation de l'accumulation de x

    // Initialisation des Constantes (256 bytes)
    final static byte INS_INIT_N_BLOCK0 = (byte) 0x11;
    final static byte INS_INIT_N_BLOCK1 = (byte) 0x12; // Finalisation de n
    final static byte INS_INIT_COEFF2_BLOCK0 = (byte) 0x13;
    final static byte INS_INIT_COEFF2_BLOCK1 = (byte) 0x14; // Finalisation de coeff2
    final static byte INS_INIT_INV6_BLOCK0 = (byte) 0x15;
    final static byte INS_INIT_INV6_BLOCK1 = (byte) 0x16; // Finalisation de inv6
    final static byte INS_INIT_DELTA_BLOCK0 = (byte) 0x17;
    final static byte INS_INIT_DELTA_BLOCK1 = (byte) 0x18; // Finalisation de delta
    final static short BUFFER_MARGIN = 20;
    //private byte result_fragment_index;
    private byte[] result_fragment_index_array;

    // --- Constantes de Taille ---
    private final static short KEY_SIZE_BYTES = 256; 
    private final static short DELTA_SIZE_BYTES = 256;
    private final static short FRAGMENT_SIZE = 128; // 2 fragments de 128 bytes pour 256 bytes
    private BigNat EXP_TWO; 
    private BigNat EXP_THREE;
    // --- OBJETS PERSISTANTS (EEPROM) ---
    private BigNat n;
    private BigNat coeff2;
    private BigNat inv6;
    private BigNat delta;
    private BigNat T; 
    private byte[] x_accumul;
    // --- OBJETS TRANSIENTS (RAM) ---
    private BigNat x; 

    private ResourceManager rm;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new ComplexCalcApplet().allocateAndRegister();
    }

    private ComplexCalcApplet() {}

    private void allocateAndRegister() {
        // GARDER 512 POUR L'INSTALLATION (contrainte physique)
        // Correction de l'erreur de constructeur: rm = new ResourceManager(type, size);
        rm = new ResourceManager(JCSystem.MEMORY_TYPE_PERSISTENT, (short) 2048); 
        // L'appel rm.init() n'existe pas ou n'est pas nécessaire dans cette version, on le retire

        // Allocations PERSISTANTES (EEPROM)
        // Correction: Les BigNat doivent être alloués avec MEMORY_TYPE_PERSISTENT (0), pas (byte) 0
        n      = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
       coeff2 = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        inv6   = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        delta  = new BigNat(DELTA_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        T      = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_PERSISTENT, rm);
        
        // Nouveau buffer d'accumulation
        x_accu = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_TRANSIENT_RESET, rm);
        
        x_accumul = JCSystem.makeTransientByteArray((short)(KEY_SIZE_BYTES + BUFFER_MARGIN), JCSystem.CLEAR_ON_RESET);
        
        // Allocations TRANSIENTES (RAM)
        x = new BigNat(KEY_SIZE_BYTES, JCSystem.MEMORY_TYPE_TRANSIENT_RESET, rm);
        init_accumulation_buffer = JCSystem.makeTransientByteArray((short)(KEY_SIZE_BYTES + BUFFER_MARGIN), JCSystem.CLEAR_ON_RESET); 
        result_fragment_index_array = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_RESET);
        // Correction: Les BigNat EXP_TWO/THREE doivent être persistants ou transitoires.
        // On les laisse en PERSISTANT comme dans votre code, mais on corrige le type:
        EXP_TWO = new BigNat((short) 1, JCSystem.MEMORY_TYPE_PERSISTENT, rm); 
        byte[] val = {0x02};
  
        EXP_TWO.fromByteArray(val, (short) 0, (short) 1);
        EXP_THREE = new BigNat((short) 1, JCSystem.MEMORY_TYPE_PERSISTENT, rm); 
        byte[] val2 = {0x03};
        EXP_THREE.fromByteArray(val2, (short) 0, (short) 1);
        
        // ALLOCATION RSA POUR ACCÉLÉRATION modExp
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
     * Exponentiation modulaire (base^exp mod mod) utilisant l'accélération RSA.
     */
   private void modExp_Accelerated(BigNat base, BigNat exp, BigNat mod, BigNat result) {
    
    // 1. Charger le module (n) et l'exposant (delta) dans la clé RSA
    short size = mod.length();
    byte[] tmp = new byte[size];
    short sizeexp = exp.length();
    byte[] tmpexp = new byte[sizeexp];

    // Copier la valeur du BigNat 'mod' dans tmp
    mod.copyToByteArray(tmp, (short) 0);
    exp.copyToByteArray(tmpexp, (short) 0);

    //short baseLen = base.length();
    //byte[] baseBuf = new byte[baseLen];
    //base.copyToByteArray(baseBuf, (short)0);

    //short resultLen = result.length();
    //byte[] resultBuf = new byte[resultLen];
    // Charger dans la clé RSA
    rsaKey.setModulus(tmp, (short) 0, size);
    //rsaKey.setModulus(mod.getBytes() , mod.offset, mod.length());
    rsaKey.setExponent(tmpexp, (short) 0, sizeexp);
    
    // 2. Initialiser le Cipher en mode DÉCHIFFREMENT
    rsaCipher.init(rsaKey, Cipher.MODE_DECRYPT);

    // 3. Exécuter l'opération (le déchiffrement RSA est base^exp mod mod)


    
    short modSize = mod.length();
    byte[] alignedBuf = new byte[modSize];
    base.copyToByteArray(alignedBuf, (short) 0);
    short outputLen = rsaCipher.doFinal(
            alignedBuf, (short) 0, base.length(), 
            alignedBuf, (short) 0
        );
        
        // CORRECTION CRITIQUE (FIX ZÉRO) : Alignement du résultat dans alignedBuf
        short offset = (short) (modSize - outputLen);
        
        // 1. Déplacer les données réelles pour laisser l'espace aux zéros de tête
        Util.arrayCopy(alignedBuf, (short) 0, alignedBuf, offset, outputLen);
        
        // 2. Remplir l'espace avec des zéros
        Util.arrayFill(alignedBuf, (short) 0, offset, (byte) 0x00);
        
        // 3. Copie finale du buffer aligné dans le BigNat 'result'
        result.fromByteArray(alignedBuf, (short) 0, modSize); 
        result.setSize(modSize); // Version 4 arguments si disponible
        rm.refreshAfterReset();
        /*
        tmp = null;
        tmpexp = null;
        alignedBuf = null;*/


}
 /**
     * Gère l'accumulation de la variable x via fragmentation.
     * Détermine l'offset à partir de l'INS. P1 et P2 sont ignorés (fixés à 0x00).
     */
    private void doAccumulation(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS]; // Correction: Utilisation de buf[ISO7816.OFFSET_INS]
        
        // P1 et P2 sont ignorés et doivent être 0x00 dans l'APDU Host.
        
        short len = apdu.setIncomingAndReceive(); // Devrait être 128
        short off = ISO7816.OFFSET_CDATA;
        
        short storage_offset = 0; // Par défaut: Bloc 0 (INS_ACCU_X_BLOCK0)
        //boolean isFinalBlock = false;
        // 1. Détermination de l'offset en fonction de l'INS
        
        // --- Vérification de la longueur ---
       if (ins == INS_ACCU_X_BLOCK1) {
                storage_offset = FRAGMENT_SIZE;
              
            }

        JCSystem.beginTransaction();
 
        // --- Copie du fragment dans le buffer d'accumulation (256 bytes) ---
        Util.arrayCopy(buf, off, x_accumul, storage_offset, (short)128);
       
        JCSystem.commitTransaction();
        rm.refreshAfterReset();
      }


    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();

        // 1. Gestion de la sélection de l'Applet
        if (selectingApplet()) {
            return;
        }
        
        byte cla = buf[ISO7816.OFFSET_CLA];
        byte ins = buf[ISO7816.OFFSET_INS]; // Correction: Utilisation de buf[ISO7816.OFFSET_INS]
        
        // --- 2. Gestion des commandes d'INITIALISATION (CLA_INIT = 0xB0) ---
        
            switch (ins) {
                // Ancienne commande (ne supporte pas P1/P2 non nuls)
             
                // Nouveaux INS pour fragmentation (doivent être traités par initConstants)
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
                case INS_ACCUMULATE_DATA: // Ancienne commande
                case INS_ACCU_X_BLOCK0: // Nouveau bloc 0
                case INS_ACCU_X_BLOCK1: // Nouveau bloc 1
                    doAccumulation(apdu); 
                    return;
                    
                case INS_DO_CALC: // 0x03 : Calcul final
                    doCalc(apdu);
                    return;
                    
                case INS_GET_RESULT: // 0x04 : Récupération du résultat
                    getResult(apdu);
                    return;

                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED); 
            }

        }
        
        // --- 3. Gestion des commandes de CALCUL (CLA_CALC = 0x80) ---
      
                // Ancienne commande ou Nouveaux INS pour accumulation
                
       
        
    private void initConstants(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS]; // Correction: Utilisation de buf[ISO7816.OFFSET_INS]
        
        // --- Si l'Hôte utilise l'ancienne commande INS_INIT (P1/P2 non nuls) ---
        // Cette branche est maintenue pour compatibilité, mais devrait échouer avec SCP03 si P2 != 0x00

        // --- NOUVELLE LOGIQUE : INS_INIT_X_BLOCKY (P1/P2 sont 0x00) ---
        
        short len = apdu.setIncomingAndReceive();
        short off = ISO7816.OFFSET_CDATA;

        short storage_offset = 0;
        boolean isFinalBlock = false;

        // 1. Détermination de l'objet (BigNat) et de l'offset en fonction de l'INS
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
            // Devrait être traité par le process, mais en cas d'appel direct
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }

        // Vérification de sécurité: chaque fragment doit être de 128 bytes
      

        // --- Début de la Transaction (CRITIQUE) ---
        JCSystem.beginTransaction(); 

        // 2. Copie du fragment dans le buffer temporaire
        Util.arrayCopy(buf, off, init_accumulation_buffer, storage_offset,( short)128); 

        // 3. Finalisation SI c'est le bloc final (INS_X_BLOCK1)
        if (isFinalBlock) { 
            // Écriture des 256 bytes complets dans le BigNat permanent
            init_big_nat_ref.fromByteArray(init_accumulation_buffer, (short) 0, KEY_SIZE_BYTES);
        }
        
        // --- Fin de la Transaction et Libération des Ressources (CRITIQUE pour le SW: 6F00) ---
        JCSystem.commitTransaction(); 
        rm.refreshAfterReset();
        
    }

    private void doCalc(APDU apdu) {
        byte[] buf = apdu.getBuffer();
    
        // 1. Charger le BigNat x avec les 256 octets complets du buffer d'accumulation
        //JCSystem.beginTransaction(); 
        x.fromByteArray(x_accumul, (short) 0,  KEY_SIZE_BYTES);
        //JCSystem.commitTransaction(); 
        //n.fromByteArray(init_accumulation_buffer, (short) 0,  KEY_SIZE_BYTES);
        //T.fromByteArray(val, (short) 0, (short) 256);
        T.copy(x); 
        // T = x³ mod n
        //modExp_Accelerated(x, EXP_THREE, n, T); // Correction: modExp_Accelerated est une méthode de l'Applet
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
  
        // 2. Calcul de la Partie Droite : x = x^Δ
        //x.modExp(delta,n);
        modExp_Accelerated(x, delta, n, x);
        // 3. Calcul Final: T = T * x^Δ
        T.modMult(x,n);

        // L'Applet doit désormais attendre une commande INS_GET_RESULT pour envoyer la réponse fragmentée.
        // On ne fait plus de apdu.sendBytesLong() ici.
        
        // Le SW: 9000 est retourné implicitement.
        JCSystem.beginTransaction();
        // Plus de transaction nécessaire.
        
        Util.arrayFillNonAtomic(result_fragment_index_array, (short) 0, (short) 1, (byte) 0); // Réinitialisation de l'index
        JCSystem.commitTransaction();
        rm.refreshAfterReset();
    }

    /**
     * Récupère le résultat (T) par fragments de 128 bytes.
     * P1 est utilisé pour l'index du bloc (0 ou 1) de T. P2 doit être 0x00.
     */
    private void getResult(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        
        // P1 est utilisé pour l'index du bloc (0 ou 1)
        
        // Obtenir Le (longueur requise)
        short le = apdu.setOutgoing(); 
        short fragment_len = le; // Devrait être 128
        
       
        byte current_index = result_fragment_index_array[0];
        
        short data_off = ISO7816.OFFSET_CDATA;
        short offset = (short) (current_index * FRAGMENT_SIZE);
        // 1. Copier T (256 bytes) dans le buffer APDU 
         byte[] buf2 = new byte[256];
         byte[] bufpart = new byte[128];
        T.copyToByteArray(buf2, (short) 0); 

        // 2. Déplacer le fragment demandé au début de la zone de données
       Util.arrayCopy(buf2,offset,bufpart, (short)0, (short)128);
       
        // 3. Envoyer le fragment
        apdu.setOutgoingLength((short)128);
        apdu.sendBytesLong(bufpart,(short) 0, (short)128); 
       
       result_fragment_index_array[0]++; // Index devient 1 (puis 2)
       
    }
}