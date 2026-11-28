package opencrypto.jcmathlib;
import javax.smartcardio.*;
import java.util.List;

public class HostUtils {

    // AID matching the one in your MainSimulator.java
    private static final byte[] AID = { 0x5A, 0x43, 0x41, 0x4C, 0x43, 0x59, 0x41, 0x50, 0x50, 0x31 }; 
    
    /**
     * Tries to connect to the first available card terminal with a card inserted.
     */
    public static CardTerminal connectToCard() throws CardException {
        TerminalFactory factory = TerminalFactory.getDefault();
        List<CardTerminal> terminals = factory.terminals().list();

        if (terminals.isEmpty()) {
            System.err.println(" No card reader (PC/SC terminal) found.");
            return null;
        }
        
        CardTerminal terminal = terminals.get(0); 
        System.out.println("Selected terminal: " + terminal.getName());
        
        if (!terminal.isCardPresent()) {
            System.err.println(" No card present in the reader. Please insert the card.");
            return null;
        }

        return terminal;
    }

    /**
     * Sends the SELECT command for the applet.
     */
    public static void selectApplet(CardChannel channel) throws CardException {
        // SELECT command: 00 A4 04 00 [Lc] [AID]
        CommandAPDU select = new CommandAPDU(0x00, 0xA4, 0x04, 0x00, AID);
        ResponseAPDU response = channel.transmit(select);
        
        if (response.getSW() == 0x9000) {
            System.out.println(" Applet selected (SW: 9000)");
        } else {
            System.err.println(" Applet selection failed (SW: " + Integer.toHexString(response.getSW()) + ").");
            throw new CardException("Applet selection failed.");
        }
    }
}