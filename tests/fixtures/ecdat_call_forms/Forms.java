import java.security.*;
import javax.crypto.*;

class Forms {
    static final String ALG = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    String mode = "AES/GCM/NoPadding";
    void run(String chosen) throws Exception {
        Signature.getInstance("SHA256withRSA");
        Signature.getInstance("sha1WITHrsa", "BC");
        KeyAgreement.getInstance("ECDH");
        Cipher.getInstance(ALG);
        mode = "DES/ECB/PKCS5Padding";
        Cipher.getInstance(mode);
        MessageDigest.getInstance(chosen);
        Mac.getInstance(
            "HmacSHA256");
        java.util.Calendar.getInstance(chosen);
        System.out.println("SHA256withRSA is old");
    }
}
