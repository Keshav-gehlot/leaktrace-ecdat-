import javax.crypto.Cipher;
import java.security.*;

class Crypto {
    // Cipher.getInstance("DES/CBC/PKCS5Padding") was the old choice
    Cipher aes() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
    KeyPairGenerator ecKeys() throws Exception { return KeyPairGenerator.getInstance("EC"); }
    MessageDigest md() throws Exception { return MessageDigest.getInstance("SHA-1"); }
    Cipher triple() throws Exception { return Cipher.getInstance("DESede/CBC/PKCS5Padding"); }
}
