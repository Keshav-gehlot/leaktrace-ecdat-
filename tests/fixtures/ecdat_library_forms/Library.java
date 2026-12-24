import com.nimbusds.jose.JWSAlgorithm;
import org.bouncycastle.crypto.engines.AESEngine;

class Library {
    // new RSAEngine() stood here before
    void light(byte[] key, byte[] salt) {
        var box = GCMBlockCipher.newInstance(AESEngine.newInstance());
        var block = new org.bouncycastle.crypto.engines.AESEngine();
        var old = new DESedeEngine();
        var hash = new SHA256Digest();
        var sponge = new SHA3Digest(384);
        var derive = new HKDFBytesGenerator(new SHA512Digest());
        var slow = new Argon2Parameters.Builder();
        var memory = SCrypt.generate(key, salt, 16384, 8, 1, 32);
        var rsa = new RSAEngine();
        var curve = new ECKeyPairGenerator();
        var agree = new X25519Agreement();
        var edwards = new Ed25519Signer();
        var kem = new MLKEMKeyPairGenerator();
        var lattice = new MLDSASigner();
        var tree = new SLHDSASigner();
        var mine = new MyAESEngineFactory();
        AESEngine unused = null;
    }
    void platform(byte[] key, String chosen) throws Exception {
        var aes = new SecretKeySpec(key, "AES");
        var mac = new SecretKeySpec(key, "HmacSHA384");
        KDF.getInstance("HKDF-SHA256");
        KEM.getInstance("ML-KEM");
        KDF.getInstance(chosen);
        var token = JWSAlgorithm.ES512;
        System.out.println("new SHA1Digest()");
    }
}
