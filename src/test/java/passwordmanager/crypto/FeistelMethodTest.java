package passwordmanager.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FeistelMethodTest
{
    private final FeistelMethod method = new FeistelMethod();

    @Test
    void encryptingAfterDecryptingAfterReturnsOriginal()
    {
        SecretKey key = CryptoKeyGenerator.generateFeistelKey();
        String original = "Glory for Imperium of Mankind";
        String encrypted = method.encrypt(original, key);
        assertEquals(original, method.decrypt(encrypted, key));
    }

    @Test
    void differentKeysTest()
    {
        SecretKey key1 = CryptoKeyGenerator.generateFeistelKey();
        SecretKey key2 = CryptoKeyGenerator.generateFeistelKey();
        String encrypted = method.encrypt("Glory for Imperium of Mankind", key1);
        assertNotEquals("Glory for Imperium of Mankind", method.decrypt(encrypted, key2));
    }

    @Test
    void hashingNotSupported()
    {
        assertThrows(UnsupportedOperationException.class, () -> method.hash("Glory for Imperium of Mankind"));
    }
}
