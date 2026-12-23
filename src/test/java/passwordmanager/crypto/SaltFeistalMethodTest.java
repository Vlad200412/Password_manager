package passwordmanager.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SaltFeistalMethodTest
{
    private final SaltFeistalMethod method = new SaltFeistalMethod();

    @Test
    void encryptingAfterDecryptingAfterReturnsOriginal()
    {
        SecretKey key = CryptoKeyGenerator.generateSaltFeistelKey();
        String original = "Glory for Imperium of Mankind";
        String encrypted = method.encrypt(original, key);
        assertEquals(original, method.decrypt(encrypted, key));
    }

    @Test
    void sameInputProducesDifferentResults()
    {
        SecretKey key = CryptoKeyGenerator.generateSaltFeistelKey();
        String first = method.encrypt("Glory for Imperium of Mankind", key);
        String second = method.encrypt("Glory for Imperium of Mankind", key);
        assertNotEquals(first, second);
    }

    @Test
    void ciphertextContainsSalt()
    {
        SecretKey key = CryptoKeyGenerator.generateSaltFeistelKey();
        String encrypted = method.encrypt("Glory for Imperium of Mankind", key);
        assertTrue(encrypted.contains(":"));
    }

    @Test
    void hashingNotSupported()
    {
        assertThrows(UnsupportedOperationException.class, () -> method.hash("Glory for Imperium of Mankind"));
    }
}
