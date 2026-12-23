package passwordmanager.crypto;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Base64MethodTest
{
    private final Base64Method method = new Base64Method();

    @Test
    void encryptingAfterDecryptingAfterReturnsOriginal()
    {
        String original = "Glory for Imperium of Mankind";
        String encrypted = method.encrypt(original, null);
        assertEquals(original, method.decrypt(encrypted, null));
    }

    @Test
    void encryptingKnownBase64()
    {
        assertEquals("R2xvcnkgZm9yIEltcGVyaXVtIG9mIE1hbmtpbmQ=", method.encrypt("Glory for Imperium of Mankind", null));
    }

    @Test
    void hashingNotSupported()
    {
        assertThrows(UnsupportedOperationException.class, () -> method.hash("Glory for Imperium of Mankind"));
    }
}
