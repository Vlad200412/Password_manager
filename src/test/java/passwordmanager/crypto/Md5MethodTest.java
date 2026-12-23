package passwordmanager.crypto;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Md5MethodTest
{
    private final Md5Method method = new Md5Method();

    @Test
    void hashIsSame()
    {
        assertEquals(method.hash("Glory for Imperium of Mankind"), method.hash("Glory for Imperium of Mankind"));
    }

    @Test
    void hashIsDifferent()
    {
        assertNotEquals(method.hash("Glory for Imperium of Mankind"), method.hash("Glory for RussianFederation"));
    }

    @Test
    void hashIsBase64OfSixteenBytes()
    {
        String hash = method.hash("Glory for Imperium of Mankind");
        assertNotNull(hash);
        assertEquals(24, hash.length());
    }

    @Test
    void encryptingNotSupported()
    {
        assertThrows(UnsupportedOperationException.class, () -> method.encrypt("Glory for Imperium of Mankind", null));
    }

    @Test
    void decryptingNotSupported()
    {
        assertThrows(UnsupportedOperationException.class, () -> method.decrypt("Glory for Imperium of Mankind", null));
    }
}
