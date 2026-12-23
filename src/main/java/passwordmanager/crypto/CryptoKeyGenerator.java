package passwordmanager.crypto;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

/**
 * Класс для генерации криптографических ключей и соли.
 * Использует SecureRandom для получения криптостойких случайных значений.
 */
public final class CryptoKeyGenerator
{
    private static final SecureRandom random = new SecureRandom();

    /**
     * Генерирует секретный ключ для сети Фейстеля.
     * @return сгенерированный секретный ключ
     */
    public static SecretKey generateFeistelKey()
    {
        return generateSecretKey();
    }

    /**
     * Генерирует секретный ключ для сети Фейстеля с солью.
     * @return сгенерированный секретный ключ
     */
    public static SecretKey generateSaltFeistelKey()
    {
        return generateSecretKey();
    }

    /**
     * Генерирует случайную соль длиной 16 байт.
     * @return массив из 16 случайных байт
     */
    public static byte[] generateSalt()
    {
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        return salt;
    }

    /**
     * Создаёт секретный ключ длиной 32 байта с алгоритмом HMAC-SHA256.
     * @return сгенерированный секретный ключ
     */
    private static SecretKey generateSecretKey()
    {
        byte[] key = new byte[32];
        random.nextBytes(key);

        return new SecretKeySpec(key, "HmacSHA256");
    }
}
