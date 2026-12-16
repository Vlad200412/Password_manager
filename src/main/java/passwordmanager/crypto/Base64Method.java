package passwordmanager.crypto;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация CryptoInterface, использующая кодирование Base64.
 * Base64 не является шифрованием и не обеспечивает конфиденциальность,
 */
public class Base64Method implements CryptoInterface
{

    /**
     * Кодирует строку в Base64.
     * @param data исходная строка
     * @param key не используется, может быть null
     * @return строка в кодировке Base64
     */
    @Override
    public String encrypt(String data, SecretKey key)
    {
        return Base64.getEncoder().encodeToString(data.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Декодирует строку из Base64.
     * @param data строка в кодировке Base64
     * @param key не используется, может быть null
     * @return декодированная исходная строка
     * @throws RuntimeException если строка не является корректным Base64
     */
    @Override
    public String decrypt(String data, SecretKey key)
    {
        try
        {
            return new String(Base64.getDecoder().decode(data), StandardCharsets.UTF_8);
        }
        catch (IllegalArgumentException e)
        {
            throw new RuntimeException("Ошибка при дешифровке base64", e);
        }
    }

    /**
     * Операция хеширования не доступна для Base64.
     * @param data исходная строка
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String hash(String data)
    {
        throw new UnsupportedOperationException("Хеширование недоступно при base64");
    }
}
