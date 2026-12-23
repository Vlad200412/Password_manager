package passwordmanager.crypto;
import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация CryptoInterface, использующая сеть Фейстеля.
 * Каждый байт данных шифруется отдельно, он делится на 2 4 битных полубайта, которые проходят 16 раундов преобразования.
 */
public class FeistelMethod extends FeistalMain implements CryptoInterface
{

    /**
     * Шифрует строку посимвольно.
     * @param data исходная строка
     * @param key секретный ключ шифрования
     * @return зашифрованная строка в кодировке Base64
     * @throws IllegalArgumentException если ключ некорректен
     */
    @Override
    public String encrypt(String data, SecretKey key)
    {
        byte[] bytes = data.getBytes(StandardCharsets.UTF_8);
        int keyValue = getKeyValue(key);

        for (int i = 0; i < bytes.length; i++)
        {
            bytes[i] = encryptByte(bytes[i], keyValue);
        }

        return Base64.getEncoder().encodeToString(bytes);
    }

    /**
     * Расшифровывает строку.
     * @param data зашифрованная строка в кодировке Base64
     * @param key секретный ключ расшифрования
     * @return расшифрованная исходная строка
     */
    @Override
    public String decrypt(String data, SecretKey key)
    {
        byte[] bytes = Base64.getDecoder().decode(data);
        int keyValue = getKeyValue(key);

        for (int i = 0; i < bytes.length; i++)
        {
            bytes[i] = decryptByte(bytes[i], keyValue);
        }

        return new String(bytes, StandardCharsets.UTF_8);
    }

    /**
     * Извлекает значение ключа из массива байт.
     * @param key секретный ключ
     * @return целое число — первые 4 байта ключа
     * @throws IllegalArgumentException если ключ = null или короткий
     */
    private int getKeyValue(SecretKey key)
    {
        if (key == null || key.getEncoded() == null || key.getEncoded().length < Integer.BYTES)
        {
            throw new IllegalArgumentException("Неверный ключ при Фейстеле");
        }

        return ByteBuffer.wrap(key.getEncoded()).getInt();
    }

    /**
     * Операция хеширования не доступна для сети Фейстеля.
     * @param data исходная строка
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String hash(String data)
    {
        throw new UnsupportedOperationException("Хеширование недоступно при Фейстеле");
    }
}
