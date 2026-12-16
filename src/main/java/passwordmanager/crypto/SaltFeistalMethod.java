package passwordmanager.crypto;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

/**
 * Реализация CryptoInterface, использующая сеть Фейстеля с солью.
 * Для каждого шифрования генерируется случайная соль, из которой через HMAC-SHA256 выводится числовое значение ключа.
 * Соль сохраняется вместе с шифротекстом.
 */
public class SaltFeistalMethod implements CryptoInterface
{
    private static final int rounds = 16;

    /**
     * Шифрует строку с использованием сети Фейстеля и случайной соли.
     * @param data исходная строка
     * @param key секретный ключ
     * @return строка вида saltBase64:encryptedBase64
     * @throws IllegalArgumentException если ключ некорректен
     */
    @Override
    public String encrypt(String data, SecretKey key)
    {
        byte[] salt = CryptoKeyGenerator.generateSalt();
        int keyValue = getKeyValue(key, salt);
        byte[] bytes = data.getBytes(StandardCharsets.UTF_8);

        for (int i = 0; i < bytes.length; i++)
        {
            bytes[i] = encryptByte(bytes[i], keyValue);
        }

        String saltBase64 = Base64.getEncoder().encodeToString(salt);
        String encryptedData = Base64.getEncoder().encodeToString(bytes);
        return saltBase64 + ":" + encryptedData;
    }

    /**
     * Шифрует один байт через 16 раундов сети Фейстеля.
     * @param data исходный байт
     * @param key числовое значение ключа
     * @return зашифрованный байт
     */
    private byte encryptByte(byte data, int key)
    {
        int left = (data >> 4) & 0x0F;
        int right = data & 0x0F;

        for (int i = 0; i < rounds; i++)
        {
            int newLeft = right;
            int newRight = left ^ (right + key + i) & 0x0F;
            left = newLeft;
            right = newRight;
        }

        return (byte) ((left << 4) | right);
    }

    /**
     * Расшифровывает строку вида saltBase64:encryptedBase64.
     * @param data зашифрованная строка с солью
     * @param key секретный ключ
     * @return расшифрованная исходная строка
     * @throws IllegalArgumentException если формат данных или длина соли некорректны
     */
    @Override
    public String decrypt(String data, SecretKey key)
    {
        String[] parts = data.split(":", 2);
        if (parts.length != 2)
        {
            throw new IllegalArgumentException("Отсутствие данных или ключа");
        }

        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] bytes = Base64.getDecoder().decode(parts[1]);
        if (salt.length != 16)
        {
            throw new IllegalArgumentException("Неверная длина соли");
        }

        int keyValue = getKeyValue(key, salt);
        for (int i = 0; i < bytes.length; i++)
        {
            bytes[i] = decryptByte(bytes[i], keyValue);
        }

        return new String(bytes, StandardCharsets.UTF_8);
    }

    /**
     * Расшифровывает один байт, путем раундов в обратном порядке.
     * @param data зашифрованный байт
     * @param key числовое значение ключа
     * @return расшифрованный байт
     */
    private byte decryptByte(byte data, int key)
    {
        int left = (data >> 4) & 0x0F;
        int right = data & 0x0F;

        for (int i = rounds - 1; i >= 0; i--)
        {
            int newRight = left;
            int newLeft = right ^ ((left + key + i) & 0x0F);
            left = newLeft;
            right = newRight;
        }

        return (byte) ((left << 4) | right);
    }

    /**
     * Выводит числовое значение ключа из секретного ключа и соли через HMAC-SHA256.
     * @param key секретный ключ
     * @param salt массив байт соли
     * @return целое число — первые 4 байта
     * @throws IllegalArgumentException если ключ равен null
     * @throws IllegalStateException если HMAC-SHA256 недоступен
     */
    private int getKeyValue(SecretKey key, byte[] salt)
    {
        if (key == null)
        {
            throw new IllegalArgumentException("Отсутствие ключа");
        }

        try
        {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return ByteBuffer.wrap(mac.doFinal(salt)).getInt();
        }
        catch (GeneralSecurityException e)
        {
            throw new IllegalStateException("Ошибка при получении ключа", e);
        }
    }

    /**
     * Операция хеширования не доступна для сети Фейстеля с солью.
     * @param data исходная строка
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String hash(String data)
    {
        throw new UnsupportedOperationException("Хеширование недоступно с Фейстелем");
    }
}
