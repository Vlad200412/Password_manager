package passwordmanager.crypto;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Реализация CryptoInterface, использующая необратимое хеширование MD5.
 * Может применяться для проверки мастер-пароля, однако следует учесть, что восстановить исходное значение нельзя.
 */
public class Md5Method implements CryptoInterface
{

    /**
     * Вычисляет MD5-хеш от данных.
     * @param data исходная строка
     * @return хеш в формате Base64
     * @throws RuntimeException если алгоритм MD5 недоступен
     */
    @Override
    public String hash(String data)
    {
        try
        {
            byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] hash = md5.digest(dataBytes);
            return Base64.getEncoder().encodeToString(hash);
        }
        catch (NoSuchAlgorithmException e)
        {
            throw new RuntimeException("Ошибка при хешировании методом md5", e);
        }
    }

    /**
     * Операция шифрования не доступна для MD5.
     * @param data исходная строка
     * @param key секретный ключ
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String encrypt(String data, SecretKey key)
    {
        throw new UnsupportedOperationException("Шифрование недоступно с md5");
    }

    /**
     * Операция расшифрования не доступна для MD5.
     * @param data захешированная строка
     * @param key секретный ключ
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String decrypt(String data, SecretKey key)
    {
        throw new UnsupportedOperationException("Дешифрование недоступно с md5");
    }
}
