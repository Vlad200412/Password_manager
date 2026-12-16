package passwordmanager.crypto;
import javax.crypto.SecretKey;

/**
 * Интерфейс криптографических методов.
 * Реализации предоставляют операции шифрования, расшифрования и хеширования.
 */
public interface CryptoInterface
{
    /**
     * Шифрует переданные данные с возможностью использовать ключ.
     * @param data исходная строка для шифрования
     * @param key секретный ключ шифрования, может быть null, если метод его не использует
     * @return зашифрованная строка
     * @throws UnsupportedOperationException если метод не поддерживает шифрование
     */
    String encrypt(String data, SecretKey key);

    /**
     * Расшифровывает переданные данные с возможностью использовать ключ.
     * @param data зашифрованная строка
     * @param key секретный ключ шифрования, может быть null, если метод его не использует
     * @return расшифрованная строка
     * @throws UnsupportedOperationException если метод не поддерживает расшифровку
     * @throws IllegalArgumentException  если данные или ключ некорректны
     */
    String decrypt(String data, SecretKey key);

    /**
     * Вычисляет необратимый хеш от данных с учётом соли.
     * @param data исходная строка
     * @return хеш в формате Base64
     * @throws UnsupportedOperationException если метод не поддерживает хеширование
     */
    String hash(String data);
}
