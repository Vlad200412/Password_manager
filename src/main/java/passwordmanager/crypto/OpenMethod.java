package passwordmanager.crypto;
import javax.crypto.SecretKey;

/**
 * Реализация CryptoInterface для хранения данных в открытом виде.
 * Не выполняет никаких преобразований.
 */
public class OpenMethod implements CryptoInterface
{
    /**
     * Возвращает строку без изменений.
     * @param data исходная строка
     * @param key не используется
     * @return та же строка
     */
    @Override
    public String encrypt(String data, SecretKey key)
    {
        return data;
    }

    /**
     * Возвращает строку без изменений.
     * @param data строка
     * @param key не используется
     * @return та же строка
     */
    @Override
    public String decrypt(String data, SecretKey key)
    {
        return data;
    }

    /**
     * Операция хеширования не поддерживается для открытого вида.
     * @param data исходная строка
     * @return не возвращает значение, всегда выбрасывает исключение
     * @throws UnsupportedOperationException всегда
     */
    @Override
    public String hash(String data)
    {
        throw new UnsupportedOperationException("Хеширование недоступно для открытого вида");
    }
}
