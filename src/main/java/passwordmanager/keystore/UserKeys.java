package passwordmanager.keystore;
import javax.crypto.SecretKey;

/**
 * Контейнер для пары секретных ключей.
 */
public class UserKeys
{
    private final SecretKey feistelKey;
    private final SecretKey saltFeistelKey;

    /**
     * Создаёт контейнер с двумя ключами.
     * @param feistelKey ключ для сети Фейстеля
     * @param saltFeistelKey ключ для сети Фейстеля с солью
     */
    public UserKeys(SecretKey feistelKey, SecretKey saltFeistelKey)
    {
        this.feistelKey = feistelKey;
        this.saltFeistelKey = saltFeistelKey;
    }

    /**
     * Возвращает ключ для сети Фейстеля.
     * @return секретный ключ
     */
    public SecretKey getFeistelKey()
    {
        return feistelKey;
    }

    /**
     * Возвращает ключ для сети Фейстеля с солью.
     * @return секретный ключ
     */
    public SecretKey getSaltFeistelKey()
    {
        return saltFeistelKey;
    }
}
