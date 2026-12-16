package passwordmanager.model;

/**
 * Модель пользователя приложения.
 * Хранит логин, хеш или зашифрованный мастер-пароль, соль и выбранный метод.
 */
public class User
{
    public int id;
    public String username;
    public String hash;
    public String salt;
    public String method;

    /**
     * Создаёт пользователя.
     * @param username логин пользователя
     * @param hash хеш или зашифрованный мастер-пароль
     * @param salt соль
     * @param method выбранный метод шифрования
     */
    public User(String username, String hash, String salt, String method)
    {
        this.username = username;
        this.hash = hash;
        this.salt = salt;
        this.method = method;
    }
}
