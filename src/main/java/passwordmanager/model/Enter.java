package passwordmanager.model;

/**
 * Модель записи о пароле от бд.
 * Хранит идентификатор пользователя-владельца, название сервиса, логина, соли и зашифрованный пароль.
 */
public class Enter
{
    public int id;
    public int idUser;
    public String service;
    public String login;
    public String salt;
    public String encryptedPassword;

    /**
     * Создаёт запись о пароле.
     * @param idUser идентификатор пользователя-владельца
     * @param service название сервиса
     * @param login логин в сервисе
     * @param salt соль
     * @param encryptedPassword зашифрованный пароль
     */
    public Enter(int idUser, String service, String login, String salt, String encryptedPassword)
    {
        this.idUser = idUser;
        this.service = service;
        this.login = login;
        this.salt = salt;
        this.encryptedPassword = encryptedPassword;
    }
}
