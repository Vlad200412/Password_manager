package passwordmanager.service;
import passwordmanager.model.User;
import passwordmanager.model.Enter;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.util.List;
import java.sql.SQLException;

/**
 * Класс для сохранения и поиска информации в бд.
 */
public class SavingSearch
{
    private static final Logger logger = LogManager.getLogger(SavingSearch.class);

    /**
     * Сохраняет нового пользователя в таблицу users.
     * Присваивает объекту user.id сгенерированный базой идентификатор.
     * @param user пользователь для сохранения
     * @return сгенерированный идентификатор пользователя
     * @throws SQLException если при вставке ошибка или не удалось получить сгенерированный ID
     */
    public int saving(User user) throws SQLException
    {
        String sql = "INSERT INTO users(username, method, hash, salt) VALUES(?, ?, ?, ?)";
        try (Connection connection = CreatingDb.getConnection(); PreparedStatement statement = connection.prepareStatement(sql))
        {
            statement.setString(1, user.username);
            statement.setString(2, user.method);
            statement.setString(3, user.hash);
            statement.setString(4, user.salt);

            if (statement.executeUpdate() != 1)
            {
                throw new SQLException("User registration failed");
            }

            try (Statement idStatement = connection.createStatement(); ResultSet resultSet = idStatement.executeQuery("SELECT last_insert_rowid()"))
            {
                if (!resultSet.next())
                {
                    throw new SQLException("Ошибка при работе с ID");
                }

                user.id = resultSet.getInt(1);
                logger.info("Пользователь " + user.username + " сохранён с ID " + user.id);
                return user.id;
            }
        }
    }

    /**
     * Ищет пользователя по логину.
     * @param username логин пользователя
     * @return объект User, если пользователь не найден - null
     * @throws SQLException при ошибке работы с базой данных
     */
    public User search(String username) throws SQLException
    {
        String sql = "SELECT id, username, hash, salt, method FROM users WHERE username = ?";

        try (Connection connection = CreatingDb.getConnection(); PreparedStatement statement = connection.prepareStatement(sql))
        {
            statement.setString(1, username);

            try (ResultSet resultSet = statement.executeQuery())
            {
                if (!resultSet.next())
                {
                    return null;
                }

                User user = new User(resultSet.getString("username"), resultSet.getString("hash"), resultSet.getString("salt"), resultSet.getString("method"));
                user.id = resultSet.getInt("id");
                return user;
            }
        }
    }

    /**
     * Сохраняет запись о пароле от внешнего сервиса в таблицу passwords.
     * @param entry запись о пароле
     * @throws SQLException если при вставке ошибка
     */
    public void savingPassword(Enter entry) throws SQLException
    {
        String sql = "INSERT INTO passwords(id_user, service, login, salt, encrypted_password) " + "VALUES(?, ?, ?, ?, ?)";

        try (Connection connection = CreatingDb.getConnection(); PreparedStatement statement = connection.prepareStatement(sql))
        {
            statement.setInt(1, entry.idUser);
            statement.setString(2, entry.service);
            statement.setString(3, entry.login);
            statement.setString(4, entry.salt);
            statement.setString(5, entry.encryptedPassword);

            if (statement.executeUpdate() != 1)
            {
                throw new SQLException("Пароль не сохранился");
            }

            logger.info("Пароль для сервиса " + entry.service + " сохранён");
        }
    }
    /**
     * Возвращает все записи о паролях, принадлежащие пользователю.
     * @param userId идентификатор пользователя
     * @return список записей о паролях
     * @throws SQLException при ошибке работы с бд
     */
    public List<Enter> searchPasswords(int userId) throws SQLException
    {
        String sql = "SELECT id, id_user, service, login, salt, encrypted_password " + "FROM passwords WHERE id_user = ? ORDER BY id";
        List<Enter> entries = new ArrayList<>();

        try (Connection connection = CreatingDb.getConnection(); PreparedStatement statement = connection.prepareStatement(sql))
        {
            statement.setInt(1, userId);

            try (ResultSet resultSet = statement.executeQuery())
            {
                while (resultSet.next())
                {
                    Enter entry = new Enter(resultSet.getInt("id_user"), resultSet.getString("service"), resultSet.getString("login"), resultSet.getString("salt"), resultSet.getString("encrypted_password"));
                    entry.id = resultSet.getInt("id");
                    entries.add(entry);
                }
            }
        }

        return entries;
    }

    /**
     * Удаляет запись о пароле по её идентификатору.
     * @param id идентификатор записи
     * @throws SQLException при ошибке работы с базой данных
     */
    public void deletePassword(int id) throws SQLException
    {
        String sql = "DELETE FROM passwords WHERE id = ?";

        try (Connection connection = CreatingDb.getConnection(); PreparedStatement statement = connection.prepareStatement(sql))
        {
            statement.setInt(1, id);

            if (statement.executeUpdate() != 1)
            {
                throw new SQLException("Запись не удалена");
            }

            logger.info("Запись о пароле с ID " + id + " удалена");
        }
    }
}
