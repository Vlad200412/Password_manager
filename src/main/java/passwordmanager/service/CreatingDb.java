package passwordmanager.service;
import java.sql.Connection;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Класс для подключения к базе данных SQLite и создания таблиц пользователей и паролей.
 */
public class CreatingDb
{
    private static final String URL = "jdbc:sqlite:password_manager.db";
    private static final Logger logger = LogManager.getLogger(CreatingDb.class);

    /**
     * Открывает новое соединение с базой данных SQLite и проверяет внешние ключи.
     * @return открытое соединение
     * @throws SQLException если не удалось открыть соединение
     */
    public static Connection getConnection() throws SQLException
    {
        Connection connection = DriverManager.getConnection(URL);
        try (Statement statement = connection.createStatement())
        {
            statement.execute("PRAGMA foreign_keys = ON");
            return connection;
        }
        catch (SQLException e)
        {
            connection.close();
            throw e;
        }
    }

    /**
     * Создаёт таблицы users и passwords, если они ещё не существуют.
     * @throws RuntimeException если произошла ошибка SQL при создании таблиц
     */
    public static void creatingBase()
    {
        String createUsers = "CREATE TABLE IF NOT EXISTS users (" + "id INTEGER PRIMARY KEY AUTOINCREMENT," + "username TEXT UNIQUE NOT NULL," + "method TEXT NOT NULL," + "hash TEXT NOT NULL," +
                "salt TEXT NOT NULL);";

        String createPasswords = "CREATE TABLE IF NOT EXISTS passwords (" + "id INTEGER PRIMARY KEY AUTOINCREMENT," + "id_user INTEGER NOT NULL," + "service TEXT NOT NULL," + "login TEXT NOT NULL," +
                "salt TEXT," + "encrypted_password TEXT NOT NULL," + "FOREIGN KEY(id_user) REFERENCES users(id));";

        try (Connection connection = getConnection(); Statement statement = connection.createStatement())
        {
            statement.execute(createUsers);
            statement.execute(createPasswords);
            logger.info("Таблицы users и passwords созданы");
        }

        catch (SQLException e)
        {
            logger.error("Ошибка при создании таблиц базы данных ", e);
            throw new RuntimeException("Ошибка при создании бд", e);
        }
    }
}
