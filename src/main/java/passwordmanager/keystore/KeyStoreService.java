package passwordmanager.keystore;
import javax.crypto.SecretKey;
import java.io.InputStream;
import org.apache.logging.log4j.LogManager;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;
import java.nio.file.StandardOpenOption;
import java.security.Key;
import java.security.KeyStore;
import org.apache.logging.log4j.Logger;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Сервис для создания, загрузки и проверки хранилищ ключей пользователей в формате PKCS12.
 */
public class KeyStoreService
{
    private static final Logger logger = LogManager.getLogger(KeyStoreService.class);
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String FEISTEL_ALIAS = "feistel-key";
    private static final String SALT_FEISTEL_ALIAS = "salt-feistel-key";

    /**
     * Возвращает путь к файлу хранилища ключей для пользователя.
     * @param userId идентификатор пользователя
     * @return путь к файлу userId.p12 в директории ~/.password-manager/key-storage
     * @throws IllegalArgumentException если {@code userId <= 0}
     */
    public Path getKeyStorePath(int userId)
    {
        if (userId <= 0)
        {
            throw new IllegalArgumentException("ID должен быть > 0");
        }

        return Path.of(System.getProperty("user.home"), ".password-manager", "key-storage", userId + ".p12");
    }

    /**
     * Создаёт новое хранилище ключей с переданной парой ключей.
     * @param userId идентификатор пользователя
     * @param password мастер-пароль для защиты хранилища
     * @param keys ключи для сохранения
     * @throws GeneralSecurityException при ошибке работы с криптографией
     * @throws IOException при ошибке записи файла или если файл уже существует
     */
    public void createKeyStore(int userId, char[] password, UserKeys keys) throws GeneralSecurityException, IOException
    {
        validatePassword(password);
        Path file = getKeyStorePath(userId);
        Path parent = file.toAbsolutePath().getParent();
        Files.createDirectories(parent);

        if (Files.exists(file))
        {
            throw new IOException("Хранилище ключей уже есть: " + file);
        }

        if (keys == null || keys.getFeistelKey() == null || keys.getSaltFeistelKey() == null)
        {
            throw new IllegalArgumentException("Требуются оба ключа Фейстеля");
        }

        char[] storePassword = password.clone();

        try
        {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            keyStore.load(null, storePassword);
            KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(storePassword);
            keyStore.setEntry(FEISTEL_ALIAS, new KeyStore.SecretKeyEntry(keys.getFeistelKey()), protection);
            keyStore.setEntry(SALT_FEISTEL_ALIAS, new KeyStore.SecretKeyEntry(keys.getSaltFeistelKey()), protection);

            try (OutputStream output = Files.newOutputStream(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE))
            {
                keyStore.store(output, storePassword);
            }

            logger.info("Хранилище ключей для пользователя " + userId + " создано");
        }

        catch (GeneralSecurityException | IOException e)
        {
            logger.error("Ошибка создания хранилища для пользователя " + userId, e);
            Files.deleteIfExists(file);
            throw e;
        }

        finally
        {
            Arrays.fill(storePassword, '\0');
        }
    }

    /**
     * Загружает пару ключей пользователя из хранилища.
     * @param userId идентификатор пользователя
     * @param password мастер-пароль для разблокировки хранилища
     * @return контейнер с двумя ключами пользователя
     * @throws GeneralSecurityException если пароль неверен или ключи не найдены
     * @throws IOException если файл хранилища не найден или недоступен
     */
    public UserKeys loadKeys(int userId, char[] password) throws GeneralSecurityException, IOException
    {
        validatePassword(password);
        Path file = getKeyStorePath(userId);
        if (!Files.isRegularFile(file))
        {
            throw new IOException("Хранилище ключей не найдено: " + file);
        }

        char[] storePassword = password.clone();
        try
        {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            try (InputStream input = Files.newInputStream(file))
            {
                keyStore.load(input, storePassword);
            }

            SecretKey feistelKey = (SecretKey) keyStore.getKey(FEISTEL_ALIAS, storePassword);
            SecretKey saltFeistelKey = (SecretKey) keyStore.getKey(SALT_FEISTEL_ALIAS, storePassword);
            if (feistelKey == null || saltFeistelKey == null)
            {
                throw new GeneralSecurityException("Ключи не найдены в хранилище");
            }

            logger.info("Ключи пользователя загружены " + userId);
            return new UserKeys(feistelKey, saltFeistelKey);
        }
        finally
        {
            Arrays.fill(storePassword, '\0');
        }
    }

    /**
     * Проверяет корректность мастер-пароля: не null, не пустой и содержит только ASCII.
     * @param password пароль в виде массива символов
     * @throws IllegalArgumentException если пароль пустой, равен null или содержит не-ASCII символы
     */
    public void validatePassword(char[] password)
    {
        if (password == null || password.length == 0)
        {
            throw new IllegalArgumentException("Введите пароль");
        }

        for (char character : password)
        {
            if (character > 0x7F)
            {
                throw new IllegalArgumentException("Пароль подерживает символы только из ASCII");
            }
        }
    }
}
