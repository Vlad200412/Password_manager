package passwordmanager.ui;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.application.Application;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import passwordmanager.crypto.Base64Method;
import passwordmanager.crypto.OpenMethod;
import passwordmanager.crypto.CryptoKeyGenerator;
import javafx.scene.Scene;
import passwordmanager.model.Enter;
import java.util.List;
import passwordmanager.crypto.FeistelMethod;
import passwordmanager.crypto.Md5Method;
import passwordmanager.crypto.SaltFeistalMethod;
import passwordmanager.keystore.KeyStoreService;
import passwordmanager.keystore.UserKeys;
import passwordmanager.model.User;
import passwordmanager.service.CreatingDb;
import passwordmanager.service.SavingSearch;
import java.sql.SQLException;
import java.util.Arrays;

/**
 * Основной класс минимального интерфейса.
 * Управляет экранами регистрации, входа и отображением данных пользователя.
 */
public class PasswordManagerApp extends Application
{
    private static final String BASE64 = "BASE64";
    private static final String MD5 = "MD5";
    private static final String FEISTEL = "FEISTEL";
    private static final String FEISTEL_WITH_SALT = "FEISTEL_WITH_SALT";
    private static final String OPEN = "OPEN";

    private static final Logger logger = LogManager.getLogger(PasswordManagerApp.class);

    private final SavingSearch savingSearch = new SavingSearch();
    private final KeyStoreService keyStoreService = new KeyStoreService();

    private final Base64Method base64Method = new Base64Method();
    private final Md5Method md5Method = new Md5Method();
    private final FeistelMethod feistelMethod = new FeistelMethod();
    private final SaltFeistalMethod saltFeistelMethod = new SaltFeistalMethod();
    private final OpenMethod openMethod = new OpenMethod();

    private Stage stage;
    private VBox page;
    private User currentUser;
    private UserKeys currentKeys;

    /**
     * Запускает главное окно приложения и инициализирует базу данных.
     * @param primaryStage основное окно JavaFX
     */
    @Override
    public void start(Stage primaryStage)
    {
        stage = primaryStage;
        stage.setTitle("Password Manager");
        stage.setMinWidth(560);
        stage.setMinHeight(420);

        page = new VBox(12);
        page.setPadding(new Insets(20));
        page.setAlignment(Pos.TOP_LEFT);
        stage.setScene(new Scene(page, 720, 520));

        try
        {
            CreatingDb.creatingBase();
            showStartPage("");
        }
        catch (RuntimeException e)
        {
            showStartPage("Не удалось открыть базу данных: " + e.getMessage());
            logger.error("Не удалось открыть базу данных ", e);
        }

        stage.show();
    }
    /**
     * Отображает стартовый экран с полями логина, пароля, кнопками регистрации и входа.
     * @param initialMessage сообщение, отображаемое под кнопками
     */
    private void showStartPage(String initialMessage)
    {
        clearCurrentUser();

        Label title = new Label("Password Manager");
        Label instruction = new Label("Введите логин и пароль. Для регистрации выберите один из пяти методов, им будет шифроваться как мастер-пароль, так и пароли внутри бд. " + "Для входа нажмите кнопку 'Вход'.");
        instruction.setWrapText(true);

        TextField usernameField = new TextField();
        usernameField.setPromptText("Логин");

        PasswordField passwordField = new PasswordField();
        passwordField.setPromptText("Пароль");

        Label status = new Label(initialMessage);
        status.setWrapText(true);

        Button base64Button = new Button("Регистрация: Base64");
        Button md5Button = new Button("Регистрация: MD5");
        Button feistelButton = new Button("Регистрация: Фейстель");
        Button saltedFeistelButton = new Button("Регистрация: Фейстель + соль");
        Button openButton = new Button("Регистрация: Открытый вид");
        Button loginButton = new Button("Вход");
        Button exitButton = new Button("Завершить работу");

        base64Button.setOnAction(event -> register(usernameField, passwordField, BASE64, status));
        md5Button.setOnAction(event -> register(usernameField, passwordField, MD5, status));
        feistelButton.setOnAction(event -> register(usernameField, passwordField, FEISTEL, status));
        saltedFeistelButton.setOnAction(event -> register(usernameField, passwordField, FEISTEL_WITH_SALT, status));
        openButton.setOnAction(event -> register(usernameField, passwordField, OPEN, status));

        loginButton.setOnAction(event -> login(usernameField, passwordField, status));
        exitButton.setOnAction(event -> {clearCurrentUser(); stage.close();});

        FlowPane registrationButtons = new FlowPane(8, 8);
        registrationButtons.getChildren().addAll(base64Button, md5Button, feistelButton, saltedFeistelButton, openButton);

        HBox bottomButtons = new HBox(8, loginButton, exitButton);
        bottomButtons.setAlignment(Pos.CENTER_LEFT);

        page.getChildren().setAll(title, instruction, new Label("Логин:"), usernameField, new Label("Пароль:"), passwordField, new Label("Регистрация (выберите метод):"), registrationButtons, bottomButtons, status);
    }

    /**
     * Регистрирует нового пользователя с выбранным методом.
     * @param usernameField поле ввода логина
     * @param passwordField поле ввода мастер-пароля
     * @param method выбранный метод
     * @param status метка для вывода сообщений об ошибках
     */
    private void register(TextField usernameField, PasswordField passwordField, String method, Label status)
    {
        String username = usernameField.getText().trim();
        char[] masterPassword = passwordField.getText().toCharArray();

        try
        {
            if (!validatePasswordOrErrors(username, masterPassword, status))
            {
                return;
            }

            String plainPassword = new String(masterPassword);
            UserKeys newKeys = generateUserKeys();
            String storedValue = encryptMasterPassword(method, plainPassword, newKeys);

            User user = new User(username, storedValue, "", method);
            int userId = savingSearch.saving(user);
            keyStoreService.createKeyStore(userId, masterPassword, newKeys);

            currentUser = user;
            currentKeys = newKeys;
            logger.info("Пользователь " + username + " зарегистрирован методом " + method);
            showEntriesPage();
        }

        catch (SQLException e)
        {
            logger.error("Ошибка базы данных у " + username, e);
            status.setText("Ошибка базы данных: " + e.getMessage());
        }
        catch (IllegalArgumentException e)
        {
            logger.warn("Регистрация отклонена: " + e.getMessage());
            status.setText(e.getMessage());
        }
        catch (Exception e)
        {
            logger.error("Ошибка регистрации у " + username, e);
            status.setText("Ошибка регистрации: " + e.getMessage());
        }
        finally
        {
            Arrays.fill(masterPassword, '\0');
            passwordField.clear();
        }
    }

    /**
     * Проверяет, что логин и пароль не пустые, пароль содержит только ASCII-символы и что пользователь с таким логином ещё не зарегистрирован.
     * @param username логин
     * @param masterPassword мастер-пароль в виде массива символов
     * @param status метка для вывода сообщения об ошибке
     * @return true, если данные корректны, иначе false
     * @throws SQLException при ошибке обращения к бд
     */
    private boolean validatePasswordOrErrors(String username, char[] masterPassword, Label status) throws SQLException
    {
        if (username.isEmpty())
        {
            status.setText("Введите логин.");
            return false;
        }
        if (masterPassword.length == 0)
        {
            status.setText("Введите пароль.");
            return false;
        }
        keyStoreService.validatePassword(masterPassword);

        if (savingSearch.search(username) != null)
        {
            status.setText("Такой пользователь уже существует.");
            return false;
        }

        return true;
    }

    /**
     * Генерирует пару ключей шифрования для нового пользователя.
     * @return контейнер с ключами для сети Фейстеля и сети Фейстеля с солью
     */
    private UserKeys generateUserKeys()
    {
        return new UserKeys(CryptoKeyGenerator.generateFeistelKey(), CryptoKeyGenerator.generateSaltFeistelKey());
    }

    /**
     * Шифрует или хеширует мастер-пароль выбранным методом.
     * @param method выбранный метод шифрования
     * @param plainPassword мастер-пароль в открытом виде
     * @param keys ключи
     * @return зашифрованное значение
     * @throws IllegalArgumentException если метод неизвестен
     */
    private String encryptMasterPassword(String method, String plainPassword, UserKeys keys)
    {
        switch (method)
        {
            case OPEN:
                return openMethod.encrypt(plainPassword, null);
            case BASE64:
                return base64Method.encrypt(plainPassword, null);
            case MD5:
                return md5Method.hash(plainPassword);
            case FEISTEL:
                return feistelMethod.encrypt(plainPassword, keys.getFeistelKey());
            case FEISTEL_WITH_SALT:
                return saltFeistelMethod.encrypt(plainPassword, keys.getSaltFeistelKey());
            default:
                throw new IllegalArgumentException("Неизвестный метод: " + method);
        }
    }

    /**
     * Выполняет вход пользователя по логину и мастер-паролю.
     * @param usernameField поле ввода логина
     * @param passwordField поле ввода мастер-пароля
     * @param status метка для вывода сообщений об ошибках
     */
    private void login(TextField usernameField, PasswordField passwordField, Label status)
    {
        String username = usernameField.getText().trim();
        char[] masterPassword = passwordField.getText().toCharArray();

        try
        {
            if (username.isBlank() || masterPassword.length == 0)
            {
                status.setText("Введите логин и пароль.");
                return;
            }

            keyStoreService.validatePassword(masterPassword);
            User user = savingSearch.search(username);
            if (user == null)
            {
                logger.warn("Попытка входа: пользователь " + username + "  не найден");
                status.setText("Неверный логин или пароль.");
                return;
            }

            UserKeys loadedKeys = keyStoreService.loadKeys(user.id, masterPassword);
            String enteredPassword = new String(masterPassword);

            if (!verifyMasterPassword(user, enteredPassword, loadedKeys))
            {
                logger.warn("Неверный логин или пароль для " + username);
                status.setText("Неверный логин или пароль.");
                return;
            }

            currentUser = user;
            currentKeys = loadedKeys;
            logger.info("Успешный вход: " + username);
            showEntriesPage();
        }
        catch (IllegalArgumentException e)
        {
            clearCurrentUser();
            status.setText(e.getMessage());
        }
        catch (Exception e)
        {
            clearCurrentUser();
            logger.warn("Неверный логин или пароль для " + username);
            status.setText("Неверный логин или пароль");
        }
        finally
        {
            Arrays.fill(masterPassword, '\0');
            passwordField.clear();
        }
    }

    /**
     * Проверяет, соответствует ли введённый мастер-пароль сохранённому значению.
     * @param user пользователь
     * @param enteredPassword введённый мастер-пароль
     * @param keys ключи пользователя
     * @return true, если пароль верный
     */
    private boolean verifyMasterPassword(User user, String enteredPassword, UserKeys keys)
    {
        if (MD5.equals(user.method))
        {
            return md5Method.hash(enteredPassword).equals(user.hash);
        }

        String recovered = decryptMasterPassword(user, keys);
        return enteredPassword.equals(recovered);
    }

    /**
     * Расшифровывает сохранённое значение мастер-пароля.
     * Не поддерживает MD5 — для него проверка выполняется в verifyMasterPassword.
     * @param user пользователь
     * @param keys ключи пользователя
     * @return расшифрованная строка
     * @throws IllegalArgumentException если метод неизвестен
     */
    private String decryptMasterPassword(User user, UserKeys keys)
    {
        switch (user.method)
        {
            case OPEN:
                return openMethod.decrypt(user.hash, null);
            case BASE64:
                return base64Method.decrypt(user.hash, null);
            case FEISTEL:
                return feistelMethod.decrypt(user.hash, keys.getFeistelKey());
            case FEISTEL_WITH_SALT:
                return saltFeistelMethod.decrypt(user.hash, keys.getSaltFeistelKey());
            default:
                throw new IllegalArgumentException("Неизвестный метод: " + user.method);
        }
    }

    /**
     * Отображает экран со списком паролей пользователя.
     * Содержит список сохранённых записей, поля для добавления новой записи и кнопку выхода.
     */
    private void showEntriesPage()
    {
        Label title = new Label("Пароли пользователя: " + currentUser.username);
        VBox entriesBox = new VBox(4);

        TextField serviceField = new TextField();
        serviceField.setPromptText("Сервис");

        TextField loginField = new TextField();
        loginField.setPromptText("Логин");

        PasswordField passwordField = new PasswordField();
        passwordField.setPromptText("Пароль");

        Button addButton = new Button("Добавить");
        Button logoutButton = new Button("Выход");

        addButton.setOnAction(event -> addEntry(serviceField, loginField, passwordField, entriesBox));
        logoutButton.setOnAction(event -> showStartPage("Вы вышли из аккаунта."));

        HBox addRow = new HBox(8, serviceField, loginField, passwordField, addButton);
        addRow.setAlignment(Pos.CENTER_LEFT);

        HBox bottomButtons = new HBox(8, logoutButton);
        bottomButtons.setAlignment(Pos.CENTER_LEFT);

        loadEntries(entriesBox);

        page.getChildren().setAll(title, new Label("Сохранённые пароли:"), entriesBox, new Label("Добавить запись:"), addRow, bottomButtons);
    }

    /**
     * Создаёт строку отображения одной записи о пароле.
     * Строка содержит: сервис | логин | пароль и кнопку «Удалить».
     * @param entry запись о пароле
     * @param entriesBox контейнер со строкой
     * @return контейнер с кнопкой удаления
     */
    private HBox buildEntryRow(Enter entry, VBox entriesBox)
    {
        Label entryLabel = new Label(entry.service + " | " + entry.login + " | " + decryptEntryPassword(entry));

        Button deleteButton = new Button("Удалить");
        deleteButton.setOnAction(event -> deleteEntry(entry, entriesBox));

        HBox row = new HBox(8, entryLabel, deleteButton);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    /**
     * Удаляет запись о пароле из базы данных и обновляет список на экране.
     * @param entry запись для удаления
     * @param entriesBox контейнер со списком записей
     */
    private void deleteEntry(Enter entry, VBox entriesBox)
    {
        if (entry == null || entry.id == 0)
        {
            return;
        }
        try
        {
            savingSearch.deletePassword(entry.id);
            loadEntries(entriesBox);
        }
        catch (SQLException e)
        {
            logger.error("Ошибка при удалении пароля", e);
        }
    }

    /**
     * Загружает записи о паролях текущего пользователя из базы данных и заполняет ими контейнер.
     * Используется Stream API
     * @param entriesBox контейнер для отображения записей
     */
    private void loadEntries(VBox entriesBox)
    {
        entriesBox.getChildren().clear();
        try
        {
            List<Enter> entries = savingSearch.searchPasswords(currentUser.id);
            if (entries.isEmpty())
            {
                entriesBox.getChildren().add(new Label("Записей нету."));
                return;
            }

            entries.stream().map(entry -> buildEntryRow(entry, entriesBox)).forEach(entriesBox.getChildren()::add);
        }
        catch (SQLException e)
        {
            entriesBox.getChildren().add(new Label("Ошибка загрузки записей."));
        }
    }

    /**
     * Добавляет новую запись о пароле в бд и обновляет список на экране.
     * @param serviceField поле ввода сервиса
     * @param loginField поле ввода логина
     * @param passwordField поле ввода пароля
     * @param entriesBox контейнер для обновления списка
     */
    private void addEntry(TextField serviceField, TextField loginField, PasswordField passwordField, VBox entriesBox)
    {
        String service = serviceField.getText().trim();
        String login = loginField.getText().trim();
        String password = passwordField.getText();

        if (service.isEmpty() || login.isEmpty() || password.isEmpty())
        {
            return;
        }

        try
        {
            String encrypted = encryptEntryPassword(password);
            Enter entry = new Enter(currentUser.id, service, login, "", encrypted);
            savingSearch.savingPassword(entry);
            loadEntries(entriesBox);
            serviceField.clear();
            loginField.clear();
            passwordField.clear();
        }
        catch (SQLException e)
        {
            logger.error("Ошибка при сохранении пароля", e);
        }
    }

    /**
     * Шифрует пароль записи методом, выбранным пользователем при регистрации.
     * Метод MD5 в открытом виде из-за того что это не шифрование а хэширование.
     * @param password пароль в открытом виде
     * @return зашифрованная строка или та же строка для открытого вида
     * @throws IllegalArgumentException если метод неизвестен
     */
    private String encryptEntryPassword(String password)
    {
        switch (currentUser.method)
        {
            case OPEN:
                return openMethod.encrypt(password, null);
            case BASE64:
                return base64Method.encrypt(password, null);
            case MD5:
                return openMethod.encrypt(password, null);
            case FEISTEL:
                return feistelMethod.encrypt(password, currentKeys.getFeistelKey());
            case FEISTEL_WITH_SALT:
                return saltFeistelMethod.encrypt(password, currentKeys.getSaltFeistelKey());
            default:
                throw new IllegalArgumentException("Неизвестный метод: " + currentUser.method);
        }
    }

    /**
     * Расшифровывает пароль записи методом, выбранным пользователем при регистрации.
     * @param entry запись с зашифрованным паролем
     * @return пароль в открытом виде
     * @throws IllegalArgumentException если метод неизвестен
     */
    private String decryptEntryPassword(Enter entry)
    {
        switch (currentUser.method)
        {
            case OPEN:
                return openMethod.decrypt(entry.encryptedPassword, null);
            case BASE64:
                return base64Method.decrypt(entry.encryptedPassword, null);
            case MD5:
                return openMethod.decrypt(entry.encryptedPassword, null);
            case FEISTEL:
                return feistelMethod.decrypt(entry.encryptedPassword, currentKeys.getFeistelKey());
            case FEISTEL_WITH_SALT:
                return saltFeistelMethod.decrypt(entry.encryptedPassword, currentKeys.getSaltFeistelKey());
            default:
                throw new IllegalArgumentException("Неизвестный метод: " + currentUser.method);
        }
    }

    /**
     * Сбрасывает состояние текущего пользователя: обнуляет ссылки на пользователя и ключи.
     */
    private void clearCurrentUser()
    {
        currentUser = null;
        currentKeys = null;
    }
}
