package passwordmanager.ui;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.application.Application;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import passwordmanager.crypto.Base64Method;
import passwordmanager.crypto.CryptoKeyGenerator;
import javafx.scene.Scene;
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
import java.util.Base64;

/**
 * Основной класс минимального интерфейса.
 * Управляет экранами регистрации, входа и отображения данных пользователя.
 */
public class PasswordManagerApp extends Application
{
    private static final String BASE64 = "BASE64";
    private static final String MD5 = "MD5";
    private static final String FEISTEL = "FEISTEL";
    private static final String FEISTEL_WITH_SALT = "FEISTEL_WITH_SALT";

    private static final Logger logger = LogManager.getLogger(PasswordManagerApp.class);

    private final SavingSearch savingSearch = new SavingSearch();
    private final KeyStoreService keyStoreService = new KeyStoreService();

    private final Base64Method base64Method = new Base64Method();
    private final Md5Method md5Method = new Md5Method();
    private final FeistelMethod feistelMethod = new FeistelMethod();
    private final SaltFeistalMethod saltFeistelMethod = new SaltFeistalMethod();

    private Stage stage;
    private VBox page;
    private User currentUser;
    private UserKeys currentKeys;
    private String currentDisplayValue;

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
        Label instruction = new Label("Введите логин и пароль. Для регистрации выберите один из четырёх методов. " + "Для входа нажмите кнопку 'Вход'.");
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
        Button loginButton = new Button("Вход");
        Button exitButton = new Button("Завершить работу");

        base64Button.setOnAction(event -> register(usernameField, passwordField, BASE64, status));
        md5Button.setOnAction(event -> register(usernameField, passwordField, MD5, status));
        feistelButton.setOnAction(event -> register(usernameField, passwordField, FEISTEL, status));
        saltedFeistelButton.setOnAction(event -> register(usernameField, passwordField, FEISTEL_WITH_SALT, status));

        loginButton.setOnAction(event -> login(usernameField, passwordField, status));
        exitButton.setOnAction(event -> {clearCurrentUser(); stage.close();});

        FlowPane registrationButtons = new FlowPane(8, 8);
        registrationButtons.getChildren().addAll(base64Button, md5Button, feistelButton, saltedFeistelButton);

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
        String username = usernameField.getText() == null ? "" : usernameField.getText().trim();
        char[] masterPassword = passwordField.getText().toCharArray();

        try
        {
            if (username.isEmpty())
            {
                status.setText("Введите логин.");
                return;
            }

            if (masterPassword.length == 0)
            {
                status.setText("Введите пароль.");
                return;
            }

            keyStoreService.validatePassword(masterPassword);
            if (savingSearch.search(username) != null)
            {
                status.setText("Такой пользователь уже существует.");
                return;
            }

            String plainPassword = new String(masterPassword);

            UserKeys newKeys = new UserKeys(CryptoKeyGenerator.generateFeistelKey(), CryptoKeyGenerator.generateSaltFeistelKey());

            String salt = "";
            String storedValue;

            switch (method)
            {
                case BASE64:
                    storedValue = base64Method.encrypt(plainPassword, null);
                    break;
                case MD5:
                    storedValue = md5Method.hash(plainPassword);
                    break;
                case FEISTEL:
                    storedValue = feistelMethod.encrypt(plainPassword, newKeys.getFeistelKey());
                    break;
                case FEISTEL_WITH_SALT:
                    storedValue = saltFeistelMethod.encrypt(plainPassword, newKeys.getSaltFeistelKey());
                    break;
                default:
                    throw new IllegalArgumentException("Неизвестный метод: " + method);
            }

            User user = new User(username, storedValue, salt, method);
            int userId = savingSearch.saving(user);
            keyStoreService.createKeyStore(userId, masterPassword, newKeys);

            currentUser = user;
            currentKeys = newKeys;
            currentDisplayValue = method.equals(MD5) ? null : decryptStoredValue(user, newKeys);
            showUserDataPage();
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
     * Выполняет вход пользователя по логину и мастер-паролю.
     * @param usernameField поле ввода логина
     * @param passwordField поле ввода мастер-пароля
     * @param status метка для вывода сообщений об ошибках
     */
    private void login(TextField usernameField, PasswordField passwordField, Label status)
    {
        String username = usernameField.getText() == null ? "" : usernameField.getText().trim();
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
            String recoveredValue;

            if (MD5.equals(user.method))
            {
                String calculatedHash = md5Method.hash(enteredPassword);
                if (!calculatedHash.equals(user.hash))
                {
                    logger.warn("Неверный логин или пароль для " + username);
                    status.setText("Неверный логин или пароль.");
                    return;
                }

                recoveredValue = null;
            }
            else
            {
                recoveredValue = decryptStoredValue(user, loadedKeys);
                if (!enteredPassword.equals(recoveredValue))
                {
                    logger.warn("Неверный логин или пароль для " + username);
                    status.setText("Неверный логин или пароль.");
                    return;
                }
            }

            currentUser = user;
            currentKeys = loadedKeys;
            currentDisplayValue = recoveredValue;
            logger.info("Успешный вход: " + username);
            showUserDataPage();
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
     * Расшифровывает сохранённое значение в зависимости от метода.
     * @param user пользователь, чьё значение нужно расшифровать
     * @param keys ключи пользователя
     * @return расшифрованная строка
     * @throws IllegalArgumentException если метод неизвестен
     * @throws UnsupportedOperationException если метод MD5
     */
    private String decryptStoredValue(User user, UserKeys keys)
    {
        switch(user.method)
        {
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
     * Отображает экран с данными авторизованного пользователя: логин, ID, метод и восстановленное значение.
     */
    private void showUserDataPage()
    {
        Label title = new Label("Данные пользователя: " + currentUser.username);
        Label userInfo = new Label("ID: " + currentUser.id + "    Метод: " + currentUser.method);

        TextArea output = new TextArea();
        output.setEditable(false);
        output.setWrapText(true);
        output.setPrefRowCount(8);

        if (MD5.equals(currentUser.method))
        {
            output.setText("Невозможно восстановить исходное значение: MD5 — " + "необратимое хеширование.\n\n" + "Сохранённый хеш: " + currentUser.hash);
        }
        else
        {
            output.setText("Восстановленное значение: " + currentDisplayValue);
        }

        Button logoutButton = new Button("Выход");
        logoutButton.setOnAction(event -> showStartPage("Вы вышли из аккаунта."));
        page.getChildren().setAll(title, userInfo, output, logoutButton);
    }

    /**
     * Сбрасывает состояние текущего пользователя: обнуляет ссылки на пользователя, ключи и отображаемое значение.
     */
    private void clearCurrentUser()
    {
        currentUser = null;
        currentKeys = null;
        currentDisplayValue = null;
    }
}
