package passwordmanager;
import javafx.application.Application;
import passwordmanager.ui.PasswordManagerApp;

/**
 * Точка входа для JVM.
 */
public class Main
{
    /**
     * Точка входа JVM.
     * @param args аргументы командной строки
     */
    public static void main(String[] args)
    {
        Application.launch(PasswordManagerApp.class, args);
    }
}
