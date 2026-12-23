package passwordmanager.crypto;

/**
 * Класс родитель для реализации 2 видов сети Фейстеля.
 * Содержит логику шифрования и расшифровки 1 байта.
 */
public abstract class FeistalMain
{
    protected static final int ROUNDS = 16;

    /**
     * Шифрует 1 байт через 16 раундов сети Фейстеля.
     * @param data исходный байт
     * @param key значение ключа
     * @return зашифрованный байт
     */
    protected byte encryptByte(byte data, int key)
    {
        int left = (data >> 4) & 0x0F;
        int right = data & 0x0F;

        for (int i = 0; i < ROUNDS; i++)
        {
            int newLeft = right;
            int newRight = left ^ (right + key + i) & 0x0F;
            left = newLeft;
            right = newRight;
        }

        return (byte) ((left << 4) | right);
    }

    /**
     * Расшифровывает 1 байт, через раунды в обратном порядке.
     * @param data зашифрованный байт
     * @param key значение ключа
     * @return расшифрованный байт
     */
    protected byte decryptByte(byte data, int key)
    {
        int left = (data >> 4) & 0x0F;
        int right = data & 0x0F;

        for (int i = ROUNDS - 1; i >= 0; i--)
        {
            int newRight = left;
            int newLeft = right ^ (left + key + i) & 0x0F;
            left = newLeft;
            right = newRight;
        }

        return (byte) ((left << 4) | right);
    }
}
