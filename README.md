Курсовая работа по 9 теме: Разработка менеджера паролей
Сборка:  ./gradlew clean build --no-configuration-cache
Создание jar: ./gradlew clean shadowJar --no-configuration-cache
Запуск:  java -jar build/libs/password-manager-1.0-all.jar либо ./gradlew run --no-configuration-cache
Тесты: ./gradlew test --no-configuration-cache
HTML - отчет о тестах: build/reports/tests/test/index.html
Создание документации: ./gradlew javadoc --no-configuration-cache
Расположение документации: build/docs/javadoc/index.html
Логи в: logs/app.log
