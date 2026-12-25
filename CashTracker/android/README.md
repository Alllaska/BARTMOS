# CashTracker для Android

Обёртка вокруг веб-приложения: WebView во весь экран, страницы лежат внутри APK,
интернет не нужен. Данные пишутся в `localStorage` WebView и остаются на телефоне.

## Что внутри

```text
AndroidManifest.xml      манифест: одно activity, без разрешений
src/…/MainActivity.java  WebView, офлайн-загрузка из assets, полный экран
res/                     тема, название, адаптивная иконка (вектор)
build.ps1                сборка: aapt2 + javac + d8 + zipalign + apksigner
build.cmd                то же самое двойным кликом
assets/                  копия веб-приложения (создаётся сборкой)
build/                   результат сборки (создаётся сборкой)
keystore/debug.keystore  ключ отладки (создаётся при первой сборке)
```

Приложение не просит ни одного разрешения: нет интернета, нет доступа к файлам,
нет доступа к контактам. Всё, что оно умеет — показывать локальную страницу.

## Требования

- JDK 17: `winget install -e --id EclipseAdoptium.Temurin.17.JDK`
- Android SDK: `platforms;android-34` и `build-tools;34.0.0`
- Переменные окружения `JAVA_HOME` и `ANDROID_HOME`

Установка SDK, если его нет:

```powershell
winget install -e --id Google.PlatformTools   # необязательно, даёт adb
# command line tools: https://developer.android.com/studio#command-tools
# распаковать в C:\Android\Sdk\cmdline-tools\latest
C:\Android\Sdk\cmdline-tools\latest\bin\sdkmanager.bat --sdk_root=C:\Android\Sdk `
  "platform-tools" "platforms;android-34" "build-tools;34.0.0"
```

## Сборка

```powershell
CashTracker\android\build.cmd
```

Скрипт собирает APK, подписывает его отладочным ключом и копирует на рабочий стол.
Результат: `CashTracker-0.2.apk` (около 60 КБ).

Параметры:

```powershell
powershell -ExecutionPolicy Bypass -File android\build.ps1 `
  -VersionName 0.3 -VersionCode 3 -CopyTo "D:\куда-нибудь"
```

Проверка подписи и содержимого:

```powershell
& "$env:ANDROID_HOME\build-tools\34.0.0\apksigner.bat" verify --print-certs CashTracker-0.2.apk
& "$env:ANDROID_HOME\build-tools\34.0.0\aapt2.exe" dump badging CashTracker-0.2.apk
```

## Установка на телефон

1. Перекинуть APK на телефон (кабель, облако, мессенджер).
2. Открыть файл, разрешить установку из этого источника.
3. Запустить CashTracker.

Отдельно к серверу и BARTMOS приложение не подключается.

## Внешний экран Z Flip 7

Манифест разрешает изменение размера и не фиксирует ориентацию — это то, что нужно
для внешнего экрана и FlexWindow. Дальше приложение нужно разрешить на внешнем
экране: Настройки → Внешний экран → Приложения, либо Good Lock → MultiStar.
Точный путь зависит от прошивки; на реальном устройстве не проверялось.

Внутри приложения экран выбирается по пропорциям окна: почти квадратное окно —
кружки категорий, вытянутое — сводка с целями.

## Как это собрано

Сборка идёт без Gradle, вручную, чтобы не тянуть Android Gradle Plugin и
зависимости из Maven:

1. `aapt2 compile` — ресурсы, `aapt2 link` — пакет с манифестом и `resources.arsc`.
2. `javac --release 11` — классы против `android.jar`.
3. `d8` — `classes.dex`.
4. `assets` и `classes.dex` добавляются в архив с прямыми слэшами в именах
   (`aapt2 -A` на Windows пишет обратные, Android такие записи не находит).
5. `zipalign`, затем `apksigner` с отладочным ключом.

Ключ отладки создаётся при первой сборке и лежит в `keystore/`. Он не секрет
проекта, но в Git не попадает. Для установки поверх другой сборки подпись должна
совпадать, поэтому при обновлении версии используется тот же файл ключа.
