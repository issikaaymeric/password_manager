# DragonVault

DragonVault is a local password manager built with .NET 10, SQLite, and Avalonia.

## Windows download

Download and run the self-contained Windows x64 build:

[`artifacts/dragonvault-win-x64/dragonvault.exe`](artifacts/dragonvault-win-x64/dragonvault.exe)

It includes the .NET runtime and app icon; no separate .NET installation is needed.

## Features

- Protects saved credentials with AES-GCM encryption; unlocks the vault using a master password and PBKDF2 key derivation.
- Create, edit, delete, search, reveal, and copy password entries; generate random passwords.
- Import multiple credentials from CSV files with a popup showing import results and errors; export vault credentials to CSV.
- Export and import encrypted vault backups.
- Clears copied secrets after a timeout and locks the vault when its window is minimized or deactivated.

Vault data is stored locally at `%LOCALAPPDATA%\DragonVault\vault.db`. DragonVault does not sync data.

CSV files contain passwords in plain text. DragonVault asks for confirmation before exporting; protect exported files and delete them when they are no longer needed. Imported CSV rows are added as new entries, so importing the same file more than once can create duplicates. Rows with an empty title or password are skipped and counted in the import result. CSV files must include a `title` (or `name`) column and a `password` column; `username` and `url` are optional.

## Android app

The native Kotlin app is in `android/`. It provides a separate on-device vault with encrypted credential fields, credential management, CSV import/export, and optional authenticator-app TOTP MFA with one-time recovery codes. The vault and MFA enrollment are independent from the Windows app; there is no cloud sync or shared vault.

Android MFA secrets are encrypted with a key held in Android Keystore. Android CSV exports contain plain-text passwords and require confirmation.

## Development

Requires the .NET 10 SDK.

```sh
dotnet build -p:EnableSourceLink=false
dotnet test -p:EnableSourceLink=false
dotnet run --project src/Vault.Desktop
```

To build and test the Android app, use JDK 17 or newer and Android SDK 35:

```sh
cd android
./gradlew testDebugUnitTest assembleDebug
```

On Windows, run `.\gradlew.bat testDebugUnitTest assembleDebug`. The debug APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`.

To publish a self-contained Windows x64 executable:

```sh
dotnet publish src/Vault.Desktop/Vault.Desktop.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:EnableSourceLink=false -o artifacts/dragonvault-win-x64
```
