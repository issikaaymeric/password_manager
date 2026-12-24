# DragonVault

DragonVault is a local password manager built with .NET 10, SQLite, and an Avalonia desktop UI.

## Features

- Stores encrypted password entries in a local SQLite database.
- Uses a master password to unlock the vault.
- Add, edit, delete, and search entries; generate random passwords.
- Clears copied secrets after a timeout and locks the vault when the window is minimized or deactivated.

The database is created under the current user's local application data directory in `DragonVault/vault.db`.

## Requirements

- .NET 10 SDK

## Build and run

```sh
dotnet build
dotnet test
dotnet run --project src/Vault.Desktop
```
