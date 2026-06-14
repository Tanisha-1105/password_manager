# Password Manager

A beginner-friendly Python password manager built with Tkinter, SQLite, and Fernet encryption.

## Features

- User login system
- Add password
- View saved passwords
- Search password by website
- Update password
- Delete password
- Strong password generator
- Encrypt passwords before storing them
- Decrypt passwords when viewing them

## File Purpose

- [main.py](main.py): Tkinter GUI and application flow.
- [database.py](database.py): SQLite setup, login authentication, and password CRUD.
- [encryption.py](encryption.py): Fernet key derivation plus encryption and decryption.
- [password_generator.py](password_generator.py): Strong random password generation.
- [requirements.txt](requirements.txt): External Python dependency list.
- [passwords.db](passwords.db): Local SQLite database created automatically on first run.

## Default Login

- Username: `admin`
- Password: `admin123`

The same login password is also used to derive the encryption key for the saved vault entries.

## Database Schema

### users

- username TEXT PRIMARY KEY
- password_hash TEXT NOT NULL
- salt TEXT NOT NULL

### passwords

- id INTEGER PRIMARY KEY AUTOINCREMENT
- website TEXT
- username TEXT
- password TEXT

## How To Run

1. Open a terminal in the project folder.
2. Create and activate a virtual environment if you want to isolate dependencies.
3. Install the dependency:

```bash
pip install -r requirements.txt
```

4. Start the app:

```bash
python main.py
```

5. Log in with the default credentials.

## Screen Mockups

### Login Screen

```text
---------------------------------------------------
| Password Manager                                 |
| Log in to access your encrypted password vault.  |
|                                                   |
| Username: [ admin________________ ]               |
| Password: [ ********************* ]               |
|                                                   |
| [ Login ]                                         |
| Default account: admin / admin123                |
---------------------------------------------------
```

### Main Dashboard

```text
---------------------------------------------------------------
| Password Manager                                              |
| Add, search, update, delete, and decrypt passwords.           |
|---------------------------------------------------------------|
| Website:  [___________]                                       |
| Username:  [___________]                                       |
| Password:  [___________]                                       |
| [Add] [Update] [Delete] [Clear] [Generate] [Show All]         |
|                                                               |
| Search Website: [______________] [Search Website]             |
|                                                               |
| ID | Website | Username | Password                            |
| 1  | gmail   | tanisha  | mypassword123                       |
| 2  | github   | tanisha  | GitHub@2026!                        |
---------------------------------------------------------------|
```

### Password Generator Window

```text
--------------------------------------
| Password Generator                  |
| Length: [16]                        |
| [x] Uppercase  [x] Lowercase        |
| [x] Digits     [x] Symbols          |
| Generated: [P@ssw0rdExample123]     |
| [Generate] [Use Password]           |
--------------------------------------
```

## Notes

- The passwords saved in SQLite are encrypted, not stored as plain text.
- The UI is intentionally simple for internship demonstration and easy grading.
- If you change the login password, the encryption key would also change because the app derives it from the login secret.