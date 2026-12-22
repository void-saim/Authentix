# Authentix for Windows

**Verify Before You Trust.** Checks links, messages, phone call scripts, QR codes and screenshots for scams common in Pakistan, and explains every point of its 0 to 100 risk score. Scores are estimates, not proof.

![Authentix icon](assets/icons/authentix.png)

## Install (Windows 10 / 11)

1. On GitHub, click **Code > Download ZIP**. Right-click the ZIP and choose **Extract All**.
2. Open the `windows` folder and double-click **`install.bat`**.
3. When it finishes, press **Y** to start Authentix.

`install.bat` installs Python 3.12 if needed (with winget), installs the packages, creates your private `.env` file, and adds an Authentix shortcut to the Desktop and the Start Menu.

If Windows says "Windows protected your PC", click **More info > Run anyway**.

## Run

- Click the **Authentix** icon on the Desktop or in the Start Menu.
- Or double-click **`Run Authentix.bat`** in this folder.

## Google Safe Browsing key (optional)

Open `.env` in Notepad and set `GOOGLE_SAFE_BROWSING_API_KEY=your-key`. The `.env` file is never uploaded to GitHub. Without a key, Authentix works offline.

## Update the model

Click **Update Model** in the app. A new model is kept only if it scores at least 94%.

## Uninstall

Delete the Authentix shortcuts from the Desktop and Start Menu, then delete the folder.

## Project layout

- `frontend/`: the window, loading screen, themes and widgets
- `backend/`: scanners, trained model, data files and storage
- `assets/`: icons and demo pictures
