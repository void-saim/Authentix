# Authentix for Linux

**Verify Before You Trust.** Checks links, messages, phone call scripts, QR codes and screenshots for scams common in Pakistan, and explains every point of its 0 to 100 risk score. Scores are estimates, not proof.

![Authentix icon](assets/icons/authentix.png)

## Install

You need Python 3.11 or newer and the zbar library (for QR codes).

```bash
sudo pacman -S zbar            # Arch / CachyOS
sudo apt install libzbar0      # Debian / Ubuntu
sudo dnf install zbar          # Fedora

git clone https://github.com/void-saim/authentix.git
cd authentix/linux
./install.sh
```

`install.sh` creates a `.venv`, installs the packages, creates your private `.env` file, and adds an Authentix icon to your app menu and desktop.

## Run

- Click the **Authentix** icon on your desktop or in the app menu.
- Or, in a terminal: `.venv/bin/python frontend/main.py`

On GNOME, if the desktop icon does not start, right-click it and choose **Allow Launching**.

## Google Safe Browsing key (optional)

Open `.env` and set `GOOGLE_SAFE_BROWSING_API_KEY=your-key`. The `.env` file is never uploaded to GitHub. Without a key, Authentix works offline.

## Update the model

Click **Update Model** in the app, or run `.venv/bin/python backend/scripts/train_url_model.py`. A new model is kept only if it scores at least 94%.

## Uninstall

Run `./install.sh --uninstall` to remove the icons, then delete the folder.

## Project layout

- `frontend/`: the window, loading screen, themes and widgets
- `backend/`: scanners, trained model, data files and storage
- `assets/`: icons and demo pictures

## Tests

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
env QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q
```
