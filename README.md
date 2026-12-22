# Authentix

**Verify Before You Trust.** A desktop app that checks links, messages, phone call scripts, QR codes and screenshots for scams common in Pakistan, such as fake JazzCash, Easypaisa, BISP and NADRA messages.

![Authentix icon](linux/assets/icons/authentix.png)

Each check gives a risk score from 0 to 100 (Safe, Suspicious or Dangerous) and lists every reason behind it. Scores are estimates, not proof.

## Features

- **Five scanners:** website links, SMS or chat messages, phone call scripts, QR code images and screenshots.
- **Lookalike detection:** catches fake websites that imitate real brands, such as `jazcash.cm.pk` pretending to be `jazzcash.com.pk`.
- **Machine learning:** a trained model spots phishing links it has never seen before.
- **Explained results:** every reason is listed with the points it adds, so you can see why a score is high.
- **Google Safe Browsing (optional):** checks links against Google's list of known dangerous sites, using your own free API key.
- **Works offline:** all checks except Safe Browsing run on your computer.
- **Your own marks:** mark a website as Safe, Suspicious or Dangerous, and Authentix remembers it.
- **One-click model update:** downloads fresh phishing data and retrains the model. The new model is kept only if it scores at least 94%.
- **Scan history and export:** see your last 50 scans and save any result as a report.
- **Light and dark themes**, and an animated loading screen.

## Installation

### Windows 10 / 11

1. Click the green **Code** button above, then **Download ZIP**.
2. Right-click the downloaded ZIP and choose **Extract All**.
3. Open the `windows` folder and double-click **`install.bat`**.
4. When it finishes, press **Y** to start Authentix.

The installer sets up Python if needed and adds an **Authentix** icon to your Desktop and Start Menu. If Windows says "Windows protected your PC", click **More info > Run anyway**.

### Linux

Install the zbar library (used for QR codes), then run the installer:

```bash
sudo pacman -S zbar            # Arch / CachyOS
sudo apt install libzbar0      # Debian / Ubuntu
sudo dnf install zbar          # Fedora

git clone https://github.com/void-saim/authentix.git
cd authentix/linux
./install.sh
```

The installer adds an **Authentix** icon to your app menu and desktop. Python 3.11 or newer is required.

## How to use

1. **Start Authentix** from its Desktop, Start Menu or app menu icon.
2. **Pick a scanner** from the list on the left: URL, Message, Call script, QR code or Screenshot.
3. **Enter what you want to check:**
   - For a link, message or call script, paste the text into the box.
   - For a QR code or screenshot, drag the image in, click **Browse**, or paste it with **Ctrl+V**.
4. **Click Analyze Risk** (or press **Ctrl+Enter**).
5. **Read the result:** the level (Safe, Suspicious or Dangerous), the score out of 100, and the reasons behind it.

More things you can do:

- **Try a demo:** choose **View > Demo Presets**, or **Load Demo Sample** in the header, to see Authentix on a real-looking scam.
- **Mark a website:** after scanning a link, use the Safe, Suspicious or Dangerous buttons, or the **Edit** menu. **Edit > Manage Saved Website Marks** lists all your marks.
- **Update the model:** click **Update Model** at the bottom of the window. This needs an internet connection.
- **Export a report:** **File > Export report** saves the result as JSON or text. The report never includes what you scanned.
- **Switch theme:** **View > Light, Dark or System**.
- **Review past scans:** double-click a row in the history list at the bottom.

### Google Safe Browsing key (optional)

Authentix works without any key. To turn on the Google check:

1. Create a free API key for the Safe Browsing API in the [Google Cloud console](https://console.cloud.google.com/).
2. Open the `.env` file in your `windows` or `linux` folder (Notepad or any text editor).
3. Set `GOOGLE_SAFE_BROWSING_API_KEY=your-key` and save the file, then restart Authentix.

Your key stays on your computer. The `.env` file is never uploaded to GitHub.

## Project folders

| Folder | Contents |
|---|---|
| [`windows/`](windows) | Windows version, with `install.bat` and `Run Authentix.bat` |
| [`linux/`](linux) | Linux version, with `install.sh` |

Each folder is a complete copy of the app, split into `frontend/` (the window), `backend/` (the scanners and model) and `assets/` (icons and pictures).

Built with Python and PySide6 (Qt).

## License

MIT. See [LICENSE](LICENSE).
