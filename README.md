# Authentix

**Verify Before You Trust.** A desktop app that checks links, messages, phone call scripts, QR codes and screenshots for scams common in Pakistan, such as fake JazzCash, Easypaisa, BISP and NADRA messages.

![Authentix icon](linux/assets/icons/authentix.png)

Each check gives a risk score from 0 to 100 (Safe, Suspicious or Dangerous) and lists every reason behind it. Scores are estimates, not proof.

## Download

| System | Folder | Install |
|---|---|---|
| Linux | [`linux/`](linux) | `./install.sh` |
| Windows 10 / 11 | [`windows/`](windows) | double-click `install.bat` |

Each folder is a complete copy of the app with its own installer and instructions.

## Features

- Five checks: URL, message, call script, QR code and screenshot.
- Catches lookalike websites such as `jazcash.cm.pk` with rules, a lookalike detector and a trained machine-learning model.
- Optional Google Safe Browsing check with your own API key. Everything else works offline.
- Mark websites as Safe, Suspicious or Dangerous, and update the model with fresh phishing data in one click.
- Light and dark themes.

Built with Python and PySide6 (Qt).

## License

MIT. See [LICENSE](LICENSE).
