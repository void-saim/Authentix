# Authentix Desktop

**Verify Before You Trust.** A desktop app that estimates how likely a link, message, phone call, QR code or screenshot is to be a scam.

![Authentix icon](assets/icons/authentix.png)

Authentix was built for a cybersecurity student exhibition, with a focus on scams common in Pakistan (fake JazzCash, Easypaisa, BISP and NADRA messages). It gives each input a risk score from 0 to 100 (Safe, Suspicious or Dangerous) and explains every point it adds. Scores are estimates, never proof.

## Features

- **Five scanners:** URL, SMS or chat message, phone call script, QR code image and screenshot.
- **Hybrid URL engine:** hand-written rules, a lookalike detector that catches typosquats such as `jazcash.cm.pk`, a trained machine-learning model (scikit-learn) and an optional Google Safe Browsing check.
- **Explainable results:** every signal is listed with its points, plus the scan time and whether the check ran online or offline.
- **Your own marks:** mark a website as Safe, Suspicious or Dangerous from the Edit menu. Marks survive clearing the history.
- **One-click model update:** fetch fresh phishing feeds and retrain the model. A new model is only kept if it scores at least 94% on held-out data.
- **Works offline:** everything runs locally. Online checks are optional and need your own API key.
- **Exhibition extras:** an animated cyan loading screen, light and dark themes, and demo presets under View > Demo Presets.

The interface is built with **PySide6 (Qt for Python)**, not Tkinter.

## Installation (Linux)

You need Python 3.11 or newer, git, and the zbar library for QR codes.

```bash
# 1. System library for QR codes (pick your distribution)
sudo pacman -S zbar            # Arch / CachyOS
sudo apt install libzbar0      # Debian / Ubuntu
sudo dnf install zbar          # Fedora

# 2. Download and install
git clone https://github.com/void-saim/authentix.git
cd authentix
./install.sh
```

`install.sh` does the following:

1. Creates a virtual environment in `.venv`.
2. Installs the packages from `requirements.txt`.
3. Creates your private `.env` file from `.env.example`.
4. Adds an **Authentix** entry with its icon to your app menu and to your desktop.

To remove the menu entry and desktop icon later, run `./install.sh --uninstall`.

On GNOME, if the desktop icon does not start the app, right-click it and choose **Allow Launching**.

## Running

- **Desktop or app menu:** click the Authentix icon.
- **Terminal:** run `.venv/bin/python frontend/main.py` from the project folder.
- **Double-click:** double-click `frontend/main.py` in your file manager and choose **Run**. It finds and uses the project `.venv` automatically.

## API keys (optional)

Online checks need your own Google API key. Keys are read from the `.env` file in the project folder, or from environment variables, which take priority. `.env` is listed in `.gitignore`, so it is never uploaded to GitHub.

```bash
nano .env      # then set: GOOGLE_SAFE_BROWSING_API_KEY=your-key-here
```

Never put a key in a source file, a commit or a screenshot. If a key is ever exposed, delete it in the Google Cloud console and create a new one.

## Retraining the URL model

The trained model ships in `backend/models/`. To rebuild it from the live phishing feeds:

```bash
.venv/bin/python backend/scripts/train_url_model.py           # live feeds, falls back offline
.venv/bin/python backend/scripts/train_url_model.py --offline # built-in data only
```

You can also click **Update Model** in the app. In both cases the old model is kept if the new one scores below 94%.

## Developer setup

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
env QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q
```

The rest of this file documents the scoring rules and the window in detail.

## Online mode

For URLs, and for links found in messages and QR codes, Authentix can add a second step after the local score. Local rules always run first, and the online step only ever adds points. It never lowers a score and a failure never stops a scan.

| Check | Points | What is sent | Key needed |
|---|---|---|---|
| Safe Browsing | +75 if Google lists the address | The address without its query string, fragment or user info (`scheme://host[:port]/path`) | `GOOGLE_SAFE_BROWSING_API_KEY` |
| Web search | +25 if the domain does not appear among the top 10 results for the brand it names | The brand name and the registered domain only | `GOOGLE_CUSTOM_SEARCH_API_KEY` and `GOOGLE_CUSTOM_SEARCH_CX` |
| DNS/TLS | +15 if the name does not resolve or the certificate is not trusted | The host name. Authentix looks the name up and opens a TLS connection to that host. No web page is requested | none |

Never sent: official domains that the local registry verifies, message text, call scripts, images, screenshots, history. Raw IP addresses are not sent either. For a message, at most 3 links are checked and the best single result counts once. For a QR code, only the riskiest URL payload is checked, and text payloads never go online. Call scripts and screenshots never use the network.

Rules:

- The three checks run in parallel under an 8 second total budget (4 s per web request, 3 s for DNS and TLS). A check that fails or runs out of time counts as not completed.
- Mode label on every URL, QR and message result: "Online Verified" when at least one check completed, otherwise "Offline Heuristic Fallback" (no keys, no network, online mode off, or every check failed). The score is the local score in that case.
- Web search runs only when the host names one of the nine brands. DNS/TLS runs only when the host imitates a brand or the local score is already 30 or more.
- When Safe Browsing flags a host, the host is saved in the local database (source "safe-browsing"), so an offline rescan flags it too (+60, known bad).
- API keys are read from environment variables on every call. They are never stored, logged or shown, and error messages never contain a key or address.
- All requests use HTTPS with certificate checking on. Redirects are treated as errors and responses are capped at 1 MB.
- Online mode is saved between runs (setting `online/enabled`, default on). The first time a URL, QR or message scan starts, a notice lists what is sent. "Enable online checks" stores your acknowledgement (`online/notice_acknowledged`). "Stay offline" turns online mode off. Until you acknowledge, scans behave as offline.
- Toggle it from the status pill in the header ("Online Check: ON" or "Offline Fallback") or from Tools > Online web check.

The result panel shows an "Online checks" block with one status per check. The possible words are: flagged, no match, verified, not verified, ok, problem found, no key, skipped, denied, not reached. "denied" means Google answered HTTP 401 or 403 (key refused, or API not enabled for the key). "not reached" means the check failed or timed out. "skipped" means the check did not apply (official host, online off, no brand named).

### Setting up the keys (fish)

Authentix works without any key. Without a key, the matching check shows "no key".

```fish
set -Ux GOOGLE_SAFE_BROWSING_API_KEY "paste-key-here"
set -q GOOGLE_SAFE_BROWSING_API_KEY; and echo set
string length -- $GOOGLE_SAFE_BROWSING_API_KEY
```

`set -Ux` stores the variable for your user across sessions. Restart Authentix from a new terminal afterwards. Do not print the key. The last two lines only confirm that it exists and how long it is.

Getting a Safe Browsing key: in the Google Cloud console, enable the "Safe Browsing API" (service `safebrowsing.googleapis.com`, not "BeyondCorp" or "Web Risk"), then Credentials > Create API key, restrict the key to the Safe Browsing API, and wait up to 5 minutes for it to take effect. Google offers Safe Browsing for non-commercial use.

Test the key (test URL published by Google; the reply is a JSON object with `matches` when the key works, and an error object when it does not):

```fish
curl -s -X POST "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=$GOOGLE_SAFE_BROWSING_API_KEY" -H "Content-Type: application/json" -d '{"client":{"clientId":"authentix","clientVersion":"1.0"},"threatInfo":{"threatTypes":["SOCIAL_ENGINEERING","MALWARE"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":"http://testsafebrowsing.appspot.com/s/phishing.html"}]}}'
```

Web search is optional. The Custom Search JSON API is closed to new customers, so it only works with a key and search engine ID that already existed. If you have them, set `GOOGLE_CUSTOM_SEARCH_API_KEY` and `GOOGLE_CUSTOM_SEARCH_CX` the same way.

## Scoring

Risk levels: Safe 0-29, Suspicious 30-69, Dangerous 70-100. Each tool adds the points of every rule that fires and caps the total at 100. Rules are never combined for bonus points.

### URL

The input must be a web address: `http://`, `https://` or no scheme, with an IP address or a hostname of at least two valid labels. Plain text (`hello world`), single-word hosts (`localhost`) and other schemes (`javascript:`, `ftp:`, `mailto:`) show the inline error "Enter a valid URL up to 2048 characters."

A host with non-ASCII letters is converted to punycode, so the punycode rule fires. Common Cyrillic and Greek lookalike letters are then mapped to Latin for the brand test. For example `http://jаzzcash.com`, written with a Cyrillic "а", scores 70 Dangerous before the model step: brand imitation 40, no HTTPS 15, punycode 15.

**Official registry.** `backend/core/patterns.py` lists nine brands and their registered domains: Easypaisa (`easypaisa.com.pk`), JazzCash (`jazzcash.com.pk`), HBL (`hbl.com`), NADRA (`nadra.gov.pk`), BISP (`bisp.gov.pk`), FBR (`fbr.gov.pk`), Meezan Bank (`meezanbank.com`), UBL (`ubl.com.pk`), NayaPay (`nayapay.com`). A host is verified when it is a registered domain or a listed subdomain: `www.<domain>` for each brand, plus `iris.fbr.gov.pk`. Any other host under an official domain (for example `app.secure.jazzcash.com.pk`) is not treated as a lookalike, but it is not verified either, because an unused subdomain can be taken over. Neither kind is ever sent online or changed by the model.

| Points | Rule |
|---|---|
| 40 | Domain imitates one of the nine brands but is not that brand's official domain. Letter swaps are undone for this test only: 0 for o, 1 for l or i, 3 for e, 4 for a, 5 for s, 7 for t, rn for m. hbl, ubl and fbr match only as a whole label or hyphen-separated word |
| 40 | Subdomain trap: an official domain appears as dotted text inside another domain, as in `bisp.gov.pk.reward-claim.top` (same 40-point rule, counted once with the lookalike rule) |
| 20 | Lure word as a whole token in the host or path: login, verify, verification, claim, reward, prize, 8171, cnic, blocked, update. Not applied to official domains, no letter swaps, counted once. For an IP address only the path is checked |
| 30 | Raw IP address as host |
| 20 | "@" in the URL |
| 20 | URL shortener (bit.ly, tinyurl.com, t.co, goo.gl, is.gd and others) |
| 20 | Suspicious ending: .xyz .top .click .tk .ml .ga .cf .gq .work .support |
| 15 | Explicit `http://` (an address typed without a scheme is not penalized) |
| 15 | More than 3 subdomain parts |
| 15 | Punycode (`xn--`) host |
| 60 | Host is in the local known-bad list (seed list, feed hosts and hosts learned from Safe Browsing) |

**Learned model.** A small logistic model scores the address structure from 19 features computed offline (official status, brand imitation, lure words, IP, "@", shortener, ending, scheme, subdomain count, punycode, digit ratio, hyphens, host length, path depth, query). It uses only the Python standard library. The training data is a synthetic seed set of official-style and scam-style URLs on fictional or example domains. The bundled weights in `backend/core/url_model.py` are used when no weights file exists. A weights file, `url_model_weights.json`, can be written to the user data folder (see "Where data lives"). It holds only numbers and feature names, never URLs. A missing, damaged or wrong-version file is ignored and the bundled weights are used. `ScanService.retrain_url_model(examples)` retrains from the seed set plus confirmed `(url, is_scam)` pairs and saves the new weights. It is available in code and has no button in the window.

**Blend with the rules.** Let R be the rule score and M the model score (0-100). The model only adds points. If M is 70 or more and above R, it adds half the gap, `round(0.5 * (M - R))`. It never lowers R. A lookalike or trap host is raised to at least 30. Verified and unlisted official hosts are untouched. The added points appear as the reason "The address structure resembles known scam links." with their own point tag.

### Message

| Points | Rule |
|---|---|
| 30 | Asks you to share an OTP or PIN (a genuine "do not share it" notice does not fire) |
| 25 | Prize or money bait |
| 15 | Pressure to act quickly (two urgency words, or an action phrase such as "abhi click karein") |
| 15 | Pretends to be a bank or authority |
| 15 | Contains a link |
| +10 each, up to +30 | Each linked URL that scores 30 or more on its own (at most 10 links are checked locally) |

The prize word list no longer contains "rs.", "rupees" and "rupay". They matched ordinary bank messages such as "Rs. 500 debited". A real prize scam that uses only those words and no other prize word loses that signal.

### Call script

| Points | Rule |
|---|---|
| 40 | Asks you to read out an OTP or code |
| 30 | Threatens to block an account, SIM or CNIC |
| 25 | Claims to be an authority or bank (NADRA, FBR, FIA, PTA and similar) |
| 20 | Demands a payment or fee |
| 20 | Asks you to install a remote-access app (AnyDesk, TeamViewer) |

### QR code

PNG or JPEG, decoded in memory. A link payload is scored with the URL rules, and a text payload with the Message rules. If an image has several QR codes, the riskiest is reported. Transparent-background QR images are placed on white before decoding. A link that the URL tool rejects, such as `https://localhost/login`, is scored with the Message rules as text. Other image formats (for example GIF) are rejected.

### Screenshot

PNG or JPEG, up to 5 MB, checked by content and not by file name. The image is processed in memory only.

| Points | Rule |
|---|---|
| 40 | The EXIF Software tag, the PNG "Software" text field or the XMP CreatorTool names Photoshop, GIMP, Canva, Snapseed, Lightroom or Pixlr. Counted once even if several fields name a tool |
| 20 | Error level analysis (ELA) is high: mean difference >= 8 or maximum >= 150 (`ELA_HIGH_MEAN`, `ELA_HIGH_MAX`) |
| 10 | ELA is moderate: mean difference >= 4 (`ELA_MODERATE_MEAN`) and not high |
| 5 | No EXIF metadata at all. This still applies to a GIMP or Photoshop PNG export that has text or XMP metadata but no EXIF |

ELA re-saves the image as JPEG at quality 90 and measures the difference. Transparent areas are placed on white first. The thresholds are uncalibrated: calibrate on real screenshots before final demo. Reasons always say "inconclusive", never that an image was edited.

## The window

- **Header.** Title "Authentix", subtitle "Verify Before You Trust", a "Load Demo Sample" menu and the status pill. The menu lists samples for the active tool (URL, message and call text; QR and screenshot images). Choosing one fills the input and does not start a scan. The pill shows "Online Check: ON" only when online mode is on and acknowledged, otherwise "Offline Fallback". Clicking it toggles online mode.
- **Navigation rail.** Five tools: URL, Message, Call script, QR code, Screenshot, with drawn icons and an accent bar on the active row.
- **Tool cards.** Text tools have a field label, a live character counter against the limit (URL 2048, message 5000, call script 5000), an "Analyze Risk" button (also Ctrl+Enter) and "Clear". Image tools use a drop zone: drop a file, Browse, or paste with Ctrl+V. The zone shows a thumbnail and a chip with file name, size and dimensions. A pasted image is kept in memory and never written to disk.
- **Result card.** A colour strip and level word, "Risk score: N/100", an animated risk bar with ticks at 30 and 70 and a SAFE, SUSPICIOUS or DANGEROUS badge, a mode chip (URL, QR and message results in the running app; hidden when a report has no mode), one row per reason with its point tag such as "+40 pts", the online check statuses, and a "Copy Summary" button. The summary holds level, score, mode, reasons and check statuses, never the scanned input. Errors are shown inline in the card with a Dismiss button.
- **History.** The last 50 scans, newest first, with level badges and local time (`YYYY-MM-DD HH:MM`; the stored UTC value is the tooltip on the Time column). Double-click a row to open a read-only detail view. Clear history empties it. Each stored input is truncated to 100 characters.
- **Menus.** File > Export report saves `.json` or `.txt` with the tool, score, level, reasons, mode, point impacts and online check statuses, never the scanned input. View: Light, Dark or System (follows the OS and is saved between runs). Tools: Check for updates, Review suggested phrases, Online web check. Ctrl+Q quits. On quit, the app waits up to 15 seconds for a running scan or update.
- **Splash screen.** A short animated start screen of at least 4 seconds while the app loads. A mouse click or any key skips it.
- The status bar shows "Scores are risk estimates, not proof."

## Updater (Tools > Check for updates)

The updater only downloads. It sends none of your scans, files or history, and no scan data appears in any updater request. This is separate from the online URL check above, which may send a web address to Google.

- Runs only when you click it. It never runs at startup.
- The first click shows a one-time notice listing the sources contacted. Pressing OK stores that acknowledgement.

Sources currently configured (`backend/updater/sources.py`):

- OpenPhish public feed, `https://openphish.com/feed.txt`, which redirects to `raw.githubusercontent.com`. Thanks to OpenPhish. Their feed is intended for non-commercial use.

Safety rules:

- HTTPS only, with default certificate verification that is never disabled.
- Redirect targets must be HTTPS and on an allowlist (`openphish.com`, `raw.githubusercontent.com`). The check runs at every hop.
- 10 second timeout, 5 MB size limit counted from the bytes actually received.
- Skipped feed hosts: IP addresses, official brand domains, shared hosts (google.com and its subdomains, forms.gle, URL shorteners, IPFS gateways), and hosts that appear with 5 or more distinct paths in the same feed.
- Feed hosts are stored as exact full hostnames, expire after 30 days, and the store holds at most 20,000.

Current limits you should know:

- The phrase suggestion and review feature (Tools menu) works, but no advisory source is configured. PTA, FIA and SBP pages were checked and did not qualify (certificate failure, HTTP 403, or no advisory text). A live update therefore adds new hosts only and suggests no phrases.
- Approved custom phrases are matched as literal substrings only.

## Where data lives

- `~/.local/share/authentix/authentix.db`: history, known-bad hosts (including hosts learned from Safe Browsing), approved phrases, update log.
- `~/.local/share/authentix/url_model_weights.json`: URL model weights, only if they were saved. Numbers and feature names only.
- `~/.local/share/authentix/authentix.log`: exception type names and stack frames only, never scanned text, addresses or file contents.
- QSettings (organization and application "Authentix"): theme choice, `online/enabled`, `online/notice_acknowledged` and the update notice acknowledgement.
- API keys are not stored anywhere by Authentix. They come from your environment.

If the data folder cannot be created, the app still opens. Scanning is unavailable, the status bar shows "The local database could not be opened. Scanning is unavailable.", and file logging is off.

## Demo inputs

Offline scores (no keys, no verifier), measured with `ScanService` and checked automatically by `frontend/tests/test_demo_inputs.py`.

| Demo | Tool | Input | Score | Level |
|---|---|---|---|---|
| 1 | URL | `http://jazzcash-verify.xyz/login` | 97 | Dangerous |
| 2 | Message | `Mubarak ho! Aap ne BISP 8171 se Rs 25000 inam jeeta hai. Abhi click karein http://bisp-8171-inam.xyz aur apna CNIC OTP batain. NADRA verification zaroori hai.` | 100 | Dangerous |
| 3 | Call script | `Hello, I am calling from NADRA. Your CNIC will be blocked today. Tell me the OTP sent to your phone and install AnyDesk.` | 100 | Dangerous |
| 4 | QR | QR code for `http://jazzcash-verify.tk/x` (`qr_bad_url.png`) | 97 | Dangerous |
| 4b | QR | QR code for `http://bit.ly/jazzcash-verify` (`qr_shortened_url.png`) | 75 | Dangerous |
| 5 | Screenshot | JPEG tagged "Adobe Photoshop 25.0" (`screenshot_edited.jpg`) | 60 | Suspicious |

Safe contrast samples:

| Tool | Input | Score | Level |
|---|---|---|---|
| URL | `https://www.jazzcash.com.pk` | 0 | Safe |
| Message | `Your OTP is 4821, do not share it` | 0 | Safe |
| Call script | `Hello, this is a reminder that your appointment is tomorrow at 10 am. Thank you.` | 0 | Safe |
| QR | QR code for `https://www.jazzcash.com.pk` (`qr_safe.png`) | 0 | Safe |
| Screenshot | Plain grey PNG, no metadata (`screenshot_plain.png`) | 5 | Safe |

More URL examples:

| URL | Score | Level | Why |
|---|---|---|---|
| `https://www.jazzcash.com.pk/` | 0 | Safe | verified host |
| `https://iris.fbr.gov.pk/` | 0 | Safe | verified host |
| `https://app.secure.jazzcash.com.pk/` | 0 | Safe | official domain, subdomain not listed |
| `http://jazzcash-verify.xyz/login` | 97 | Dangerous | imitation 40, .xyz 20, http 15, lure 20, model +2 |
| `https://j4zzcash.com.pk/claim` | 70 | Dangerous | imitation 40 (4 for a), lure 20, model +10 |
| `https://bisp.gov.pk.reward-claim.top/8171` | 90 | Dangerous | trap 40, .top 20, lure 20, model +10 |

Notes:

- The bit.ly QR scores 75 Dangerous: the rules give it 55 (shortener plus the lure word), and the learned model recognises the brand name in the path, which raises the blended score. The edited screenshot (demo 5) is the Suspicious demo.
- Under the current rules a screenshot can never reach Dangerous, because the maximum is 40 + 20 = 60.
- With online mode active, a URL result can score higher than shown here. Safe Browsing adds 75, for example.
- Regenerate the QR and screenshot files into `assets/pictures/` with `python frontend/tools/make_demo_samples.py`. This needs the `qrcode` dev dependency.

## Tests

```fish
env QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest --cov=frontend --cov=backend --cov-report=term-missing
```

Measured on Python 3.14: 2458 passed, 25 skipped (the skips are architecture checks that do not apply to GUI modules). Coverage has not been re-measured since the restructure. `pytest.ini` collects `backend/tests` and `frontend/tests` (Qt tests are in `frontend/tests`).

Tests never use the real network. Property tests use `hypothesis`.

Developer tools (run from the project root):

```fish
python frontend/tools/make_demo_samples.py             # writes assets/pictures/*.png, *.jpg
env QT_QPA_PLATFORM=offscreen python frontend/tools/grab_window.py /tmp/shots   # light and dark screenshots
```

`grab_window.py` uses an in-memory database, a temporary weights file and temporary settings, and makes no network call. The output folder defaults to `/tmp/authentix-shots`.

## Limitations

- Scores are heuristic estimates, not proof. Expect false positives and false negatives.
- The learned model is trained on a small synthetic seed set. Treat it as a weak signal. It can only add points.
- The web search check is a weak signal: a real but little-known site may not appear in the top 10 results. The Custom Search API is closed to new customers.
- The DNS/TLS check connects directly to the suspect host, so that host can see your IP address.
- Online message scans check up to 3 links one after another. The worst case is about 24 seconds (3 x 8 s), in the background. The window stays usable.
- ELA is weak on already-compressed images and its thresholds are uncalibrated: calibrate on real screenshots before final demo.
- A legitimate message that contains an official link scores 30 (authority wording 15 plus link 15), which is the Suspicious boundary.
- The feed lists only reported sites and is global, not Pakistan-specific. A domain that is missing from it is not proof of safety.
- Keyword lists are hand-written and can miss new scams.
- There is no real-time protection. Authentix only checks what you give it.
- QR decoding needs the system zbar library.
- Tested on Linux with Qt offscreen tests plus a manual launch on one machine.
- Open visual issues: the splash glow ellipse has a hard horizontal edge, the empty result panel text is top-left aligned while the history empty text is centred, the scrollbar of the reasons list is heavy in dark mode, and at 900x600 with online check rows only about one reason row is visible before scrolling.

## Project layout

```
frontend/                Qt only
  main.py                entry point
  application.py         application startup
  main_window.py themes.py splash.py workers.py demo_samples.py
  widgets/               header_bar, nav_rail, glyphs, tool_card, drop_zone,
                         risk_bar, result_panel, history_table,
                         scan_detail_dialog, phrase_review_dialog,
                         model_metrics_dialog, trust_marks_dialog
  tools/
    make_demo_samples.py writes the QR and screenshot samples
    grab_window.py       light and dark window screenshots
  tests/                 Qt tests and tests that use the developer tools
backend/                 no Qt
  core/                  analyzers (no network)
    url.py               URL rules and the model blend
    url_model.py         features, logistic model, seed data, weights file
    hybrid_engine.py ml_features.py
    hostname.py          hostname validation
    patterns.py          keyword lists and the official registry
    message.py call_script.py qr.py screenshot.py report.py base.py
  storage/               SQLite threat database, trust marks
  data/                  top domains list, user trust marks
  models/                trained URL model and its metrics
  services/
    scan_service.py      composes analyzers, database and online step
    web_verifier.py      optional online checks and the HTTPS transport
    gsb_client.py        Safe Browsing client
    report_export.py     JSON and TXT export
  updater/               sources, fetcher, filters, parsers, UpdateService
  scripts/
    train_url_model.py   URL model trainer
  tests/                 unit and property tests
  exceptions.py
  logging_setup.py
  env_loader.py
assets/
  pictures/              generated QR and screenshot samples
  logos/
  icons/                 authentix.svg, authentix.png (app and desktop icon)
install.sh               installer: .venv, packages, .env, menu and desktop icon
README.md requirements.txt requirements-dev.txt pytest.ini .env.example .gitignore
```

Import rules, checked by `backend/tests/test_architecture.py`:

- Only `frontend/` imports Qt. `backend/core`, `backend/storage`, `backend/services` and `backend/updater` never do.
- Only `backend/updater/fetcher.py` and `backend/services/web_verifier.py` import network modules (`socket`, `ssl`, `urllib`, `http`).
- There are no bare `except:` clauses under `frontend/` or `backend/`.

## License

MIT License. See [LICENSE](LICENSE).
