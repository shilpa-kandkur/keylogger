# CYBERGUARD — Keystroke Security Proof of Concept

A Windows 10/11 desktop PoC demonstrating consent-based, privacy-preserving keyboard activity monitoring and defensive threat-alert workflows.

## Included
- Dark PySide6 dashboard with a risk trend graph and live status cards.
- Explicit permission dialog before global aggregate keyboard monitoring.
- System-wide category counts (letters, numbers, whitespace, special keys) grouped by foreground application.
- Live QWERTY keyboard visualizer: pressed keycaps briefly highlight while the user types, then return to idle. The live key label is transient UI state only and is never written to the database, reports, or exports.
- **No typed characters are read, displayed, stored, or transmitted.** The listener classifies virtual-key codes only and never accesses the typed-character property.
- Visible system-tray operation: closing the window keeps monitoring running in the tray; the tray menu provides pause/start and Exit.
- Consent is remembered until revoked, so monitoring resumes (with a tray notice) after you close/reopen the app. Optional, off-by-default 'Start with Windows' in Settings.
- Per-application risk scores, risk-over-time graph and category/application charts in Security Reports.
- Read-only heuristic process scan for configured name/path indicators and observable outbound connections.
- Three-level visual/audio alerts, acknowledgement, offline AI-style guidance, SQLite history and CSV export.
- Clearly labelled low/medium/critical simulation buttons for a safe classroom demonstration.

## Run on Windows 10/11
1. Extract the ZIP.
2. Open `CYBERGUARD_Desktop`.
3. Double-click `run_windows.bat`.
4. Review the permission dialog and grant consent to start aggregate monitoring.

Or run in Command Prompt:
```bat
py -m pip install -r requirements.txt
py main.py
```

## Demonstration flow
1. Start the application and grant consent.
2. Switch between applications and type ordinary test text. CYBERGUARD updates only category counts and the foreground application name.
3. Open Keystroke Monitor and type in another application to see the corresponding keycaps briefly highlight. Only the visual keycap feedback is shown; no typed text or key history is saved.
4. Open Threat Detection and run the labelled low, medium and critical demonstrations to show the one-beep, three-beep and repeating-alarm behaviours.
5. Open AI Assistant for next-step guidance and Security Reports to view/export the event history.
6. Close the window to minimize to the tray. Use the tray menu to pause monitoring or Exit completely.

## Important limitations
- This is a PoC, not a certified endpoint protection product.
- Process-name and network-connection heuristics can produce false positives and false negatives. They cannot prove that another program captured or exfiltrated keystrokes.
- A critical exfiltration alert in this PoC is a labelled simulation, not a claim that real data theft was observed.
- Windows does not expose a universally reliable way to identify every password/credential field in every app. This project avoids the issue by never reading key text in the first place; only aggregate key-category counts are kept.
- Consent is stored locally and can be revoked in Settings (which also removes start-with-Windows). Start-with-Windows is opt-in and the tray icon is always visible; there is no hidden persistence.
- Websites are not identified: that would require reading window titles, which can expose private content. Browsers appear as the application (e.g. Google Chrome).
- Real detection is heuristic (process names, unusual locations, network connections). The 'being stolen' level is only reachable via the labelled demo.
- The monitor is intended for the device owner's own computer with informed consent.

## Data storage
`cyberguard.db` is created beside `main.py`. It stores event history and aggregate per-application category totals, never typed content. Use Settings to clear local data.
