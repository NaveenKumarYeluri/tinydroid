TINYDROID FOR WINDOWS

Requires 64-bit Windows 10 (1803) or newer.

Getting started
1. Unpack the whole ZIP into one folder. Do not run it from inside the ZIP.
2. Start tinydroid.exe. If Windows shows "Windows protected your PC", choose
   "More info", then "Run anyway": the program is not signed.
3. Drag an app into the window: .apk, .xapk, .apks, .apkm, or a .zip with
   APKs. Native libraries in it have to be for arm64-v8a.
F-Droid (https://f-droid.org) is a store for open-source apps that works here.
Google Play is not included.

Home screen
- Type in the field above the apps to search by name or package.
- Long-press an app to rename it, add it to favourites, clear its data,
  block its network, or uninstall it.
- Settings has a Network switch for all apps and a list of blocked apps.
- Refused network attempts are kept locally and shown by --privacy-report.

Updating
Put the new tinydroid.exe into this folder and start it. Apps and their data
are kept. The old program can be deleted then. The ZIP is the complete package;
the standalone EXE only updates a folder that already has image beside it.

Controls
  Mouse, wheel         finger, scrolling
  Right button, Esc    Back (Esc leaves full screen first)
  F11, Alt+Enter       full screen
  Ctrl+R               turn the device
  F10                  show the frame rate
  Ctrl+V               paste
Games get the arrow keys, WASD, Space and Enter.

For developers
  adb connect localhost:5555
Only this computer can connect. "tinydroid.exe --no-adb" turns it off, and
"tinydroid.exe --console" opens a shell without adb. A computer runs one
Tinydroid at a time.

Files and backups
Everything is in the folder "storage" next to the program, or in
%LOCALAPPDATA%\Tinydroid if this folder cannot be written to. To uninstall,
delete the folder. Close Tinydroid before backups:
  tinydroid.exe --backup backup.zip
  tinydroid.exe --restore backup.zip
  tinydroid.exe --export-app PACKAGE app.zip
  tinydroid.exe --import-app app.zip
  tinydroid.exe --privacy-report
  tinydroid.exe --help

If something goes wrong
- The log is storage\tinydroid.log. It can contain names of apps and addresses
  of web pages.
- Check.cmd tries all parts on this computer in about two minutes and writes
  storage\check.txt. That file contains no personal data. It needs the file
  tinydroid-v...-check.zip from the download page, unpacked into this folder.
- If a game has a wrong picture, let the processor draw OpenGL (in Settings).
- If an app stops by itself, try "tinydroid.exe --no-jit" or
  "tinydroid.exe --no-pack".

All options: tinydroid.exe --help
More: https://github.com/NaveenKumarYeluri/tinydroid
Free for personal and other noncommercial use under the PolyForm Noncommercial
License 1.0.0. Commercial use is not part of this project.
Licences: LICENSE.txt, NOTICE.txt and image\NOTICE.txt

Android is a trademark of Google LLC. Tinydroid is an independent project and
has no connection with Google.
