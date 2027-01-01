<p align="center">
  <img src="assets/banner.svg" alt="Tinydroid: an entire Android emulator in 50 MB of RAM" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-free%20for%20personal%20use-2747FF" alt="License: free for personal use"></a>
  <img src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20browser-2747FF" alt="Runs on Windows, Linux and in the browser">
  <img src="https://img.shields.io/badge/Android-11%20(API%2030)-2747FF" alt="Android 11, API 30">
</p>

> [!WARNING]
> Tinydroid is not affiliated with any token, coin or crypto community. If anyone uses the name Tinydroid for one, it is not us. That includes the token on Solana.

**The same app on the same Android™ 11: 2,962 MB of RAM in Android Studio's emulator, 6 MB in Tinydroid.**

Tinydroid runs Android apps without running a phone. There is no emulated computer, no kernel to boot and nothing to switch on in the BIOS. Start it, drag an APK into the window, and use the app.

So it is not an emulator. It is a compatibility layer, like [Wine](https://www.winehq.org), but for Android apps.

| [Markor](https://f-droid.org/packages/net.gsantner.markor/) open on Android 11 | Android Studio's emulator | Tinydroid |
|---|---|---|
| Memory | 2,962 MB | 6 MB |
| On the disk | 3.2 GB | 120 MB |
| Virtualization | needed to be fast | not needed |

An app that somebody is using takes more than one that waits: 25 MB on average over 84 open-source apps, Android included. [How this was measured](docs/usage.md#measurements)

It is experimental. Most of the open-source apps we tried work, some do not: see [what works](#what-works).

**Tinydroid must not be used for botting, mass account creation, cheating or any other kind of abuse.** That is why it runs [one device per computer](#one-device-per-computer), and no setting changes that.

## About this fork

This is a noncommercial fork of [Tinydroid](https://github.com/zhinea/tinydroid), the Android compatibility layer by The Tinydroid Authors. It is for personal and other noncommercial use only, and it builds on their work: the original project, its author and its full history are kept here.

- **No statistics and no telemetry.** The consent question, the counters, the daily message and the release key are gone; nothing is sent anywhere.
- **Hardened local surfaces.** `--serve` and `adb` listen on loopback only. The page server takes connections without blocking, checks Host and Origin, validates frames, limits headers, frames and buffers, answers with the headers of safety, and tames the names of files that are dropped on it. A malformed command-line value is a message instead of a crash, and a path of the guest cannot leave the shared folder by a backslash or a colon on Windows. Archive, asset and RenderScript allocations are capped, and backup restore rejects traversal, links, bad checksums and truncated files.
- **Network control and local privacy.** Long-press an app on the home screen to block its network on its own, or manage blocked apps and the global network switch in Settings. A blocked app sees the device as offline. Refused name lookups and connections are noted in a small local log shown by `--privacy-report` or `--privacy-report-json`; nothing is ever sent anywhere.
- **Backups and command line tools.** `--backup`/`--restore` save the whole data folder as a compressed zip; `--export-app`/`--import-app` save or restore one app with its APK, metadata and data. Other options include `--version`, `--list-apps`, `--screenshot FILE`, `--install-app`, `--remove-app` and `--open-app`.
- **Home screen and languages.** Search apps, mark favourites, rename apps, clear their data or block their network from the home screen. Interface files cover Hindi, Bengali, Marathi, Telugu, Tamil, Gujarati, Kannada, Malayalam, Punjabi, Odia, Assamese and Urdu, with English fallback for untranslated texts.
- **The original credit is kept.** See [Attribution](#attribution), [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Get it

Tinydroid is free for personal and other noncommercial use. Download from [Releases](https://github.com/NaveenKumarYeluri/tinydroid/releases).

### Which file to download

| File | Use it for |
|---|---|
| `tinydroid-v<version>.zip` | **Windows first install:** extract the whole ZIP to a folder, then run the `.exe` inside it. Keep the `image` folder beside the program. |
| `tinydroid-v<version>.exe` | **Windows update only:** copy it into an existing extracted Tinydroid folder that already has `image` beside the program. It is not a standalone program; on its own it reports that the `image` folder is missing. |
| `tinydroid-v<version>-check.zip` | Only needed by `Check.cmd` for the Windows self-check. It is not the main program. |
| `tinydroid-v<version>-linux-x86_64.tar.xz` | **Linux x86-64:** extract it, run `./tinydroid --serve 8080` (add `--net` to let apps use the network), and open http://localhost:8080. |
| `openjdk-classes-src.tar.gz` | Source code for the OpenJDK classes in the system image. Not needed to run Tinydroid. |
| `SHA256SUMS`, `LICENSE.txt`, `NOTICE.txt` | Checksums and licence files. |

On Windows the program is not signed, so Windows may warn that the publisher is unknown, and Windows Defender may flag the download. [Why, and how to check](docs/usage.md#a-virus-warning).

**Browser**: the same runtime as WebAssembly, slower, without a JIT. See [building.md](docs/building.md).

## For app developers

    adb connect localhost:5555
    adb install app-debug.apk
    adb logcat

Android Studio, Gradle, Flutter and React Native find the device like any other. On Linux, start it with `--adb` for that. `logcat`, `am instrument`, `run-as`, `forward` and `reverse` work, and your app reaches the computer as `10.0.2.2`, as in the official emulator. Only a debugger (JDWP) is missing so far. [More about adb](docs/usage.md#developing-with-adb)

## How it fits into 50 MB

Emulators run a whole phone: a kernel, its drivers, some hundred processes. Tinydroid leaves the phone away and keeps what apps see of it.

- **One process.** The framework of AOSP 11 runs on an own virtual machine for DEX code with a JIT, next to the app.
- **ARM64 libraries** are translated to x86-64 while they run. There is no guest kernel: their system calls are answered by Tinydroid.
- **System services**, windows, text, OpenGL ES and video decoders are written anew in Rust and Java, and take memory only when an app uses them.
- **Memory that nobody touches** is packed after a moment and unpacked when it is needed again.

The details are in [an architecture document](docs/architecture.md).

## One device per computer

Tinydroid is made for trying and developing apps, so it cannot be used to run a farm of phones. This is part of the source code, not a setting:

- A computer runs one Tinydroid. Starting it again shows the window that is already open.
- `adb` and scripts can tap, type and read the views only in apps that you are developing (debuggable ones).
- It has no replacement for Google's services, no root, and says honestly that it is Tinydroid. Apps that insist on a certified phone will not run.

## What works

Apps made with Android's own views, Jetpack Compose, Flutter, React Native, web pages inside, or C and C++. OpenGL ES 3, video in H.264 and H.265, sound, files, the clipboard, split APKs, and the network.

368 free apps from F-Droid were tried with it: 169 do what they are for, 179 start but mostly want an account, a server or a second device before they show more, and 20 do not work. [The list](docs/apps.md)

Not there: camera, Bluetooth, Google Play and everything that needs it, 32-bit libraries. Heavy 3D games stutter without a graphics card. Web pages inside apps need Chrome or Chromium on the computer. [All limitations](docs/usage.md#limitations)

## Contributing

An app that does not work is the most useful report there is: its name, where to get it, and the log. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and send a change. Tinydroid speaks English, Indonesian and the major Indian languages (Hindi, Bengali, Marathi, Telugu, Tamil, Gujarati, Kannada, Malayalam, Punjabi, Odia, Assamese and Urdu); [another language is one text file](CONTRIBUTING.md#translating). [Documentation](docs/)

## License

Tinydroid is free for personal and other noncommercial use, under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use is not part of this project.

Android's system files and some libraries belong to others and have their own licenses, listed in [NOTICE](NOTICE).

Android is a trademark of Google LLC. Tinydroid is an independent project and has no connection with Google.

## Attribution

Tinydroid was created and is maintained by The Tinydroid Authors at [github.com/zhinea/tinydroid](https://github.com/zhinea/tinydroid). Everything that was here at the start — design, implementation and documentation — is their work, and they deserve the credit for it. The required notices in [LICENSE](LICENSE) and [NOTICE](NOTICE) are kept as they are, the upstream repository is kept as the remote `upstream`, and the original commit history is preserved. This fork only removes the built-in statistics and hardens the local server; its changes are told in the commits.
