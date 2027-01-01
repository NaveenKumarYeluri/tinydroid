# Privacy

Tinydroid has no account and no ads. Apps and their data are in the folder `storage` on your computer.

## Apps

Apps that you install use the network as they would on a phone. What they send is up to them. On Linux they have no network by default; start Tinydroid with `--net` or turn on "Network for apps" in Settings. On Windows you can switch the network off for everything, and for each app separately with a long-press on the home screen or from Settings. A blocked app is told that the device is offline, and its connections and name lookups are refused.

Tinydroid itself sends nothing: there is no statistics service, no crash reporting and no update check. Everything it keeps stays in the `storage` folder on your computer. Refused network attempts (name lookups and connections while an app is offline or blocked) are kept in a small local file `data/system/netlog` and shown in `--privacy-report`; they are never sent anywhere.
