# Codex

See active Codex chats and their turn durations from a Mac running the Room Remote Codex bridge.

## Features

- The Codex Chats widget shows the number of active chats and up to three titles, depending on widget size.
- View More opens the active chat list. A compatible Codex App Server connection also shows when a chat needs input or approval.

## Setup

Run Pair Codex.command on the Mac running Codex, then scan the pairing QR code or paste its setup code in Plugins → Codex. Add Codex Chats from the Widget Library.

Paired Mac over private HTTPS.

## Source

Standalone provider release 1.1.0. The signed registry supplies the exact source and digest.

The bridge directory contains the Mac companion used during Codex pairing.

[View this plugin in the catalog](https://plugins.roomremote.com/plugin/codex/)

### Pair the Mac companion

Download the repository as a ZIP or clone it. On the Mac running Codex, open Terminal in this directory and run:

```sh
python3 bridge/bridge.py --pair --background
```

Copy or scan the setup code shown by the bridge in **Room Remote → Plugins → Codex**. Keep the bridge running while you want Codex chat activity on your dashboard. Run `python3 bridge/bridge.py --stop` to stop it.
