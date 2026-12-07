# rxctools

**Xcode's iPhone tools, without Xcode.**

rxctools is a Rust implementation of what Xcode's command-line tools do with physical iPhones and
the apps that go on them: list devices, install, launch and kill apps, take screenshots, run XCTest,
mount developer disk images, turn on Developer Mode, sign apps. It runs on macOS and Linux with no
Xcode and no root, and talks to the phone over usbmuxd (or a relay that speaks its protocol) and the
iOS 17+ tunnel.

Its one binary, `rxc`, works like `xcrun`: the name of the Xcode tool comes first, then that tool's
own commands, options and JSON output. A script written for Xcode moves over by swapping `xcrun`
for `rxc`:

```bash
xcrun devicectl device process launch --device <udid> com.apple.Preferences   # macOS with Xcode
rxc devicectl device process launch --device <udid> com.apple.Preferences     # macOS or Linux
```

## Tools

| Xcode tool | rxctools | Covers |
|---|---|---|
| `xcrun devicectl` | `rxc devicectl` | `list devices`; `device info details`, `apps`, `processes`, `ddiServices`; `device install app`, `device uninstall app`; `device process launch`, `terminate`; `device capture screenshot`; `device reboot`; `device simulate location coordinate`, `clear`; `device pasteboard copy`; `device orientation set`; `device settings appearance --mode`; `device profile list --type configuration`; `manage ddis update` |
| `xcodebuild` | `rxc xcodebuild` | `test-without-building` for iOS 17+ |
| `devmodectl` | `rxc devmodectl` | `single` |
| none, Xcode keeps its tunnels to itself | `rxc tunnel` | `run`, `list` |
| `codesign` and Xcode's signing step | `rxc sign` | `app`: re-signs an .app or .ipa with a .p12 and a provisioning profile |
| macOS `log collect --device` | `rxc log` | `collect`: the device's unified log as a `.logarchive` |
| none | `rxc lockdown` | `get`, `set`: the device's lockdown values, such as `ProductVersion` or `Language` |
| none | `rxc remotepairing` | `info`: what remotepairingdeviced, the service Xcode pairs through, says about the device |

## Getting started

```bash
cargo build --release
export PATH=$PWD/target/release:$PATH
rxc devicectl list devices
rxc devicectl device info ddiServices         # mounts the developer disk image when it is missing
rxc tunnel run &                              # iOS 17+: processes, launches, screenshots and tests go through it
rxc devicectl device process launch com.apple.Preferences
```

Each `v*` tag publishes ready-built `rxc` on the repository's Releases page: `rxc-x86_64-unknown-linux-musl.tar.gz`
(static, any Linux distribution), `rxc-aarch64-apple-darwin.tar.gz` and `rxc-x86_64-apple-darwin.tar.gz`,
with their SHA-256 in `SHA256SUMS`.

## Supported platforms

- **macOS**: nothing else to install. rxc uses the system's usbmuxd, which pairs a phone once you
  tap Trust on it.
- **Linux**: a phone on USB needs the usbmuxd daemon (`apt install usbmuxd` on Debian and Ubuntu),
  which pairs it the same way.
- **A phone attached to another machine**: point `USBMUXD_SOCKET_ADDRESS` at a usbmux relay
  (`host:port`); nothing else is needed on either OS. The relay sends the phone's pairing keys
  unencrypted, so reach it only over a trusted network or an SSH tunnel.
- **iPhones**: iOS 17 and later; the commands that go through the tunnel need iOS 17.4. Tested on
  iOS 18 and 27.

## Commands

| Command | Notes |
|---|---|
| `rxc devicectl list devices`, `device info details` | details add `developerModeStatus` and `ddiServicesAvailable` |
| `rxc devicectl device info apps [--include-default-apps] [--include-all-apps] [--bundle-id <id>]` | third-party apps unless asked for Apple's |
| `rxc devicectl device install app <.app or .ipa>`, `device uninstall app <bundle-id>` | |
| `rxc devicectl device info ddiServices [--no-auto-mount-ddis]` | mounts the iOS 17+ personalized developer disk image, signed for the device by Apple's TSS. With Developer Mode off it shows the toggle in Settings, as Xcode does |
| `rxc devicectl manage ddis update --source-dir <dir>` | copies that image from `<dir>`, such as Xcode's `/Library/Developer/DeveloperDiskImages/iOS_DDI`, into `~/.cache/rxc/ddis`. rxc comes with no image of its own |
| `rxc devicectl device reboot` | full reboot through lockdown, no tunnel needed |
| `rxc devicectl device info processes`, `device process launch [--terminate-existing] [--environment-variables <json>] [--payload-url <url>] <bundle-id> [<arguments> ...]`, `device process terminate --pid <pid> [--kill]`, `device capture screenshot --destination <png>`, `device simulate location coordinate --latitude <degrees> --longitude <degrees>`, `device simulate location clear`, `device pasteboard copy < text` (up to 16 KB; no text empties the pasteboard), `device orientation set <orientation>`, `device settings appearance --mode <mode>` (light or dark) | need `rxc tunnel run` |
| `rxc xcodebuild test-without-building -xctestrun <file> -destination id=<udid>` | needs `rxc tunnel run`; the runner's output goes to stdout |
| `rxc devmodectl single <udid>` | turns Developer Mode on, waits for the restart and confirms it |
| `rxc tunnel run`, `rxc tunnel list` | holds the iOS 17+ tunnel open in user space, without root, and tells the commands above where to find it on `--tunnel` (default `127.0.0.1:50550`); while it is up, the commands that need no tunnel go through it too for a device named by its UDID, which takes them a fraction of the time |
| `rxc sign app <.app or .ipa> --p12 <file> --profile <mobileprovision> [--p12-password <password>] [--output <path>] [--bundle-id <id>] [--install]` | signs the way Xcode does for iOS, nested bundles and dylibs included, with entitlements from the profile; app extensions get the profile too, and FairPlay-encrypted (App Store) builds are refused; an `.app` comes out as an `.ipa` when `--output` ends in `.ipa`; no keychain needed |
| `rxc devicectl device profile list --type configuration` | needs `rxc tunnel run`; every configuration profile, MDM's included, with its content as JSON (`content`), passwords left out |
| `rxc profile list`, `rxc profile remove <identifier>`, `rxc profile cloud-configuration` | configuration profiles installed outside device management (plus its own enrollment profile, with `PayloadRemovalDisallowed`), removing one of them, and the cloud configuration with `IsSupervised` |
| `rxc log collect --output <path.logarchive> [--last <n>m\|h\|d]` | no tunnel needed; `log show` reads the result |
| `rxc lockdown get [--domain <domain>] [<key>]`, `rxc lockdown set [--domain <domain>] <key> <string value>` | e.g. `get PasswordProtected`, `get --domain com.apple.fmip IsAssociated`, `set --domain com.apple.international Language en` |
| `rxc remotepairing info` | no tunnel and no RemotePairing pairing, only the lockdown pair record; each step waits at most 10 s for an answer |

Common options are devicectl's: `--device`/`-d` (the first device when left out), `-v`, `-q`, and
`--json-output`/`-j <path or ->`, which writes the document devicectl would, with results shaped
like devicectl's. Human-readable output goes to stdout, or to stderr when the JSON does.

Not implemented yet: devicectl's other commands (file copy, provisioning profiles, other settings, other pasteboard and orientation commands, openURL,
screen recording, sysdiagnose, location routes and scenarios), devmodectl's `info`, `list` and
`streaming`, syslog, crash reports, pairing, and anything below iOS 17 that needs the developer
disk image or the tunnel.

## Speed

An iPhone 15 with iOS 18.7, reached over a network relay:

| | |
|---|---|
| launch an app, first time (tunnel start + launch) | 1.3 s |
| launch an app, tunnel already up | 1.0 s |
