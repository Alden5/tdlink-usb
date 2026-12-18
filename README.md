# tdlink: access a TruDefender FT/FTi over USB from any OS

`tdlink` connects to a Thermo Scientific TruDefender FT/FTi through its mini-USB
port **without** Thermo's PC software, ActiveSync or Windows Mobile Device
Center. It runs on macOS, Linux and Windows (Python 3.9+ and libusb). It lets you
browse the instrument's file system and copy files to and from it.

It is **read-only by default**. Commands that change the instrument (`put`, `push`,
`mkdir`, `rm`, `mv`, `cp`, `attrib` changes, and `reg set`/`rm`/`rmkey`/`flush`) only run with
`--allow-write`; see [Writing to the instrument](#writing-to-the-instrument) and
[Registry](#registry). It has no program-launch support.

> Software written by LLM tested on macOS (Apple silicon) with a TruDefender FTi (Windows CE 6.0,
> firmware 1.6.0). The Linux and Windows steps below use the same libusb code path but haven't been tried on real hardware yet.

## How it works

The instrument runs Windows CE 6.0. Its mini-USB port is a Windows CE
"USB Sync" function (`045e:00ce`, product string *"Generic Serial (PROTOTYPE…)"*).
It's a serial-style byte pipe used by ActiveSync:

```
USB bulk pipe -> "CLIENT"/"CLIENTSERVER" chat -> PPP -> TCP/IP -> ActiveSync (DCCM, port 5679) -> RAPI (port 990)
```

`tdlink` implements every layer itself with no network configuration or admin rights.

## Install

From the project folder:

```bash
python3 -m pip install .            # installs the `tdlink` command plus pyusb and a bundled libusb
```

Or run it without installing: `python3 -m pip install -r requirements.txt`, then `python3 -m tdlink …`.

### macOS
Nothing else is needed. macOS doesn't bind a driver to this device, so libusb can open it.
(Homebrew's `brew install libusb` also works instead of the bundled copy.)

### Linux
1. Allow your user to open the device:
   `sudo cp extras/99-trudefender.rules /etc/udev/rules.d/ && sudo udevadm control --reload && sudo udevadm trigger`
2. The kernel's `ipaq` driver may claim the device. `tdlink` detaches it automatically.
   To stop it loading at all, add `blacklist ipaq` to `/etc/modprobe.d/blacklist-ipaq.conf`.

### Windows
Windows binds the device to Microsoft's ActiveSync/WMDC driver, which libusb can't use.
Switch it to WinUSB once:
1. Download **Zadig** (https://zadig.akeo.ie), plug in the instrument, and choose
   *Options → List All Devices*.
2. Select **"Generic Serial (PROTOTYPE--Remember to change idVendor)"** (USB ID `045E 00CE`).
3. Choose **WinUSB** as the target driver and click *Replace Driver*.

To undo this and use Thermo's software or WMDC again, open Device Manager, right-click
the device, choose *Uninstall device* (tick "delete the driver"), and replug it.

## Global options

Global options go before the command name, for example `tdlink -v --allow-write put …`.
In the examples, `[…]` marks optional parts.

```bash
tdlink -v info                # show the protocol steps (-vv: every packet)
tdlink --allow-write …        # allow commands that change the instrument
tdlink --direct …             # bypass a running `tdlink serve`
tdlink --password PW …        # device password, if one is set
tdlink --rapi 1 …             # RAPI version: auto (default), 1 or 2
tdlink --timeout 90 …         # seconds to wait for the instrument (default 45)
tdlink --device 1 …           # which instrument, if several are attached (default 0)
```

(Use `python3 -m tdlink` in place of `tdlink` if you didn't install the package.)

## Reading

```bash
tdlink detect                                   # on USB? (makes no connection)
tdlink info [--json]                            # device, storage cards, connection
tdlink --allow-write info                       # first run: uploads the helper so card capacity shows
tdlink ls "/Internal Card" [--json]             # a folder or one file (/ or \ both work)
tdlink tree "/Internal Card" [--depth 3]
tdlink get "/Internal Card/FTIR_APP.CFG" [local-path]
tdlink pull "/Internal Card" backup/InternalCard
tdlink pull /Windows backup/Windows --include-rom   # also try ROM modules
tdlink shell                                    # interactive: ls, cd, pwd, get, pull, tree, info
```

- **Storage in `info`.** Lists the SD Memory slot (`\Internal Card`), the MMC slot (`\Storage Card`) and any
  other mounted volume such as the onboard `\Flash`, says whether a card is inserted, and shows used and total
  space. The older RAPI protocol the TruDefender uses has no disk-space command, so the figures come from tdlink's
  [helper DLL](#the-helper-dll). Until that has been uploaded once with `--allow-write`, `info` shows the cards
  without their capacity.
- **Times.** The instrument stores file times in UTC. `ls` shows them in your computer's local time, and
  `get` and `pull` give copied files the instrument's modification time.
- **Re-running `pull`** skips files that already exist with the same size and time, so it only copies new files.
- **Reconnect delay.** After a connection closes, the instrument waits about 20 s before it accepts a new
  one, so commands run back to back pause there. Start the [background server](#background-server-keep-alive),
  or use `shell` or the Python API, to avoid it.

### Python API

```python
from tdlink import Session

with Session() as sess:
    rapi = sess.rapi()
    for entry in rapi.list_dir(r"\Internal Card\Transmit"):
        print(entry.name, entry.is_dir, entry.size, entry.modified)
    data = b"".join(rapi.read_file(r"\Internal Card\Debug\YYYYMMDDLog.txt"))
```

See `examples/export_scans.py` for a script that copies all scan folders over one connection.

## Background server (keep-alive)

```bash
tdlink [--allow-write] serve                 # start in the background
tdlink serve --foreground                    # ... or in this terminal (Ctrl+C stops it)
tdlink serve --port 7991 --dav-password PW   # other port (default 7990); password for the drive
tdlink status                                # running? connected? mounted?
tdlink stop                                  # unmounts the drive first
```

`tdlink serve` keeps one connection to the instrument open, and every `tdlink` command uses it
automatically. `--direct` bypasses it, but the server holds the USB device, so stop the server first.
If the instrument powers off or drops off USB, the server notices and reconnects when it comes back.
The instrument sometimes drops off USB for a few seconds on its own; a command that arrives then waits
up to 15 s for it before giving up.

The server listens only on `127.0.0.1`. Its API needs a random token kept in `~/.tdlink/server.json`,
readable only by you, and requests that claim another host name are refused, which stops web pages from
reaching it. The log is `~/.tdlink/server.log`. Writes need the server started with `--allow-write`
**and** `--allow-write` on the command itself.

## Mount as a drive

```bash
tdlink [--allow-write] mount                 # read-only unless --allow-write; Ctrl+C unmounts
tdlink mount --mountpoint ~/TruDefender      # at a folder (Windows: a drive letter such as T:)
tdlink mount --port 7991 --dav-password PW
tdlink unmount                               # from another terminal
```

`tdlink mount` connects, mounts the instrument, and keeps running in the terminal.
**Press Ctrl+C to unmount the drive and exit.** If the drive is ejected some other way
(in Finder, or with `tdlink unmount`), the command exits by itself. If `tdlink serve` is already
running, `mount` uses it and leaves it running afterwards; otherwise it runs the server itself and
closes the connection when it exits.

The instrument appears as a network drive named **tdlink**:
- **macOS:** in Finder under `/Volumes/tdlink`.
- **Windows:** as a drive letter, using the built-in WebClient service.
- **Linux:** through GVFS/`gio` in your file manager, or with davfs2 (the command prints how).

Any WebDAV client can also open `http://127.0.0.1:7990/tdlink/`.

- **Read-only unless the server allows writes.** Uploads then get the same verified, atomic replace as `tdlink put`.
- **macOS metadata files stay off the instrument.** Finder's hidden files (`._*`, `.DS_Store`, `.Trashes`, …) are
  kept in the server's memory and never written to the instrument.
- **It's slower than a local disk**, about 100–300 KB/s, and Finder's thumbnail previews in large folders make
  the instrument read each file. `tdlink pull` is faster for bulk copies.
- **No password by default.** The drive is reachable only from this computer, but any program you run here
  can use it. Windows' WebDAV client may refuse password prompts over plain http, so leave `--dav-password` off there.
- **Apps may need macOS permission to read network volumes:** *System Settings → Privacy & Security →
  Files and Folders → Network Volumes*. Finder doesn't.

## Writing to the instrument

Write to the device at your own risk: nothing restricts which paths you can change. **Back up first:**

```bash
tdlink pull "/Internal Card" backup/InternalCard
tdlink pull /Flash backup/Flash
```

```bash
tdlink --allow-write mkdir "/Internal Card/Scratch"                  # creates parents too
tdlink --allow-write put notes.txt "/Internal Card/Scratch/" [--no-verify]
tdlink --allow-write push my_folder "/Internal Card/Scratch/my_folder" [--no-verify]
tdlink --allow-write cp "/Internal Card/Scratch/notes.txt" "/Internal Card/Scratch/copy.txt" [--overwrite]
tdlink --allow-write mv "/Internal Card/Scratch/copy.txt" "/Internal Card/Scratch/moved.txt"
tdlink --allow-write rm [-r] "/Internal Card/Scratch"                # -r: a folder and its contents
tdlink attrib "/Internal Card/Scratch/notes.txt"                     # show attributes
tdlink --allow-write attrib "/Internal Card/Scratch/notes.txt" +r -h # + sets, - clears: r h s a
tdlink --allow-write shell                                           # adds put, push, mkdir, rm, mv, cp, attrib
```

How writes behave:
- **Uploads are atomic and verified.** `put` and `push` write to `NAME.tdlink-part`, read it back and compare
  SHA-256, then swap it into place. The old file is kept as `NAME.tdlink-old` until the swap succeeds, so a
  dropped USB connection leaves the original intact, plus at most a stray `.tdlink-part` file that the next
  upload of that name cleans up.
- **Every change is logged** to stderr as a `WRITE:` line.
- **Do it while the instrument app is idle** (at its main screen, not scanning). The app keeps some
  files open: those fail with "sharing violation", or the app may overwrite them later.
- **The instrument can power itself off while on battery.** Keep it on its charger during writes.
- Uploaded files get the current device time as their timestamp.
- `rm` refuses to delete the root (`\`). Read-only files can't be deleted until the flag is cleared with `attrib … -r`.

From Python: `Session(allow_write=True)`, then `rapi.put_file(...)`, `rapi.delete_file(...)`,
`rapi.move_file(...)`, `rapi.copy_file(...)`, `rapi.create_directory(...)`, `rapi.remove_directory(...)`,
`rapi.set_attributes(...)`, or the low-level `rapi.write_file(...)`.

## Registry

```bash
tdlink reg tree ["HKLM/System"] [--depth 3]
tdlink reg ls "HKLM/Ident" [--json]
tdlink reg get "HKLM/Ident" Name [--json]                # @ = the key's default value
tdlink reg find timeout ["HKLM/System"] [--depth 12]     # default: search HKLM and HKCU
tdlink reg export "HKLM/System" [-o system.reg] [--depth 50]

tdlink --allow-write reg set "HKCU/Software/Test" Name sz "text" [--no-flush]   # types: sz expand_sz dword multi_sz binary
tdlink --allow-write reg set "HKCU/Software/Test" Count dword 0x1F
tdlink --allow-write reg set "HKCU/Software/Test" List multi_sz one two three
tdlink --allow-write reg set "HKCU/Software/Test" Blob binary 00ff10ab
tdlink --allow-write reg rm "HKCU/Software/Test" Count [--no-flush]
tdlink --allow-write reg rmkey "HKCU/Software/Test" [--no-flush]
tdlink --allow-write reg flush
```

- **Paths.** Start with `HKLM`, `HKCU`, `HKCR` or `HKU` (or the full `HKEY_…` names), with `/` or `\` between keys.
- **Old value first.** `reg set` prints the old value before changing it, and the new value afterwards.
  Export a key before editing it. tdlink has no import command, so put old values back with `reg set`.
- **Saving changes (flush).** The registry lives in RAM and is stored in a hive file
  (`\Flash\Reg\DefOS\System.hv`) that Windows CE only rewrites when the registry is flushed, so an
  unflushed change is lost when the instrument restarts. `reg set`, `rm` and `rmkey` flush automatically
  unless given `--no-flush`. RAPI has no flush command, so tdlink uses its [helper DLL](#the-helper-dll).
- **Some settings need a restart.** Many, including the power timeouts below, are only read at startup.
- **Older protocol only.** Registry access works with the original RAPI protocol, which the TruDefender
  uses. Newer Windows Mobile devices aren't supported.

### Useful keys

Values shown are from the tested TruDefender FTi. The meanings are the standard Windows CE ones.

#### Power and sleep

`HKLM\System\CurrentControlSet\Control\Power\Timeouts`, in seconds. Each stage starts when the previous one ends.

| Stage                        | On battery              | On charger            | What happens                     |
| ---------------------------- | ----------------------- | --------------------- | -------------------------------- |
| Idle (no input)              | `BattUserIdle` = 60     | `ACUserIdle` = 60     | The screen dims                  |
| Screen off                   | `BattSystemIdle` = 180  | `ACSystemIdle` = 300  | The screen turns off             |
| Sleep                        | `BattSuspend` = 300     | `ACSuspend` = 0       | The instrument sleeps and drops off USB. `0` = never |

On battery the instrument sleeps after about 9 minutes without input; on its charger it never does.

```bash
tdlink --allow-write reg set "HKLM/System/CurrentControlSet/Control/Power/Timeouts" BattSuspend dword 600
```

#### Screen backlight

`HKCU\ControlPanel\BackLight`, in seconds. The instrument's own backlight driver may override these.

| Value            | Current | What it does                          |
| ---------------- | ------- | ------------------------------------- |
| `BatteryTimeout` | 60      | Backlight off after this, on battery  |
| `ACTimeout`      | 600     | Backlight off after this, on charger  |

#### Device name

`HKLM\Ident`

| Value  | Current               | What it does                                                  |
| ------ | --------------------- | ------------------------------------------------------------- |
| `Name` | `Defender`            | Device name, as shown by `tdlink info`                        |
| `Desc` | `Defender (c) 2008 …` | Device description                                            |



## The helper DLL

Two things the TruDefender's RAPI protocol can't do (saving the registry to flash, reporting a volume's
size) are done by a 2 KB ARM DLL that tdlink builds itself (`tdlink/helper.py`, no compiler needed),
copies to `\Temp\tdlink-helper-….dll` and runs with `CeRapiInvoke`. It has two functions: one calls
`RegFlushKey` on `HKLM` and `HKCU`, the other calls `GetDiskFreeSpaceExW` on one folder. It does nothing
else. Uploading it counts as a write, so it needs `--allow-write`. `\Temp` is in RAM, so the file
disappears when the instrument restarts, and tdlink uploads it again the next time it's needed and
writes are enabled. ARM devices only.

## Troubleshooting

- **"No Windows CE USB-sync device found"**: the instrument must be powered on. Check the cable
  carries data, and on Windows check the driver was switched to WinUSB.
- **"The instrument is no longer on USB"**: it powered off or went to sleep mid-connection. Wake it,
  or plug in its charger, and retry. On battery it sleeps after about 9 minutes without input
  (see `Power\Timeouts` under [Useful keys](#useful-keys)). On its charger it never sleeps.
- **Access denied / resource busy**: another program holds the device. That may be a running
  `tdlink serve` (check `tdlink status`), Thermo's software or WMDC. On Linux, install the udev rule.
- **Mounted drive shows nothing or errors**: run `tdlink status`. If the instrument is
  `disconnected`, wake it, and the server reconnects within a few seconds.
- **Long wait on "Waiting for the instrument's ActiveSync client"**: this is normal for about 20 s after
  a previous connection. `tdlink` retries the whole handshake up to 3 times.
- **"libusb-1.0 not found"**: install the bundled copy with `pip install libusb-package`, or set the
  `TDLINK_LIBUSB` environment variable to the path of your system's libusb library.
- **Password prompt**: if a device password is set, pass `--password`.

## Acknowledgements and disclaimer

The ActiveSync and RAPI wire formats were worked out from the open-source
[SynCE](https://www.synce.org) project's documentation and source. `tdlink` contains no SynCE code.

This is an independent project. It is not affiliated with, endorsed by or supported by
Thermo Fisher Scientific. "TruDefender" is a trademark of its owner. Using this tool,
especially with `--allow-write`, is at your own risk and may affect the instrument's
validated state or support.
