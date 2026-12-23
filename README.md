<p align="center"><img src="logo.png" width="420" alt="Tether360 logo"></p>

# Tether360

Use your phone's USB tethering as the internet connection for a
homebrew Xbox 360.

Plug the phone into the console, turn on USB tethering, and the
Xbox gets online through the phone. A **Tether360** row in
**Guide → Settings** opens a panel inside the Guide showing the
connection status, phone, IP addresses, download/upload rates,
and session data. Press **B** to go back.

by: [@omar512876](https://github.com/omar512876)

## What you need

- A homebrew Xbox 360 with DashLaunch and Aurora
- A phone with USB tethering
- A USB cable

## Install

1. Copy `AnyTether360.xex` to `Hdd1:\Apps\AnyTether360\`.
   The on-console folder and file names keep the project's old
   name for compatibility.
2. Add this line to `launch.ini`:

   ```ini
   plugin1 = Hdd:\Apps\AnyTether360\AnyTether360.xex
   ```

3. Put a file named `anytether_netstack_stage.txt` beside the
   `.xex`, containing only:

   ```text
   C
   ```

4. Put a file named `anytether_guide.txt` beside the `.xex`,
   containing only:

   ```text
   xui-row
   ```

   This enables the Tether360 row and panel in Guide → Settings.
5. Enable **UsbdSecPatch** in DashLaunch.
6. Set the dashboard wired IP and DNS settings to **Automatic**.
7. Reboot.

Never load Tether360 and AnyWiFi360 at the same time.

## Use

1. Boot the Xbox to Aurora.
2. Plug in the phone and turn on **USB tethering**.
3. Wait for the console to come online through the phone.
4. Open **Guide → Settings → Tether360** to see the status.

Nothing appears in the dashboard wireless settings; that is
expected.

Inbound connections from your home network do not reach the
console while it is behind the phone connection. Outbound
internet access is the intended use.

## Disable or recover

- To disable Tether360, create `anytether_disable.txt` beside
  the `.xex` and reboot.
- To return to Ethernet, unplug the phone, plug Ethernet back
  in, and reboot.

## Tested on

- Xbox 360, dashboard 17559, PeerSlop softmod, Aurora
- Samsung Galaxy A15 USB tethering
- Guide → Settings → Tether360 panel on real hardware

Other phones and setups may work, but they are not claimed as
tested.

## Build

Host tests:

```sh
make test
make sim
```

Building the Xbox 360 `.xex` needs the open-source xsdk
toolchain. See [docs/build.md](docs/build.md).

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

Developed with AI assistance and tested on real hardware by
the author. See [AI-DISCLOSURE.md](AI-DISCLOSURE.md).
