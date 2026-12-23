# Flag files

Flag files live beside `AnyTether360.xex` on the console.
The on-console names keep the project's old name for
compatibility: the `Apps\AnyTether360\` folder,
`AnyTether360.xex`, `AnyTether360.log`, every
`anytether_*.txt` flag/status/command/guard file, and the
`anytether_status=` / `anytether_cmd=` /
`anytether_guide_guard=` file-format headers. Renaming any
of those would break existing installs. Everything else in
this repo uses the Tether360 name. Delete a flag and reboot
to undo it.

| File | Content | Effect |
| --- | --- | --- |
| `anytether_netstack_stage.txt` | `C` | Enables phone-tether forwarding. Absent = forwarding off. |
| `anytether_guide.txt` | `xui-row` | Adds the **Tether360** row and panel to Guide → Settings. |
| `anytether_disable.txt` | any | Plugin does nothing. Recovery path. |

Safety rules:

- Forwarding is off unless the stage file enables it.
- Never load Tether360 and AnyWiFi360 at the same time.
- Keep UsbdSecPatch enabled.
- Dashboard wired IP/DNS: Automatic.
