# AnyTether360 Manager

Metro panel: white + Xbox green `#76BC21`, phone tile,
download / upload·ping tiles, menu Reconnect / Connection
details / Turn AnyTether off|on. Controller only: D-pad/stick,
A select, B back, Y details, X log (details page).

Build with xsdk (see `CMakeLists.txt`) →
`AnyTether360Manager.xex`. Install beside the plugin in
`Hdd1:\Apps\AnyTether360\`; put `anytether_ui.txt` beside
`AnyTether360.xex` so the plugin publishes
`anytether_status.txt`. Without it the Manager shows NO STATUS.

It only reads status and writes `anytether_cmd.txt`. USB and
forwarding stay with the plugin, so exiting Manager never
breaks the phone link. Exiting returns to Aurora/dashboard.

Wording/layout: `plugin/src/ui_model.c` (host-tested).
Design, flags, test script: `docs/v8-ui.md`.
