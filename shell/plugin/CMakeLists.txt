# AnyTether360 resident DashLaunch plugin. Build:
#   cmake -S shell/plugin -B build/plugin \
#     -DCMAKE_TOOLCHAIN_FILE=<xsdk>/cmake/xsdk.cmake -DXSDK_TOOLCHAIN=$HOME/xsdk-gcc
#   cmake --build build/plugin
cmake_minimum_required(VERSION 3.25)
project(anytether_plugin C)

add_library(anytether_plugin OBJECT
	anytether_plugin.c
	plugin_shim.c
	../../plugin/src/rndis.c
	../../plugin/src/eth.c
	../../plugin/src/translate.c
	../../plugin/src/netstack_core.c
	../../plugin/src/nat.c
	../../plugin/src/status.c
	../../plugin/src/ui_model.c
	../../plugin/src/guide.c)
set_target_properties(anytether_plugin PROPERTIES C_STANDARD 17 C_EXTENSIONS ON)
target_compile_options(anytether_plugin PRIVATE -Wall -Wextra -Werror)
# Free 17559 range 0x91429000-0x91680000 (xsdk GUIDE "Plugins").
# AnyWiFi360 uses 0x91480000; AnyTether360 sits above it, but the two
# must still never be loaded together (both claim USB + netstack).
xsdk_add_plugin(anytether_plugin BASE 0x91580000)
