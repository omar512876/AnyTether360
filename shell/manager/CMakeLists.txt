# Tether360 Manager title (v8 Metro panel). Build:
#   cmake -S shell/manager -B build/manager \
#     -DCMAKE_TOOLCHAIN_FILE=<xsdk>/cmake/xsdk.cmake -DXSDK_TOOLCHAIN=$HOME/xsdk-gcc
#   cmake --build build/manager
cmake_minimum_required(VERSION 3.25)
project(anytether_manager C)

add_executable(Tether360Manager main.c
	../../plugin/src/status.c
	../../plugin/src/ui_model.c)
set_target_properties(Tether360Manager PROPERTIES C_STANDARD 17 C_EXTENSIONS ON)
target_compile_options(Tether360Manager PRIVATE -Wall -Wextra -Werror)
xsdk_add_xex(Tether360Manager)
