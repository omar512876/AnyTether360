# Building Tether360

## Host tests

```sh
make test
make sim
```

## Xbox 360 plugin

Building `AnyTether360.xex` needs:

- an [xenosworks/xsdk](https://github.com/xenosworks/xsdk)
  checkout, with its library built
- the xsdk GCC toolchain for `powerpc-xsdk-elf`

Then configure and build the plugin shell:

```sh
cmake -S shell/plugin -B build/plugin \
  -DCMAKE_TOOLCHAIN_FILE=<xsdk>/cmake/xsdk.cmake \
  -DXSDK_TOOLCHAIN=$HOME/xsdk-gcc
cmake --build build/plugin
```

Replace `<xsdk>` and `$HOME/xsdk-gcc` with the real paths on
your machine. The output is the plugin `.xex` under
`build/plugin/`, installed on the console as
`AnyTether360.xex` (see the README install steps).
