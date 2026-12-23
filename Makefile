# AnyTether360 host build for the portable core (plain C99).
CC ?= cc
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -O2
CORE_SRC := plugin/src/rndis.c plugin/src/eth.c plugin/src/translate.c plugin/src/netstack_core.c plugin/src/nat.c
.PHONY: test sim clean
test: build/test_core
	./build/test_core
build/test_core: tests/test_core.c $(CORE_SRC) plugin/src/rndis.h plugin/src/eth.h plugin/src/translate.h plugin/src/netstack_core.h plugin/src/nat.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_core.c $(CORE_SRC)
clean:
	rm -rf build
sim: build/sim_v7
	./build/sim_v7
build/sim_v7: tests/sim_v7.c $(CORE_SRC) plugin/src/rndis.h plugin/src/eth.h plugin/src/translate.h plugin/src/netstack_core.h plugin/src/nat.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/sim_v7.c $(CORE_SRC)
