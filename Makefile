# AnyTether360 host build for the portable core (plain C99).
CC ?= cc
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -O2
CORE_SRC := plugin/src/rndis.c plugin/src/eth.c plugin/src/translate.c plugin/src/netstack_core.c plugin/src/nat.c
UI_SRC := plugin/src/status.c plugin/src/ui_model.c
GUIDE_SRC := plugin/src/guide.c $(UI_SRC)
.PHONY: test sim clean
test: build/test_core build/test_status build/test_ui_model build/test_guide build/test_adversarial
	./build/test_core
	./build/test_status
	./build/test_ui_model
	./build/test_guide
	./build/test_adversarial
	python3 tests/check_diag_len.py
build/test_core: tests/test_core.c $(CORE_SRC) plugin/src/rndis.h plugin/src/eth.h plugin/src/translate.h plugin/src/netstack_core.h plugin/src/nat.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_core.c $(CORE_SRC)
build/test_status: tests/test_status.c plugin/src/status.c plugin/src/status.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_status.c plugin/src/status.c
build/test_ui_model: tests/test_ui_model.c $(UI_SRC) plugin/src/status.h plugin/src/ui_model.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_ui_model.c $(UI_SRC)
build/test_guide: tests/test_guide.c $(GUIDE_SRC) plugin/src/guide.h plugin/src/status.h plugin/src/ui_model.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_guide.c $(GUIDE_SRC)
build/test_adversarial: tests/test_adversarial.c plugin/src/netstack_core.c $(GUIDE_SRC) plugin/src/netstack_core.h plugin/src/guide.h plugin/src/status.h plugin/src/ui_model.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_adversarial.c plugin/src/netstack_core.c $(GUIDE_SRC)
clean:
	rm -rf build
sim: build/sim_v7
	./build/sim_v7
build/sim_v7: tests/sim_v7.c $(CORE_SRC) plugin/src/rndis.h plugin/src/eth.h plugin/src/translate.h plugin/src/netstack_core.h plugin/src/nat.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/sim_v7.c $(CORE_SRC)
