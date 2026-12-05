CORE := ../../../build-baseline/turbo/core
LIB := $(CORE)/build/host-mp-cookie/libtncore.a
FLAGS := -include unistd.h -std=gnu99 -O2 -Wall -Wextra -Werror -DTN_SHIM_HOST -DTN_DIAGNOSTIC -DTN_POOL_SLOTS=4 -DTN_POOL_ITEMS=65536 -DTN_HASH_SLOTS=4 -include $(CORE)/include/tn_shim.h -I$(CORE)/include -I$(CORE)/shim/include -I$(CORE)/../third_party/openbsd/sys
build/libconfig.a: config.c config.h manager.c manager.h multip_peer.c multip_peer.h wire.c $(LIB)
	mkdir -p build
	$(CC) $(FLAGS) -c config.c -o build/config.o
	$(CC) $(FLAGS) -c manager.c -o build/manager.o
	$(CC) $(FLAGS) -c multip_peer.c -o build/multip_peer.o
	$(CC) $(FLAGS) -c wire.c -o build/wire.o
	ar rcs $@ build/config.o build/manager.o build/multip_peer.o build/wire.o
