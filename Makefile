CXX ?= c++
BUILD ?= build
BLST := .deps/blst
TREE := .deps/hashtree
CPPFLAGS += -Iinclude -I$(BLST)/bindings
CXXFLAGS ?= -O3 -g0
CXXFLAGS += -std=c++20 -Wall -Wextra -pthread -MMD -MP
BASE := $(addprefix $(BUILD)/src/,hash.o io.o transition.o consensus.o genesis.o)
LIBS := $(BLST)/libblst.a $(TREE)/build/lib/libhashtree.a

.PHONY: all test clean
all: $(BUILD)/beacon $(BUILD)/conformance
test: $(BUILD)/unit
	$(BUILD)/unit

$(BUILD)/beacon: $(BASE) $(addprefix $(BUILD)/src/,node.o main.o network.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
$(BUILD)/conformance: $(BASE) $(addprefix $(BUILD)/tests/,states.o static.o runner.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ -o $@
$(BUILD)/unit: $(BASE) $(BUILD)/src/node.o $(BUILD)/tests/unit.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ -o $@
$(BUILD)/%.o: %.cpp | .deps/blst.ready
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

.deps/blst.ready: tools/dependency.sh Makefile
	$< $(BLST) https://github.com/supranational/blst.git e7f90de551e8df682f3cc99067d204d8b90d27ad
	touch $@
$(BLST)/libblst.a: | .deps/blst.ready
	cd $(BLST) && ./build.sh
$(BUILD)/src/hash.o: CPPFLAGS += -I$(TREE)/src
$(BUILD)/src/hash.o: | .deps/hashtree.ready
.deps/hashtree.ready: tools/dependency.sh Makefile
	$< $(TREE) https://github.com/OffchainLabs/hashtree.git 76c54d6dcf3596c03788ea5bc0ef030e9f1b43f4
	touch $@
$(TREE)/build/lib/libhashtree.a: | .deps/hashtree.ready
	$(MAKE) -C $(TREE)/src OUT_DIR=../build ../build/lib/libhashtree.a

# Only the node target needs HTTP, OpenSSL and JSON.
ifeq ($(shell uname),Darwin)
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3)
NET_INCLUDES ?= -I$(OPENSSL_PREFIX)/include
NET_LIBS ?= -L$(OPENSSL_PREFIX)/lib -lcurl -lcrypto
else
NET_LIBS ?= -lcurl -lcrypto
endif
$(BUILD)/src/main.o: CPPFLAGS += -DCL_NETWORK
$(BUILD)/src/network.o: CPPFLAGS += -I.deps $(NET_INCLUDES)
$(BUILD)/src/network.o: .deps/json.hpp
.deps/json.hpp:
	@mkdir -p .deps
	curl -fLsS --retry 3 https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp -o $@.tmp
	echo "9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6  $@.tmp" | shasum -a 256 -c -
	mv $@.tmp $@

clean:
	rm -rf $(BUILD)
-include $(wildcard $(BUILD)/*/*.d)
