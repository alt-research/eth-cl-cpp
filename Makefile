CXX ?= c++
BUILD ?= build
BLST := .deps/blst
TREE := .deps/hashtree
CPPFLAGS += -Iinclude -I$(BLST)/bindings
CXXFLAGS ?= -O3 -g0
CXXFLAGS += -Wall -Wextra
YAML := $(addprefix $(BUILD)/yaml/,api.o loader.o parser.o reader.o scanner.o)
BASE := $(addprefix $(BUILD)/src/,hash.o io.o config.o transition.o consensus.o genesis.o sidecars.o izar.o keccak.o) $(YAML)
EXECUTION := $(BUILD)/src/execution.o
LIBS := $(BLST)/libblst.a $(TREE)/build/lib/libhashtree.a

.PHONY: all test clean sanitize
all: $(BUILD)/beacon $(BUILD)/light $(BUILD)/conformance $(BUILD)/branches $(BUILD)/clients $(BUILD)/extra
sanitize:
	$(MAKE) BUILD=build-sanitize CXXFLAGS="-O1 -g0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" all test
test: $(BUILD)/unit
	$(BUILD)/unit

$(BUILD)/beacon: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o main.o network.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
$(BUILD)/light: $(BASE) $(addprefix $(BUILD)/src/,light_main.o light.o proof.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/conformance: $(BASE) $(addprefix $(BUILD)/tests/,states.o static.o runner.o proofs.o bls.o) $(BUILD)/src/light.o $(BUILD)/src/proof.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/differential: $(BASE) $(BUILD)/tests/differential.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
ZLIB_LIBS ?= -lz
$(BUILD)/tests/archive.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/tests/fixture_io.o: src/io.cpp | .deps/blst.ready
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -DCL_FIXTURE_AUDIT -std=c++20 -pthread -MMD -MP -c $< -o $@
$(BUILD)/clients: $(BUILD)/src/kzg.o $(BUILD)/src/ckzg.o $(filter-out $(BUILD)/src/io.o,$(BASE)) $(BUILD)/tests/fixture_io.o $(EXECUTION) $(addprefix $(BUILD)/src/,light.o proof.o node.o) $(addprefix $(BUILD)/tests/,clients.o corpus.o builder.o archive.o other_fixtures.o states.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) $(ZLIB_LIBS) -o $@
$(BUILD)/unit: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/tests/unit.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/%.o: %.cpp | .deps/blst.ready
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 -pthread -MMD -MP -c $< -o $@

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

.deps/ethash.ready: tools/dependency.sh Makefile
	$< .deps/ethash https://github.com/chfast/ethash.git 17e80309ceb592b9b5175b831549a1cc160d1a08
	touch $@
$(BUILD)/src/keccak.o: .deps/ethash.ready
	@mkdir -p $(@D)
	$(CC) -O3 -std=c11 -I.deps/ethash/include -c .deps/ethash/lib/keccak/keccak.c -o $@
$(BUILD)/src/izar.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/src/izar.o $(BUILD)/src/execution.o: CPPFLAGS += -I.deps/ethash/include
$(BUILD)/src/izar.o $(BUILD)/src/execution.o: | .deps/ethash.ready

# The Izar VRF uses SHAKE256 from OpenSSL. Only the node needs HTTP and JSON.
ifeq ($(shell uname),Darwin)
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3)
NET_INCLUDES ?= -I$(OPENSSL_PREFIX)/include
CRYPTO_LIBS ?= -L$(OPENSSL_PREFIX)/lib -lcrypto
else
CRYPTO_LIBS ?= -lcrypto
endif
NET_LIBS ?= -lcurl $(CRYPTO_LIBS)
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

.deps/kzg.ready: tools/dependency.sh Makefile
	$< .deps/c-kzg https://github.com/ethereum/c-kzg-4844.git e125905e5e01186e6ccb7a0ced4845bf7eddbcfe
	echo "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7  .deps/c-kzg/src/trusted_setup.txt" | shasum -a 256 -c -
	touch $@
$(BUILD)/src/ckzg.o: .deps/kzg.ready | .deps/blst.ready
	@mkdir -p $(@D)
	$(CC) -O3 -std=c11 -I.deps/c-kzg/src -I$(BLST)/bindings -c .deps/c-kzg/src/ckzg.c -o $@
$(BUILD)/src/kzg.o $(BUILD)/tests/crypto.o: CPPFLAGS += -I.deps/c-kzg/src
$(BUILD)/src/kzg.o $(BUILD)/tests/crypto.o: | .deps/kzg.ready

.deps/yaml.ready: tools/dependency.sh Makefile
	$< .deps/yaml https://github.com/yaml/libyaml.git 2c891fc7a770e8ba2fec34fc6b545c672beb37e6
	touch $@
$(BUILD)/src/config.o: CPPFLAGS += -I.deps/yaml/include
$(BUILD)/src/config.o: | .deps/yaml.ready
$(BUILD)/yaml/%.o: .deps/yaml.ready
	@mkdir -p $(@D)
	$(CC) -O3 -std=c11 -D_POSIX_C_SOURCE=200809L -I.deps/yaml/include -DYAML_VERSION_MAJOR=0 -DYAML_VERSION_MINOR=2 -DYAML_VERSION_PATCH=5 -DYAML_VERSION_STRING='"0.2.5"' -c .deps/yaml/src/$*.c -o $@
$(BUILD)/clients: $(BUILD)/src/fork_choice.o $(BUILD)/src/confirmation.o $(BUILD)/src/topics.o $(BUILD)/src/wire.o $(BUILD)/tests/wire.o
$(BUILD)/tests/builder.o $(BUILD)/tests/other_fixtures.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/builder.o $(BUILD)/tests/other_fixtures.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/tests/branches.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/branches.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/branches: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o gossip.o topics.o light.o proof.o collection.o kzg.o ckzg.o) $(BUILD)/tests/branches.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

$(BUILD)/src/validator.o $(BUILD)/tests/extra.o $(BUILD)/tests/schema.o $(BUILD)/tests/crypto.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/src/validator.o $(BUILD)/tests/extra.o $(BUILD)/tests/schema.o $(BUILD)/tests/crypto.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/extra: $(BASE) $(BUILD)/src/validator.o $(BUILD)/tests/extra.o $(BUILD)/tests/schema.o $(BUILD)/tests/crypto.o $(BUILD)/src/ckzg.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

include tools/rest.mk
include tools/reqresp.mk
include tools/journal.mk

$(BUILD)/src/keystore.o: CPPFLAGS += -I.deps $(NET_INCLUDES)
$(BUILD)/src/keystore.o: .deps/json.hpp
$(BUILD)/src/xmss_sign.o: CPPFLAGS += -I.deps/ethash/include $(NET_INCLUDES)
$(BUILD)/src/xmss_sign.o: | .deps/ethash.ready
$(BUILD)/keystore-test: $(BUILD)/tests/keystore.o $(BUILD)/src/keystore.o $(BUILD)/src/io.o
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/xmss-test: $(BASE) $(BUILD)/src/xmss_sign.o $(BUILD)/tests/xmss_sign.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-signing
test-signing: $(BUILD)/keystore-test $(BUILD)/xmss-test test-journal
	$(BUILD)/keystore-test
	$(BUILD)/xmss-test
test: test-signing
$(BUILD)/src/orb_validator.o: CPPFLAGS += -I.deps
$(BUILD)/src/orb_validator.o: .deps/json.hpp
$(BUILD)/orb-validator: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o keystore.o journal.o xmss_sign.o orb_validator.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
all: $(BUILD)/orb-validator
$(BUILD)/orb-deposit-test: $(BUILD)/tests/orb_deposit.o $(BUILD)/src/io.o $(BUILD)/src/hash.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-deposit
test-deposit: $(BUILD)/orb-deposit-test
	$(BUILD)/orb-deposit-test
test: test-deposit
include tools/attestation.mk
