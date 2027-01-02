CXX ?= c++
ifeq ($(DEV),1)
BUILD ?= build-dev
CXXFLAGS ?= -O0 -g0
endif
# Cache ordinary compilations for both build profiles. Link and PCH steps
# stay direct. An explicit COMPILER_CACHE= disables automatic discovery.
ifeq ($(origin COMPILER_CACHE),undefined)
COMPILER_CACHE := $(firstword $(wildcard .deps/sccache/bin/sccache) $(shell command -v sccache))
endif
# A source archive can preserve timestamps older than existing objects.
# Recheck just the requested compilations through the cache, leaving
# third-party builds, downloaded fixtures and other targets alone.
ifeq ($(RECOMPILE),1)
.PHONY: force-compile
RECOMPILE_DEP := force-compile
endif
BUILD ?= build
BLST := .deps/blst
TREE := .deps/hashtree
CPPFLAGS += -Iinclude -I$(BLST)/bindings
CXXFLAGS ?= -O3 -g0
CXXFLAGS += -Wall -Wextra
YAML := $(addprefix $(BUILD)/yaml/,api.o loader.o parser.o reader.o scanner.o)
BASE := $(addprefix $(BUILD)/src/,hash.o io.o config.o transition.o consensus.o genesis.o sidecars.o izar.o keccak.o) $(YAML)
EXECUTION := $(BUILD)/src/execution.o
LIBP2P_OBJS := $(addprefix $(BUILD)/src/,libp2p.o libp2p_control.o libp2p_noise.o libp2p_yamux.o libp2p_mplex.o enr.o peer_directory.o)
LIBS := $(BLST)/libblst.a $(TREE)/build/lib/libhashtree.a

.DEFAULT_GOAL := all
ifeq ($(DEV),1)
include tools/dev.mk
endif

.PHONY: all test clean sanitize
all: $(BUILD)/beacon $(BUILD)/light $(BUILD)/conformance $(BUILD)/branches $(BUILD)/clients $(BUILD)/extra
sanitize:
	$(MAKE) DEV=0 BUILD=build-sanitize CXXFLAGS="-O1 -g0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" all test

COLUMN_VERIFICATION := $(addprefix $(BUILD)/src/,kzg.o ckzg.o column_subset.o)
FINALITY_OBJS := $(addprefix $(BUILD)/src/,finality_source.o light_binary.o light.o proof.o)
$(BUILD)/src/finality_source.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/beacon: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o main.o network.o) $(COLUMN_VERIFICATION) $(FINALITY_OBJS) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
$(BUILD)/column-subset-test: $(BASE) $(COLUMN_VERIFICATION) $(BUILD)/tests/column_subset.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-column-subset
COLUMN_SUBSET_VECTORS ?= ../eth-cl-refs/vectors/tests
test-column-subset: $(BUILD)/column-subset-test
	python3 -B tests/build_columns.py $< --vectors $(COLUMN_SUBSET_VECTORS)
LIGHT_OBJS := $(BASE) $(EXECUTION) $(LIBP2P_OBJS) $(addprefix $(BUILD)/src/,node.o light_main.o light_sync.o wire.o reqresp.o light_json.o light_binary.o light.o proof.o)
$(BUILD)/light: $(LIGHT_OBJS) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
# Optional Linux build with all transports. File and libp2p operations
# don't need libcurl's dependency tree. Keep archive symbols private
# so a subsequently loaded TLS backend uses its own shared libraries.
$(BUILD)/compact/light_sync.o: src/light_sync.cpp $(RECOMPILE_DEP) | .deps/blst.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CXX) $(CPPFLAGS) $(NET_INCLUDES) $(CXXFLAGS) -DCL_LIGHT_LAZY_CURL -std=c++20 -pthread -MMD -MP -c $< -o $@
# RELR needs a recent Linux loader. Keep the portable compact binary
# available and reuse the same objects for an apples-to-apples comparison.
LIGHT_COMPACT := $(subst /src/light_sync.o,/compact/light_sync.o,$(LIGHT_OBJS))
$(BUILD)/light-packed $(BUILD)/light-lazy $(BUILD)/light-grouped: LDFLAGS += -Wl,--gc-sections,-z,pack-relative-relocs
$(BUILD)/light-compact $(BUILD)/light-packed: $(LIGHT_COMPACT) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL $^ -Wl,-Bstatic -lcrypto -Wl,-Bdynamic -ldl -o $@
# File verification needs neither OpenSSL nor curl. Only these three units
# reference libcrypto directly, for signed ENRs, Noise and Izar.
LIGHT_CRYPTO := $(addprefix $(BUILD)/src/,enr.o libp2p_noise.o izar.o)
$(BUILD)/lazy/%.o: src/%.cpp $(RECOMPILE_DEP) | .deps/blst.ready .deps/ethash.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CXX) $(CPPFLAGS) $(NET_INCLUDES) -I.deps/ethash/include $(CXXFLAGS) -DCL_LIGHT_LAZY_CRYPTO -std=c++20 -pthread -MMD -MP -c $< -o $@
LIGHT_LAZY := $(filter-out $(LIGHT_CRYPTO),$(LIGHT_COMPACT)) $(subst /src/,/lazy/,$(LIGHT_CRYPTO))
# Keep CLI, JSON, config and verification code together so that file
# verification faults fewer pages containing transport code. Both link
# orders retain every transport and use exactly the same object files.
LIGHT_FILE_OBJS := $(addprefix $(BUILD)/src/,light_main.o light_json.o light.o proof.o consensus.o hash.o io.o config.o) $(YAML)
$(BUILD)/light-lazy: $(LIGHT_LAZY) $(LIBS)
$(BUILD)/light-grouped: $(LIGHT_FILE_OBJS) $(filter-out $(LIGHT_FILE_OBJS),$(LIGHT_LAZY)) $(LIBS)
$(BUILD)/light-lazy $(BUILD)/light-grouped:
	$(CXX) $(LDFLAGS) -pthread -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL $^ -ldl -o $@
# Same file inputs and verification as light, without network transports.
# Separate sections let the linker select the BLS and Merkle proof routines
# without pulling in state transitions and their Izar/OpenSSL dependencies.
$(BUILD)/offline/light_main.o: CPPFLAGS += -DCL_LIGHT_OFFLINE
$(BUILD)/offline/%.o: src/%.cpp $(RECOMPILE_DEP) | .deps/blst.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CXX) $(CPPFLAGS) $(CXXFLAGS) -ffunction-sections -fdata-sections -std=c++20 -pthread -MMD -MP -c $< -o $@
ifeq ($(shell uname),Darwin)
OFFLINE_LDFLAGS := -Wl,-dead_strip
else
OFFLINE_LDFLAGS := -Wl,--gc-sections
endif
LIGHT_OFFLINE := $(addprefix $(BUILD)/src/,hash.o io.o config.o light_json.o light.o) $(addprefix $(BUILD)/offline/,light_main.o consensus.o proof.o) $(YAML) $(LIBS)
$(BUILD)/light-offline: $(LIGHT_OFFLINE)
	$(CXX) $(LDFLAGS) $(OFFLINE_LDFLAGS) -pthread $^ -o $@
# Optional Linux artifact for hosts with static system libraries.
$(BUILD)/light-offline-static: $(LIGHT_OFFLINE)
	$(CXX) $(LDFLAGS) $(OFFLINE_LDFLAGS) -static -pthread $^ -o $@
.PHONY: test-light-offline test-light-offline-static
test-light-offline: $(BUILD)/light-offline
test-light-offline-static: $(BUILD)/light-offline-static
test-light-offline test-light-offline-static:
	python3 -B tests/ethrex_light.py $< "$(UPSTREAM_EXTRA_REFS)"
	python3 -B tests/ethrex_finality.py $< "$(UPSTREAM_EXTRA_REFS)"
$(BUILD)/src/light_sync.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/src/light_json.o: CPPFLAGS += -I.deps
$(BUILD)/src/light_json.o: .deps/json.hpp
$(BUILD)/tests/light_json.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/light_json.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/light-json-test: $(BASE) $(BUILD)/src/light_json.o $(BUILD)/tests/light_json.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/light-json-bench: $(BASE) $(BUILD)/src/light_json.o $(BUILD)/tests/light_json_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-light-json
LIGHT_JSON_VECTORS ?= ../eth-cl-refs/vectors/tests
test-light-json: $(BUILD)/light-json-test $(BUILD)/light
	$(BUILD)/light-json-test $(LIGHT_JSON_VECTORS)
	python3 -B tests/ethrex_light.py $(BUILD)/light $(UPSTREAM_EXTRA_REFS)
	python3 -B tests/ethrex_finality.py $(BUILD)/light "$(UPSTREAM_EXTRA_REFS)"
$(BUILD)/light-binary-test: $(BASE) $(addprefix $(BUILD)/src/,light_binary.o light.o proof.o) $(BUILD)/tests/light_binary.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-light-http
test-light-http: $(BUILD)/light-binary-test $(BUILD)/light
	$(BUILD)/light-binary-test
	python3 -B tests/ethrex_http.py $(BUILD)/light $(UPSTREAM_EXTRA_REFS)
.PHONY: test-light-stream
test-light-stream: $(BUILD)/light
	python3 -B tests/ethrex_stream.py $(BUILD)/light $(UPSTREAM_EXTRA_REFS)
.PHONY: test-light-checkpoint
LIGHT_CHECKPOINT_REFS ?= ../eth-cl-refs
test-light-checkpoint: $(BUILD)/light $(BUILD)/beacon-rest $(BUILD)/beacon
	python3 -B tests/light_checkpoint.py $(BUILD) $(LIGHT_CHECKPOINT_REFS)
$(BUILD)/conformance: $(BASE) $(addprefix $(BUILD)/tests/,states.o static.o runner.o proofs.o bls.o) $(BUILD)/src/light.o $(BUILD)/src/proof.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/differential: $(BASE) $(BUILD)/tests/differential.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
ZLIB_LIBS ?= -lz
$(BUILD)/tests/archive.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/tests/fixture_io.o: src/io.cpp $(RECOMPILE_DEP) | .deps/blst.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CXX) $(CPPFLAGS) $(CXXFLAGS) -DCL_FIXTURE_AUDIT -std=c++20 -pthread -MMD -MP -c $< -o $@
$(BUILD)/clients: $(BUILD)/src/kzg.o $(BUILD)/src/ckzg.o $(filter-out $(BUILD)/src/io.o,$(BASE)) $(BUILD)/tests/fixture_io.o $(EXECUTION) $(addprefix $(BUILD)/src/,light.o proof.o node.o) $(addprefix $(BUILD)/tests/,clients.o corpus.o builder.o archive.o other_fixtures.o states.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) $(ZLIB_LIBS) -o $@
$(BUILD)/unit: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/tests/unit.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/registry-bench: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/tests/registry_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/attesters-bench: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/tests/attesters_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/shuffle-bench: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/tests/shuffle_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/%.o: %.cpp $(RECOMPILE_DEP) | .deps/blst.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 -pthread -MMD -MP -c $< -o $@

include tools/dependencies.mk

$(BLST)/libblst.a: | .deps/blst.ready
	cd $(BLST) && ./build.sh
$(BUILD)/src/hash.o: CPPFLAGS += -I$(TREE)/src
$(BUILD)/src/hash.o: | .deps/hashtree.ready
$(TREE)/build/lib/libhashtree.a: | .deps/hashtree.ready
	$(MAKE) -C $(TREE)/src OUT_DIR=../build ../build/lib/libhashtree.a

$(BUILD)/src/keccak.o: .deps/ethash.ready $(RECOMPILE_DEP)
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CC) -O3 -std=c11 -MMD -MP -I.deps/ethash/include -c .deps/ethash/lib/keccak/keccak.c -o $@
$(BUILD)/src/izar.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/src/izar.o $(BUILD)/src/execution.o: CPPFLAGS += -I.deps/ethash/include
$(BUILD)/src/izar.o $(BUILD)/src/execution.o: | .deps/ethash.ready

# The Izar VRF uses SHAKE256 from OpenSSL. Only the node needs HTTP and JSON.
ifeq ($(shell uname),Darwin)
# Resolve the Homebrew path only once, and only when a recipe needs it.
OPENSSL_PREFIX ?= $(if $(brew_openssl),,$(eval brew_openssl := $(shell brew --prefix openssl@3)))$(brew_openssl)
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

$(BUILD)/src/ckzg.o: .deps/kzg.ready $(RECOMPILE_DEP) | .deps/blst.ready
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CC) -O3 -std=c11 -MMD -MP -I.deps/c-kzg/src -I$(BLST)/bindings -c .deps/c-kzg/src/ckzg.c -o $@
$(BUILD)/src/kzg.o $(BUILD)/tests/crypto.o: CPPFLAGS += -I.deps/c-kzg/src
$(BUILD)/src/kzg.o $(BUILD)/tests/crypto.o: | .deps/kzg.ready

$(BUILD)/src/config.o: CPPFLAGS += -I.deps/yaml/include
$(BUILD)/src/config.o: | .deps/yaml.ready
$(YAML): $(BUILD)/yaml/%.o: .deps/yaml.ready $(RECOMPILE_DEP)
	@mkdir -p $(@D)
	$(COMPILER_CACHE) $(CC) -O3 -std=c11 -MMD -MP -D_POSIX_C_SOURCE=200809L -I.deps/yaml/include -DYAML_VERSION_MAJOR=0 -DYAML_VERSION_MINOR=2 -DYAML_VERSION_PATCH=5 -DYAML_VERSION_STRING='"0.2.5"' -c .deps/yaml/src/$*.c -o $@
$(BUILD)/clients: $(BUILD)/src/fork_choice.o $(BUILD)/src/confirmation.o $(BUILD)/src/topics.o $(BUILD)/src/wire.o $(BUILD)/tests/wire.o
$(BUILD)/tests/builder.o $(BUILD)/tests/other_fixtures.o $(BUILD)/tests/clients.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/builder.o $(BUILD)/tests/other_fixtures.o $(BUILD)/tests/clients.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/tests/branches.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/branches.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/branches: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o gossip.o topics.o light.o proof.o collection.o kzg.o ckzg.o) $(BUILD)/tests/branches.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/prune-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o) $(BUILD)/tests/prune.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/block-rewards-test: $(BASE) $(BUILD)/tests/block_rewards.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-block-rewards
REWARD_VECTORS ?= ../eth-cl-refs/vectors/tests
test-block-rewards: $(BUILD)/block-rewards-test
	$(BUILD)/block-rewards-test "$(REWARD_VECTORS)"
$(BUILD)/beacon-forks: $(BASE) $(EXECUTION) $(LIBP2P_OBJS) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o gossip.o gossipsub.o topics.o proof.o network.o wire.o reqresp.o branch_main.o) $(COLUMN_VERIFICATION) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
all: $(BUILD)/beacon-forks
.PHONY: test-prune
PRUNE_VECTORS ?= ../eth-cl-refs/vectors/tests
PRUNE_ORB ?= ../eth-cl-refs/orb-devnet-1
test-prune: $(BUILD)/branches $(BUILD)/prune-test
	$(BUILD)/branches --prune "$(PRUNE_VECTORS)"
	$(BUILD)/prune-test "$(PRUNE_ORB)"
$(BUILD)/attestation-data-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o network.o) $(COLUMN_VERIFICATION) $(BUILD)/tests/attestation_data.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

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
$(BUILD)/src/orb_validator.o: CPPFLAGS += -I.deps
$(BUILD)/src/orb_validator.o: .deps/json.hpp
$(BUILD)/orb-validator: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o keystore.o journal.o xmss_sign.o orb_validator.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
all: $(BUILD)/orb-validator
$(BUILD)/orb-deposit-test: $(BUILD)/tests/orb_deposit.o $(BUILD)/src/io.o $(BUILD)/src/hash.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
include tools/attestation.mk
include tools/inclusion.mk

.PHONY: test-api-inventory
test: test-api-inventory
test-api-inventory:
	python3 -B tests/api_inventory.py

$(BUILD)/orb-watch-test: $(BUILD)/tests/orb_watch.o
	$(CXX) $(LDFLAGS) -pthread $^ -o $@

# Direct test targets always run. The opt-in incremental target reuses a
# successful result only while the executable, driver and recipe are unchanged.
.PHONY: test-changed test-signing
test-signing: test-keystore test-xmss test-journal
define register_test
.PHONY: test-$(1)
test: test-$(1)
test-changed: $(BUILD)/passed/$(1)
test-$(1) $(BUILD)/passed/$(1): $(BUILD)/$(2) $(3) Makefile
	@rm -f $(BUILD)/passed/$(1)
	$(if $(3),python3 -B $(3) )$(BUILD)/$(2)
	@mkdir -p $(BUILD)/passed && touch $(BUILD)/passed/$(1)
endef

$(eval $(call register_test,unit,unit))
$(eval $(call register_test,reqresp,reqresp))
$(eval $(call register_test,journal,journal-test,tests/journal.py))
$(eval $(call register_test,keystore,keystore-test))
$(eval $(call register_test,xmss,xmss-test))
$(eval $(call register_test,deposit,orb-deposit-test))
$(eval $(call register_test,attestation,attestation-test,tests/attestation.py))
$(eval $(call register_test,orb-watch,orb-watch-test))

include tools/ptc_sign.mk
include tools/archive_req.mk
include tools/archive_retention.mk
include tools/izar_pool.mk
include tools/range_sync.mk

.PHONY: orb-tests
orb-tests: $(addprefix $(BUILD)/,beacon beacon-peers beacon-rest light orb-validator inclusion ptc-prepare \
  archive-req-test backfill backfill-test range-sync-test izar-pool-test range-sync ptc-pool-test izar-proposal-test \
  izar-proposal self-build-test izar-envelope-test izar-envelope build-payload build-blob-test \
  build-columns-test recover-columns-test column-subset-test light-req-test get-blobs-test \
  column-responder-test column-sync deposit-check availability-test availability-engine-test attestation-data-test \
  beacon-forks prune-test)

include tools/range_cli.mk
include tools/gossipsub.mk
include tools/ptc_pool.mk
include tools/build_payload.mk
include tools/izar_proposal.mk
include tools/build_blob.mk
include tools/proposal_cli.mk
include tools/self_build.mk
include tools/izar_envelope.mk
include tools/build_columns.mk
include tools/recover_columns.mk
include tools/get_blobs.mk
include tools/column_responder.mk
include tools/column_sync.mk
include tools/deposit_check.mk
include tools/availability.mk
include tools/upstream_extra.mk
include tools/upstream_duties.mk
include tools/upstream_network.mk
include tools/upstream_forks.mk
include tools/upstream_consensus.mk
include tools/availability_engine.mk
include tools/enr.mk
include tools/peer_directory.mk
