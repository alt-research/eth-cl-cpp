# Offline self-build SSZ and unsigned proposal checks against pinned captures.
$(BUILD)/self-build-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o izar_pool.o izar_proposal.o self_build.o) $(BUILD)/tests/self_build.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-self-build
SELF_BUILD_CAPTURE ?= $(BUILD)/orb-devnet-1
SELF_BUILD_DEVNET ?= ../eth-cl-refs/devnet
test-self-build: $(BUILD)/self-build-test
	python3 -B tests/self_build.py $< --cache $(SELF_BUILD_CAPTURE) --devnet $(SELF_BUILD_DEVNET)
