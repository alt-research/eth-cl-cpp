# Offline Izar deposit inclusion checks. No wallet, signer or Engine transport.
all: $(BUILD)/deposit-check
$(BUILD)/deposit-check: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/src/deposit_check.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-deposit-check
DEPOSIT_CHECK_CAPTURE ?= build/public-columns-orb
DEPOSIT_CHECK_CONFIG ?= ../eth-cl-refs/orb-devnet-1/cl/config.yaml
test-deposit-check: $(BUILD)/deposit-check $(BUILD)/beacon
	python3 -B tests/deposit_check.py $< --capture $(DEPOSIT_CHECK_CAPTURE) --config $(DEPOSIT_CHECK_CONFIG)
