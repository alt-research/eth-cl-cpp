# Read-only evidence from an anchored branch of signed Izar beacon blocks.
all: $(BUILD)/inclusion
.PHONY: test-orb-observe
test: test-orb-observe
test-orb-observe:
	python3 -B tests/orb_observe.py
$(BUILD)/inclusion: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/src/inclusion.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
