# Offline validator lifecycle, Electra consolidation and withdrawal checks.
$(BUILD)/tests/upstream_consensus.o: CPPFLAGS += -I.deps
$(BUILD)/tests/upstream_consensus.o: .deps/json.hpp
$(BUILD)/upstream-consensus: $(BASE) $(BUILD)/tests/upstream_consensus.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-upstream-consensus
UPSTREAM_CONSENSUS_REFS ?= ../eth-cl-refs
test-upstream-consensus: $(BUILD)/upstream-consensus
	python3 -B tests/upstream_consensus.py $< "$(UPSTREAM_CONSENSUS_REFS)"
