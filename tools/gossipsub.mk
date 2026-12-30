# Isolated Ethereum GossipSub wire codec and framed stream regressions.
$(BUILD)/gossipsub-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o wire.o topics.o gossipsub.o) $(BUILD)/tests/gossipsub.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-gossipsub
test: test-gossipsub
test-gossipsub: $(BUILD)/gossipsub-test
	$(BUILD)/gossipsub-test
