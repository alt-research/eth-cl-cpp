# Offline Req/Resp and gossip checks from pinned client test sources.
$(BUILD)/tests/upstream_network.o: CPPFLAGS += -I.deps
$(BUILD)/tests/upstream_network.o: .deps/json.hpp
$(BUILD)/upstream-network: $(BASE) $(addprefix $(BUILD)/src/,proof.o wire.o reqresp.o topics.o) $(BUILD)/tests/upstream_network.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-upstream-network
UPSTREAM_NETWORK_REFS ?= ../eth-cl-refs
test-upstream-network: $(BUILD)/upstream-network
	python3 -B tests/upstream_network.py $< "$(UPSTREAM_NETWORK_REFS)"
