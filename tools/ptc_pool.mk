$(BUILD)/tests/ptc_pool.o: CPPFLAGS += -I.deps -I.deps/yaml/include
$(BUILD)/tests/ptc_pool.o: .deps/json.hpp | .deps/yaml.ready
$(BUILD)/ptc-pool-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o fork_choice.o confirmation.o gossip.o topics.o light.o proof.o collection.o kzg.o ckzg.o ptc_pool.o) $(BUILD)/tests/ptc_pool.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-ptc-pool
PTC_POOL_VECTORS ?= ../eth-cl-refs/vectors/tests
test-ptc-pool: $(BUILD)/ptc-pool-test
	python3 -B tests/ptc_pool.py $< --vectors $(PTC_POOL_VECTORS) --cache $(PTC_CAPTURE)
