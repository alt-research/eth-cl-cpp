$(BUILD)/izar-pool-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o izar_pool.o) $(BUILD)/tests/izar_pool.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-izar-pool
IZAR_POOL_CAPTURE ?= $(BUILD)/orb-devnet-1
test-izar-pool: $(BUILD)/izar-pool-test
	python3 -B tests/izar_pool.py $< --cache $(IZAR_POOL_CAPTURE)
