# Offline reconstruction from authenticated signed-block fixtures.
$(BUILD)/recover-columns-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o kzg.o ckzg.o build_columns.o recover_columns.o proof.o wire.o reqresp.o column_responder.o column_sync.o) $(BUILD)/tests/recover_columns.o $(BUILD)/tests/column_sync.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-recover-columns
RECOVER_COLUMNS_VECTORS ?= ../eth-cl-refs/vectors/tests
test-recover-columns: $(BUILD)/recover-columns-test
	python3 -B tests/recover_columns.py $< --vectors $(RECOVER_COLUMNS_VECTORS)
