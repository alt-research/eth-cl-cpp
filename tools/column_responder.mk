$(BUILD)/column-responder-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o kzg.o ckzg.o build_columns.o wire.o proof.o reqresp.o column_responder.o) $(BUILD)/tests/column_responder.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-column-responder
COLUMN_RESPONDER_VECTORS ?= ../eth-cl-refs/vectors/tests
test-column-responder: $(BUILD)/column-responder-test
	python3 -B tests/column_responder.py $< --vectors $(COLUMN_RESPONDER_VECTORS)
