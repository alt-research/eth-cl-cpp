# Req/Resp validation and compatibility tests. Optional argument: reference directory.
$(BUILD)/reqresp: $(BASE) $(BUILD)/src/proof.o $(BUILD)/src/wire.o $(BUILD)/src/reqresp.o $(BUILD)/tests/reqresp.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

$(BUILD)/wire-bench: $(BASE) $(BUILD)/src/wire.o $(BUILD)/tests/wire_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

$(BUILD)/reqresp-bench: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o proof.o wire.o reqresp.o) $(BUILD)/tests/reqresp_bench.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
