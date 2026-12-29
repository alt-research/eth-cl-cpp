# Req/Resp validation and compatibility tests. Optional argument: reference directory.
$(BUILD)/reqresp: $(BASE) $(BUILD)/src/proof.o $(BUILD)/src/wire.o $(BUILD)/src/reqresp.o $(BUILD)/tests/reqresp.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-reqresp
test-reqresp: $(BUILD)/reqresp
	$(BUILD)/reqresp
test: test-reqresp
