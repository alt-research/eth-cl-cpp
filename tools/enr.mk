# Verify signed discovery records with OpenSSL 3.
$(BUILD)/src/enr.o: CPPFLAGS += $(NET_INCLUDES) -I.deps/ethash/include
$(BUILD)/src/enr.o: | .deps/ethash.ready
$(BUILD)/enr-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o) $(BUILD)/tests/enr.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-enr
test-enr: $(BUILD)/enr-test
	$<
