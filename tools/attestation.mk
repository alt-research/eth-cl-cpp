$(BUILD)/attestation-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o keystore.o journal.o xmss_sign.o) $(BUILD)/tests/attestation.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
.PHONY: test-attestation
test-attestation: $(BUILD)/attestation-test
	python3 -B tests/attestation.py $(BUILD)/attestation-test
test: test-attestation
