$(BUILD)/attestation-test: $(BASE) $(addprefix $(BUILD)/src/,keystore.o journal.o xmss_sign.o) $(BUILD)/tests/attestation.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-attestation
test-attestation: $(BUILD)/attestation-test
	python3 -B tests/attestation.py $(BUILD)/attestation-test
test: test-attestation
