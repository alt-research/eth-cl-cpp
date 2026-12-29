$(BUILD)/attestation-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o keystore.o journal.o xmss_sign.o) $(BUILD)/tests/attestation.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
