# Shared verified branch for REST and the four light client req/resp protocols.
LIGHT_REQ_OBJS := $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o collection.o light.o proof.o wire.o reqresp.o archive_req.o light_req.o)
$(BUILD)/light-req-test: $(LIGHT_REQ_OBJS) $(BUILD)/tests/light_req.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
