# The checkpoint API is a separate process with no JWT or private keys.
all: $(BUILD)/beacon-rest
$(BUILD)/src/rest_main.o: CPPFLAGS += -I.deps
$(BUILD)/src/rest_main.o: .deps/json.hpp
$(BUILD)/beacon-rest: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o collection.o light.o proof.o wire.o reqresp.o archive_req.o rest_main.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
