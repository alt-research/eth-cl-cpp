# The checkpoint API is a separate process with no JWT or private keys.
include tools/light_req.mk
all: $(BUILD)/beacon-rest
$(BUILD)/src/rest_main.o: CPPFLAGS += -I.deps
$(BUILD)/src/rest_main.o: .deps/json.hpp
REST_BLOBS := $(COLUMN_VERIFICATION) $(addprefix $(BUILD)/src/,archive_columns.o column_responder.o build_columns.o recover_columns.o)
$(BUILD)/beacon-rest: $(LIGHT_REQ_OBJS) $(REST_BLOBS) $(BUILD)/src/rest_main.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
