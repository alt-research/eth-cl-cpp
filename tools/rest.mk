# The checkpoint API uses a local Engine JWT only for optional follow validation.
include tools/light_req.mk
all: $(BUILD)/beacon-rest
$(BUILD)/src/rest_main.o: CPPFLAGS += -I.deps
$(BUILD)/src/rest_main.o: .deps/json.hpp
REST_BLOBS := $(COLUMN_VERIFICATION) $(addprefix $(BUILD)/src/,archive_columns.o column_responder.o build_columns.o recover_columns.o)
$(BUILD)/beacon-rest: $(LIGHT_REQ_OBJS) $(REST_BLOBS) $(addprefix $(BUILD)/src/,rest_main.o network.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

.PHONY: test-upstream-rest
UPSTREAM_REST_REFS ?= ../eth-cl-refs
test-upstream-rest: $(BUILD)/beacon-rest
	python3 -B tests/upstream_rest.py $< "$(UPSTREAM_REST_REFS)"
