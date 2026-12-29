# Read-only, authenticated Engine blob pool access and disposable EL tests.
$(BUILD)/src/get_blobs.o $(BUILD)/tests/get_blobs.o: CPPFLAGS += -I.deps
$(BUILD)/src/get_blobs.o $(BUILD)/tests/get_blobs.o: .deps/json.hpp
$(BUILD)/get-blobs-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o kzg.o ckzg.o build_columns.o recover_columns.o get_blobs.o) $(BUILD)/tests/get_blobs.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

.PHONY: test-get-blobs
GET_BLOBS_EXECUTION ?= $(BUILD)/eth-cpp-orb-local
GET_BLOBS_FIXTURE ?= ../eth-c++/tests/blob.json
test-get-blobs: $(BUILD)/get-blobs-test
	python3 -B tests/get_blobs.py $< $(GET_BLOBS_EXECUTION) --fixture $(GET_BLOBS_FIXTURE)
