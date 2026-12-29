# Disposable chain-31337 integration. No live network or validator keys.
$(BUILD)/tests/availability_engine.o: CPPFLAGS += -I.deps
$(BUILD)/tests/availability_engine.o: .deps/json.hpp
$(BUILD)/availability-engine-test: $(BASE) $(EXECUTION) $(COLUMN_SYNC_OBJECTS) $(addprefix $(BUILD)/src/,network.o build_payload.o get_blobs.o availability.o) $(BUILD)/tests/availability_engine.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

.PHONY: test-availability-engine
AVAILABILITY_EXECUTION ?= $(BUILD)/eth-cpp-orb-local
AVAILABILITY_FIXTURE ?= ../eth-c++/tests/blob.json
test-availability-engine: $(BUILD)/availability-engine-test
	python3 -B tests/availability_engine.py $< $(AVAILABILITY_EXECUTION) --fixture $(AVAILABILITY_FIXTURE)
