# Checked Engine pool plus peer recovery. The test uses loopback only.
$(BUILD)/src/availability.o $(BUILD)/tests/availability.o: CPPFLAGS += -I.deps
$(BUILD)/src/availability.o $(BUILD)/tests/availability.o: .deps/json.hpp
$(BUILD)/availability-test: $(BASE) $(EXECUTION) $(COLUMN_SYNC_OBJECTS) $(addprefix $(BUILD)/src/,network.o get_blobs.o availability.o) $(BUILD)/tests/availability.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

.PHONY: test-availability
AVAILABILITY_VECTORS ?= ../eth-cl-refs/vectors/tests
test-availability: $(BUILD)/availability-test
	python3 -B tests/availability.py $< --vectors $(AVAILABILITY_VECTORS)
