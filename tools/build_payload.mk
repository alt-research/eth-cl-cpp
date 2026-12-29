# Proposer-side Bogota Engine payload assembly and round-trip checks.
$(BUILD)/src/build_payload.o $(BUILD)/src/build_payload_main.o: CPPFLAGS += -I.deps
$(BUILD)/src/build_payload.o $(BUILD)/src/build_payload_main.o: .deps/json.hpp
all: $(BUILD)/build-payload
$(BUILD)/build-payload: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o kzg.o ckzg.o build_payload.o self_build.o build_payload_main.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
