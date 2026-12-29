# Test only. The fixture is pinned by digest by tests/build_blob.py.
$(BUILD)/tests/build_blob.o: CPPFLAGS += -I.deps
$(BUILD)/tests/build_blob.o: .deps/json.hpp
$(BUILD)/build-blob-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o network.o kzg.o ckzg.o build_payload.o build_columns.o) $(BUILD)/tests/build_blob.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
