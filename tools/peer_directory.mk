$(BUILD)/peer-directory-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o peer_directory.o) $(BUILD)/tests/peer_directory.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-peer-directory
test-peer-directory: $(BUILD)/peer-directory-test
	$<

$(BUILD)/src/peer_main.o: CPPFLAGS += -I.deps $(NET_INCLUDES)
$(BUILD)/src/peer_main.o: .deps/json.hpp
$(BUILD)/beacon-peers: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o peer_directory.o peer_main.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
all: $(BUILD)/beacon-peers
.PHONY: test-peer-cli
test-peer-cli: $(BUILD)/beacon-peers
	python3 -B tests/peer_cli.py $<
test: test-enr test-peer-directory test-peer-cli
