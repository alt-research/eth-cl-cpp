$(BUILD)/peer-directory-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o peer_directory.o) $(BUILD)/tests/peer_directory.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-peer-directory
test-peer-directory: $(BUILD)/peer-directory-test
	$<

$(BUILD)/src/peer_main.o: CPPFLAGS += -I.deps -I.deps/yaml/include $(NET_INCLUDES)
$(BUILD)/src/peer_main.o: .deps/json.hpp | .deps/yaml.ready
DISCOVERY := $(addprefix $(BUILD)/src/,discovery.o discovery_messages.o discovery_session.o)
$(BUILD)/src/discovery.o: CPPFLAGS += $(NET_INCLUDES)
$(BUILD)/src/discovery_session.o $(BUILD)/tests/discovery_session.o: CPPFLAGS += $(NET_INCLUDES) -I.deps/ethash/include
$(BUILD)/src/discovery_session.o $(BUILD)/tests/discovery_session.o: | .deps/ethash.ready
$(BUILD)/beacon-peers: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o peer_directory.o peer_main.o) $(DISCOVERY) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
all: $(BUILD)/beacon-peers
.PHONY: test-peer-cli
test-peer-cli: $(BUILD)/beacon-peers
	python3 -B tests/peer_cli.py $<
test: test-enr test-peer-directory test-peer-cli test-discovery

$(BUILD)/discovery-messages-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o discovery_messages.o) $(BUILD)/tests/discovery_messages.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/discovery-session-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o enr.o discovery_session.o) $(BUILD)/tests/discovery_session.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-discovery test-discovery-geth
test-discovery: $(BUILD)/discovery-messages-test $(BUILD)/discovery-session-test
	$(BUILD)/discovery-messages-test
	$(BUILD)/discovery-session-test

# Optional independent loopback oracle. The client itself only uses C++.
GETH ?= ../eth-cl-refs/geth
$(BUILD)/discovery-geth: tests/discovery_geth.go $(GETH)/go.mod $(GETH)/go.sum
	@mkdir -p $(@D)
	GOWORK=off go build -C "$(GETH)" -mod=readonly -o "$(abspath $@)" "$(abspath $<)"
$(BUILD)/discovery-multipart: tests/discovery_multipart.go $(GETH)/go.mod $(GETH)/go.sum
	@mkdir -p $(@D)
	GOWORK=off go build -C "$(GETH)" -mod=readonly -o "$(abspath $@)" "$(abspath $<)"
test-discovery-geth: $(BUILD)/beacon-peers $(BUILD)/discovery-geth $(BUILD)/discovery-multipart
	python3 -B tests/discovery_geth.py $< $(BUILD)/discovery-geth
	python3 -B tests/discovery_multipart.py $< $(BUILD)/discovery-multipart
