// SPDX-License-Identifier: GPL-3.0-only
// Read-only Orb devnet 1 deposit evidence. The supplied roots select the branch.
#include "cl/execution.hpp"
#include "cl/node.hpp"
#include <charconv>
#include <iostream>
#include <set>

using namespace cl;
namespace {
constexpr auto usage = R"(deposit-check CONFIG STATE ENVELOPE CHILD --state-root ROOT --target-root ROOT
  --block FILE              apply this signed block to STATE to obtain the envelope's post-state
  --pubkey KEY              40-byte Izar key or 48-byte zero-padded deposit key
  --deposit-index N         deposit contract request index, distinct from a validator index
  --amount-gwei N           require this exact amount
  --withdrawal ADDRESS      require this 20-byte execution address in the request
  --credentials ROOT        require all 32 bytes of the withdrawal credentials
  --data-root ROOT          require this SSZ DepositData root from deposit calldata
  --absent                  require absence of one key or index from this selected payload
Supply at least one selector (--pubkey or --deposit-index). ROOT and KEY use 0x hex.
)";
template <usize N> Bytes<N> fixed(std::string_view v) {
    ensure(v.starts_with("0x") && v.size() == 2 + 2 * N, "wrong hex width or prefix");
    Bytes<N> result;
    std::ranges::copy(unhex(v), result.begin());
    return result;
}
u64 decimal(std::string_view v) {
    u64 n{};
    auto [end, error] = std::from_chars(v.data(), v.data() + v.size(), n);
    ensure(error == std::errc{} && end == v.data() + v.size() && std::to_string(n) == v,
           "expected canonical unsigned decimal");
    return n;
}
struct Query {
    std::optional<Root> anchor, target, credentials, data_root;
    std::optional<Pubkey> key;
    std::optional<Address> withdrawal;
    std::optional<u64> index, amount;
    fs::path block;
    bool absent{};
};
Query parse(int argc, char **argv) {
    ensure(argc >= 5, usage);
    Query q;
    std::set<std::string_view> seen;
    for (int i = 5; i < argc; ++i) {
        std::string_view flag = argv[i];
        ensure(seen.insert(flag).second, "repeated option");
        if (flag == "--absent") {
            q.absent = true;
            continue;
        }
        ensure(++i < argc && *argv[i], "missing option value");
        std::string_view value = argv[i];
        if (flag == "--state-root")
            q.anchor = fixed<32>(value);
        else if (flag == "--target-root")
            q.target = fixed<32>(value);
        else if (flag == "--block")
            q.block = value;
        else if (flag == "--pubkey") {
            q.key = value.size() == 82 ? as_pubkey(fixed<40>(value)) : fixed<48>(value);
            ensure(is_pq_key(*q.key), "invalid Izar public key padding");
        } else if (flag == "--withdrawal")
            q.withdrawal = fixed<20>(value);
        else if (flag == "--credentials")
            q.credentials = fixed<32>(value);
        else if (flag == "--data-root")
            q.data_root = fixed<32>(value);
        else if (flag == "--deposit-index")
            q.index = decimal(value);
        else if (flag == "--amount-gwei")
            q.amount = decimal(value);
        else
            throw Invalid("unknown option");
    }
    ensure(q.anchor && q.target, "supply trusted state and child block roots");
    ensure(q.key || q.index, "supply a key or deposit index");
    ensure(!q.absent ||
               (!(q.key && q.index) && !q.amount && !q.credentials && !q.withdrawal && !q.data_root),
           "absence requires exactly one selector and no value assertions");
    return q;
}
void run(int argc, char **argv) {
    const auto q = parse(argc, argv);
    auto spec = read_network(text(argv[1]));
    ensure(spec.deposit_chain_id == 708091751 && spec.slots_per_epoch == 32 &&
               spec.slot_duration_ms == 12000 && spec.start_of(Fork::Izar) == 0 &&
               spec.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} &&
               spec.deposit_contract_address == fixed<20>("0x00000000219ab540356cbb839cbe05303d7705fa"),
           "expected Orb devnet 1 configuration");
    auto state = load_state(spec, read_file(argv[2]));
    ensure(spec.fork == Fork::Izar &&
               state.genesis_validators_root ==
                   fixed<32>("0x18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"),
           "expected Orb devnet 1 genesis");
    Options opts;
    opts.quiet = true;
    Chain chain(spec, state, opts);
    ensure(chain.root == *q.anchor, "trusted state root mismatch");
    if (!q.block.empty())
        chain.apply(read_file(q.block));
    ensure(state.slot == state.latest_block_header.slot &&
               state.slot == state.latest_execution_payload_bid.slot,
           "expected the payload block post-state");
    const auto parent = chain.head;
    const auto envelope = decode<SignedExecutionPayloadEnvelope>(chain.step.s, read_file(argv[3]));
    const auto request = verify_envelope(chain.step, envelope, parent);
    const auto &payload = request.execution_payload;
    ensure(execution_hash(chain.step.s, request) == payload.block_hash, "execution block hash mismatch");

    // A valid signed envelope alone does not decide whether the payload was
    // selected. The child authenticates the parent's requests and queues them.
    chain.apply(read_file(argv[4]));
    chain.finish();
    ensure(chain.head == *q.target, "trusted child root mismatch");
    ensure(state.latest_execution_payload_bid.parent_block_hash == payload.block_hash &&
               state.latest_block_hash == payload.block_hash,
           "child skipped the supplied payload");

    const auto &deposits = request.execution_requests.deposits;
    const DepositRequest *match = nullptr;
    for (const auto &d : deposits) {
        if ((q.key && d.pubkey != *q.key) || (q.index && d.index != *q.index))
            continue;
        ensure(!q.absent, "deposit present in selected payload");
        ensure(!match, "ambiguous deposit, specify a unique deposit index");
        match = &d;
    }
    ensure(match || q.absent, "no matching deposit in selected payload");
    if (match) {
        const auto &d = *match;
        ensure(is_pq_key(d.pubkey), "Izar ignores legacy deposit requests");
        const auto address = address_of(d.withdrawal_credentials);
        ensure(!q.amount || *q.amount == d.amount, "deposit amount mismatch");
        ensure(!q.withdrawal || *q.withdrawal == address, "withdrawal address mismatch");
        ensure(!q.credentials || *q.credentials == d.withdrawal_credentials,
               "withdrawal credentials mismatch");
        const DepositData data{d.pubkey, d.withdrawal_credentials, d.amount, d.signature};
        const auto root = hash_tree_root(chain.step.s, data);
        ensure(!q.data_root || *q.data_root == root, "deposit data root mismatch");
        const PendingDeposit row{d.pubkey, d.withdrawal_credentials, d.amount, d.signature, state.slot};
        const auto &queue = state.pending_deposits.items();
        ensure(std::ranges::find(queue, row) != queue.end(), "missing exact pending deposit");
        std::cout << "status included\ndeposit_index " << d.index << "\npubkey "
                  << hex(deposit_key(d.pubkey, d.withdrawal_credentials)) << "\namount_gwei " << d.amount
                  << "\nwithdrawal " << hex(address) << "\ncredentials " << hex(d.withdrawal_credentials)
                  << "\ndata_root " << hex(root) << "\npending_slot " << state.slot << "\n";
    } else {
        std::cout << "status absent\n";
        if (q.index)
            std::cout << "deposit_index " << *q.index << "\n";
        else
            std::cout << "pubkey " << hex(View(*q.key).subspan(8)) << "\n";
    }
    std::cout << "payload_slot " << payload.slot_number << "\npayload_block_root " << hex(parent)
              << "\nexecution_hash " << hex(payload.block_hash) << "\ndeposit_count " << deposits.size()
              << "\nchild_slot " << state.slot << "\nchild_root " << hex(chain.head)
              << "\nchild_state_root " << hex(chain.root) << "\n";
}
} // namespace

int main(int argc, char **argv) try {
    if (argc == 2 && std::string_view(argv[1]) == "--help")
        std::cout << usage;
    else
        run(argc, argv);
    return 0;
} catch (const std::exception &e) {
    std::cerr << "deposit-check: " << e.what() << '\n';
    return 1;
}
