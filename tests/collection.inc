// SPDX-License-Identifier: GPL-3.0-only
void collection_case(const Spec &s, const fs::path &dir) {
    auto initial = load<BeaconState>(s, dir, "initial_state");
    auto genesis = initial.genesis_validators_root;
    auto b = zero<BeaconBlock>(s);
    b.state_root = hash_tree_root(s, initial);
    if (s.has(Fork::Gloas))
        b.body.signed_execution_payload_bid.message = initial.latest_execution_payload_bid;
    ensure(hash_tree_root(s, b.body) == initial.latest_block_header.body_root, "wrong initial block");
    LightCollector collector(s, b, initial);
    std::map<Root, Forked<BeaconState>> states;
    states.try_emplace(hash_tree_root(s, b), s.fork, std::move(initial));
    auto fork = [&](const J &j) { return digest_fork(s, fixed<4>(j.at("fork_digest")), genesis); };
    auto same = [&](const J &record, const string &key, const auto &value) {
        if (!value) {
            if (record.contains(key))
                throw Invalid("missing light update");
            return;
        }
        auto &row = record.at(key);
        auto file = row.at("data").get<string>();
        ensure(fs::path(file).filename() == file, "invalid fixture path");
        if (value->first != fork(row) ||
            encode(s.at(value->first), value->second) != read_file(dir / (file + ".ssz_snappy")))
            throw std::runtime_error(key + " differs from " + file);
    };
    auto steps = yaml(dir / "steps.yaml");
    usize n = 0;
    ensure(!steps.empty(), "missing collection steps");
    for (const auto &row : steps) {
        ++n;
        try {
            ensure(row.contains("new_block") || row.contains("new_head"), "unknown collection step");
            if (row.contains("new_block")) {
                auto &data = row.at("new_block");
                auto schema = s.at(fork(data));
                auto signed_block = load<SignedBeaconBlock>(schema, dir, data.at("data"));
                auto &block = signed_block.message;
                auto &[from, pre] = states.at(block.parent_root);
                auto post = pre;
                Shared shared;
                Step step(s.at(from), post, shared);
                step.apply(signed_block);
                ensure(step.s.fork == schema.fork, "wrong block fork");
                collector.block(block, post);
                states.try_emplace(hash_tree_root(schema, block), schema.fork, std::move(post));
            }
            if (!row.contains("new_head"))
                continue;
            auto &h = row.at("new_head");
            collector.select(fixed(h.at("head_block_root")));
            auto &checks = h.at("checks");
            ensure(collector.finalized() == point(checks.at("latest_finalized_checkpoint")),
                   "unexpected finalized checkpoint");
            ensure(collector.bootstraps().size() == checks.at("bootstraps").size(),
                   "wrong bootstrap count");
            for (auto &m : checks.at("bootstraps")) {
                auto it = collector.bootstraps().find(fixed(m.at("block_root")));
                same(m, "bootstrap", it == collector.bootstraps().end() ? nullptr : &it->second);
            }
            for (auto &m : checks.at("best_updates")) {
                auto it = collector.best().find(num(m.at("period")));
                same(m, "update", it == collector.best().end() ? nullptr : it->second.get());
            }
            same(checks, "latest_finality_update", collector.finality());
            same(checks, "latest_optimistic_update", collector.optimistic());
        } catch (const std::exception &e) {
            throw std::runtime_error("step " + std::to_string(n) + " " + e.what());
        }
    }
}
