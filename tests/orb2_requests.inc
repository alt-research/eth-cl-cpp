// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_requests() {
    const Spec old(false, Fork::Izar);
    auto orb2 = old;
    orb2.orb_devnet_2 = true;
    ExecutionRequests requests;
    requests.builder_deposits.push_back({});
    requests.builder_deposits.edit(0).signature.back() = 42;
    Buffer legacy(185);
    legacy.front() = 3;
    legacy.back() = 42;
    const auto prior = encode(old, requests);
    ensure(prior.size() == 28 + 184 && offset_at(prior, 0) == 28 &&
               encoded_requests(old, requests) == std::vector<Buffer>{legacy},
           "legacy Izar request layout changed");

    ValidatorDepositRequest validator;
    validator.pubkey[0] = 11;
    validator.vrf_root[0] = 12;
    validator.execution_address[0] = 13;
    validator.max_effective_balance = 14;
    validator.amount = 15;
    requests.validator_deposits.push_back(validator);
    PqBuilderDepositRequest builder;
    builder.pubkey[0] = 21;
    builder.execution_address[0] = 22;
    builder.amount = 23;
    requests.pq_builder_deposits.push_back(builder);

    // Type bytes belong to Engine requests only. Check each field offset
    // independently of the C++ container visitor and the SSZ decoder.
    Buffer v(117), b(69);
    v[0] = 7;
    v[1] = 11;
    v[41] = 12;
    v[81] = 13;
    v[101] = 14;
    v[109] = 15;
    b[0] = 8;
    b[1] = 21;
    b[41] = 22;
    b[61] = 23;
    ensure(encoded_requests(orb2, requests) == std::vector<Buffer>{legacy, v, b},
           "wrong EIP-8394 request tags or data");
    rejects([&] { encoded_requests(old, requests); });
    Buffer expected(36);
    for (usize i = 0; i < 9; ++i)
        offset_to(expected, i * 4, i < 4 ? 36 : i < 8 ? 220 : 336);
    for (const auto *request : {&legacy, &v, &b})
        append(expected, View(*request).subspan(1));
    ensure(encode(orb2, requests) == expected && decode<ExecutionRequests>(orb2, expected) == requests,
           "wrong Orb 2 execution request layout");
    rejects([&] { decode<ExecutionRequests>(orb2, prior); });
    rejects([&] { decode<ExecutionRequests>(old, expected); });
    expected.pop_back();
    rejects([&] { decode<ExecutionRequests>(orb2, expected); });

    const std::array<Root, 9> roots{
        hash_tree_root(orb2, requests.deposits), hash_tree_root(orb2, requests.withdrawals),
        hash_tree_root(orb2, requests.consolidations), hash_tree_root(orb2, requests.builder_deposits),
        hash_tree_root(orb2, requests.builder_exits), hash_tree_root(orb2, requests.validator_pq_registrations),
        hash_tree_root(orb2, requests.builder_pq_registrations), hash_tree_root(orb2, requests.validator_deposits),
        hash_tree_root(orb2, requests.pq_builder_deposits)};
    ensure(hash_tree_root(orb2, requests) == pair_hash(merkleize(roots, 9, true), number_chunk(511)),
           "wrong Orb 2 request active fields");
    auto limit = [&](auto &list) {
        while (list.size() < 64)
            list.push_back({});
        auto bytes = encode(orb2, list);
        list.push_back({});
        rejects([&] { encode(orb2, list); });
        bytes.resize(bytes.size() + bytes.size() / 64);
        using Rows = std::remove_cvref_t<decltype(list)>;
        rejects([&] { decode<Rows>(orb2, bytes); });
    };
    limit(requests.builder_deposits);
    limit(requests.validator_deposits);
    limit(requests.pq_builder_deposits);
}
