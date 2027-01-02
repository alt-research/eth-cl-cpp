// SPDX-License-Identifier: GPL-3.0-only
// Linux, 64-bit. See PERFORMANCE-COVERAGE.md for the pinned workspace.
use std::time::Instant;

unsafe extern "C" {
    fn clock() -> i64;
}

fn main() {
    for pass in 0..=4 {
        let mut seed = [0u8; 32];
        seed[0] = pass;
        let input = (0..644039usize).collect();
        let start_cpu = unsafe { clock() };
        let start = Instant::now();
        let items = swap_or_not_shuffle::shuffle_list(input, 90, &seed, false).unwrap();
        let seconds = start.elapsed().as_secs_f64();
        let cpu = (unsafe { clock() } - start_cpu) as f64 / 1e6;
        if pass != 0 {
            let flat: Vec<u8> = items.iter().flat_map(|x| x.to_le_bytes()).collect();
            let digest = ethereum_hashing::hash_fixed(&flat);
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            println!("{pass} {seconds} {cpu} 0x{hex}");
        }
    }
}
