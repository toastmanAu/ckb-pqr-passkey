//! Cost probes (not consensus tests): where do kernel cycles go?
use ckb_testtool::ckb_types::bytes::Bytes;
use qa_host::spec::CodeRef;
use qa_vm_tests::*;

/// Appending bytes after the ELF image leaves it loadable but makes the kernel hash
/// more code, isolating the SHA-512 code-commitment cost per byte.
#[test]
fn sha512_code_commitment_cost_per_byte() {
    let mut cycles = Vec::new();
    for pad in [0usize, 200_000] {
        let mut env = Env::new();
        let mut elf = read_bin("verifier-fixture").to_vec();
        elf.extend(std::iter::repeat_n(0u8, pad));
        let bytes = Bytes::from(elf);
        env.fixture = Deployed {
            code: CodeRef::of(&bytes),
            len: bytes.len(),
            out_point: env.ctx.deploy_cell(bytes),
        };
        let spec = env.fixture_dual_spec();
        let (account, _) = env.create_account(&spec);
        cycles.push(env.spend(&account, 1, &[1, 2]).expect("spend"));
    }
    let per_byte = (cycles[1] - cycles[0]) as f64 / 200_000.0;
    println!("PROBE spend cycles {cycles:?}; code hashing ~{per_byte:.1} cycles/byte");
}
