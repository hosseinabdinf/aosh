# Ace of SPADE scheme for Poulpy

AoS lets a user test where one authorized value occurs in an encrypted vector. A trusted curator issues a query key for an exact pair of owner identifier and value. The resulting Boolean mask preserves the original vector order. For example, a key for `(b"owner", 2)` applied to an encryption of `[1, 2, 2, 4]` for that owner yields `[false, true, true, false]`.

This crate contains the cryptographic scheme. For signed messages, key delivery, access policy, and a live walkthrough, use the [protocol example](../../examples/aos/README.md).

**Research use only.** The three presets use small LWE dimensions. Identity-hash collisions can cause false matches, and the shifted key sampler is variable-time. The analysis states the correctness bounds and assumptions behind the selective privacy argument. Use synthetic data with these presets. [Correctness and privacy analysis](ANALYSIS.md)

## Run and integrate

Run the following from the Poulpy checkout with the Rust toolchain selected by the repository.

```sh
cargo test --locked -p poulpy-aosh
cargo bench --locked -p poulpy-cpu-portable --bench aosh_scheme -- --quick
```

A workspace crate can use the scheme with the portable scalar `Z/q` backend.

```toml
[dependencies]
poulpy-aosh.workspace = true
poulpy-cpu-portable.workspace = true
rand.workspace = true
```

Outside the workspace, point the two Poulpy dependencies at `schemes/poulpy-aosh` and `backends/poulpy-cpu-portable` in your Poulpy checkout and use `rand` 0.10. The scheme crate is workspace-local and marked `publish = false`.

## Query an encrypted vector

```rust
use poulpy_aosh::{Preset, PublicKey, setup_with};
use poulpy_cpu_portable::kernels::zq::ZqModulus;

type PortableModulus = ZqModulus<[u64; 1]>;

fn main() -> Result<(), &'static str> {
    let mut rng = rand::rng();
    let owner_id = b"owner";
    let query = 2;

    // Curator. Keep the master key private.
    let (public, master) = setup_with::<PortableModulus>(Preset::Small, &mut rng);
    let query_key = master.derive_key(owner_id, query, &mut rng);

    // Owner. Encrypt using the public key and the same owner identifier.
    let ciphertext = public.encrypt(owner_id, &[1, 2, 2, 4], &mut rng);

    // User. Parse objects delivered by the protocol and decode the match mask.
    let public = PublicKey::<PortableModulus>::from_bytes(&public.to_bytes())?;
    let query_key = public.read_query_key(&query_key.to_bytes())?;
    let ciphertext = public.read_ciphertext(&ciphertext.to_bytes())?;
    let mask = public.decrypt_matches(&query_key, &ciphertext)?;

    assert_eq!(mask, [false, true, true, false]);
    Ok(())
}
```

The example keeps all roles in one program to show the API. In the protocol, the curator authenticates the user and seals the query key for delivery. Only the curator holds the master key. A user who receives a query key can reuse it offline with ciphertexts for the same setup.

## API and data model

| Operation | Inputs and result |
| --- | --- |
| `setup_with::<Modulus>` | Takes a preset and a cryptographic RNG. Returns a public key and a master key for a fresh setup. `setup` selects Small. |
| `MasterKey::derive_key` | Takes an owner byte string, one `u64` value, and a cryptographic RNG. Returns a query key for that pair. Each call samples a fresh preimage. |
| `PublicKey::encrypt` | Takes an owner byte string, a slice of `u64` values, and a cryptographic RNG. Returns a randomized ciphertext. |
| `PublicKey::decrypt_matches` | Takes a query key and ciphertext from the same setup. Returns one Boolean per position. An empty ciphertext yields an empty mask. |
| `PublicKey::decrypt_observed` | Computes the same mask and invokes a callback for each check with the zero-based position and check indices, scalar component, residual, public bit, and decoded bit. |

Owner identifiers are case-sensitive byte sequences. Issuance and encryption must use the exact same bytes. Independently generated setups are incompatible even when they use the same preset. The returned mask describes matches. It does not contain the underlying plaintext values.

Query keys and ciphertexts are bound to a setup fingerprint. The byte readers validate type, length, setup where applicable, and canonical residues. The fingerprint and parsers provide format and setup checks. Authenticate public parameters and ciphertexts and deliver query keys confidentially. The raw crate leaves authorization and transport to its caller. The master key has no public byte encoding.

## Presets and construction

| Preset | LWE dimension `n` | Random columns | Gadget columns | Total columns `m` | Checks per position |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small | 2 | 104 | 34 | 138 | 32 |
| Medium | 4 | 208 | 68 | 276 | 48 |
| Large | 6 | 312 | 102 | 414 | 64 |

All presets use prime modulus 65,537, centered encryption error width 1, and key Gaussian width 64 in the exponent convention `exp(-x²/(2σ²))`. SHA-256 with a counter and rejection sampling maps the encoded owner/value pair into the LWE target space. Setup generates a binary gadget trapdoor, and key issuance uses it to sample a short preimage. Encryption uses independent LWE randomness for each public check bit. Decryption computes a modular residual per check and accepts a position when every decoded bit agrees with its public bit. [Scheme implementation](src/lib.rs) · [Trapdoor and key sampling](src/trapdoor.rs)

## Serialized objects

All multibyte integers are big-endian. Matrix and ciphertext residues occupy four bytes each. A query key or ciphertext can be read using the appropriate `PublicKey` method. Here `L` is the number of positions and `ell` is the number of checks per position.

| Object | Encoding | Size in bytes |
| --- | --- | ---: |
| Public key | `AOP1`, one-byte preset ID, row-major public matrix | `5 + 4*n*m` |
| Query key | `AOQ1`, 32-byte setup fingerprint, key coefficients | `36 + 4*m` |
| Ciphertext | `AOC1`, 32-byte setup fingerprint, eight-byte check count, checks in position order | `44 + L*ell*(1 + 4*(1+m))` |

Each ciphertext check contains its one-byte public bit, one scalar residue, and `m` vector residues. [Wire implementation](src/wire.rs)

## Benchmark coverage

The runner measures setup, key derivation, encryption, and match decoding. It sweeps 1, 16, 128, and 1,024 positions across all three presets and reports latency, position throughput, and encoded object sizes. Remove `-- --quick` from the benchmark command for the default Criterion sampling profile.
