# Ace of SPADE protocol example

This example runs the AoS owner, curator, and user protocol in one Rust process. The owner uploads an encrypted vector. The curator enforces access policy and issues a query key for an owner/value pair. The user retrieves the ciphertext and computes the match mask locally. The roles exchange real signed byte messages in memory.

Use synthetic data with the three research presets. The protocol's signatures and sealed messages protect the example transport. The underlying scheme has experimental LWE parameters and a variable-time key sampler. [Scheme guide](../../schemes/poulpy-aosh/README.md) · [Security analysis](../../schemes/poulpy-aosh/ANALYSIS.md)

## Run from the command line

Run these commands from the Poulpy checkout with the Rust toolchain selected by the repository.

```sh
cargo run --release --locked -p poulpy-aos-protocol -- medium
```

The demo encrypts `[1, 2, 2, 4]` and queries for `2`. A successful run prints the following result.

```text
Medium: [false, true, true, false]
```

The available presets are `small`, `medium`, and `large`. With no argument, the demo uses `small`. To supply values or inspect the live events, put `--trace` first, followed by the preset, the query, and 1–16 vector entries. The query and entries are decimal `u64` values.

```sh
cargo run --release --locked -p poulpy-aos-protocol -- --trace small 7 3 7 7 1
```

This emits one JSON object per line. The final line contains `"event":"result"` and the mask `[false,true,true,false]`. Earlier events report signed packet lengths and hexadecimal previews, the encoded ciphertext length, and the residual and decoded bit for each check. Every run creates fresh keys and ciphertexts.

## Interactive protocol lab

Install Python 3 and run the local launcher from the repository root. It builds the Rust release executable and listens on loopback.

```sh
python3 examples/aos/web/serve.py
```

Open **http://127.0.0.1:8765/**, enter 1–16 comma- or whitespace-separated synthetic values, choose a query and preset, and select **Run protocol**. Expand any transcript entry to see its packet byte preview. Select a match-mask bit to inspect the modular calculation and per-check results for that position. Each browser run streams events directly from a fresh Rust transcript. Press Ctrl+C in the server terminal to stop it. Use `--port 8766` if port 8765 is already in use.

### Datasets

AoS has two dataset use cases. Hypnogram analysis locates occurrences and runs of an authorized sleep-stage label. Genomic-record analysis locates and counts authorized dinucleotide matches. The dataset guides describe the bundled files, the source citations, and how the records map to AoS queries. [SIESTA hypnograms](dataset/hypnogram/README.md) · [Harvard Dataverse SNP profiles](dataset/dna/README.md)

### DNA lab

Open **http://127.0.0.1:8765/dna** and choose a synthetic DNA file. Plain TXT files use one sequence per nonempty line. FASTA records may wrap across lines. The browser reads the file locally and sends only the selected encoded windows to the loopback server.

Choose a sequence, a pattern length from 1 to 32 bases, and up to 16 overlapping windows. Use the slider or enter a one-based start position. Windows containing ambiguous bases are marked as skipped. Select **Encrypt selection**, enter a pattern of the chosen length, then select **Decrypt & find matches** to see the decoded mask and one-based match positions. Each encrypted selection accepts one query and expires after five minutes.

### Remote SSH

When the checkout is remote, run this command on your local machine with your normal SSH destination. Then start the launcher in the remote shell and open the same loopback URL in your local browser.

```sh
ssh -L 8765:127.0.0.1:8765 user@remote-host
```

VS Code Remote SSH users can forward port 8765 from the **Ports** view.

## Protocol walkthrough

| Message | Direction | Payload and action |
| --- | --- | --- |
| `mj` | Owner → curator | Register the sealed private owner identifier under the enrolled owner handle. |
| `m1` | Curator → owner | Deliver the AoS public parameters used for encryption. |
| `m2` | User → curator | Request a key for a public owner handle and query value. The curator checks the grant and remaining quota. |
| `m3` | Curator → user | Deliver the public parameters and the query key sealed to the enrolled recipient. |
| `m4` | Owner → curator | Upload a ciphertext and record ID. The curator verifies its setup and encoding and stores it under the owner and record ID. |
| `m5` | User → curator | Request a stored record by owner handle and record ID. The curator checks the record grant. |
| `m6` | Curator → user | Return the signed ciphertext. The user verifies the response, parses the ciphertext, and runs local match decoding. |

Role contacts are provisioned through trusted enrollment. The example uses ML-DSA-65 to sign the header and payload. The header includes message type, sender, recipient, per-sender request number, and timestamp. The private identifier in `mj` and query key in `m3` use a fresh ML-KEM-768 encapsulation and a single-use ChaCha20-Poly1305 key. The header is associated data for sealing. The public owner handle and query value in `m2` are visible to observers. [Transport implementation](src/transport.rs)

The curator accepts strictly increasing request numbers per sender, with timestamps within 60 seconds of its clock. A response must match the request's corresponding reply header. Successful issuance consumes quota. Whenever authorized users request the same pair, the curator seals a copy of the cached query key separately for each recipient. An issued key can be used offline. The curator keeps credentials, grants, records, and replay state in memory for one session. Serialized signed packets are capped at 16 MiB. [Curator and role implementation](src/lib.rs)

## Drive the protocol from Rust

Use the convenience function `run` for a fresh transcript with a single authorized query. The fourth argument supplies the Unix timestamp in seconds for the in-process run.

```rust
use poulpy_aos_protocol::run;
use poulpy_aosh::Preset;

fn main() -> anyhow::Result<()> {
    let mask = run(Preset::Small, &[3, 7, 7, 1], 7, 100)?;
    assert_eq!(mask, [false, true, true, false]);
    Ok(())
}
```

For custom state and grants, create a `Curator` and `Party` values, enroll their contacts, and set separate permissions with `grant` and `grant_record`. Call `register`, `obtain_key`, `upload`, and `retrieve` through the relevant party, incrementing that party’s request number after accepted messages. Use `run_observed` to receive wire, encryption, and check events from the full transcript. [Two-owner, two-user integration example](tests/transcript.rs)

## Tests and benchmarks

```sh
cargo test --locked -p poulpy-aos-protocol
cargo bench --locked -p poulpy-aos-protocol --bench aosh_protocol -- --quick
```

Criterion covers all three presets at 4 and 16 positions. It measures the full transcript with fresh enrollment, registration, initial and cached issuance, signed upload, signed retrieval, local decoding, and batches of one or four sequential retrieve-and-decode requests against a stored record. The runner reports the byte size of all seven signed messages. Timings include the corresponding encoding and cryptographic operations and exclude network transit and disk I/O. Remove `-- --quick` for the default Criterion sampling profile.

### Full-file dataset benchmarks

The `aosh_datasets` runner makes one end-to-end pass per selected preset. The bundled defaults are `b000101.txt` with sleep-stage query `2` and `F_G200215433.txt` with dinucleotide query `AC`.

```sh
cargo bench --locked -p poulpy-aos-protocol --bench aosh_datasets -- hypnogram all
cargo bench --locked -p poulpy-aos-protocol --bench aosh_datasets -- dna all
```

Select `small`, `medium`, or `large` to run a single preset. Add an absolute TXT path and a query after the preset to override the defaults. The hypnogram reader accepts whitespace-separated integer labels. The DNA reader tests every overlapping two-base window within each nonempty line and reports windows skipped for ambiguous bases. [Hypnogram dataset](dataset/hypnogram/README.md) · [DNA dataset](dataset/dna/README.md)

The runner uploads records of up to 128 positions and starts a fresh curator session after each 4,096 positions to bound memory. Each session reuses one query key for its records. It compares every decoded position against plaintext and fails on a disagreement. The report includes total time, position throughput, time by protocol stage, match counts, and encoded ciphertext sizes. Total time also includes verification and ciphertext size accounting. A full genomic run takes several minutes across all presets.

```sh
cargo bench --locked -p poulpy-aos-protocol --bench aosh_datasets -- --test
```
