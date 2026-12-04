use anyhow::{Context, Result, bail, ensure};
use poulpy_aos_protocol::{Curator, transport::Party};
use poulpy_aosh::Preset;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const CHUNK_SIZE: usize = 128;
const SESSION_SIZE: usize = 4096;
const USAGE: &str = "cargo bench -p poulpy-aos-protocol --bench aosh_datasets -- \
                     <hypnogram|dna> <small|medium|large|all> [file] [query]";

struct Workload {
    query: u64,
    values: Vec<u64>,
    expected: Vec<bool>,
    skipped: usize,
}

fn hypnogram(text: &str, query: &str) -> Result<Workload> {
    let query = query.parse().context("expected an unsigned integer sleep-stage label")?;
    let values = text
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .context("expected whitespace-separated unsigned integer sleep-stage labels")?;
    let expected = values.iter().map(|&stage| stage == query).collect();
    Ok(Workload {
        query,
        values,
        expected,
        skipped: 0,
    })
}

fn dinucleotide(pair: &[u8]) -> Option<u64> {
    let [first, second] = *pair else { return None };
    let code = |base| b"ACGT".iter().position(|&symbol| symbol == base).map(|i| i as u64);
    Some(4 * code(first)? + code(second)?)
}

fn dna(text: &str, query: &str) -> Result<Workload> {
    let pattern = query.to_ascii_uppercase();
    let query = dinucleotide(pattern.as_bytes()).context("expected two query bases from A, C, G, T")?;
    let mut workload = Workload {
        query,
        values: Vec::new(),
        expected: Vec::new(),
        skipped: 0,
    };
    for (index, line) in text.lines().enumerate() {
        let sequence = line.trim().to_ascii_uppercase();
        ensure!(
            sequence.bytes().all(|base| b"ACGTRYSWKMBDHVN".contains(&base)),
            "expected one DNA sequence per nonempty line, invalid character on line {}",
            index + 1
        );
        for pair in sequence.as_bytes().windows(2) {
            if let Some(value) = dinucleotide(pair) {
                workload.values.push(value);
                workload.expected.push(pair == pattern.as_bytes());
            } else {
                workload.skipped += 1;
            }
        }
    }
    Ok(workload)
}

#[derive(Default)]
struct Measurements {
    setup_and_issue: Duration,
    encrypt: Duration,
    upload: Duration,
    retrieve: Duration,
    decode: Duration,
    ciphertext_bytes: u64,
    largest_ciphertext: usize,
    matches: usize,
    records: usize,
}

fn benchmark(preset: Preset, workload: &Workload) -> Result<()> {
    let positions = workload.values.len();
    ensure!(positions > 0, "input has no encodable positions");
    let sessions = positions.div_ceil(SESSION_SIZE);
    let mut stats = Measurements::default();
    let start = Instant::now();
    let mut processed = 0;
    for (session, batch) in workload.values.chunks(SESSION_SIZE).enumerate() {
        // Bound stored ciphertexts within each in-memory curator session.
        let phase = Instant::now();
        let now = 100;
        let owner = Party::new(1)?;
        let analyst = Party::new(2)?;
        let mut curator = Curator::new(preset)?;
        curator.enroll(owner.id, &owner.contact, None)?;
        curator.enroll(analyst.id, &analyst.contact, Some(1))?;
        curator.grant(analyst.id, owner.id, workload.query)?;
        let owner_id = rand::random::<[u8; 32]>();
        let public = owner.register(&mut curator, &owner_id, 1, now)?;
        let (params, key) = analyst.obtain_key(&mut curator, owner.id, workload.query, 1, now)?;
        stats.setup_and_issue += phase.elapsed();

        for (index, chunk) in batch.chunks(CHUNK_SIZE).enumerate() {
            let record = index as u64 + 1;
            let phase = Instant::now();
            let ciphertext = public.encrypt(&owner_id, chunk, &mut rand::rng());
            stats.encrypt += phase.elapsed();
            let bytes = ciphertext.to_bytes().len();
            stats.ciphertext_bytes += bytes as u64;
            stats.largest_ciphertext = stats.largest_ciphertext.max(bytes);

            let phase = Instant::now();
            curator.grant_record(analyst.id, owner.id, record)?;
            owner.upload(&mut curator, record, &ciphertext, record + 1, now)?;
            stats.upload += phase.elapsed();
            drop(ciphertext);

            let phase = Instant::now();
            let received = analyst.retrieve(&mut curator, &params, owner.id, record, record + 1, now)?;
            stats.retrieve += phase.elapsed();
            let phase = Instant::now();
            let mask = params.decrypt_matches(&key, &received).map_err(anyhow::Error::msg)?;
            stats.decode += phase.elapsed();

            let expected = &workload.expected[processed..processed + chunk.len()];
            ensure!(mask.len() == expected.len(), "{preset:?} returned the wrong mask length");
            if let Some(offset) = mask.iter().zip(expected).position(|(actual, expected)| actual != expected) {
                bail!(
                    "{preset:?} mask disagrees with plaintext at encoded position {}",
                    processed + offset + 1
                );
            }
            stats.matches += mask.iter().filter(|&&matched| matched).count();
            stats.records += 1;
            processed += chunk.len();
        }
        if sessions > 1 {
            eprintln!(
                "{preset:?}: session {}/{sessions}, {processed}/{positions} positions verified",
                session + 1
            );
        }
    }

    let seconds = start.elapsed().as_secs_f64();
    println!(
        "{preset:?} verified {positions} positions (matches={}, sessions={sessions}, records={})",
        stats.matches, stats.records
    );
    println!("  total {seconds:.3} s ({:.0} positions/s)", positions as f64 / seconds);
    println!(
        "  setup and issuance {:.3} s, encrypt {:.3} s, upload {:.3} s, retrieve {:.3} s, decode {:.3} s",
        stats.setup_and_issue.as_secs_f64(),
        stats.encrypt.as_secs_f64(),
        stats.upload.as_secs_f64(),
        stats.retrieve.as_secs_f64(),
        stats.decode.as_secs_f64()
    );
    println!(
        "  encoded ciphertext {} bytes total, {} bytes largest record",
        stats.ciphertext_bytes, stats.largest_ciphertext
    );
    Ok(())
}

fn smoke() -> Result<()> {
    let sleep = hypnogram(&"1 2 ".repeat(65), "2")?;
    assert_eq!(sleep.values.len(), 130);
    assert_eq!(sleep.expected.iter().filter(|&&matched| matched).count(), 65);
    let genome = dna("ACAC\ncaN\n", "ac")?;
    assert_eq!(genome.values, [1, 4, 1, 4]);
    assert_eq!(genome.expected, [true, false, true, false]);
    assert_eq!(genome.skipped, 1);
    assert!(hypnogram("1 error", "2").is_err());
    assert!(dna("AC!", "AC").is_err());
    assert!(dna("AC", "NN").is_err());
    benchmark(Preset::Small, &sleep)?;
    benchmark(Preset::Small, &genome)
}

fn main() -> Result<()> {
    // Cargo adds --bench when launching a harness-free target.
    let args: Vec<_> = std::env::args().skip(1).filter(|arg| arg != "--bench").collect();
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    if args == ["--test"] {
        return smoke();
    }
    ensure!((2..=4).contains(&args.len()), "{USAGE}");
    let kind = args[0].as_str();
    let presets = match args[1].as_str() {
        "small" => &[Preset::Small][..],
        "medium" => &[Preset::Medium][..],
        "large" => &[Preset::Large][..],
        "all" => &Preset::ALL[..],
        _ => bail!("{USAGE}"),
    };
    let (default_path, default_query) = match kind {
        "hypnogram" => ("dataset/hypnogram/b000101.txt", "2"),
        "dna" => ("dataset/dna/F_G200215433.txt", "AC"),
        _ => bail!("{USAGE}"),
    };
    let path = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(default_path));
    let query = args.get(3).map_or(default_query, String::as_str);
    let text = std::fs::read_to_string(&path).with_context(|| format!("could not read {}", path.display()))?;
    let workload = if kind == "dna" {
        dna(&text, query)?
    } else {
        hypnogram(&text, query)?
    };
    println!(
        "{kind} file {}, query {query}, skipped {} ambiguous windows",
        path.display(),
        workload.skipped
    );
    for &preset in presets {
        benchmark(preset, &workload)?;
    }
    Ok(())
}
