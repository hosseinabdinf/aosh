//! Measurements for the experimental scalar AoS preset.
use criterion::{BenchmarkId, Criterion, Throughput};
use poulpy_aosh::{Preset, setup_with};
use poulpy_hal::api::ZqModulusNew;
use rand::{SeedableRng, rngs::StdRng};

pub fn bench_aosh<Mod: ZqModulusNew<[u64; 1]>>(c: &mut Criterion, backend: &str) {
    for preset in Preset::ALL {
        let mut group = c.benchmark_group(format!("{backend}/aosh/{preset:?}"));
        let mut rng = StdRng::seed_from_u64(42);
        let (public, master) = setup_with::<Mod>(preset, &mut rng);
        let key = master.derive_key(b"owner", 1, &mut rng);
        group.bench_function("setup", |b| b.iter(|| setup_with::<Mod>(preset, &mut rng)));
        group.bench_function("derive_key", |b| b.iter(|| master.derive_key(b"owner", 1, &mut rng)));
        let public_bytes = public.to_bytes().len();
        let key_bytes = key.to_bytes().len();
        for len in [1, 16, 128, 1_024] {
            let values: Vec<_> = (0..len).map(|x| x % 2).collect();
            let ct = public.encrypt(b"owner", &values, &mut rng);
            assert_eq!(
                public.decrypt_matches(&key, &ct).unwrap(),
                values.iter().map(|&x| x == 1).collect::<Vec<_>>()
            );
            group.throughput(Throughput::Elements(len));
            let params = format!("positions={len}");
            eprintln!(
                "{backend}/aosh/{preset:?}/{params} encoded bytes: public={public_bytes} query_key={key_bytes} ciphertext={}",
                ct.to_bytes().len()
            );
            group.bench_function(BenchmarkId::new("encrypt", &params), |b| {
                b.iter(|| public.encrypt(b"owner", &values, &mut rng))
            });
            group.bench_function(BenchmarkId::new("decrypt_matches", &params), |b| {
                b.iter(|| public.decrypt_matches(&key, &ct).unwrap())
            });
        }
    }
}
