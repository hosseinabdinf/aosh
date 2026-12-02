use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use poulpy_aos_protocol::{Curator, Trace, run, run_observed, transport::Party};
use poulpy_aosh::Preset;
use std::cell::Cell;

thread_local! {
    static WIRE_BYTES: Cell<[usize; 7]> = const { Cell::new([0; 7]) };
}

fn record_wire_sizes(trace: Trace<'_>) {
    if let Trace::Wire(kind, packet) = trace {
        WIRE_BYTES.with(|sizes| {
            let mut entries = sizes.get();
            entries[usize::from(kind)] = packet.len();
            sizes.set(entries);
        });
    }
}

fn benches(c: &mut Criterion) {
    for preset in Preset::ALL {
        let mut group = c.benchmark_group(format!("protocol/{preset:?}"));
        let owner = Party::new(1).unwrap();
        let user = Party::new(2).unwrap();
        let fixture = || {
            let mut curator = Curator::new(preset).unwrap();
            curator.enroll(owner.id, &owner.contact, None).unwrap();
            curator.enroll(user.id, &user.contact, Some(2)).unwrap();
            curator.grant(2, 1, 2).unwrap();
            curator.grant_record(2, 1, 1).unwrap();
            curator
        };
        group.bench_function("register", |b| {
            b.iter_batched_ref(
                fixture,
                |kc| owner.register(kc, b"owner", 1, 100).unwrap(),
                BatchSize::PerIteration,
            )
        });
        let enrolled = || {
            let mut kc = fixture();
            let pk = owner.register(&mut kc, b"owner", 1, 100).unwrap();
            (kc, pk)
        };
        group.bench_function("issue", |b| {
            b.iter_batched_ref(
                enrolled,
                |(kc, _)| user.obtain_key(kc, 1, 2, 1, 100).unwrap(),
                BatchSize::PerIteration,
            )
        });
        group.bench_function("cached_issue", |b| {
            b.iter_batched_ref(
                || {
                    let (mut kc, _) = enrolled();
                    user.obtain_key(&mut kc, 1, 2, 1, 100).unwrap();
                    kc
                },
                |kc| user.obtain_key(kc, 1, 2, 2, 100).unwrap(),
                BatchSize::PerIteration,
            )
        });
        for len in [4, 16] {
            let values: Vec<_> = (0..len).map(|i| (i % 3 + 1) as u64).collect();
            let expected: Vec<_> = values.iter().map(|&value| value == 2).collect();
            let point = format!("positions={len}");
            WIRE_BYTES.set([0; 7]);
            assert_eq!(
                run_observed(preset, &values, 2, 100, Some(record_wire_sizes)).unwrap(),
                expected
            );
            let [mj, m1, m2, m3, m4, m5, m6] = WIRE_BYTES.get();
            assert!(mj > 0 && m1 > 0 && m2 > 0 && m3 > 0 && m4 > 0 && m5 > 0 && m6 > 0);
            eprintln!("protocol/{preset:?}/{point} wire bytes: mj={mj} m1={m1} m2={m2} m3={m3} m4={m4} m5={m5} m6={m6}");

            group.throughput(Throughput::Elements(len as u64));
            group.bench_function(BenchmarkId::new("cold_transcript", &point), |b| {
                b.iter(|| run(preset, &values, 2, 100).unwrap())
            });
            let (mut kc, pk) = enrolled();
            let (params, key) = user.obtain_key(&mut kc, 1, 2, 1, 100).unwrap();
            let ct = pk.encrypt(b"owner", &values, &mut rand::rng());
            group.bench_function(BenchmarkId::new("signed_upload", &point), |b| {
                b.iter_batched_ref(
                    || {
                        let (kc, pk) = enrolled();
                        let ciphertext = pk.encrypt(b"owner", &values, &mut rand::rng());
                        (kc, ciphertext)
                    },
                    |(kc, ciphertext)| owner.upload(kc, 1, ciphertext, 2, 100).unwrap(),
                    BatchSize::PerIteration,
                )
            });
            owner.upload(&mut kc, 1, &ct, 2, 100).unwrap();
            let received = user.retrieve(&mut kc, &params, 1, 1, 2, 100).unwrap();
            assert_eq!(params.decrypt_matches(&key, &received).unwrap(), expected);

            let mut seq = 2;
            let mut retrieve = || {
                seq += 1;
                user.retrieve(&mut kc, &params, 1, 1, seq, 100).unwrap()
            };
            group.bench_function(BenchmarkId::new("signed_retrieve", &point), |b| b.iter(&mut retrieve));
            group.bench_function(BenchmarkId::new("local_decode", &point), |b| {
                b.iter(|| params.decrypt_matches(&key, &received).unwrap())
            });
            for requests in [1, 4] {
                group.throughput(Throughput::Elements((len * requests) as u64));
                group.bench_function(
                    BenchmarkId::new("retrieve_and_decode", format!("{point}/requests={requests}")),
                    |b| {
                        b.iter(|| {
                            for _ in 0..requests {
                                std::hint::black_box(params.decrypt_matches(&key, &retrieve()).unwrap());
                            }
                        })
                    },
                );
            }
        }
    }
}
criterion_group!(protocol, benches);
criterion_main!(protocol);
