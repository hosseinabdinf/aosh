use criterion::{Criterion, criterion_group, criterion_main};
use poulpy_bench::schemes::aosh::bench_aosh;
use poulpy_cpu_portable::kernels::zq::ZqModulus;

fn portable(c: &mut Criterion) {
    bench_aosh::<ZqModulus<[u64; 1]>>(c, "portable");
}

criterion_group! { name = benches; config = poulpy_bench::criterion_config(); targets = portable }
criterion_main!(benches);
