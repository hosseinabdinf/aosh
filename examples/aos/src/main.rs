use anyhow::{Result, bail, ensure};
use poulpy_aos_protocol::{Trace, run_observed};
use poulpy_aosh::Preset;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

fn emit(event: Trace<'_>) {
    let data = match event {
        Trace::Wire(kind, bytes) => {
            json!({"event":"wire","kind":kind,"bytes":bytes.len(),"preview":bytes.iter().take(96).map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" ")})
        }
        Trace::Encrypted(bytes) => json!({"event":"encrypted","bytes":bytes}),
        Trace::Check {
            position,
            check,
            scalar,
            residual,
            public,
            decoded,
        } => {
            json!({"event":"check","position":position,"check":check,"scalar":scalar,"residual":residual,"public":public,"decoded":decoded})
        }
    };
    println!("{data}");
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    let trace = args.peek().is_some_and(|s| s == "--trace");
    if trace {
        args.next();
    }
    let preset = match args.next().as_deref() {
        None | Some("small") => Preset::Small,
        Some("medium") => Preset::Medium,
        Some("large") => Preset::Large,
        _ => bail!("unknown preset"),
    };
    let (values, value) = if trace {
        let value = args.next().ok_or_else(|| anyhow::anyhow!("missing query"))?.parse::<u64>()?;
        let values = args.map(|s| s.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
        ensure!((1..=16).contains(&values.len()), "expected 1–16 positions");
        (values, value)
    } else {
        ensure!(args.next().is_none(), "unexpected argument");
        (vec![1, 2, 2, 4], 2)
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mask = run_observed(preset, &values, value, now, trace.then_some(emit))?;
    if trace {
        println!("{}", json!({"event":"result","mask":mask}));
    } else {
        println!("{preset:?}: {mask:?}");
    }
    Ok(())
}
