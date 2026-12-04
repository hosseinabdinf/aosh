use anyhow::{Result, bail, ensure};
use poulpy_aos_protocol::{Curator, Trace, run_observed, transport::Party};
use poulpy_aosh::Preset;
use serde_json::json;
use std::io::{self, Write};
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
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn dna_session(preset: Preset) -> Result<()> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let values = serde_json::from_str::<Vec<String>>(&line)?
        .iter()
        .map(|value| value.parse::<u64>())
        .collect::<Result<Vec<_>, _>>()?;
    ensure!((1..=16).contains(&values.len()), "expected 1–16 windows");

    let owner = Party::new(1)?;
    let user = Party::new(2)?;
    let mut curator = Curator::new(preset)?;
    curator.enroll(owner.id, &owner.contact, None)?;
    curator.enroll(user.id, &user.contact, Some(1))?;
    curator.grant_record(user.id, owner.id, 1)?;
    let private = rand::random::<[u8; 32]>();
    let public = owner.register(&mut curator, &private, 1, now()?)?;
    let ciphertext = public.encrypt(&private, &values, &mut rand::rng());
    owner.upload(&mut curator, 1, &ciphertext, 2, now()?)?;
    println!("{}", json!({"event": "encrypted", "bytes": ciphertext.to_bytes().len()}));
    io::stdout().flush()?;
    drop(ciphertext);

    line.clear();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok(());
    }
    let query = line.trim().parse::<u64>()?;
    curator.grant(user.id, owner.id, query)?;
    let (params, key) = user.obtain_key(&mut curator, owner.id, query, 1, now()?)?;
    let ciphertext = user.retrieve(&mut curator, &params, owner.id, 1, 2, now()?)?;
    let mask = params.decrypt_matches(&key, &ciphertext).map_err(anyhow::Error::msg)?;
    println!("{}", json!({"event": "result", "mask": mask}));
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    let trace = args.peek().is_some_and(|s| s == "--trace");
    let dna = args.peek().is_some_and(|s| s == "--dna-session");
    if trace || dna {
        args.next();
    }
    let preset = match args.next().as_deref() {
        None | Some("small") => Preset::Small,
        Some("medium") => Preset::Medium,
        Some("large") => Preset::Large,
        _ => bail!("unknown preset"),
    };
    if dna {
        ensure!(args.next().is_none(), "unexpected argument");
        return dna_session(preset);
    }
    let (values, value) = if trace {
        let value = args.next().ok_or_else(|| anyhow::anyhow!("missing query"))?.parse::<u64>()?;
        let values = args.map(|s| s.parse::<u64>()).collect::<Result<Vec<_>, _>>()?;
        ensure!((1..=16).contains(&values.len()), "expected 1–16 positions");
        (values, value)
    } else {
        ensure!(args.next().is_none(), "unexpected argument");
        (vec![1, 2, 2, 4], 2)
    };
    let mask = run_observed(preset, &values, value, now()?, trace.then_some(emit))?;
    if trace {
        println!("{}", json!({"event":"result","mask":mask}));
    } else {
        println!("{preset:?}: {mask:?}");
    }
    Ok(())
}
