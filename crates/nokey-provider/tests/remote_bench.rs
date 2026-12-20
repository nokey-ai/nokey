//! `get_many` latency, sequential versus bounded concurrency, against a live
//! OpenBao dev server behind a proxy that adds 20 ms to every request.
//! Run: `cargo test -p nokey-provider --features remote-vault --test
//! remote_bench -- --ignored --nocapture`.
#![cfg(feature = "remote-vault")]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use nokey_provider::remote::auth::TokenAuth;
use nokey_provider::remote::vault::{Flavour, VaultKvConfig, VaultKvProvider};
use nokey_provider::traits::SecretProvider;
use zeroize::Zeroizing;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: needs bao on PATH, takes about a minute"]
async fn get_many_sequential_vs_bounded() {
    let Some(server) = support::dev_server("bao", false) else {
        return;
    };
    let upstream = server.addr.trim_start_matches("http://").to_string();
    let proxied = support::latency_proxy(upstream, Duration::from_millis(20)).await;
    let auth = || Arc::new(TokenAuth::new(Zeroizing::new("root".into())));
    let seed =
        VaultKvProvider::new(VaultKvConfig::new(&server.addr, Flavour::OpenBao), auth()).unwrap();
    let keys: Vec<String> = (0..50).map(|i| format!("SECRET_{i:02}")).collect();
    for k in &keys {
        seed.set_raw(None, k, b"bench-value", None).await.unwrap();
    }
    let runs = 40;
    println!("n | concurrency | runs | p50 ms | p99 ms | min ms");
    for n in [1usize, 10, 50] {
        for concurrency in [1usize, 4, 8, 16] {
            let mut cfg = VaultKvConfig::new(&proxied, Flavour::OpenBao);
            cfg.concurrency = concurrency;
            let p = VaultKvProvider::new(cfg, auth()).unwrap();
            let batch = &keys[..n];
            p.get_many_raw(None, batch).await.unwrap(); // log in, warm connections
            let mut ms: Vec<f64> = Vec::with_capacity(runs);
            for _ in 0..runs {
                let t = Instant::now();
                let got = p.get_many_raw(None, batch).await.unwrap();
                ms.push(t.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(got.len(), n);
            }
            ms.sort_by(f64::total_cmp);
            println!(
                "{n} | {concurrency} | {runs} | {:.1} | {:.1} | {:.1}",
                percentile(&ms, 0.5),
                percentile(&ms, 0.99),
                ms[0]
            );
        }
    }
}
