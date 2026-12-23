//! Print the planned transfer for every route and test size.
//!
//! This sends no network traffic. Run it with:
//! `cargo run --example budget_preview -p wirepulse-core`

use std::time::Duration;

use wirepulse_core::{Grant, MAX_LOADED_PROBES_PER_DIRECTION, Route};

const SIZES_MB: [u32; 3] = [25, 50, 100];

fn main() -> Result<(), String> {
    println!("ROUTE       SIZE  DOWN MB  UP MB  TOTAL MB  DOWNLOAD HOST -> UPLOAD HOST");
    for route in Route::ALL {
        for size in SIZES_MB {
            // Regional routes cap uploads, so ask the route instead of assuming.
            let (down, up) = route.payload(size).map_err(|err| err.to_string())?;
            println!(
                "{:<10} {size:>5} {down:>8} {up:>6} {:>9}  {} -> {}",
                route.id(),
                down + up,
                route.download_host(),
                route.upload_host(),
            );
        }
    }

    // A grant checks the size, route and deadline now. Only `run` sends traffic.
    let _grant = Grant::new(50, true, false, Duration::from_secs(60))?.with_loaded_latency()?;
    println!();
    println!("Totals exclude headers, metadata, latency probes, retries and server replies.");
    println!(
        "On direct Cloudflare tests, loaded latency adds up to {MAX_LOADED_PROBES_PER_DIRECTION} zero-byte requests per direction."
    );
    Ok(())
}
