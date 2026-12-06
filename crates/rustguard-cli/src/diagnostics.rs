use crate::error::{CliError, CliResult};
use crate::ipc_client::connect_service;
use rustguard_ipc::protocol::{IpcRequest, IpcResponse, ResponseData, TelemetryStreamMessage};
use std::io::{Read, Write};

/// Follow live telemetry events over IPC.
pub async fn follow_logs(json: bool) -> CliResult<()> {
    let client = connect_service().await?;
    let mut stream = client.subscribe_telemetry(None).await?;

    while let Some(msg) = stream.next().await? {
        if let TelemetryStreamMessage::Batch(batch) = msg {
            for ev in batch.events {
                if json {
                    println!("{}", serde_json::to_string(&ev)?);
                } else {
                    println!(
                        "[{}] {:?} {} {} ({})",
                        ev.timestamp.format("%H:%M:%S"),
                        ev.action,
                        ev.app_exe,
                        ev.url,
                        ev.matched_rule.as_deref().unwrap_or("-")
                    );
                }
            }
        }
    }
    Ok(())
}

/// Run DNS benchmark across enabled encrypted upstreams.
pub async fn benchmark_dns() -> CliResult<()> {
    let mut client = connect_service().await?;
    match client.request(IpcRequest::BenchmarkDns).await? {
        IpcResponse::Ok {
            data: ResponseData::DnsStats(stats),
        } => {
            for (id, ms) in stats.upstream_latency_ms {
                println!("{:<24} {} ms", id, ms);
            }
            Ok(())
        }
        IpcResponse::Err { message, .. } => Err(CliError::Command(message)),
        _ => Err(CliError::Command("Unexpected response".to_string())),
    }
}

/// Browser Native Messaging stdio bridge (`--native-messaging`) for optional companion extensions.
pub async fn run_native_messaging_host() -> CliResult<()> {
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut len_buf = [0u8; 4];

    if stdin.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 1024 * 1024 {
        return Ok(());
    }
    let mut payload = vec![0u8; len];
    stdin.read_exact(&mut payload)?;

    let req_json: serde_json::Value = serde_json::from_slice(&payload)?;
    let cmd = req_json
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("status");

    let mut client = connect_service().await?;
    let reply = match cmd {
        "status" => {
            let st = client.get_status().await?;
            serde_json::to_value(st)?
        }
        "pause" => {
            client.pause_protection(None).await?;
            serde_json::json!({ "ok": true })
        }
        "resume" => {
            client.resume_protection().await?;
            serde_json::json!({ "ok": true })
        }
        _ => serde_json::json!({ "ok": false, "error": "unknown command" }),
    };

    let out_bytes = serde_json::to_vec(&reply)?;
    let out_len = (out_bytes.len() as u32).to_le_bytes();
    stdout.write_all(&out_len)?;
    stdout.write_all(&out_bytes)?;
    stdout.flush()?;
    Ok(())
}
