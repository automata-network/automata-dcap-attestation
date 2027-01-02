//! Read-only: pin proof inputs to the same unmodified Hoodi fork as raw verification.
use alloy::{
    primitives::Address,
    providers::{Provider, ProviderBuilder},
    sol,
};
use anyhow::{ensure, Context, Result};
use automata_dcap_zkvm::{generate_input, Version};
use dcap_rs::v2::{verify_guest_input_v2, verify_guest_input_v2_minimal};
use pccs_reader_rs::PccsReader;
use std::{fs, path::Path};

sol! {
    #[sol(rpc)]
    interface Entry {
        function verifyAndAttestOnChainV2(bytes calldata quote)
            external payable returns (bool success, bytes output, bytes body);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: hoodi_v2_inputs FINALIZED_BLOCK_NUMBER FIXTURES NEW_DIR (set DCAP_RPC_URL)"
    );
    let provider = ProviderBuilder::new().connect_http(std::env::var("DCAP_RPC_URL")?.parse()?);
    ensure!(provider.get_chain_id().await? == 560048, "Hoodi only");
    let height: u64 = args[0].parse()?;
    let block = provider
        .get_block_by_number(height.into())
        .await?
        .context("no fork head")?;
    let finalized = provider
        .get_block_by_number(alloy::rpc::types::BlockNumberOrTag::Finalized)
        .await?
        .context("missing finalized head")?;
    ensure!(height <= finalized.header.number, "block not finalized");
    let registry: serde_json::Value = serde_json::from_str(include_str!(
        "../../network-registry/deployment/v2.0/560048/dcap.json"
    ))?;
    let entry = Entry::new(
        registry["AutomataDcapAttestationV2"]
            .as_str()
            .context("V2 entry")?
            .parse::<Address>()?,
        &provider,
    );
    let reader = PccsReader::from_provider(&provider, Some(Version::V2_0)).await?;
    let out = Path::new(&args[2]);
    fs::create_dir(out)?;
    for name in ["ata-sgx-v3", "ata-tdx-v4", "v5"] {
        let fixture: serde_json::Value =
            serde_json::from_slice(&fs::read(Path::new(&args[1]).join(format!("{name}.json")))?)?;
        let quote = hex::decode(
            fixture["quote"]
                .as_str()
                .context("quote")?
                .trim_start_matches("0x"),
        )?;
        let raw = entry
            .verifyAndAttestOnChainV2(quote.clone().into())
            .block(height.into())
            .call()
            .await
            .with_context(|| format!("{name}: raw quote call"))?;
        ensure!(
            raw.success,
            "{name}: raw verification failed: {:?}",
            raw.output
        );
        // The reader uses latest. Never export if any signed content differs from
        // the pinned entrypoint result (including the six collateral hashes).
        let collateral = reader
            .find_missing_collaterals_from_quote(&quote, false, None)
            .await?;
        let input = generate_input(&quote, &collateral, block.header.timestamp, Version::V2_0)?;
        ensure!(
            verify_guest_input_v2(&input)? == raw.output.as_ref()
                && verify_guest_input_v2_minimal(&input)? == raw.output.as_ref(),
            "{name}: journal mismatch"
        );
        fs::write(out.join(format!("{name}.bin")), input)?;
        println!(
            "{name}: strict/minimal native = raw ({} bytes)",
            raw.output.len()
        );
    }
    ensure!(
        provider
            .get_block_by_number(height.into())
            .await?
            .context("no fork head")?
            .header
            .hash
            == block.header.hash,
        "fork head changed"
    );
    fs::write(out.join("block-hash.txt"), block.header.hash.to_string())?;
    fs::write(out.join("block-number.txt"), height.to_string())?;
    println!(
        "Hoodi block {} timestamp {}",
        block.header.number, block.header.timestamp
    );
    Ok(())
}
