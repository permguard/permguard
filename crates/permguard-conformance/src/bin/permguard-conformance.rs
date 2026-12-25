// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard-conformance`: the conformance profiles a deployment is checked against from outside
//! Permguard, in its own CI (`req1-iam-community.md` An Authority Plane of another product; D22,
//! ARCH-014).
//!
//! ```text
//! permguard-conformance authority-plane --url https://ap.acme.com:8443 \
//!     --credential-cert lucia.pem --credential-key lucia.key \
//!     --resource permguard://acme.com/global/eu-west-1/platform/authority-plane --tls-ca-file acme-ca.pem
//! ```
//!
//! Each check prints one line, `ok` or `FAILED`, with what it found or why. The program exits 0
//! when every check passes, 1 when one fails, and 2 when the profile cannot run: an argument or a
//! file it cannot read.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use permguard_conformance::authority_plane::{Options, run};

#[derive(Parser)]
#[command(
    name = "permguard-conformance",
    about = "Checks a deployment against Permguard's contracts, from outside Permguard."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Checks an Authority Plane against the runtime contract, with the DPoP vectors: discovery,
    /// metadata, keys, tokens, status lists, the published sources, revocations and admission.
    AuthorityPlane(AuthorityPlaneArgs),
}

#[derive(clap::Args)]
struct AuthorityPlaneArgs {
    /// The Authority Plane's origin, `https://host[:port]`.
    #[arg(long)]
    url: String,
    /// A certificate an Identity Source of the Authority Plane vouches for.
    #[arg(long)]
    credential_cert: PathBuf,
    /// Its private key, PEM: PKCS #8, or PKCS #1 for RSA.
    #[arg(long)]
    credential_key: PathBuf,
    /// The intermediates sent after it, PEM.
    #[arg(long)]
    credential_chain: Option<PathBuf>,
    /// The Permguard ID the credential proves; the certificate's `permguard://` URI SAN when
    /// absent, so a certificate an external PKI names by its own names needs it.
    #[arg(long)]
    client_id: Option<String>,
    /// The destination of that identity's assignment: the profile asks a token for it.
    #[arg(long)]
    resource: String,
    /// The CA the Authority Plane's certificate is checked under; the platform's when absent.
    #[arg(long)]
    tls_ca_file: Option<PathBuf>,
    /// The name its certificate is checked against, in place of the URL's host.
    #[arg(long)]
    tls_server_name: Option<String>,
}

fn main() -> ExitCode {
    let Command::AuthorityPlane(args) = Cli::parse().command;
    let options = Options {
        url: args.url,
        ca: args.tls_ca_file,
        server_name: args.tls_server_name,
        certificate: args.credential_cert,
        chain: args.credential_chain,
        key: args.credential_key,
        client_id: args.client_id,
        resource: args.resource,
    };
    let checked = match run(&options) {
        Ok(checked) => checked,
        Err(why) => {
            eprintln!("error: the profile cannot run: {why}");
            return ExitCode::from(2);
        }
    };
    let failed = checked
        .iter()
        .filter(|check| check.outcome.is_err())
        .count();
    for check in &checked {
        match &check.outcome {
            Ok(found) => println!("ok      {}: {found}", check.name),
            Err(why) => println!("FAILED  {}: {why}", check.name),
        }
    }
    println!(
        "{} checks, {} failed, against {}",
        checked.len(),
        failed,
        options.url
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
