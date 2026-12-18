// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard inventory show` and `permguard inventory host` (`req1-iam-community.md` Inventory
//! reads): the partition's Inventory Plane, the one the Platform Plane names, read at the address
//! it publishes with a token toward its identifier, under `inventory.read`.

use std::process::ExitCode;

use serde::Serialize;

use crate::args::{Globals, InventoryAction};
use crate::failure::{EXIT_READY, Failure};
use crate::output::Report;
use crate::trace::Trace;

/// An answer of the Inventory Plane, as the contract writes it.
#[derive(Serialize)]
#[serde(transparent)]
struct Shown {
    view: serde_json::Value,
    #[serde(skip)]
    kind: View,
}

#[derive(Clone, Copy)]
enum View {
    Partition,
    Tenant,
    Host,
}

fn text(value: &serde_json::Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn items(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    value.as_array().into_iter().flatten()
}

fn zones(tenants: &serde_json::Value) -> String {
    items(tenants)
        .map(|tenant| {
            let zones: Vec<&str> = items(&tenant["zones"]).map(text).collect();
            match zones.is_empty() {
                true => format!("tenant {}", text(&tenant["tenant"])),
                false => format!(
                    "tenant {}: zones {}",
                    text(&tenant["tenant"]),
                    zones.join(", ")
                ),
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn usage(usage: &serde_json::Value) -> String {
    format!(
        "bytes {}, decisions {}, events {}",
        usage["bytes"], usage["decisions"], usage["events"]
    )
}

impl Report for Shown {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let view = &self.view;
        match self.kind {
            View::Partition => {
                writeln!(out, "partition {}", text(&view["partition"]))?;
                for region in items(&view["regions"]) {
                    writeln!(out, " region {}", text(&region["region"]))?;
                    for shared in items(&region["shared"]) {
                        let hosts: Vec<&str> = items(&shared["hosts"]).map(text).collect();
                        writeln!(
                            out,
                            "  {}  Host {}",
                            text(&shared["identifier"]),
                            hosts.join(", ")
                        )?;
                    }
                    for cluster in items(&region["clusters"]) {
                        let control_plane = match text(&cluster["control_plane"]) {
                            "" => "no Control Plane followed",
                            named => named,
                        };
                        writeln!(
                            out,
                            "  cluster {control_plane}  {}",
                            zones(&cluster["tenants"])
                        )?;
                        for space in items(&cluster["spaces"]) {
                            writeln!(
                                out,
                                "   {}  Host {}  {}  {}",
                                text(&space["identifier"]),
                                text(&space["host_id"]),
                                text(&space["state"]),
                                space["endpoint"].as_str().unwrap_or("-")
                            )?;
                        }
                    }
                }
                for split in items(&view["splits"]) {
                    let planes: Vec<&str> = items(&split["control_planes"]).map(text).collect();
                    writeln!(
                        out,
                        "cluster_split: {} follows {}",
                        text(&split["identifier"]),
                        planes.join(" and ")
                    )?;
                }
                Ok(())
            }
            View::Tenant => {
                writeln!(out, "tenant {}", text(&view["tenant"]))?;
                for space in items(&view["spaces"]) {
                    let zones: Vec<&str> = items(&space["zones"]).map(text).collect();
                    writeln!(
                        out,
                        " {}  Host {}  zones {}  {}",
                        text(&space["identifier"]),
                        text(&space["host_id"]),
                        zones.join(", "),
                        usage(&space["usage"])
                    )?;
                }
                writeln!(out, "in all: {}", usage(&view["total"]))
            }
            View::Host => {
                let report = &view["report"];
                writeln!(out, "host:          {}", text(&report["host"]))?;
                writeln!(out, "state:         {}", text(&view["state"]))?;
                writeln!(out, "last contact:  {}", text(&view["last_contact"]))?;
                writeln!(
                    out,
                    "peer:          {}",
                    report["peer"].as_str().unwrap_or("-")
                )?;
                for space in items(&report["spaces"]) {
                    writeln!(
                        out,
                        " {}  {}  {}  {}",
                        text(&space["identifier"]),
                        text(&space["state"]),
                        space["endpoint"].as_str().unwrap_or("-"),
                        zones(&space["tenants"])
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// `permguard inventory …`.
pub fn inventory_command(
    globals: &Globals,
    action: InventoryAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (record, _) = crate::platform::read(globals, &store, trace)?.ok_or_else(|| {
        Failure::usage(
            "the Inventory Plane is the one the Platform Plane names: pass --platform-endpoint or \
             --platform, or set auth.client.platform_endpoint or auth.client.platform",
        )
    })?;
    let inventory = record.inventory();
    trace.say(format!(
        "the Inventory Plane {} at {}",
        inventory.identifier, inventory.url
    ));
    crate::target::proved_transport(globals, &store, &inventory.identifier, &inventory.url)?;
    let tls = crate::target::plane_tls(globals, &store, trace, &inventory.identifier)?;
    let client = permguard_client::inventory::client(
        &inventory.url,
        &tls,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;
    let failed = |failure: permguard_client::failure::Failure| Failure::from_client(&failure);
    let shown = match action {
        InventoryAction::Show {
            region,
            tenant: Some(tenant),
        } => {
            debug_assert!(region.is_none(), "clap refuses both");
            Shown {
                view: client.tenant(&tenant).map_err(failed)?,
                kind: View::Tenant,
            }
        }
        InventoryAction::Show {
            region,
            tenant: None,
        } => Shown {
            view: client.partition(region.as_deref()).map_err(failed)?,
            kind: View::Partition,
        },
        InventoryAction::Host { host_id } => Shown {
            view: client.host(&host_id).map_err(failed)?,
            kind: View::Host,
        },
    };
    crate::output::emit(&shown, globals.output)
        .map_err(|error| Failure::internal(error.to_string()))?;
    Ok(ExitCode::from(EXIT_READY))
}
