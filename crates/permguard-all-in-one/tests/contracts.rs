// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contracts of the Planes this binary composes: each document of `contracts/openapi` is
//! brought by the Plane whose routes it states, and by no other.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use permguard_server::PlaneModule;
use permguard_server::plane::{OpenRoute, OpenRoutes, admission};

fn modules() -> [Box<dyn PlaneModule>; 6] {
    [
        permguard_platform_plane_server::module(),
        permguard_authority_plane_server::module(),
        permguard_audit_plane_server::module(),
        permguard_control_plane_server::module(),
        permguard_data_plane_server::module(),
        permguard_inventory_plane_server::module(),
    ]
}

/// What one contract states: its path templates, its gRPC methods and the Planes serving them.
struct Contract {
    text: String,
    paths: BTreeSet<String>,
    rpcs: BTreeSet<String>,
    planes: BTreeSet<String>,
}

fn contract(text: &str) -> Contract {
    let document: serde_json::Value = serde_json::from_str(text).expect("a contract is JSON");
    let mut contract = Contract {
        text: text.to_owned(),
        paths: BTreeSet::new(),
        rpcs: BTreeSet::new(),
        planes: BTreeSet::new(),
    };
    for (path, operations) in document["paths"].as_object().into_iter().flatten() {
        contract.paths.insert(path.clone());
        for operation in operations
            .as_object()
            .into_iter()
            .flatten()
            .map(|(_, it)| it)
        {
            let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
            contract.rpcs.extend(text(&operation["x-grpc-rpc"]));
            contract
                .planes
                .extend(text(&operation["x-permguard-endpoint"]["plane"]));
        }
    }
    for unmapped in document["x-grpc-unmapped-rpcs"]
        .as_array()
        .into_iter()
        .flatten()
    {
        contract
            .rpcs
            .extend(unmapped["rpc"].as_str().map(str::to_owned));
    }
    contract
}

/// Every contract with paths is carried: one left out would leave its routes stated by nothing,
/// and the Plane that serves them would not start.
#[test]
fn each_contract_is_brought_by_the_plane_whose_routes_it_states() {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openapi");
    let on_disk: Vec<Contract> = std::fs::read_dir(&directory)
        .expect("the contracts directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|path| contract(&std::fs::read_to_string(path).expect("a contract reads")))
        .filter(|contract| !contract.paths.is_empty())
        .collect();
    let the_servers = |contract: &&Contract| admission::CONTRACTS.contains(&contract.text.as_str());
    assert_eq!(
        on_disk.iter().filter(the_servers).count(),
        admission::CONTRACTS.len(),
        "the server's own, as checked in"
    );
    // What a capability of the Host answers is stated of the Host, and comes with the capability.
    let of_a_part =
        |contract: &&Contract| !the_servers(contract) && contract.planes.contains("host");
    let brought: BTreeSet<&str> = modules()
        .iter()
        .flat_map(|module| module.host_surfaces())
        .flat_map(|surface| surface.contracts())
        .collect();
    assert!(
        brought
            == on_disk
                .iter()
                .filter(of_a_part)
                .map(|contract| contract.text.as_str())
                .collect(),
        "the capabilities of the Host bring what states their routes, as checked in"
    );
    for module in modules() {
        let stated: BTreeSet<&str> = on_disk
            .iter()
            .filter(|contract| !the_servers(contract) && contract.planes.contains(module.id()))
            .map(|contract| contract.text.as_str())
            .collect();
        let brought = module.contracts();
        assert_eq!(brought.len(), stated.len(), "{}", module.id());
        assert!(
            brought.into_iter().collect::<BTreeSet<_>>() == stated,
            "the {} brings what states its routes, as checked in",
            module.description()
        );
    }
    let planes: BTreeSet<&str> = on_disk
        .iter()
        .filter(|contract| !the_servers(contract) && !of_a_part(contract))
        .flat_map(|contract| contract.planes.iter().map(String::as_str))
        .collect();
    let composed: Vec<Box<dyn PlaneModule>> = modules().into();
    assert_eq!(
        planes,
        composed.iter().map(|module| module.id()).collect(),
        "no contract states the routes of a Plane nobody composes"
    );
}

/// What a Plane answers before it is ready is written as its contracts write it: a template
/// nothing serves would open nothing, and say it did.
#[test]
fn each_route_open_in_every_phase_is_one_a_contract_states() {
    for module in modules() {
        let stated: Vec<Contract> = admission::CONTRACTS
            .into_iter()
            .chain(module.contracts())
            .map(contract)
            .collect();
        for open in module.open_routes() {
            let held = match open {
                OpenRoute::Path(path) => stated.iter().any(|it| it.paths.contains(path)),
                OpenRoute::Method(service, method) => stated
                    .iter()
                    .any(|it| it.rpcs.contains(&format!("{service}/{method}"))),
                OpenRoute::Service(service) => stated
                    .iter()
                    .flat_map(|it| &it.rpcs)
                    .any(|rpc| rpc.starts_with(&format!("{service}/"))),
            };
            assert!(held, "the {} opens {open:?}", module.description());
        }
    }
}

/// Each Plane served over gRPC says who it is in every phase.
#[test]
fn the_documents_of_a_plane_are_open_over_grpc_in_every_phase() {
    for (module, service) in [
        (
            permguard_audit_plane_server::module(),
            "permguard.audit.v1.AuditPlane",
        ),
        (
            permguard_inventory_plane_server::module(),
            "permguard.inventory.v1.InventoryPlane",
        ),
    ] {
        let open = OpenRoutes::of(module.as_ref());
        assert!(open.answers(&format!("/{service}/GetServerConfiguration"), true));
        assert!(!open.answers("/permguard.control.v1.ControlPlane/GetHealth", true));
    }
}
