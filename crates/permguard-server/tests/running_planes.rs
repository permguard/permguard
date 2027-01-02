// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane brings to its Host is there when the configuration runs the Plane, and only then:
//! a server with several Planes linked answers for those it runs (D-044).

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use permguard_core::{PlaneContext, ProductIdentity};
use permguard_host::api::Answers;
use permguard_host::composition::{HostPart, HostState, OpenedPart, PartServing, ServedPart};
use permguard_server::HostSurface;
use permguard_server::plane::routes::Routes;
use permguard_server::plane::{PlaneAddresses, PlaneModule, PlaneServer, build_settings};

/// A part that counts how many times it opened, and serves nothing.
struct Counted {
    name: &'static str,
    opened: AtomicUsize,
}

impl Counted {
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            opened: AtomicUsize::new(0),
        })
    }

    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }
}

struct Open;

impl HostPart for Counted {
    fn name(&self) -> &'static str {
        self.name
    }

    fn open(&self, _: &HostState<'_>) -> anyhow::Result<Box<dyn OpenedPart>> {
        self.opened.fetch_add(1, Ordering::SeqCst);

        Ok(Box::new(Open))
    }
}

impl OpenedPart for Open {
    fn serve(&self, _: &HostState<'_>, _: &PartServing<'_>) -> anyhow::Result<ServedPart> {
        Ok(ServedPart {
            answers: Answers::default(),
            handles: Vec::new(),
            driven: None,
        })
    }
}

/// A part no route asks anything of.
struct Alone(Arc<Counted>);

impl HostSurface for Alone {
    fn part(&self) -> Arc<dyn HostPart> {
        Arc::clone(&self.0) as Arc<dyn HostPart>
    }
}

/// A Plane with nothing but what it brings.
struct Bringing {
    id: &'static str,
    parts: Vec<Arc<Counted>>,
}

impl PlaneModule for Bringing {
    fn id(&self) -> &'static str {
        self.id
    }

    fn component(&self) -> &'static str {
        self.id
    }

    fn description(&self) -> &'static str {
        self.id
    }

    fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>> {
        self.parts
            .iter()
            .map(|part| Arc::new(Alone(Arc::clone(part))) as Arc<dyn HostSurface>)
            .collect()
    }

    fn http_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }

    fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }
}

/// Two Planes linked, `edge` and `forge`, each with a part of its own beside one they share, and
/// each with one of the same name as the other's: every part opens with its Plane alone, the shared
/// one once, and two of one name contradict each other only when both their Planes run.
#[tokio::test]
async fn a_part_is_there_when_its_plane_runs_and_only_then() {
    let dir = std::env::temp_dir().join(format!("pg-running-planes-{}", std::process::id()));
    for (at, (runs, opened)) in [
        ("edge", Some([1, 0, 1, 1, 0])),
        ("forge", Some([0, 1, 1, 0, 1])),
        ("edge, forge", None),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = dir.join(at.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the test's directory");
        let file = dir.join("config.yml");
        std::fs::write(
            &file,
            format!(
                "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  \
                 http: 127.0.0.1:0\nhost:\n  trust: unfederated\n  \
                 namespace: permguard://acme.com/global/eu-west-1/\nruntime:\n  planes: [{runs}]\n",
                dir.join("volume").display()
            ),
        )
        .expect("the configuration file");
        let parts = [
            Counted::new("edge's"),
            Counted::new("forge's"),
            Counted::new("shared"),
            Counted::new("twice"),
            Counted::new("twice"),
        ];
        let brings = |own: usize, twice: usize| {
            [own, 2, twice]
                .map(|part| Arc::clone(&parts[part]))
                .to_vec()
        };
        let app = PlaneServer::new(
            ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
            build_settings("0.0.0-test"),
        )
        .with_plane(
            Box::new(Bringing {
                id: "edge",
                parts: brings(0, 3),
            }),
            PlaneAddresses::config_public(),
        )
        .with_plane(
            Box::new(Bringing {
                id: "forge",
                parts: brings(1, 4),
            }),
            PlaneAddresses::config_public(),
        )
        .compose();
        let config = app.config(&file).expect("the configuration");

        let served = app
            .serve_until(&config, &file, std::future::ready(()))
            .await;

        match (opened, served) {
            (Some(opened), served) => {
                served.expect(runs);
                assert_eq!(parts.each_ref().map(|part| part.opened()), opened, "{runs}");
            }
            (None, served) => {
                let refused = format!("{:#}", served.expect_err("two parts of one name"));
                assert!(refused.contains("named `twice`"), "{refused}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
