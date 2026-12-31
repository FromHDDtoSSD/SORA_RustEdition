use super::*;
use crate::{
    local_ai::chat::{self, Backend},
    node::Node,
};
use compute::Projection;
const NET: Network = Network::Test;
const PASS: &[u8] = b"only test wallets";
static GO: AtomicBool = AtomicBool::new(false);
struct Lab<const N: usize> {
    nodes: [Arc<Mutex<Node>>; N],
    links: [Layer2; N],
    addresses: [String; N],
    mesh: [Mesh; N],
}
impl<const N: usize> Lab<N> {
    fn new() -> Self {
        let nodes = std::array::from_fn(|_| {
            let mut node = Node::open(NET, Path::new(":memory:")).unwrap();
            node.create_wallet(PASS).unwrap();
            Arc::new(Mutex::new(node))
        });
        let links = nodes.each_ref().map(|n| Layer2::wallet(Arc::downgrade(n)));
        let addresses = links.each_ref().map(|w| w.account(0).unwrap().encode(NET));
        let mesh = std::array::from_fn(|i| {
            let path = std::env::temp_dir().join(format!("sora-mesh-{}", addresses[i]));
            fs::create_dir(&path).unwrap();
            Mesh::new(NET, path, links[i].clone())
        });
        Self {
            nodes,
            links,
            addresses,
            mesh,
        }
    }
    fn start(&self, i: usize, peer: Option<SocketAddr>) -> SocketAddr {
        let members = self
            .addresses
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, a)| a.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        self.mesh[i]
            .start(Settings {
                account: 0,
                bind: "127.0.0.1:0".into(),
                peers: peer.map_or(String::new(), |a| a.to_string()),
                members,
            })
            .unwrap()
    }
    fn wait(&self, ready: impl Fn() -> bool) {
        let since = Instant::now();
        while !ready() {
            if since.elapsed() > Duration::from_secs(30) {
                panic!(
                    "timeout {:?}",
                    self.mesh.each_ref().map(|m| m.status().map(|s| (
                        s.connected,
                        s.providers,
                        s.pending,
                        s.committed,
                        s.fault
                    )))
                );
            }
            thread::sleep(Duration::from_millis(40))
        }
    }
}
impl<const N: usize> Drop for Lab<N> {
    fn drop(&mut self) {
        for m in &self.mesh {
            m.stop();
            fs::remove_dir_all(&m.0.dir).unwrap()
        }
    }
}
#[test]
fn multi_hop_quorum_catchup_and_recovery() {
    let lab = Lab::<4>::new();
    let [a, b, c, d] = &lab.mesh;
    let raw = lab.links[0]
        .sign(0, &lab.addresses[2], "公開する取引")
        .unwrap();
    let next = lab.links[0].sign(0, &lab.addresses[2], "next").unwrap();
    let hub = lab.start(1, None);
    lab.start(0, Some(hub));
    lab.wait(|| a.status().unwrap().connected == 1);
    assert_eq!(b.status().unwrap().pending, 0);
    assert_eq!(b.publish(&raw), Err(Error::Config));
    let mut tamper = raw.clone();
    tamper[119] ^= 1;
    assert_eq!(a.publish(&tamper), Err(Error::Invalid));
    let id = a.publish(&raw).unwrap();
    lab.wait(|| a.record(id).unwrap().votes == 2);
    assert_eq!(b.status().unwrap().required, 3);
    assert_eq!(a.status().unwrap().pending, 1);
    assert!(matches!(a.confirmed(0), Err(Error::Missing)));
    assert_eq!(a.publish(&next), Err(Error::Order));
    let state = a.state().unwrap();
    {
        let mut db = lock(&state.ledger).unwrap();
        let mut vote = db.packet(1).unwrap().unwrap();
        db.ingest(&state.group, &vote).unwrap();
        vote[4] ^= 1;
        assert_eq!(db.ingest(&state.group, &vote), Err(Error::Invalid));
        let p = db.packet(0).unwrap().unwrap();
        let mut config = a.settings();
        config.members = lab.addresses[1..3].join(",");
        let group = Group::new(NET, lab.links[0].clone(), &config).unwrap();
        assert_eq!(db.ingest(&group, &vote), Err(Error::Invalid));
        let sub = lab.mesh[3].0.dir.clone();
        let mut book = Ledger::open(&sub, &group).unwrap();
        assert!(book.ingest(&group, &p).is_err());
        config.members = lab.addresses[1..3].join(",") + "," + &lab.addresses[2];
        assert!(Group::new(NET, lab.links[0].clone(), &config).is_err());
    }
    drop(state);
    lab.start(2, Some(hub));
    lab.wait(|| {
        [a, b, c]
            .iter()
            .all(|m| m.status().unwrap().finality.unwrap().eligible == 1)
    });
    assert!(c.confirmed(0).is_err());
    let certified = c.record(id).unwrap();
    assert!(!certified.finalized());
    assert!(c.accept_confirmed(0, &certified.raw).is_err());
    // Direct private byte import is still possible and confers no finality.
    assert_eq!(lab.links[2].accept(0, &certified.raw).unwrap(), id);
    assert_eq!(c.status().unwrap().committed, 0);
    assert_eq!(lab.links[2].history(0, 0).unwrap(), (true, raw.clone()));
    assert_eq!(a.publish(&raw).unwrap(), id);
    lab.nodes[2].lock().unwrap().lock();
    let id2 = a.publish(&next).unwrap();
    lab.wait(|| c.record(id2).is_ok_and(|r| r.votes == 2));
    assert!(!c.status().unwrap().unlocked);
    lab.links[2].unlock(PASS).unwrap();
    lab.wait(|| a.record(id2).unwrap().votes >= 3);
    assert!(!a.record(id2).unwrap().finalized());
    let reply = lab.links[2].sign(0, &lab.addresses[0], "reply").unwrap();
    c.publish(&reply).unwrap();
    lab.start(3, Some(hub));
    lab.wait(|| {
        lab.mesh
            .iter()
            .all(|m| m.status().unwrap().finality.unwrap().eligible == 3)
    });
    let s = d.status().unwrap();
    assert!(lab.mesh.iter().all(|m| m.status().unwrap().root == s.root));
    eprintln!(
        "4 validators, 3/4 quorum, 3 transactions, root {}",
        crate::display_hash(&s.root)
    );
    d.stop();
    let config = d.settings();
    d.start(config.clone()).unwrap();
    assert_eq!(d.status().unwrap().root, s.root);
    d.stop();
    let path =
        d.0.dir
            .join(format!("paiq-l2-{}.sqlite", crate::display_hash(&s.group)));
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE journal SET packet=zeroblob(length(packet)) WHERE pos=1",
            [],
        )
        .unwrap();
    assert!(d.start(config).is_err());
}

fn head() -> Projection {
    Projection::new(&[1., -1., 2., 2.], 2, &GO).unwrap()
}
impl Lab<3> {
    fn workers(&self, h: impl Fn() -> Projection) -> [thread::JoinHandle<compute::Result<u32>>; 2] {
        let hub = self.start(0, None);
        let workers = [1, 2].map(|i| {
            self.start(i, Some(hub));
            let m = self.mesh[i].clone();
            let p = h();
            thread::spawn(move || m.provide(p, &GO, |_, _| {}))
        });
        self.wait(|| self.mesh[0].status().unwrap().providers == 2);
        workers
    }
}
#[test]
fn auto_split_and_withdraw() {
    let lab = Lab::<3>::new();
    let workers = lab.workers(head);
    let m = &lab.mesh[0];
    let mut session = m.discover(head(), &GO).unwrap();
    let mut out = [0.; 2];
    session
        .backend(&mut chat::Cpu, &GO)
        .output(0, &[], &[1., -1.], &mut out)
        .unwrap();
    assert_eq!(out, [2., 0.]);
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(1))
    }
    lab.wait(|| m.status().unwrap().providers == 0);
    let stop = AtomicBool::new(true);
    assert!(matches!(
        m.discover(head(), &stop),
        Err(compute::Error::Cancelled)
    ));
    assert_eq!(
        m.provide(head(), &stop, |_, _| {}),
        Err(compute::Error::Cancelled)
    );
}
#[test]
#[ignore = "set SORA_GGUF to a supported ChatML model"]
fn auto_distributed_chat() {
    let lab = Lab::<3>::new();
    let path = std::env::var_os("SORA_GGUF").unwrap();
    let mut model = chat::Chat::load(Path::new(&path), 4 * chat::GIB, &GO).unwrap();
    let h = || Projection::from_chat(&model, &GO).unwrap();
    let workers = lab.workers(h);
    let mut session = lab.mesh[0].discover(h(), &GO).unwrap();
    let mut text = String::new();
    let answer = model
        .answer(
            "What is the capital of France?",
            24,
            &mut session.backend(&mut chat::Cpu, &GO),
            &GO,
            |s| text = s.to_string(),
        )
        .unwrap();
    let n = session.completed();
    eprintln!("auto {answer} generated / {n} shared projections: {text}");
    assert!(answer > 0 && n > 0 && !text.is_empty());
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(n))
    }
}

#[test]
fn first_arrival_does_not_override_a_certificate() {
    let lab = Lab::<3>::new();
    let publisher = tx::Identity::derive(NET, &[42; 64], 0).unwrap();
    let members = lab.addresses.join(",") + "," + &publisher.address.encode(NET);
    let settings = Settings {
        members,
        ..Default::default()
    };
    let groups = lab
        .links
        .each_ref()
        .map(|l| Group::new(NET, l.clone(), &settings).unwrap());
    let g = &groups[0];
    let to = g.own();
    let mut db = Ledger::open(&lab.mesh[0].0.dir, g).unwrap();
    let release = |text| {
        let raw = publisher.sign(to, 1, [0; 32], text).unwrap();
        let id = tx::verify(NET, &raw).unwrap().id;
        let digest = ledger::digest(g, &(1, publisher.address.0, to.0), &id);
        let mut p = vec![
            g.members
                .iter()
                .position(|x| *x == publisher.address)
                .unwrap() as u8,
        ];
        p.extend(publisher.prove(&digest).unwrap());
        p.extend(raw);
        (p, id)
    };
    let (x, first) = release("first");
    let (y, winner) = release("second");
    db.ingest(g, &x).unwrap();
    db.endorse(g, first).unwrap();
    db.ingest(g, &y).unwrap();
    assert_eq!(db.next_vote(g.me), None);
    assert_eq!(db.endorse(g, winner), Err(Error::Conflict));
    assert_eq!(db.counts().0, 0);
    for other in &groups[1..] {
        db.endorse(other, winner).unwrap()
    }
    assert_eq!(db.counts().0, 1);
    assert_eq!(db.counts().1, 0);
    assert_eq!(db.record(g, None, 0).unwrap().id, winner);
    drop(db);
    let reopened = Ledger::open(&lab.mesh[0].0.dir, g).unwrap();
    assert_eq!(reopened.record(g, None, 0).unwrap().id, winner);
}
#[test]
fn wrong_projection_is_not_selected_and_shutdown_withdraws_offers() {
    let lab = Lab::<3>::new();
    let workers = lab.workers(head);
    let other = Projection::new(&[-1., 1., 2., 2.], 2, &GO).unwrap();
    assert!(matches!(
        lab.mesh[0].discover(other, &GO),
        Err(compute::Error::NoProviders)
    ));
    for m in &lab.mesh[1..] {
        m.stop()
    }
    for h in workers {
        assert_eq!(h.join().unwrap(), Err(compute::Error::Cancelled))
    }
    lab.wait(|| lab.mesh[0].status().unwrap().providers == 0);
}

fn invitation_config(invite: &str, seed: Option<SocketAddr>) -> Settings {
    Settings {
        account: 0,
        bind: "127.0.0.1:0".into(),
        peers: seed.map_or_else(String::new, |addr| addr.to_string()),
        members: invite.into(),
    }
}
impl<const N: usize> Lab<N> {
    fn live_start(&self, i: usize, code: &str, via: Option<SocketAddr>) -> SocketAddr {
        self.mesh[i].start(invitation_config(code, via)).unwrap()
    }
    fn agree(&self, indices: &[usize], members: usize, count: usize) {
        self.wait(|| {
            let root = self.mesh[indices[0]].status().unwrap().root;
            indices.iter().all(|&i| {
                self.mesh[i].status().is_ok_and(|s| {
                    s.active
                        && s.root == root
                        && s.members == members
                        && s.committed == 0
                        && s.finality.unwrap().eligible == count
                })
            })
        })
    }
}
impl Lab<4> {
    fn tree(&self) -> SocketAddr {
        let a = self.live_start(0, "", None);
        let code = self.mesh[0].invitation().unwrap();
        let hub = self.live_start(1, &code, Some(a));
        self.agree(&[0, 1], 2, 0);
        self.live_start(2, &code, Some(hub));
        self.live_start(3, &code, Some(hub));
        self.agree(&[0, 1, 2, 3], 4, 0);
        hub
    }
    fn indirect(
        &self,
        h: impl Fn() -> Projection,
    ) -> [thread::JoinHandle<compute::Result<u32>>; 2] {
        self.tree();
        let workers = [2, 3].map(|i| {
            let m = self.mesh[i].clone();
            let p = h();
            thread::spawn(move || m.provide(p, &GO, |_, _| {}))
        });
        self.wait(|| self.mesh[0].status().unwrap().remote_providers == 2);
        let s = self.mesh[0].status().unwrap();
        assert_eq!((s.connected, s.known, s.providers), (1, 3, 2));
        workers
    }
}
#[test]
fn live_enroll_leave_rejoin_and_history() {
    let lab = Lab::<4>::new();
    let hub = lab.tree();
    let [founder, b, c, d] = &lab.mesh;
    let code = founder.invitation().unwrap();
    assert!(founder.settings().members.starts_with('@'));
    assert!(
        !fs::read_to_string(founder.0.dir.join(CONFIG))
            .unwrap()
            .contains(code.as_str())
    );
    let tx = lab.links[0]
        .sign(0, &lab.addresses[2], "dynamic 1")
        .unwrap();
    let id = founder.publish(&tx).unwrap();
    lab.agree(&[0, 1, 2, 3], 4, 1);
    assert!(c.confirmed(0).is_err());
    let certified = c.record(id).unwrap();
    assert!(!certified.finalized());
    assert!(c.accept_confirmed(0, &certified.raw).is_err());
    // Direct private byte import is still possible and confers no finality.
    assert_eq!(lab.links[2].accept(0, &certified.raw).unwrap(), id);
    assert_eq!(c.status().unwrap().committed, 0);
    d.leave().unwrap();
    lab.agree(&[0, 1, 2], 3, 1);
    lab.wait(|| !d.status().unwrap().active);
    assert!(d.publish(&tx).is_err());
    d.stop();
    let second = lab.links[0]
        .sign(0, &lab.addresses[2], "dynamic 2")
        .unwrap();
    let next_id = founder.publish(&second).unwrap();
    lab.agree(&[0, 1, 2], 3, 2);
    let saved = d.settings();
    assert_eq!(saved.peers, hub.to_string());
    d.start(saved).unwrap();
    lab.agree(&[0, 1, 2, 3], 4, 2);
    assert_eq!(d.record(next_id).unwrap().raw, second);
    assert_eq!(d.record(id).unwrap().raw, tx);
    assert!(d.confirmed(0).is_err());
    founder.leave().unwrap();
    lab.agree(&[1, 2, 3], 3, 2);
    founder.stop();
    let reply = lab.links[2]
        .sign(0, &lab.addresses[1], "without founder")
        .unwrap();
    c.publish(&reply).unwrap();
    lab.agree(&[1, 2, 3], 3, 3);
    assert_eq!(b.status().unwrap().height, Some(9));
    let old = b.status().unwrap().root;
    b.stop();
    c.stop();
    d.stop();
    let saved = b.settings();
    b.start(saved.clone()).unwrap();
    assert_eq!(b.status().unwrap().root, old);
    let path = b.0.dir.join(format!(
        "paiq-live-{}.sqlite",
        crate::display_hash(&b.status().unwrap().group)
    ));
    b.stop();
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE events SET packet=zeroblob(length(packet)) WHERE pos=1",
            [],
        )
        .unwrap();
    assert!(b.start(saved).is_err());
}
#[test]
fn live_two_providers_behind_one_relay() {
    let lab = Lab::<4>::new();
    let workers = lab.indirect(head);
    let mut session = lab.mesh[0].discover(head(), &GO).unwrap();
    let mut out = [0.; 2];
    session
        .backend(&mut chat::Cpu, &GO)
        .output(0, &[], &[1., -1.], &mut out)
        .unwrap();
    assert_eq!(out, [2., 0.]);
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(1))
    }
    lab.wait(|| lab.mesh[0].status().unwrap().providers == 0);
}
#[test]
#[ignore = "real 45s expiry and reconnection"]
fn live_failure_repair() {
    let lab = Lab::<4>::new();
    lab.tree();
    lab.mesh[1].stop();
    let tx = lab.links[0].sign(0, &lab.addresses[2], "repaired").unwrap();
    lab.mesh[0].publish(&tx).unwrap();
    lab.agree(&[0, 2, 3], 4, 1);
    thread::sleep(Duration::from_secs(46));
    lab.agree(&[0, 2, 3], 3, 1);
    assert_eq!(lab.mesh[0].status().unwrap().height, Some(5));
}

#[test]
#[ignore = "set SORA_GGUF to a supported ChatML model"]
fn live_distributed_chat() {
    let lab = Lab::<4>::new();
    let path = std::env::var_os("SORA_GGUF").unwrap();
    let mut model = chat::Chat::load(Path::new(&path), 4 * chat::GIB, &GO).unwrap();
    let h = || Projection::from_chat(&model, &GO).unwrap();
    let workers = lab.indirect(h);
    let mut session = lab.mesh[0].discover(h(), &GO).unwrap();
    let mut text = String::new();
    let answer = model
        .answer(
            "What is the capital of France?",
            24,
            &mut session.backend(&mut chat::Cpu, &GO),
            &GO,
            |s| text = s.to_string(),
        )
        .unwrap();
    let n = session.completed();
    eprintln!("via relay {answer} generated / {n} shared projections: {text}");
    assert!(answer > 0 && n > 0 && !text.is_empty());
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(n))
    }
}

#[test]
fn live_partition_waits_for_original_quorum() {
    let lab = Lab::<4>::new();
    lab.tree();
    let [a, b, c, d] = &lab.mesh;
    let saved = c.settings();
    c.stop();
    d.stop();
    lab.wait(|| b.status().unwrap().connected == 1);
    let before = a.status().unwrap();
    let tx = lab.links[0]
        .sign(0, &lab.addresses[1], "wait for third vote")
        .unwrap();
    let id = a.publish(&tx).unwrap();
    lab.wait(|| b.record(id).is_ok());
    thread::sleep(Duration::from_secs(2));
    for m in [a, b] {
        let s = m.status().unwrap();
        assert_eq!((s.root, s.members, s.required), (before.root, 4, 3));
        assert_eq!(s.pending, 1);
        assert!(!m.record(id).unwrap().finalized());
    }
    c.start(saved).unwrap();
    lab.agree(&[0, 1, 2], 4, 1);
    assert_eq!(c.record(id).unwrap().raw, tx);
    assert!(c.confirmed(0).is_err());
}
#[test]
fn live_invitation_rejects_other_room_and_wrong_wallet() {
    let lab = Lab::<3>::new();
    let [a, b, c] = &lab.mesh;
    let addr = lab.live_start(0, "", None);
    lab.live_start(1, "", None);
    let config = a.settings();
    assert!(c.start(config).is_err());
    let code = b.invitation().unwrap();
    assert!(
        c.start(invitation_config(
            &code.replace("tsoral2", "soral2"),
            Some(addr)
        ))
        .is_err()
    );
    lab.live_start(2, &code, Some(addr));
    lab.wait(|| c.status().unwrap().fault == Some(Error::Invalid));
    assert_eq!(a.status().unwrap().known, 0);
    assert_eq!(c.status().unwrap().connected, 0);
    assert!(!c.status().unwrap().active);
    lab.nodes[0].lock().unwrap().lock();
    assert_eq!(a.invitation().err(), Some(Error::Locked));
}

#[test]
fn live_chain_newcomer_catches_up_and_computes_four_hops_away() {
    let lab = Lab::<5>::new();
    let a = &lab.mesh[0];
    let mut seed = lab.live_start(0, "", None);
    let code = a.invitation().unwrap();
    for i in 1..4 {
        seed = lab.live_start(i, &code, Some(seed));
        lab.agree(&[0, i], i + 1, 0);
    }
    let raw = lab.links[0]
        .sign(0, &lab.addresses[4], "before join")
        .unwrap();
    let id = a.publish(&raw).unwrap();
    lab.agree(&[0, 1, 2, 3], 4, 1);
    lab.live_start(4, &code, Some(seed));
    lab.agree(&[0, 1, 2, 3, 4], 5, 1);
    let old = lab.mesh[4].record(id).unwrap();
    assert!(!old.finalized());
    assert_eq!(old.required, 3);
    assert_eq!(lab.mesh[4].status().unwrap().required, 4);
    assert_eq!(lab.links[4].accept(0, &old.raw).unwrap(), id);
    let workers = [3, 4].map(|i| {
        let worker = lab.mesh[i].clone();
        thread::spawn(move || worker.provide(head(), &GO, |_, _| {}))
    });
    lab.wait(|| a.status().unwrap().remote_providers == 2);
    let mut hops = a
        .participants()
        .unwrap()
        .into_iter()
        .filter(|p| p.offering)
        .map(|p| p.hops.unwrap())
        .collect::<Vec<_>>();
    hops.sort_unstable();
    assert_eq!(hops, [3, 4]);
    let mut session = a.discover(head(), &GO).unwrap();
    let mut out = [0.; 2];
    session
        .backend(&mut chat::Cpu, &GO)
        .output(0, &[], &[1., -1.], &mut out)
        .unwrap();
    assert_eq!(out, [2., 0.]);
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(1));
    }
    assert_eq!(
        lab.mesh.each_ref().map(|m| m.status().unwrap().connected),
        [1, 2, 2, 2, 1]
    );
}

impl<const N: usize> Lab<N> {
    fn open_start(&self, i: usize, group: u8, seed: Option<SocketAddr>) -> SocketAddr {
        self.mesh[i]
            .start(Settings {
                account: 0,
                bind: format!("127.0.{group}.1:0"),
                peers: seed.map(|a| a.to_string()).unwrap_or_default(),
                members: PUBLIC.into(),
            })
            .unwrap()
    }
    fn open_mine(&self, i: usize, until: impl Fn() -> bool) {
        self.mesh[i].mine(true).unwrap();
        self.wait(until);
        self.mesh[i].mine(false).unwrap();
    }
}

#[test]
fn public_zero_seed_discovery_and_restart() {
    let lab = Lab::<2>::new();
    let [a, b] = &lab.mesh;
    lab.open_start(0, 51, None);
    lab.open_start(1, 51, None);
    lab.wait(|| a.status().unwrap().connected == 1);
    assert_eq!(b.settings().members, PUBLIC);
    assert!(a.invitation().is_err());
    assert!(b.leave().is_err());
    assert_eq!(a.status().unwrap().work, 0);
    let raw = lab.links[0]
        .sign(0, &lab.addresses[1], "anyone can join")
        .unwrap();
    let id = a.publish(&raw).unwrap();
    lab.wait(|| b.record(id).is_ok());
    assert!(!b.record(id).unwrap().finalized());
    lab.open_mine(1, || b.status().unwrap().finality.unwrap().eligible == 1);
    let state = b.status().unwrap();
    lab.wait(|| a.status().unwrap().root == state.root);
    assert!(state.public && !state.mining && state.work > 0);
    let remote = a.status().unwrap();
    assert_eq!(remote.work, state.work);
    assert_eq!(remote.ai.unwrap().blocks, state.height.unwrap());
    assert_eq!(remote.ai.unwrap().logits, state.ai.unwrap().logits);
    assert!(remote.ai.unwrap().forecast_ms().is_some());
    assert_eq!(b.record(id).unwrap().raw, raw);
    assert_eq!(state.committed, 0);
    assert!(b.confirmed(0).is_err());
    assert!(b.accept_confirmed(0, &raw).is_err());
    let cfg = b.settings();
    b.stop();
    b.start(cfg).unwrap();
    assert_eq!(b.status().unwrap().root, state.root);
    assert!(!b.status().unwrap().mining);
    assert!(!b.record(id).unwrap().finalized());
    assert!(b.confirmed(0).is_err());
}

#[test]
fn public_partitions_converge_and_requeue() {
    let lab = Lab::<2>::new();
    let [a, b] = &lab.mesh;
    let primary = lab.open_start(0, 52, None);
    lab.open_start(1, 53, None);
    let message = lab.links[1]
        .sign(0, &lab.addresses[0], "survives a fork")
        .unwrap();
    let id = b.publish(&message).unwrap();
    lab.open_mine(1, || b.status().unwrap().height.unwrap() >= 2);
    let initial = b.status().unwrap();
    lab.open_mine(0, || a.status().unwrap().work > initial.work);
    let tip = a.status().unwrap().root;
    let mut cfg = b.settings();
    b.stop();
    cfg.peers = primary.to_string();
    b.start(cfg).unwrap();
    lab.wait(|| b.status().unwrap().root == tip);
    assert!(b.status().unwrap().reorgs > 0);
    lab.wait(|| a.record(id).is_ok());
    lab.open_mine(0, || a.status().unwrap().finality.unwrap().eligible == 1);
    lab.wait(|| b.status().unwrap().root == a.status().unwrap().root);
    assert_eq!(b.record(id).unwrap().raw, message);
    assert!(b.confirmed(0).is_err());
}

#[test]
fn public_more_than_sixteen_and_no_identity_votes() {
    let lab = Lab::<26>::new();
    // Referrals require the advertised IP to match the TCP source seen by
    // the seed. On Linux the default loopback egress uses 127.0.0.1.
    let addr = lab.open_start(0, 0, None);
    for i in 1..26 {
        lab.open_start(i, 0, Some(addr));
    }
    let a = &lab.mesh[0];
    lab.wait(|| a.participants().unwrap().len() == 26);
    assert_eq!(a.status().unwrap().members, 26);
    assert!(a.status().unwrap().connected < 25);
    let message = lab.links[25]
        .sign(0, &lab.addresses[1], "twenty-sixth")
        .unwrap();
    let id = lab.mesh[25].publish(&message).unwrap();
    lab.wait(|| lab.mesh.iter().all(|m| m.record(id).is_ok()));
    assert!(
        lab.mesh
            .iter()
            .all(|m| m.status().unwrap().work == 0 && !m.record(id).unwrap().finalized())
    );
    lab.open_mine(0, || a.status().unwrap().finality.unwrap().eligible == 1);
    let tip = a.status().unwrap().root;
    lab.wait(|| lab.mesh.iter().all(|m| m.status().unwrap().root == tip));
    assert_eq!(lab.mesh[1].record(id).unwrap().raw, message);
    assert!(lab.mesh[1].confirmed(0).is_err());
}

#[test]
fn public_fp32_requires_consent_and_routes_over_relays() {
    let lab = Lab::<5>::new();
    let mut via = lab.open_start(0, 55, None);
    for i in 1..5 {
        via = lab.open_start(i, 55, Some(via));
    }
    let a = &lab.mesh[0];
    let workers = [3, 4].map(|i| {
        let m = lab.mesh[i].clone();
        thread::spawn(move || m.provide(head(), &GO, |_, _| {}))
    });
    lab.wait(|| a.status().unwrap().remote_providers == 2);
    assert!(matches!(
        a.discover(head(), &GO),
        Err(compute::Error::Consent)
    ));
    let mut session = a
        .discover_approved(head(), &GO, |pair| {
            pair == [lab.addresses[3].clone(), lab.addresses[4].clone()]
        })
        .unwrap();
    let mut out = [0.; 2];
    session
        .backend(&mut chat::Cpu, &GO)
        .output(0, &[], &[1., -1.], &mut out)
        .unwrap();
    assert_eq!(out, [2., 0.]);
    drop(session);
    for worker in workers {
        assert_eq!(worker.join().unwrap(), Ok(1));
    }
    assert_eq!(a.status().unwrap().connected, 1);
}

#[test]
fn public_relay_while_locked_cannot_sign_or_provide() {
    let lab = Lab::<3>::new();
    let addr = lab.open_start(0, 56, None);
    let [hub, a, b] = &lab.mesh;
    let own = lab.links[0]
        .sign(0, &lab.addresses[1], "not public")
        .unwrap();
    lab.nodes[0].lock().unwrap().lock();
    assert_eq!(hub.publish(&own), Err(Error::Locked));
    assert_eq!(
        hub.provide(head(), &GO, |_, _| {}),
        Err(compute::Error::Locked)
    );
    lab.open_start(1, 56, Some(addr));
    lab.open_start(2, 56, Some(addr));
    lab.wait(|| hub.status().unwrap().connected == 2);
    let tx = lab.links[1]
        .sign(0, &lab.addresses[2], "via locked relay")
        .unwrap();
    let id = a.publish(&tx).unwrap();
    lab.open_mine(1, || a.status().unwrap().finality.unwrap().eligible == 1);
    lab.wait(|| b.status().unwrap().finality.unwrap().eligible == 1);
    assert_eq!(b.record(id).unwrap().raw, tx);
    assert!(b.confirmed(0).is_err());
    assert!(!hub.status().unwrap().unlocked);
}

#[test]
#[ignore = "SORA_GGUF must be a registered GGUF; uses four isolated TCP nodes"]
fn public_gguf_work_and_replay() {
    let path = std::env::var_os("SORA_GGUF").unwrap();
    let mut model = chat::Chat::load(Path::new(&path), 4 * chat::GIB, &GO).unwrap();
    let head = Projection::from_chat(&model, &GO)
        .unwrap()
        .for_work(&GO)
        .unwrap();
    let profile = head.profile().unwrap();
    let lab = Lab::<4>::new();
    // Only the center node has direct links to all peers. It has no model.
    let hub = lab.open_start(3, 75, None);
    for i in 0..3 {
        lab.open_start(i, 75, Some(hub));
    }
    let [a, _, _, relay] = &lab.mesh;
    let raw = lab.links[0]
        .sign(0, &lab.addresses[2], "public gguf")
        .unwrap();
    let txid = a.publish(&raw).unwrap();
    let workers = [1, 2].map(|i| {
        let mesh = lab.mesh[i].clone();
        let head = head.clone();
        thread::spawn(move || mesh.share_work(head, &GO, |_, _| {}))
    });
    lab.wait(|| a.status().unwrap().remote_providers == 2);
    let done = AtomicBool::new(false);
    let result = a.gguf_work(&mut model, head, &done, |_, n, token| {
        if n == 1 {
            assert!(token.unwrap() < profile.rows);
            done.store(true, Ordering::Release);
        }
    });
    assert_eq!(result, Ok(1));
    for t in workers {
        assert_eq!(t.join().unwrap(), Ok(1));
    }
    let tip = a.status().unwrap().root;
    lab.wait(|| lab.mesh.iter().all(|m| m.status().unwrap().root == tip));
    let status = relay.status().unwrap();
    assert_eq!(status.ai.unwrap().gguf_blocks, 1);
    assert_eq!(status.work, 65536 + profile.credit());
    assert_eq!(status.ai.unwrap().tip_profile, Some(profile));
    assert_eq!(relay.record(txid).unwrap().raw, raw);
    assert_eq!(status.committed, 0);
    let config = relay.settings();
    for m in &lab.mesh {
        m.stop();
    }
    let db = rusqlite::Connection::open(relay.0.dir.join("paiq-public-Testnet.sqlite")).unwrap();
    let bytes: Vec<u8> = db
        .query_row("SELECT packet FROM blocks WHERE pos=1", [], |r| r.get(0))
        .unwrap();
    let metadata = 156;
    let first = metadata + profile.meta();
    let second = first + (profile.len() - profile.meta()) / 2;
    let end = metadata + profile.len();
    let write = |p: &[u8]| {
        db.execute("UPDATE blocks SET packet=? WHERE pos=1", [p])
            .unwrap();
    };
    // Nonce, root, identities, input, rows, paths, outputs, signatures and TX.
    for i in [
        40,
        metadata,
        metadata + 32,
        metadata + 128,
        first,
        first + profile.cols * 32,
        second - tx::PROOF - 1,
        second - 1,
        second,
        end - tx::PROOF - 1,
        end - 1,
        end + 4,
    ] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        write(&bad);
        assert!(
            relay.start(config.clone()).is_err(),
            "accepted modified byte {i}"
        );
    }
    write(&bytes[..end - 1]);
    assert!(relay.start(config.clone()).is_err());
    write(&bytes);
    relay.start(config).unwrap();
    assert_eq!(relay.status().unwrap().root, tip);
    assert_eq!(
        relay.status().unwrap().ai.unwrap().gguf_work,
        profile.credit()
    );
}

#[test]
fn public_gguf_requires_known_weights_and_explicit_mode() {
    let h = head();
    assert!(matches!(
        h.clone().for_work(&GO),
        Err(compute::Error::Model)
    ));
    let lab = Lab::<1>::new();
    lab.open_start(0, 76, None);
    assert_eq!(
        lab.mesh[0].share_work(h, &GO, |_, _| {}),
        Err(compute::Error::Configuration)
    );
    for p in compute::gguf::PROFILES {
        assert!(p.len() <= compute::gguf::MAX_EXTRA);
        assert!(p.credit() < 65536 / 32);
        assert!(compute::gguf::verify(NET, &[0; 32], &p.root).is_err());
    }
}

/// Two independent Testnet proofs exported from the CPU + GL interoperability
/// trial. Raw winner, block ID, metadata and both witnesses, in profile order.
#[test]
fn public_gguf_vectors_without_model_or_graphics_driver() {
    use compute::gguf::{PROFILES, verify};
    let mut vectors = include_bytes!("../../../tests/data/public-gguf-v3.dat").as_slice();
    for p in PROFILES {
        let (header, next) = vectors.split_at(64);
        let (proof, rest) = next.split_at(p.len());
        vectors = rest;
        let win = <[u8; 32]>::try_from(&header[..32]).unwrap();
        let id = <[u8; 32]>::try_from(&header[32..]).unwrap();
        assert_eq!(verify(NET, &win, proof), Ok(id));
        let mut altered = win;
        altered[31] ^= 1;
        assert!(verify(NET, &altered, proof).is_err());
        let second = (p.len() + p.meta()) / 2;
        for i in [
            0,
            32,
            64,
            96,
            128,
            p.meta(),
            p.meta() + 32 * p.cols,
            second - tx::PROOF - 1,
            second - 1,
            second,
            second + 32 * p.cols,
            p.len() - tx::PROOF - 1,
            p.len() - 1,
        ] {
            let mut bad = proof.to_vec();
            bad[i] ^= 1;
            assert!(
                verify(NET, &win, &bad).is_err(),
                "modified {i} of {}",
                p.name
            );
        }
        let mut bad = proof.to_vec();
        bad.copy_within(64..96, 96);
        assert!(matches!(
            verify(NET, &win, &bad),
            Err(compute::Error::Consent)
        ));
        assert!(verify(NET, &win, &proof[..proof.len() - 1]).is_err());
    }
    assert!(vectors.is_empty());
}

#[test]
#[ignore = "SORA_GGUF must be a registered GGUF; uses four isolated TCP nodes"]
fn public_transformer_work_and_replay() {
    let path = std::env::var_os("SORA_GGUF").unwrap();
    let head = Projection::load_transformer(Path::new(&path), 4 * chat::GIB, &GO).unwrap();
    assert!(head.is_transformer());
    assert!(head.clone().for_work(&GO).is_err());
    let profile = head.profile().unwrap();
    let lab = Lab::<4>::new();
    // Only the center node has direct links to all peers. It has no model.
    let hub = lab.open_start(3, 77, None);
    for i in 0..3 {
        lab.open_start(i, 77, Some(hub));
    }
    let [a, _, _, relay] = &lab.mesh;
    let raw = lab.links[0]
        .sign(0, &lab.addresses[2], "public transformer")
        .unwrap();
    let txid = a.publish(&raw).unwrap();
    let workers = [1, 2].map(|i| {
        let mesh = lab.mesh[i].clone();
        let head = head.clone();
        thread::spawn(move || mesh.share_work(head, &GO, |_, _| {}))
    });
    lab.wait(|| a.status().unwrap().remote_providers == 2);
    let done = AtomicBool::new(false);
    let result = a.transformer_work(head.clone(), &done, |_, n, token| {
        if n == 1 {
            assert!(token.unwrap() < profile.rows);
            done.store(true, Ordering::Release);
        }
    });
    assert_eq!(result, Ok(1));
    for t in workers {
        assert_eq!(t.join().unwrap(), Ok(1));
    }
    let tip = a.status().unwrap().root;
    // No model, no credit. Registering the missing file permits resync.
    lab.wait(|| relay.required_model() == Some(profile));
    assert_eq!(relay.status().unwrap().work, 0);
    assert_eq!(relay.status().unwrap().connected, 3);
    relay.register_transformer(&head).unwrap();
    assert_eq!(relay.required_model(), None);
    lab.wait(|| lab.mesh.iter().all(|m| m.status().unwrap().root == tip));
    let status = relay.status().unwrap();
    let ai = status.ai.unwrap();
    assert_eq!(ai.gguf_blocks, 1);
    assert_eq!(ai.transformer_blocks, 1);
    assert_eq!(ai.transformer_work, profile.full_credit());
    assert!((ai.transformer_token.unwrap() as usize) < profile.rows);
    assert_eq!(status.work, 65536 + profile.full_credit());
    assert_eq!(status.ai.unwrap().tip_profile, Some(profile));
    assert_eq!(relay.record(txid).unwrap().raw, raw);
    assert_eq!(status.committed, 0);
    let config = relay.settings();
    for m in &lab.mesh {
        m.stop();
    }
    let db = rusqlite::Connection::open(relay.0.dir.join("paiq-public-Testnet.sqlite")).unwrap();
    let bytes: Vec<u8> = db
        .query_row("SELECT packet FROM blocks WHERE pos=1", [], |r| r.get(0))
        .unwrap();
    let metadata = 156;
    assert_eq!(&bytes[48..52], b"SFP\x04");
    let first = metadata + compute::transformer::META + 36;
    let second = first + 64 + tx::PROOF;
    let end = metadata + compute::transformer::SIZE;
    let empty = Mesh::new(NET, relay.0.dir.clone(), lab.links[3].clone());
    assert_eq!(empty.start(config.clone()), Err(Error::Weights(profile)));
    let write = |p: &[u8]| {
        db.execute("UPDATE blocks SET packet=? WHERE pos=1", [p])
            .unwrap();
    };
    // Nonce, file, roles, norm, token, layer traces, logits, signatures and TX.
    for i in [
        40,
        metadata,
        metadata + 32,
        metadata + 128,
        first,
        first - 4,
        second - tx::PROOF - 1,
        second - 1,
        second,
        end - tx::PROOF - 1,
        end - 1,
        end + 4,
    ] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        write(&bad);
        assert!(
            relay.start(config.clone()).is_err(),
            "accepted modified byte {i}"
        );
    }
    write(&bytes[..end - 1]);
    assert!(relay.start(config.clone()).is_err());
    write(&bytes);
    relay.start(config).unwrap();
    assert_eq!(relay.status().unwrap().root, tip);
    assert_eq!(
        relay.status().unwrap().ai.unwrap().gguf_work,
        profile.full_credit()
    );
}
