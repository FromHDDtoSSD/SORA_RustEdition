//! Actual persistent TCP sessions between isolated test nodes. No seed DNS.
use super::*;
use crate::node::sync::{
    Shared,
    live::{Binding, Service},
    lock,
};
use std::{
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

fn shared(n: Node) -> Shared {
    Arc::new(Mutex::new(n))
}
pub(super) fn local(node: &Shared, targets: &[SocketAddr]) -> Result<(Service, SocketAddr)> {
    let service = Service::start(
        node,
        targets.iter().map(ToString::to_string).collect(),
        Binding::At("127.0.0.1:0".parse()?),
        false,
    )?;
    let addr = lock(node)?.network.live.info()["listen"]
        .as_str()
        .unwrap()
        .parse()?;
    Ok((service, addr))
}
fn wait(msg: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(12), "timeout: {msg}");
        thread::sleep(Duration::from_millis(40));
    }
}
fn check(n: &Shared, condition: impl FnOnce(&Node) -> bool) -> bool {
    condition(&lock(n).unwrap())
}

#[test]
fn full_duplex_relay_two_outbound_one_inbound_and_restart() -> Result<()> {
    let a = shared(memory()?);
    let b = shared(memory()?);
    let c = shared(memory()?);
    let d = shared(memory()?);
    let (a_net, first) = local(&a, &[])?;
    let (_b_net, second) = local(&b, &[])?;
    let (_c_net, hub) = local(&c, &[first, second])?;
    let (_d_net, _) = local(&d, &[hub])?;
    wait("three simultaneous peers", || {
        check(&c, |n| n.ready() && n.connections == 3)
    });
    let info = lock(&c)?.network.live.info();
    assert_eq!(info["inbound"], 1);
    assert_eq!(info["outbound"], 2);
    assert_eq!(lock(&c)?.network.live.peers().as_array().unwrap().len(), 3);
    let [parent, child] = pool::pair(&*lock(&a)?)?;
    let mut corrupt = parent.clone();
    corrupt[60] ^= 1;
    assert!(lock(&a)?.receive_tx(corrupt).is_err());
    assert!(!lock(&a)?.receive_tx(child.clone())?);
    assert!(lock(&a)?.receive_tx(parent.clone())?);
    wait("tx relay", || {
        [&b, &c, &d]
            .iter()
            .all(|n| check(n, |n| n.pool.ids() == [NET.hash(&parent), NET.hash(&child)]))
    });
    let raw = signed_stake(&*lock(&a)?, 3, STAKE_TIME, 0, &[parent, child])?;
    lock(&a)?.accept(&raw, None)?;
    let tip = lock(&a)?.tip();
    wait("block relay", || {
        [&b, &c, &d]
            .iter()
            .all(|n| check(n, |n| n.tip() == tip && n.pool.ids().is_empty()))
    });
    let info = lock(&c)?.network.live.info();
    assert!(info["txsent"].as_u64().unwrap() >= 4);
    assert!(info["blockssent"].as_u64().unwrap() >= 2);
    assert_eq!(lock(&c)?.connections, 3);
    drop(a_net);
    wait("disconnect", || check(&c, |n| n.connections == 2));
    let new_a = shared(memory()?);
    lock(&new_a)?.accept(&raw, None)?;
    let _a_net = Service::start(&new_a, vec![], Binding::At(first), false)?;
    wait("reconnected", || check(&c, |n| n.connections == 3));
    Ok(())
}

#[test]
fn local_pos_proposal_is_served_to_multiple_peers_before_credit() -> Result<()> {
    let nodes = [shared(memory()?), shared(memory()?), shared(memory()?)];
    for node in &nodes {
        mint::extend_index(&mut *lock(node)?, 152, STAKE_TIME - 120)?;
    }
    let [mint, a, b] = &nodes;
    {
        let mut n = lock(mint)?;
        n.create_wallet(PASS)?;
        n.store_key(&[1; 32])?;
        let [parent, child] = pool::pair(&n)?;
        n.receive_tx(parent)?;
        n.receive_tx(child)?;
        // Use the known historical kernel and persist the signed candidate.
        n.start_minting(PASS, 600)?;
        let kernel = pool::point(&n, 3)?;
        n.build_stake(kernel, STAKE_TIME)?;
        assert_eq!(n.tip().0, 152);
    }
    let (_a_net, first) = local(a, &[])?;
    let (_b_net, second) = local(b, &[])?;
    let (_mint_net, _) = local(mint, &[first, second])?;
    wait("both peers accepted the same PoS proposal", || {
        [a, b].iter().all(|n| check(n, |n| n.tip().0 == 153))
    });
    let tip = lock(a)?.tip();
    assert_eq!(lock(b)?.tip(), tip);
    wait("rechecked adopted block", || {
        check(mint, |n| n.tip() == tip && n.ready())
    });
    assert_eq!(lock(mint)?.mint_info()?["last"]["transactions"], 2);
    assert!(lock(mint)?.pool.ids().is_empty());
    Ok(())
}

#[test]
fn handshake_limits_wrong_network_and_stalled_peer_shutdown() -> Result<()> {
    let n = shared(memory()?);
    let (service, addr) = local(&n, &[])?;
    let mut wrong = TcpStream::connect(addr)?;
    wrong.set_read_timeout(Some(Duration::from_secs(3)))?;
    write_frame(
        Network::Main,
        &mut wrong,
        "version",
        &crate::wire::version(addr),
    )?;
    assert!(read_frame(NET, &mut wrong, 1024).is_err());
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    write_frame(NET, &mut s, "version", &crate::wire::version(addr))?;
    assert_eq!(read_frame(NET, &mut s, 1024)?.0, "version");
    assert_eq!(read_frame(NET, &mut s, 0)?.0, "verack");
    write_frame(NET, &mut s, "verack", &[])?;
    wait("inbound handshake", || check(&n, |n| n.connections == 1));
    assert!(!lock(&n)?.ready());
    for num in 0..3u64 {
        write_frame(NET, &mut s, "ping", &num.to_le_bytes())?;
        assert_eq!(
            read_frame(NET, &mut s, 8)?,
            ("pong".into(), num.to_le_bytes().to_vec())
        );
    }
    let mut bad = signed_stake(&*lock(&n)?, 3, STAKE_TIME, 0, &[])?;
    *bad.last_mut().unwrap() ^= 1;
    write_frame(NET, &mut s, "block", &bad)?;
    wait("invalid block rejected", || {
        check(&n, |n| n.connections == 0)
    });
    assert_eq!(lock(&n)?.tip().0, 19);
    let _stuck = TcpStream::connect(addr)?;
    thread::sleep(Duration::from_millis(420));
    let start = Instant::now();
    drop(service);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(TcpListener::bind(addr).is_ok());
    Ok(())
}

#[test]
fn active_peer_sync_across_inventory_boundary_is_not_a_fresh_tip() -> Result<()> {
    let mut source = Node::open(Network::Main, Path::new(":memory:"))?;
    source.import_cpp(Path::new("tests/data/cpp-chain/blk0001.dat"))?;
    let expected = source.tip();
    assert_eq!(expected.0, 501);
    let a = shared(source);
    let b = shared(Node::open(Network::Main, Path::new(":memory:"))?);
    let (_a, addr) = local(&a, &[])?;
    let (_b, _) = local(&b, &[addr])?;
    wait("501 mainnet blocks", || {
        check(&b, |n| n.tip() == expected && n.sync_result == Some(true))
    });
    assert!(!lock(&b)?.ready());
    assert_eq!(lock(&a)?.network.live.info()["blockssent"], 501);
    Ok(())
}

#[test]
fn live_wallet_paused_payment_and_exact_peer_echo() -> Result<()> {
    let mut alice = memory()?;
    let mut bob = memory()?;
    alice.create_wallet(PASS)?;
    alice.store_key(&[1; 32])?;
    bob.create_wallet(PASS)?;
    let dest = bob.new_fips204_address()?;
    let id = alice.send_at(&dest, "1.25".parse()?, STAKE_TIME)?;
    alice.network.pause_relay.insert(id);
    let sender = shared(alice);
    let receiver = shared(bob);
    let (_b, addr) = local(&receiver, &[])?;
    let (_a, _) = local(&sender, &[addr])?;
    wait("connected", || check(&sender, |n| n.ready()));
    thread::sleep(Duration::from_millis(1200));
    assert!(lock(&receiver)?.pool.ids().is_empty());
    lock(&sender)?.network.pause_relay.remove(&id);
    wait("wallet payment and echo", || {
        check(&sender, |n| n.network.delivery(&id) == "echoed")
    });
    assert_eq!(lock(&receiver)?.pool.ids(), [id]);
    assert_eq!(lock(&receiver)?.v4_funds()?, 0);
    Ok(())
}
